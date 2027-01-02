//go:build integration

package talos

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/server"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
)

// SigilsOptions configures a live in-process Sigils control plane.
type SigilsOptions struct {
	VersionSync *catalog.SyncConfig // Optional local version mirror for manual sync tests.
	Store       string              // "sqlite" | "postgres"
	PostgresDSN string
	// Enrichers is the ordered built-in enricher chain (S-0008 R2).
	Enrichers []inventory.Enricher
	// BootHTTP optionally enables the isolated Boot HTTP listener (S-0003 R2).
	BootHTTP boothttp.Options
	// KeyManager overrides the ephemeral KeyManager (e.g. to model a second server).
	KeyManager sigilscrypto.KeyManager
	// NodeClient overrides the live TalosNodeClient (e.g. a simulated fleet for rollout scenarios).
	NodeClient local.NodeClient
}

// Sigils is a real Sigils server (server.New + ConnectRPC + auth chain + RBAC + audit +
// local.Executor backed by the live TalosNodeClient) plus generated ConnectRPC clients.
type Sigils struct {
	URL        string
	Registry   *prometheus.Registry
	Token      string
	Store      store.Store
	KeyManager sigilscrypto.KeyManager
	Engine     *talos.Engine
	Executor   *local.Executor
	// Reconciler is the automatic reconciliation controller. The background loop is not started;
	// tests drive deterministic sweeps via ReconcileAllOnce / ReconcileMachineOnce. Each sweep
	// also ticks the rollout controller, as in `sigils server` (S-0015).
	Reconciler *local.ReconcileController
	// RolloutController is the rollout controller the reconciler ticks.
	RolloutController *rollout.Controller

	Versions    sigilsv1connect.VersionServiceClient
	Clusters    sigilsv1connect.ClusterServiceClient
	Machines    sigilsv1connect.MachineServiceClient
	Patches     sigilsv1connect.PatchServiceClient
	LabelRules  sigilsv1connect.LabelRuleServiceClient
	Topology    sigilsv1connect.TopologyServiceClient
	Pools       sigilsv1connect.MachinePoolServiceClient
	Config      sigilsv1connect.ConfigServiceClient
	Operations  sigilsv1connect.OperationsServiceClient
	Credentials sigilsv1connect.CredentialServiceClient
	State       sigilsv1connect.StateServiceClient
	Rollouts    sigilsv1connect.RolloutServiceClient
	Schematics  sigilsv1connect.SchematicServiceClient
}

// StartSigils wires and runs a Sigils server exactly like `sigils server --executor local`
// (cmd/server.go), bound to an ephemeral loopback h2c port with a static admin bearer token.
func StartSigils(t testing.TB, opts SigilsOptions) *Sigils {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	var st store.Store
	var err error
	switch opts.Store {
	case "postgres":
		pg, pErr := postgres.Open(ctx, postgres.OpenOptions{
			DSN:                    opts.PostgresDSN,
			AllowInsecurePlaintext: strings.Contains(opts.PostgresDSN, "sslmode=disable"),
		})
		if pErr != nil {
			cancel()
			t.Fatalf("postgres.Open: %v", pErr)
		}
		if _, tErr := pg.Pool().Exec(ctx, `TRUNCATE TABLE rollout_suppressions, rollouts, rollout_policies, cluster_status, machine_status, version_sync_runs, version_defaults, talos_release_artifacts, talos_releases, kubernetes_releases, audit_events, operations, cluster_access_policies, service_tokens, patch_bindings, patches, schematic_rules, label_rules, machine_topology_links, machine_identifiers, machines, machine_pools, clusters, topology_nodes CASCADE`); tErr != nil {
			_ = pg.Close()
			cancel()
			t.Fatalf("truncate postgres integration tables: %v", tErr)
		}
		st = pg
	default:
		st, err = sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
		if err != nil {
			cancel()
			t.Fatalf("sqlite.Open: %v", err)
		}
	}

	km := opts.KeyManager
	if km == nil {
		km, err = sigilscrypto.NewEphemeralKeyManager()
		if err != nil {
			cancel()
			t.Fatalf("NewEphemeralKeyManager: %v", err)
		}
	}
	celEng, err := inventory.NewCELEngine()
	if err != nil {
		cancel()
		t.Fatalf("NewCELEngine: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(testLogWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))

	registry := prometheus.NewRegistry()
	seeded, err := catalog.Seed(ctx, st, logger)
	if err != nil {
		cancel()
		t.Fatalf("seed version inventory: %v", err)
	}
	metrics := catalog.NewMetrics(registry)
	releases := catalog.New(st, versions.NewChecker(versions.NewMetrics(registry)), metrics)
	if _, err := releases.NoteSeed(ctx, seeded); err != nil {
		cancel()
		t.Fatalf("resolve default versions: %v", err)
	}
	audit := auth.NewAuditLogger(st, logger)
	var syncer *catalog.Syncer
	if opts.VersionSync != nil {
		syncer = catalog.NewSyncer(releases, *opts.VersionSync, metrics, logger, audit.Record)
	}
	talosEng := talos.NewEngine(st, km)
	talosEng.SetRenderMetrics(talos.NewRenderMetrics(registry))
	rolloutMetrics := rollout.NewMetrics(registry)
	collector := rollout.NewCollector(st, logger)
	collector.SetCacheTTL(0) // scenarios assert gauges right after each step
	registry.MustRegister(collector)
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		cancel()
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	router := inventory.NewEnricherRouter(st, celEng, opts.Enrichers...)
	stateMgr := state.NewManager(st, km, nil)
	svcs := api.NewServices(api.Dependencies{
		VersionCatalog: releases,
		VersionSyncer:  syncer,
		Store:          st,
		KeyManager:     km,
		CELEngine:      celEng,
		EnricherRouter: router,
		TalosEngine:    talosEng,
		StateManager:   stateMgr,
		RenderAccess:   api.RenderAccessFromAuthorizer(authz),
		OpAccess:       api.OpAccessFromAuthorizer(authz),
		AuthHandler:    api.NewAuthHandler(st),
		CredHandler:    api.NewCredentialHandler(st, km, nil, authz, nil),
		RolloutMetrics: rolloutMetrics,
	})

	const execIssuer, execSubject = "sigils:internal", "sigils-local-executor"
	nodeClient := opts.NodeClient
	if nodeClient == nil {
		nodeClient = local.NewTalosNodeClient()
	}
	localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, func(ctx context.Context, ev *local.ProgressUpdate) error {
		internalCtx := auth.WithPrincipal(ctx, &auth.Principal{
			Issuer: execIssuer, Subject: execSubject, Roles: []string{"admin"}, AuthMethod: "internal",
		})
		_, rErr := svcs.Operations.ReportOperationProgress(internalCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:          ev.OperationID,
			MachineId:            ev.MachineID,
			Status:               ev.Status,
			Step:                 ev.Step,
			Message:              ev.Message,
			AppliedConfigHash:    ev.AppliedConfigHash,
			ObservedTalosVersion: ev.ObservedTalosVersion,
			ObservedK8SVersion:   ev.ObservedK8sVersion,
			ObservedSchematicId:  ev.ObservedSchematicID,
			ErrorMessage:         ev.ErrorMessage,
		}))
		return rErr
	})
	localExec.SetMetrics(rolloutMetrics)
	svcs.Operations.SetExecutor(localExec)
	svcs.Operations.SetExecutorIdentity(execIssuer, execSubject)
	rolloutCtrl := rollout.NewController(st, svcs.Operations, releases.Checker(), rolloutMetrics, "it-replica")
	rolloutCtrl.SetLogger(logger)
	rolloutCtrl.SetAudit(audit.Record)
	if syncer != nil {
		rolloutCtrl.SetArtifactFetcher(syncer)
	}
	svcs.Operations.SetRolloutController(rolloutCtrl)
	reconciler := local.NewReconcileController(st, talosEng, nodeClient, localExec)
	reconciler.SetLogger(logger)
	reconciler.SetMetrics(rolloutMetrics)
	reconciler.SetAfterSweep(rolloutCtrl.Tick)

	rawToken, _, tokenHash, err := auth.GenerateServiceToken()
	if err != nil {
		cancel()
		t.Fatalf("GenerateServiceToken: %v", err)
	}
	chain, err := auth.NewChain(ctx, st, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{{TokenHash: tokenHash, Subject: "it-admin", Roles: []string{"admin"}}},
	})
	if err != nil {
		cancel()
		t.Fatalf("auth.NewChain: %v", err)
	}
	interceptor, err := auth.NewConnectInterceptor(chain, authz, audit)
	if err != nil {
		cancel()
		t.Fatalf("auth.NewConnectInterceptor: %v", err)
	}

	addr := freeLoopbackAddr(t)
	srv, err := server.New(server.Config{
		ControlPlaneAddr: addr,
		MetricsAddr:      "127.0.0.1:0",
		H2C:              true,
		HTTPMiddleware:   auth.HTTPContextMiddleware,
		HandlerOpts:      []connect.HandlerOption{connect.WithInterceptors(interceptor)},
		BootHTTP:         opts.BootHTTP,
		Logger:           logger,
		Registry:         registry,
	}, st, svcs, talosEng)
	if err != nil {
		cancel()
		t.Fatalf("server.New: %v", err)
	}
	runErr := make(chan error, 1)
	go func() { runErr <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-runErr:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Logf("sigils server shutdown: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Log("sigils server did not shut down within 15s")
		}
	})

	s := &Sigils{
		Registry:   registry,
		URL:        "http://" + addr,
		Token:      rawToken,
		Store:      st,
		KeyManager: km,
		Engine:     talosEng,
		Executor:   localExec,
		Reconciler: reconciler,

		RolloutController: rolloutCtrl,
	}
	httpClient := newH2CClient()
	clientOpts := []connect.ClientOption{connect.WithInterceptors(bearerInterceptor(rawToken))}
	s.Versions = sigilsv1connect.NewVersionServiceClient(httpClient, s.URL, clientOpts...)
	s.Clusters = sigilsv1connect.NewClusterServiceClient(httpClient, s.URL, clientOpts...)
	s.Machines = sigilsv1connect.NewMachineServiceClient(httpClient, s.URL, clientOpts...)
	s.Patches = sigilsv1connect.NewPatchServiceClient(httpClient, s.URL, clientOpts...)
	s.LabelRules = sigilsv1connect.NewLabelRuleServiceClient(httpClient, s.URL, clientOpts...)
	s.Topology = sigilsv1connect.NewTopologyServiceClient(httpClient, s.URL, clientOpts...)
	s.Pools = sigilsv1connect.NewMachinePoolServiceClient(httpClient, s.URL, clientOpts...)
	s.Config = sigilsv1connect.NewConfigServiceClient(httpClient, s.URL, clientOpts...)
	s.Operations = sigilsv1connect.NewOperationsServiceClient(httpClient, s.URL, clientOpts...)
	s.Credentials = sigilsv1connect.NewCredentialServiceClient(httpClient, s.URL, clientOpts...)
	s.State = sigilsv1connect.NewStateServiceClient(httpClient, s.URL, clientOpts...)
	s.Rollouts = sigilsv1connect.NewRolloutServiceClient(httpClient, s.URL, clientOpts...)
	s.Schematics = sigilsv1connect.NewSchematicServiceClient(httpClient, s.URL, clientOpts...)

	// Wait until the control plane answers authenticated RPCs.
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, err := s.Clusters.ListClusters(ctx, connect.NewRequest(&sigilsv1.ListClustersRequest{}))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sigils control plane at %s not ready: %v", s.URL, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return s
}

// WaitOperation polls OperationsService.GetOperation until op reaches a terminal status.
func (s *Sigils) WaitOperation(ctx context.Context, t testing.TB, opID string, timeout time.Duration) *sigilsv1.Operation {
	t.Helper()
	op, err := s.AwaitOperation(ctx, opID, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

// AwaitOperation is the goroutine-safe form of WaitOperation: it returns an error instead of
// failing the test, so it can be used from errgroup workers.
func (s *Sigils) AwaitOperation(ctx context.Context, opID string, timeout time.Duration) (*sigilsv1.Operation, error) {
	deadline := time.Now().Add(timeout)
	for {
		resp, err := s.Operations.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
		if err != nil {
			return nil, fmt.Errorf("GetOperation(%s): %w", opID, err)
		}
		op := resp.Msg.GetOperation()
		switch op.GetStatus() {
		case "SUCCEEDED", "FAILED", "CANCELLED":
			return op, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("operation %s (%s) still %s after %s: %s", opID, op.GetKind(), op.GetStatus(), timeout, op.GetProgressJson())
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// RequireSucceeded waits for opID and fails the test unless it SUCCEEDED.
func (s *Sigils) RequireSucceeded(ctx context.Context, t testing.TB, opID string, timeout time.Duration) *sigilsv1.Operation {
	t.Helper()
	op := s.WaitOperation(ctx, t, opID, timeout)
	if op.GetStatus() != "SUCCEEDED" {
		t.Fatalf("operation %s (%s) finished %s: %s", opID, op.GetKind(), op.GetStatus(), op.GetErrorMessage())
	}
	return op
}

func freeLoopbackAddr(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func newH2CClient() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Transport: &http.Transport{
		Protocols:       p,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}}
}

func bearerInterceptor(token string) connect.Interceptor {
	return &bearer{token: token}
}

type bearer struct{ token string }

func (b *bearer) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		req.Header().Set("Authorization", "Bearer "+b.token)
		return next(ctx, req)
	}
}

func (b *bearer) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		conn := next(ctx, spec)
		conn.RequestHeader().Set("Authorization", "Bearer "+b.token)
		return conn
	}
}

func (b *bearer) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

// testLogWriter routes Sigils server logs into the test log.
type testLogWriter struct{ t testing.TB }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}
