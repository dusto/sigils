package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgconn"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type toggleAuditFailStore struct {
	store.Store
	failAudit *bool
}

func (s *toggleAuditFailStore) InsertAuditEvent(ctx context.Context, ev *store.AuditEvent) error {
	if s.failAudit != nil && *s.failAudit {
		return errors.New("simulated audit persistence failure")
	}
	return s.Store.InsertAuditEvent(ctx, ev)
}

func (s *toggleAuditFailStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	return s.Store.WithTx(ctx, func(inner store.Store) error {
		return fn(&toggleAuditFailStore{Store: inner, failAudit: s.failAudit})
	})
}

type staticStatusExecutor struct {
	statusByOp map[string]*pluginv1.OperationStatus
}

func (e *staticStatusExecutor) StartOperation(context.Context, *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error) {
	return &pluginv1.StartOperationResponse{ExternalExecutionId: "ext-1"}, nil
}

func (e *staticStatusExecutor) GetOperationStatus(_ context.Context, req *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error) {
	if st, ok := e.statusByOp[req.GetOperationId()]; ok {
		return st, nil
	}
	return &pluginv1.OperationStatus{OperationId: req.GetOperationId(), Status: "RUNNING"}, nil
}

func (e *staticStatusExecutor) CancelOperation(_ context.Context, req *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error) {
	return &pluginv1.OperationStatus{OperationId: req.GetOperationId(), Status: "CANCELLED"}, nil
}

func withBearerClientOpt(tok string) connect.ClientOption {
	return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if tok != "" {
				req.Header().Set("Authorization", "Bearer "+tok)
			}
			return next(ctx, req)
		}
	}))
}

type streamBearerInterceptor struct {
	tok string
}

func (i *streamBearerInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if i.tok != "" {
			req.Header().Set("Authorization", "Bearer "+i.tok)
		}
		return next(ctx, req)
	}
}

func (i *streamBearerInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		conn := next(ctx, spec)
		if i.tok != "" {
			conn.RequestHeader().Set("Authorization", "Bearer "+i.tok)
		}
		return conn
	}
}

func (i *streamBearerInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

func newH2CTestServer(h http.Handler) *httptest.Server {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.Protocols = p
	srv.Start()
	return srv
}

func TestCombinedViewerAndExecutorWorkerRedactionRegression(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "mixed-roles.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, _ := inventory.NewCELEngine()

	adminTok, _, adminHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken admin: %v", err)
	}
	dualTok, _, dualHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken dual: %v", err)
	}

	authCfg := auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{
			{TokenHash: adminHash, Subject: "admin-user", Roles: []string{"admin"}},
			{TokenHash: dualHash, Subject: "dual-user", Groups: []string{"executor-worker"}, Roles: []string{"viewer", "executor-worker"}},
		},
		Policies: []store.ClusterAccessPolicy{
			{
				Name:               "dual-worker-grant",
				Subject:            "dual-user",
				ClusterIDPattern:   "*",
				AllowedTalosRoles:  []string{"os:operator"},
				MaxTalosTTLSeconds: 300,
			},
		},
	}
	chain, err := auth.NewChain(ctx, st, authCfg)
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, authCfg.Policies)
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(st, nil)
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("auth.NewConnectInterceptor: %v", err)
	}

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		CELEngine:    celEng,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	adminClusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	adminMachines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	adminPools := sigilsv1connect.NewMachinePoolServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	dualConfig := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL, withBearerClientOpt(dualTok))
	dualPools := sigilsv1connect.NewMachinePoolServiceClient(srv.Client(), srv.URL, withBearerClientOpt(dualTok))

	cResp, err := adminClusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	mResp, err := adminMachines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:         "w-01",
		Fqdn:         "w-01.prod.internal",
		ManualLabels: map[string]string{"role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	machineID := mResp.Msg.GetMachine().GetId()

	pResp, err := adminPools.CreatePool(ctx, connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:      "prod-workers",
		ClusterId: clusterID,
		Role:      "worker",
	}))
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolID := pResp.Msg.GetPool().GetId()

	tests := []struct {
		name            string
		invoke          func() ([]byte, error)
		wantRedactedTag bool
	}{
		{
			name: "combined viewer+executor-worker gets redacted YAML on RenderBootstrapConfig",
			invoke: func() ([]byte, error) {
				resp, err := dualConfig.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
					ClusterId: clusterID,
					Role:      "worker",
				}))
				if err != nil {
					return nil, err
				}
				return resp.Msg.GetYaml(), nil
			},
			wantRedactedTag: true,
		},
		{
			name: "combined viewer+executor-worker gets redacted YAML on RenderPoolConfig",
			invoke: func() ([]byte, error) {
				resp, err := dualPools.RenderPoolConfig(ctx, connect.NewRequest(&sigilsv1.RenderPoolConfigRequest{
					PoolId: poolID,
				}))
				if err != nil {
					return nil, err
				}
				return resp.Msg.GetYaml(), nil
			},
			wantRedactedTag: true,
		},
		{
			name: "combined viewer+executor-worker gets unredacted worker YAML on RenderMachineConfig",
			invoke: func() ([]byte, error) {
				resp, err := dualConfig.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{
					MachineId: machineID,
				}))
				if err != nil {
					return nil, err
				}
				return resp.Msg.GetYaml(), nil
			},
			wantRedactedTag: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			yamlBytes, err := tc.invoke()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			hasRedacted := strings.Contains(string(yamlBytes), "<REDACTED>")
			if tc.wantRedactedTag && !hasRedacted {
				t.Fatalf("expected <REDACTED> markers in rendered YAML, got unredacted secrets")
			}
			if !tc.wantRedactedTag && hasRedacted {
				t.Fatalf("expected unredacted worker config on RenderMachineConfig, got <REDACTED>")
			}
		})
	}
}

func TestSecurityCriticalMutationsRollBackOnAuditFailure(t *testing.T) {
	ctx := context.Background()

	// Prepare a valid secrets.Bundle JSON and a valid exported state snapshot once for ImportCluster / ImportState.
	sampleBundle, err := talos.GenerateSecretsBundle("v1.14.9")
	if err != nil {
		t.Fatalf("GenerateSecretsBundle: %v", err)
	}
	sampleBundleJSON, err := json.Marshal(sampleBundle)
	if err != nil {
		t.Fatalf("marshal secrets.Bundle: %v", err)
	}

	type testEnv struct {
		rawStore  *sqlite.Store
		failAudit *bool
		km        sigilscrypto.KeyManager
		authCli   sigilsv1connect.AuthServiceClient
		clustCli  sigilsv1connect.ClusterServiceClient
		stateCli  sigilsv1connect.StateServiceClient
		cleanup   func()
	}

	newEnv := func(t *testing.T) *testEnv {
		t.Helper()
		rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "rollback.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		failFlag := false
		st := &toggleAuditFailStore{Store: rawSt, failAudit: &failFlag}

		km, err := sigilscrypto.NewEphemeralKeyManager()
		if err != nil {
			t.Fatalf("NewEphemeralKeyManager: %v", err)
		}
		adminTok, _, adminHash, err := auth.GenerateServiceToken()
		if err != nil {
			t.Fatalf("GenerateServiceToken: %v", err)
		}
		chain, err := auth.NewChain(ctx, st, auth.Config{
			StaticTokens: []auth.StaticBootstrapToken{{
				TokenHash: adminHash,
				Subject:   "admin-user",
				Roles:     []string{"admin"},
			}},
		})
		if err != nil {
			t.Fatalf("auth.NewChain: %v", err)
		}
		authz, err := auth.NewAuthorizer(st, nil)
		if err != nil {
			t.Fatalf("auth.NewAuthorizer: %v", err)
		}
		auditLogger := auth.NewAuditLogger(st, nil)
		ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
		if err != nil {
			t.Fatalf("auth.NewConnectInterceptor: %v", err)
		}

		svcs := api.NewServices(api.Dependencies{
			Store:        st,
			KeyManager:   km,
			StateManager: state.NewManager(st, km, nil),
			RenderAccess: api.RenderAccessFromAuthorizer(authz),
			OpAccess:     api.OpAccessFromAuthorizer(authz),
			AuthHandler:  api.NewAuthHandler(st),
			CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
		})
		mux := api.NewMux(svcs, connect.WithInterceptors(ic))
		srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
		return &testEnv{
			rawStore:  rawSt,
			failAudit: &failFlag,
			km:        km,
			authCli:   sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok)),
			clustCli:  sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok)),
			stateCli:  sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok)),
			cleanup: func() {
				srv.Close()
				_ = rawSt.Close()
			},
		}
	}

	tests := []struct {
		name string
		run  func(t *testing.T, env *testEnv)
	}{
		{
			name: "UpsertClusterPolicy rolls back on audit failure",
			run: func(t *testing.T, env *testEnv) {
				*env.failAudit = true
				_, err := env.authCli.UpsertClusterPolicy(ctx, connect.NewRequest(&sigilsv1.UpsertClusterPolicyRequest{
					Policy: &sigilsv1.ClusterAccessPolicy{
						Name:             "must-rollback",
						GroupName:        "devs",
						ClusterIdPattern: "*",
						ManagementRoles:  []string{"viewer"},
					},
				}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("UpsertClusterPolicy code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				policies, err := env.rawStore.ListClusterAccessPolicies(ctx)
				if err != nil {
					t.Fatalf("ListClusterAccessPolicies: %v", err)
				}
				if len(policies) != 0 {
					t.Fatalf("expected 0 policies after audit rollback, found %d", len(policies))
				}
			},
		},
		{
			name: "DeleteClusterPolicy rolls back on audit failure",
			run: func(t *testing.T, env *testEnv) {
				pol := &store.ClusterAccessPolicy{
					Name:             "keep-me",
					GroupName:        "devs",
					ClusterIDPattern: "*",
					ManagementRoles:  []string{"viewer"},
				}
				if err := env.rawStore.UpsertClusterAccessPolicy(ctx, pol); err != nil {
					t.Fatalf("seed policy: %v", err)
				}
				*env.failAudit = true
				_, err := env.authCli.DeleteClusterPolicy(ctx, connect.NewRequest(&sigilsv1.DeleteClusterPolicyRequest{Id: pol.ID}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("DeleteClusterPolicy code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				policies, err := env.rawStore.ListClusterAccessPolicies(ctx)
				if err != nil {
					t.Fatalf("ListClusterAccessPolicies: %v", err)
				}
				if len(policies) != 1 || policies[0].ID != pol.ID {
					t.Fatalf("expected policy %q to survive rollback, got %+v", pol.ID, policies)
				}
			},
		},
		{
			name: "CreateServiceToken rolls back on audit failure",
			run: func(t *testing.T, env *testEnv) {
				*env.failAudit = true
				_, err := env.authCli.CreateServiceToken(ctx, connect.NewRequest(&sigilsv1.CreateServiceTokenRequest{
					Name:    "ephemeral-tok",
					Subject: "ci-bot",
					Roles:   []string{"viewer"},
				}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("CreateServiceToken code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				tokens, err := env.rawStore.ListServiceTokens(ctx)
				if err != nil {
					t.Fatalf("ListServiceTokens: %v", err)
				}
				if len(tokens) != 0 {
					t.Fatalf("expected 0 service tokens after audit rollback, found %d", len(tokens))
				}
			},
		},
		{
			name: "RevokeServiceToken rolls back on audit failure",
			run: func(t *testing.T, env *testEnv) {
				createResp, err := env.authCli.CreateServiceToken(ctx, connect.NewRequest(&sigilsv1.CreateServiceTokenRequest{
					Name:    "keep-active",
					Subject: "ci-bot",
					Roles:   []string{"viewer"},
				}))
				if err != nil {
					t.Fatalf("CreateServiceToken seed: %v", err)
				}
				tokID := createResp.Msg.GetToken().GetId()
				*env.failAudit = true
				_, err = env.authCli.RevokeServiceToken(ctx, connect.NewRequest(&sigilsv1.RevokeServiceTokenRequest{Id: tokID}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("RevokeServiceToken code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				tok, err := env.rawStore.GetServiceToken(ctx, tokID)
				if err != nil {
					t.Fatalf("GetServiceToken: %v", err)
				}
				if tok.RevokedAt != nil {
					t.Fatalf("expected service token revocation to roll back, got revoked_at=%v", tok.RevokedAt)
				}
			},
		},
		{
			name: "ImportCluster rolls back on audit failure",
			run: func(t *testing.T, env *testEnv) {
				*env.failAudit = true
				_, err := env.clustCli.ImportCluster(ctx, connect.NewRequest(&sigilsv1.ImportClusterRequest{
					Name:              "imported-prod",
					Endpoint:          "https://imp.k8s.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
					SecretsBundleJson: sampleBundleJSON,
				}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("ImportCluster code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				clusters, err := env.rawStore.ListClusters(ctx)
				if err != nil {
					t.Fatalf("ListClusters: %v", err)
				}
				if len(clusters) != 0 {
					t.Fatalf("expected 0 clusters after audit rollback, found %d", len(clusters))
				}
			},
		},
		{
			name: "ImportState rolls back on audit failure",
			run: func(t *testing.T, env *testEnv) {
				// Export a cluster from an isolated source store sealed to env's public key.
				srcSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "src.db"))
				if err != nil {
					t.Fatalf("sqlite.Open src: %v", err)
				}
				defer func() { _ = srcSt.Close() }()
				srcKM, err := sigilscrypto.NewEphemeralKeyManager()
				if err != nil {
					t.Fatalf("src NewEphemeralKeyManager: %v", err)
				}
				enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, srcKM, sampleBundle)
				if err != nil {
					t.Fatalf("SealSecretsBundle: %v", err)
				}
				if err := srcSt.CreateCluster(ctx, &store.Cluster{
					Name:              "migrated-cluster",
					Endpoint:          "https://mig.k8s.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
					SecretsBundleEnc:  enc,
					SecretsNonce:      nonce,
					SecretsKeyID:      keyID,
				}); err != nil {
					t.Fatalf("seed src cluster: %v", err)
				}
				dstPub, err := env.km.PublicKey()
				if err != nil {
					t.Fatalf("dst PublicKey: %v", err)
				}
				exp, err := state.NewManager(srcSt, srcKM, nil).Export(ctx, state.ExportOptions{
					TargetPublicKey: dstPub,
					TargetKeyID:     env.km.KeyID(),
				})
				if err != nil {
					t.Fatalf("Export: %v", err)
				}

				*env.failAudit = true
				_, err = env.stateCli.ImportState(ctx, connect.NewRequest(&sigilsv1.ImportStateRequest{
					Snapshot: exp.SnapshotBytes,
					Checksum: exp.Checksum,
					DryRun:   false,
				}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("ImportState code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				clusters, err := env.rawStore.ListClusters(ctx)
				if err != nil {
					t.Fatalf("ListClusters: %v", err)
				}
				if len(clusters) != 0 {
					t.Fatalf("expected 0 clusters after ImportState audit rollback, found %d", len(clusters))
				}
			},
		},
		{
			name: "RotateMasterKey rolls back cluster key rewrap and active key on audit failure",
			run: func(t *testing.T, env *testEnv) {
				keyFilePath := filepath.Join(t.TempDir(), "sigils.key")
				fileKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
				if err != nil {
					t.Fatalf("LoadOrCreateKeyFile: %v", err)
				}
				initialKeyID := fileKM.KeyID()

				// Build a dedicated server wired to the file-backed LocalKeyManager so we assert
				// both in-memory KeyID() and persisted keyfile state on rollback AND on commit.
				rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "rot-file.db"))
				if err != nil {
					t.Fatalf("sqlite.Open: %v", err)
				}
				defer func() { _ = rawSt.Close() }()
				failFlag := false
				st := &toggleAuditFailStore{Store: rawSt, failAudit: &failFlag}

				adminTok, _, adminHash, _ := auth.GenerateServiceToken()
				chain, err := auth.NewChain(ctx, st, auth.Config{
					StaticTokens: []auth.StaticBootstrapToken{{
						TokenHash: adminHash,
						Subject:   "admin-user",
						Roles:     []string{"admin"},
					}},
				})
				if err != nil {
					t.Fatalf("NewChain: %v", err)
				}
				authz, err := auth.NewAuthorizer(st, nil)
				if err != nil {
					t.Fatalf("NewAuthorizer: %v", err)
				}
				var logBuf bytes.Buffer
				auditLogger := auth.NewAuditLogger(st, slog.New(slog.NewJSONHandler(&logBuf, nil)))
				ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
				if err != nil {
					t.Fatalf("NewConnectInterceptor: %v", err)
				}
				svcs := api.NewServices(api.Dependencies{
					Store:        st,
					KeyManager:   fileKM,
					StateManager: state.NewManager(st, fileKM, nil),
					RenderAccess: api.RenderAccessFromAuthorizer(authz),
					OpAccess:     api.OpAccessFromAuthorizer(authz),
					AuthHandler:  api.NewAuthHandler(st),
					CredHandler:  api.NewCredentialHandler(st, fileKM, nil, authz, nil),
				})
				mux := api.NewMux(svcs, connect.WithInterceptors(ic))
				srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
				defer srv.Close()

				clustCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
				stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))

				cResp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
					Name:              "rot-cluster",
					Endpoint:          "https://rot.k8s.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
				}))
				if err != nil {
					t.Fatalf("CreateCluster: %v", err)
				}
				before, err := rawSt.GetCluster(ctx, cResp.Msg.GetCluster().GetId())
				if err != nil {
					t.Fatalf("GetCluster before: %v", err)
				}

				logBuf.Reset()
				failFlag = true
				_, err = stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("RotateMasterKey code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}

				// 1. Cluster envelope rolled back.
				after, err := rawSt.GetCluster(ctx, before.ID)
				if err != nil {
					t.Fatalf("GetCluster after: %v", err)
				}
				if after.SecretsKeyID != initialKeyID {
					t.Fatalf("expected cluster SecretsKeyID %q to roll back, got %q", initialKeyID, after.SecretsKeyID)
				}
				// 2. Active master key in memory did NOT change.
				if fileKM.KeyID() != initialKeyID {
					t.Fatalf("expected KeyManager.KeyID() to remain %q after audit rollback, got %q", initialKeyID, fileKM.KeyID())
				}
				// 3. Reloaded keyfile from disk still has initialKeyID active and no leaked staged key.
				reloadedKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
				if err != nil {
					t.Fatalf("reload keyfile: %v", err)
				}
				if reloadedKM.KeyID() != initialKeyID {
					t.Fatalf("expected reloaded keyfile KeyID()=%q after rollback, got %q", initialKeyID, reloadedKM.KeyID())
				}
				// 4. Zero RotateMasterKey audit events persisted AND zero success logs emitted.
				events, err := rawSt.ListAuditEvents(ctx, store.AuditFilter{
					Action: sigilsv1connect.StateServiceRotateMasterKeyProcedure,
					Limit:  10,
				})
				if err != nil {
					t.Fatalf("ListAuditEvents: %v", err)
				}
				if len(events) != 0 {
					t.Fatalf("expected 0 RotateMasterKey audit events after rollback, got %d", len(events))
				}
				if strings.Contains(logBuf.String(), `"outcome":"success"`) {
					t.Fatalf("unexpected success audit log emitted for rolled-back RotateMasterKey:\n%s", logBuf.String())
				}

				// 5. Re-enabling audit lets RotateMasterKey commit cleanly, activating the new key.
				failFlag = false
				rotResp, err := stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
				if err != nil {
					t.Fatalf("RotateMasterKey commit: %v", err)
				}
				newKeyID := rotResp.Msg.GetNewKeyId()
				if newKeyID == "" || newKeyID == initialKeyID {
					t.Fatalf("expected distinct newKeyID, got %q (initial %q)", newKeyID, initialKeyID)
				}
				if fileKM.KeyID() != newKeyID {
					t.Fatalf("expected active KeyID %q after commit, got %q", newKeyID, fileKM.KeyID())
				}
				reloadedAfterCommit, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
				if err != nil {
					t.Fatalf("reload keyfile after commit: %v", err)
				}
				if reloadedAfterCommit.KeyID() != newKeyID {
					t.Fatalf("expected reloaded keyfile KeyID %q after commit, got %q", newKeyID, reloadedAfterCommit.KeyID())
				}
				if !strings.Contains(logBuf.String(), `"outcome":"success"`) {
					t.Fatalf("expected post-commit success audit log, got:\n%s", logBuf.String())
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newEnv(t)
			defer env.cleanup()
			tc.run(t, env)
		})
	}
}

func TestSecurityCriticalAuditFailureOnAuthAndAuthzRejection(t *testing.T) {
	ctx := context.Background()
	rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "crit-reject.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawSt.Close() }()

	failAudit := true
	st := &toggleAuditFailStore{Store: rawSt, failAudit: &failAudit}

	km, _ := sigilscrypto.NewEphemeralKeyManager()
	viewerTok, _, viewerHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken viewer: %v", err)
	}
	chain, err := auth.NewChain(ctx, st, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{{
			TokenHash: viewerHash,
			Subject:   "viewer-user",
			Roles:     []string{"viewer"},
		}},
	})
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(st, nil)
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("auth.NewConnectInterceptor: %v", err)
	}

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	tests := []struct {
		name     string
		tok      string
		invoke   func(tok string) error
		wantCode connect.Code
	}{
		{
			name: "security-critical UpsertClusterPolicy unauthenticated fails closed with CodeInternal on audit error",
			tok:  "sgl_invalid_token",
			invoke: func(tok string) error {
				cli := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL, withBearerClientOpt(tok))
				_, err := cli.UpsertClusterPolicy(ctx, connect.NewRequest(&sigilsv1.UpsertClusterPolicyRequest{
					Policy: &sigilsv1.ClusterAccessPolicy{Name: "p"},
				}))
				return err
			},
			wantCode: connect.CodeInternal,
		},
		{
			name: "security-critical UpsertClusterPolicy permission denied fails closed with CodeInternal on audit error",
			tok:  viewerTok,
			invoke: func(tok string) error {
				cli := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL, withBearerClientOpt(tok))
				_, err := cli.UpsertClusterPolicy(ctx, connect.NewRequest(&sigilsv1.UpsertClusterPolicyRequest{
					Policy: &sigilsv1.ClusterAccessPolicy{Name: "p"},
				}))
				return err
			},
			wantCode: connect.CodeInternal,
		},
		{
			name: "security-critical MintKubeconfig unauthenticated fails closed with CodeInternal on audit error",
			tok:  "sgl_invalid_token",
			invoke: func(tok string) error {
				cli := sigilsv1connect.NewCredentialServiceClient(srv.Client(), srv.URL, withBearerClientOpt(tok))
				_, err := cli.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{ClusterId: "c1"}))
				return err
			},
			wantCode: connect.CodeInternal,
		},
		{
			name: "security-critical ExportState permission denied fails closed with CodeInternal on audit error",
			tok:  viewerTok,
			invoke: func(tok string) error {
				cli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(tok))
				_, err := cli.ExportState(ctx, connect.NewRequest(&sigilsv1.ExportStateRequest{}))
				return err
			},
			wantCode: connect.CodeInternal,
		},
		{
			name: "non-critical CreateCluster unauthenticated preserves CodeUnauthenticated on audit error",
			tok:  "sgl_invalid_token",
			invoke: func(tok string) error {
				cli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(tok))
				_, err := cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: "c1"}))
				return err
			},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name: "non-critical CreateCluster permission denied preserves CodePermissionDenied on audit error",
			tok:  viewerTok,
			invoke: func(tok string) error {
				cli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(tok))
				_, err := cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: "c1"}))
				return err
			},
			wantCode: connect.CodePermissionDenied,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.invoke(tc.tok)
			if connect.CodeOf(err) != tc.wantCode {
				t.Fatalf("code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
			}
		})
	}
}

func TestStreamingRPCAuditPolicyEnforcement(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "stream-audit.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	km, _ := sigilscrypto.NewEphemeralKeyManager()
	viewerTok, _, viewerHash, _ := auth.GenerateServiceToken()
	workerTok, _, workerHash, _ := auth.GenerateServiceToken()

	chain, err := auth.NewChain(ctx, st, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{
			{TokenHash: viewerHash, Subject: "viewer-user", Roles: []string{"viewer"}},
			{TokenHash: workerHash, Subject: "worker-user", Roles: []string{"executor-worker"}},
		},
	})
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(st, nil)
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("auth.NewConnectInterceptor: %v", err)
	}

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	// Seed a terminal operation so a successful WatchOperation completes cleanly.
	doneOp := &store.Operation{
		Kind:   "APPLY_CONFIG",
		Status: "SUCCEEDED",
	}
	if err := st.CreateOperation(ctx, doneOp); err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}

	tests := []struct {
		name        string
		tok         string
		opID        string
		wantCode    connect.Code
		wantAudit   bool
		wantOutcome string
		wantResID   string
	}{
		{
			name:        "authenticated WatchOperation NotFound audited per AUDIT_POLICY_ON_FAILURE",
			tok:         viewerTok,
			opID:        "missing-op-id",
			wantCode:    connect.CodeNotFound,
			wantAudit:   true,
			wantOutcome: "error",
			wantResID:   "missing-op-id",
		},
		{
			name:        "unauthorized executor-worker WatchOperation denied and audited",
			tok:         workerTok,
			opID:        doneOp.ID,
			wantCode:    connect.CodePermissionDenied,
			wantAudit:   true,
			wantOutcome: "denied",
		},
		{
			name:        "unauthenticated WatchOperation audited",
			tok:         "sgl_bad_token",
			opID:        doneOp.ID,
			wantCode:    connect.CodeUnauthenticated,
			wantAudit:   true,
			wantOutcome: "unauthenticated",
		},
		{
			name:      "successful WatchOperation not audited on success (ON_FAILURE)",
			tok:       viewerTok,
			opID:      doneOp.ID,
			wantCode:  0,
			wantAudit: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before, err := st.ListAuditEvents(ctx, store.AuditFilter{Limit: 100})
			if err != nil {
				t.Fatalf("ListAuditEvents before: %v", err)
			}
			cli := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL, connect.WithInterceptors(&streamBearerInterceptor{tok: tc.tok}))
			stream, err := cli.WatchOperation(ctx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: tc.opID}))
			if err == nil {
				for stream.Receive() {
				}
				err = stream.Err()
				_ = stream.Close()
			}
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("WatchOperation code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("WatchOperation unexpected error: %v", err)
			}

			after, err := st.ListAuditEvents(ctx, store.AuditFilter{Limit: 100})
			if err != nil {
				t.Fatalf("ListAuditEvents after: %v", err)
			}
			delta := len(after) - len(before)
			if !tc.wantAudit {
				if delta != 0 {
					t.Fatalf("expected 0 new audit events on WatchOperation success, got %d", delta)
				}
				return
			}
			if delta != 1 {
				t.Fatalf("expected 1 new audit event, got %d (all=%+v)", delta, after)
			}
			ev := after[0]
			if ev.Action != sigilsv1connect.OperationsServiceWatchOperationProcedure {
				t.Fatalf("audit action=%q, want %q", ev.Action, sigilsv1connect.OperationsServiceWatchOperationProcedure)
			}
			if ev.ResourceType != "operation" {
				t.Fatalf("audit resource_type=%q, want operation", ev.ResourceType)
			}
			if ev.Outcome != tc.wantOutcome {
				t.Fatalf("audit outcome=%q, want %q", ev.Outcome, tc.wantOutcome)
			}
			if tc.wantResID != "" && ev.ResourceID != tc.wantResID {
				t.Fatalf("audit resource_id=%q, want %q", ev.ResourceID, tc.wantResID)
			}
		})
	}
}

func TestOperationReadReconciliationMutationsAreAudited(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name              string
		trigger           string // "get" | "list" | "watch"
		opKind            string
		execStatus        string
		wantFinalStatus   string
		wantReleasedClaim bool
		upgradeSucceeded  bool
	}{
		{
			name:              "GetOperation reconciles terminal FAILED, releases claim, and audits",
			trigger:           "get",
			opKind:            "APPLY_CONFIG",
			execStatus:        "FAILED",
			wantFinalStatus:   "FAILED",
			wantReleasedClaim: true,
		},
		{
			name:             "ListOperations reconciles UPGRADE_TALOS SUCCEEDED without writing the desired version, and audits",
			trigger:          "list",
			opKind:           "UPGRADE_TALOS",
			execStatus:       "SUCCEEDED",
			wantFinalStatus:  "SUCCEEDED",
			upgradeSucceeded: true,
		},
		{
			name:              "WatchOperation reconciles terminal CANCELLED, releases claim, and audits",
			trigger:           "watch",
			opKind:            "APPLY_CONFIG",
			execStatus:        "CANCELLED",
			wantFinalStatus:   "CANCELLED",
			wantReleasedClaim: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "reconcile-audit.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = st.Close() }()

			km, _ := sigilscrypto.NewEphemeralKeyManager()
			bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
			enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
			c := &store.Cluster{
				Name:              "prod",
				Endpoint:          "https://prod.k8s.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				SecretsBundleEnc:  enc,
				SecretsNonce:      nonce,
				SecretsKeyID:      keyID,
			}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			m := &store.Machine{
				Name:      "w-01",
				ClusterID: &c.ID,
				Role:      "worker",
			}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}

			progress := map[string]any{
				"machine_states": map[string]any{m.ID: "RUNNING"},
			}
			targetVer := ""
			if tc.upgradeSucceeded {
				targetVer = "v1.14.10"
				progress["previous_version"] = "v1.14.9"
				progress["machine_states"] = map[string]any{m.ID: "SUCCEEDED"}
			}
			op := &store.Operation{
				Kind:                tc.opKind,
				ClusterID:           c.ID,
				MachineIDs:          []string{m.ID},
				Status:              "RUNNING",
				TargetVersion:       targetVer,
				ExternalExecutionID: "ext-wf-1",
				Progress:            progress,
			}
			if err := st.CreateOperation(ctx, op); err != nil {
				t.Fatalf("CreateOperation: %v", err)
			}
			if tc.wantReleasedClaim {
				m.SyncStatus = "applying"
				m.ApplyingOwner = store.ApplyOwnerOperation(op.ID)
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatalf("UpdateMachine claim: %v", err)
				}
			}

			viewerTok, _, viewerHash, _ := auth.GenerateServiceToken()
			chain, err := auth.NewChain(ctx, st, auth.Config{
				StaticTokens: []auth.StaticBootstrapToken{{
					TokenHash: viewerHash,
					Subject:   "viewer-user",
					Roles:     []string{"viewer"},
				}},
			})
			if err != nil {
				t.Fatalf("NewChain: %v", err)
			}
			authz, err := auth.NewAuthorizer(st, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			auditLogger := auth.NewAuditLogger(st, nil)
			ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				t.Fatalf("NewConnectInterceptor: %v", err)
			}

			exec := &staticStatusExecutor{
				statusByOp: map[string]*pluginv1.OperationStatus{
					op.ID: {OperationId: op.ID, Status: tc.execStatus},
				},
			}
			svcs := api.NewServices(api.Dependencies{
				Store:        st,
				KeyManager:   km,
				Executor:     exec,
				RenderAccess: api.RenderAccessFromAuthorizer(authz),
				OpAccess:     api.OpAccessFromAuthorizer(authz),
				AuthHandler:  api.NewAuthHandler(st),
				CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
			})
			mux := api.NewMux(svcs, connect.WithInterceptors(ic))
			srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
			defer srv.Close()

			opsCli := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL, connect.WithInterceptors(&streamBearerInterceptor{tok: viewerTok}))
			switch tc.trigger {
			case "get":
				resp, err := opsCli.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: op.ID}))
				if err != nil {
					t.Fatalf("GetOperation: %v", err)
				}
				if resp.Msg.GetOperation().GetStatus() != tc.wantFinalStatus {
					t.Fatalf("status=%q, want %q", resp.Msg.GetOperation().GetStatus(), tc.wantFinalStatus)
				}
			case "list":
				resp, err := opsCli.ListOperations(ctx, connect.NewRequest(&sigilsv1.ListOperationsRequest{ClusterId: c.ID}))
				if err != nil {
					t.Fatalf("ListOperations: %v", err)
				}
				if len(resp.Msg.GetOperations()) != 1 || resp.Msg.GetOperations()[0].GetStatus() != tc.wantFinalStatus {
					t.Fatalf("unexpected operations: %+v", resp.Msg.GetOperations())
				}
			case "watch":
				wCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				stream, err := opsCli.WatchOperation(wCtx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: op.ID}))
				if err != nil {
					t.Fatalf("WatchOperation: %v", err)
				}
				var lastStatus string
				for stream.Receive() {
					lastStatus = stream.Msg().GetEvent().GetStatus()
				}
				if err := stream.Err(); err != nil {
					t.Fatalf("WatchOperation stream err: %v", err)
				}
				_ = stream.Close()
				if lastStatus != tc.wantFinalStatus {
					t.Fatalf("watch lastStatus=%q, want %q", lastStatus, tc.wantFinalStatus)
				}
			}

			// Verify state mutations actually took effect.
			if tc.wantReleasedClaim {
				afterM, err := st.GetMachine(ctx, m.ID)
				if err != nil {
					t.Fatalf("GetMachine: %v", err)
				}
				if afterM.ApplyingOwner != "" {
					t.Fatalf("expected machine ApplyingOwner to be released, got %q", afterM.ApplyingOwner)
				}
			}
			if tc.upgradeSucceeded {
				afterC, err := st.GetCluster(ctx, c.ID)
				if err != nil {
					t.Fatalf("GetCluster: %v", err)
				}
				// Finished upgrades never write the IaC-owned desired version (S-0015 R1).
				if afterC.TalosVersion != "v1.14.9" {
					t.Fatalf("expected desired cluster TalosVersion v1.14.9 untouched, got %q", afterC.TalosVersion)
				}
			}

			// Verify the reconciliation mutation emitted an immutable audit_events record (S-0009 R3).
			events, err := st.ListAuditEvents(ctx, store.AuditFilter{
				Action: "/sigils.v1.OperationsService/ReconcileExecutorStatus",
				Limit:  20,
			})
			if err != nil {
				t.Fatalf("ListAuditEvents: %v", err)
			}
			if len(events) != 1 {
				t.Fatalf("expected 1 ReconcileExecutorStatus audit event, got %d (%+v)", len(events), events)
			}
			ev := events[0]
			if ev.ResourceType != "operation" || ev.ResourceID != op.ID || ev.Outcome != "success" {
				t.Fatalf("unexpected audit event: %+v", ev)
			}
			if ev.Detail["status"] != tc.wantFinalStatus {
				t.Fatalf("audit detail status=%v, want %q", ev.Detail["status"], tc.wantFinalStatus)
			}
			if tc.wantReleasedClaim {
				rawRel, _ := ev.Detail["released_machine_ids"].([]any)
				var rel []string
				for _, item := range rawRel {
					if s, ok := item.(string); ok {
						rel = append(rel, s)
					}
				}
				if !slices.Contains(rel, m.ID) {
					t.Fatalf("expected audit detail released_machine_ids to contain %q, got %v", m.ID, ev.Detail["released_machine_ids"])
				}
			}
			if tc.upgradeSucceeded {
				if _, ok := ev.Detail["cluster_version_updated"]; ok {
					t.Fatalf("audit detail still reports a cluster version update: %+v", ev.Detail)
				}
			}
		})
	}
}

// retryingTxStore simulates PostgreSQL SERIALIZABLE WithTx retry behavior (SQLSTATE 40001/40P01)
// around a real SQLite store so we can deterministically test both commit-time conflicts and
// handler-returned retryable errors.
type retryingTxStore struct {
	store.Store
	commitConflictsRemaining int
	attempts                 int
}

func isSimulatedPGConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "40P01")
}

func (s *retryingTxStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	for attempt := 0; attempt < 5; attempt++ {
		s.attempts++
		var forceConflict bool
		err := s.Store.WithTx(ctx, func(tx store.Store) error {
			if err := fn(tx); err != nil {
				return err
			}
			if s.commitConflictsRemaining > 0 {
				s.commitConflictsRemaining--
				forceConflict = true
				return &pgconn.PgError{Code: "40001", Message: "simulated serialization conflict on commit"}
			}
			return nil
		})
		if err == nil {
			return nil
		}
		if forceConflict || isSimulatedPGConflict(err) {
			continue
		}
		return err
	}
	return errors.New("exhausted simulated retries")
}

type fakeUnaryReq struct {
	connect.AnyRequest
	proc   string
	msg    any
	header http.Header
}

func (r *fakeUnaryReq) Any() any            { return r.msg }
func (r *fakeUnaryReq) Spec() connect.Spec  { return connect.Spec{Procedure: r.proc} }
func (r *fakeUnaryReq) Header() http.Header { return r.header }

func TestTransactionalAuditRetriesAndPostCommitLogging(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name              string
		commitConflicts   int
		handler           func(attempt int, tx store.Store) (connect.AnyResponse, error)
		wantCode          connect.Code
		wantAttempts      int
		wantSuccessLogs   int
		wantAuditOutcomes []string
	}{
		{
			name:            "attempt 1 commit conflict followed by attempt 2 handler failure preserves error and audits failure without success log",
			commitConflicts: 1,
			handler: func(attempt int, _ store.Store) (connect.AnyResponse, error) {
				if attempt == 1 {
					return connect.NewResponse(&sigilsv1.UpsertClusterPolicyResponse{
						Policy: &sigilsv1.ClusterAccessPolicy{Id: "pol-1", Name: "pol-1"},
					}), nil
				}
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("policy rejected on retry"))
			},
			wantCode:          connect.CodeInvalidArgument,
			wantAttempts:      2,
			wantSuccessLogs:   0,
			wantAuditOutcomes: []string{"error"},
		},
		{
			name:            "handler returning retryable PostgreSQL 40001 error unwraps cleanly for WithTx retry and logs success once",
			commitConflicts: 0,
			handler: func(attempt int, _ store.Store) (connect.AnyResponse, error) {
				if attempt == 1 {
					return nil, connect.NewError(connect.CodeInternal, &pgconn.PgError{Code: "40001", Message: "serialization_failure"})
				}
				return connect.NewResponse(&sigilsv1.UpsertClusterPolicyResponse{
					Policy: &sigilsv1.ClusterAccessPolicy{Id: "pol-2", Name: "pol-2"},
				}), nil
			},
			wantCode:          0,
			wantAttempts:      2,
			wantSuccessLogs:   1,
			wantAuditOutcomes: []string{"success"},
		},
		{
			name:            "commit conflict followed by successful retry emits exactly one post-commit success log",
			commitConflicts: 1,
			handler: func(_ int, _ store.Store) (connect.AnyResponse, error) {
				return connect.NewResponse(&sigilsv1.UpsertClusterPolicyResponse{
					Policy: &sigilsv1.ClusterAccessPolicy{Id: "pol-3", Name: "pol-3"},
				}), nil
			},
			wantCode:          0,
			wantAttempts:      2,
			wantSuccessLogs:   1,
			wantAuditOutcomes: []string{"success"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "retry.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = rawSt.Close() }()

			retrySt := &retryingTxStore{
				Store:                    rawSt,
				commitConflictsRemaining: tc.commitConflicts,
			}

			adminTok, _, adminHash, err := auth.GenerateServiceToken()
			if err != nil {
				t.Fatalf("GenerateServiceToken: %v", err)
			}
			chain, err := auth.NewChain(ctx, retrySt, auth.Config{
				StaticTokens: []auth.StaticBootstrapToken{{
					TokenHash: adminHash,
					Subject:   "admin-user",
					Roles:     []string{"admin"},
				}},
			})
			if err != nil {
				t.Fatalf("NewChain: %v", err)
			}
			authz, err := auth.NewAuthorizer(retrySt, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			var logBuf bytes.Buffer
			auditLogger := auth.NewAuditLogger(retrySt, slog.New(slog.NewJSONHandler(&logBuf, nil)))
			ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				t.Fatalf("NewConnectInterceptor: %v", err)
			}

			callCount := 0
			wrapped := ic.WrapUnary(func(hCtx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
				callCount++
				return tc.handler(callCount, store.FromContext(hCtx, retrySt))
			})
			hdr := make(http.Header)
			hdr.Set("Authorization", "Bearer "+adminTok)
			resp, err := wrapped(ctx, &fakeUnaryReq{
				proc: sigilsv1connect.AuthServiceUpsertClusterPolicyProcedure,
				msg: &sigilsv1.UpsertClusterPolicyRequest{
					Policy: &sigilsv1.ClusterAccessPolicy{Name: "p1"},
				},
				header: hdr,
			})

			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("code=%v (err=%v, resp=%v), want %v", connect.CodeOf(err), err, resp, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if retrySt.attempts != tc.wantAttempts {
				t.Fatalf("tx attempts=%d, want %d", retrySt.attempts, tc.wantAttempts)
			}

			successLogs := strings.Count(logBuf.String(), `"outcome":"success"`)
			if successLogs != tc.wantSuccessLogs {
				t.Fatalf("success audit log count=%d, want %d\nlogs:\n%s", successLogs, tc.wantSuccessLogs, logBuf.String())
			}

			events, err := rawSt.ListAuditEvents(ctx, store.AuditFilter{
				Action: sigilsv1connect.AuthServiceUpsertClusterPolicyProcedure,
				Limit:  20,
			})
			if err != nil {
				t.Fatalf("ListAuditEvents: %v", err)
			}
			var outcomes []string
			for _, ev := range events {
				outcomes = append(outcomes, ev.Outcome)
			}
			if !slices.Equal(outcomes, tc.wantAuditOutcomes) {
				t.Fatalf("persisted audit outcomes=%v, want %v", outcomes, tc.wantAuditOutcomes)
			}
		})
	}
}

func TestRolledBackPolicyUpdateEmitsNoSuccessAuditLog(t *testing.T) {
	ctx := context.Background()
	rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "nolog-rollback.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawSt.Close() }()

	failAudit := true
	st := &toggleAuditFailStore{Store: rawSt, failAudit: &failAudit}
	adminTok, _, adminHash, _ := auth.GenerateServiceToken()
	chain, err := auth.NewChain(ctx, st, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{{
			TokenHash: adminHash,
			Subject:   "admin-user",
			Roles:     []string{"admin"},
		}},
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	var logBuf bytes.Buffer
	auditLogger := auth.NewAuditLogger(st, slog.New(slog.NewJSONHandler(&logBuf, nil)))
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("NewConnectInterceptor: %v", err)
	}

	km, _ := sigilscrypto.NewEphemeralKeyManager()
	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	authCli := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	_, err = authCli.UpsertClusterPolicy(ctx, connect.NewRequest(&sigilsv1.UpsertClusterPolicyRequest{
		Policy: &sigilsv1.ClusterAccessPolicy{
			Name:             "rolled-back-policy",
			GroupName:        "devs",
			ClusterIdPattern: "*",
			ManagementRoles:  []string{"viewer"},
		},
	}))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("UpsertClusterPolicy code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
	}
	if strings.Contains(logBuf.String(), `"outcome":"success"`) {
		t.Fatalf("expected zero outcome=success logs on rolled-back UpsertClusterPolicy, got:\n%s", logBuf.String())
	}
	policies, err := rawSt.ListClusterAccessPolicies(ctx)
	if err != nil {
		t.Fatalf("ListClusterAccessPolicies: %v", err)
	}
	if len(policies) != 0 {
		t.Fatalf("expected 0 persisted policies after rollback, got %d", len(policies))
	}
}

// lostAckTxStore commits the underlying SQLite transaction and then simulates a dropped
// connection before the commit acknowledgement reaches the client. When unreachableAfterLoss
// is true, subsequent ListClusters calls also fail until set back to false.
type lostAckTxStore struct {
	store.Store
	dropNextCommitAck    bool
	unreachableAfterLoss bool
}

func (s *lostAckTxStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if err := s.Store.WithTx(ctx, fn); err != nil {
		return err
	}
	if s.dropNextCommitAck {
		s.dropNextCommitAck = false
		return errors.New("connection reset by peer before commit acknowledgement")
	}
	return nil
}

func (s *lostAckTxStore) ListClusters(ctx context.Context) ([]*store.Cluster, error) {
	if s.unreachableAfterLoss {
		return nil, errors.New("database connection lost")
	}
	return s.Store.ListClusters(ctx)
}

func TestRotateMasterKeyAmbiguousCommitPreservesStagedKey(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name                 string
		unreachableAfterLoss bool
		wantActiveAfterRPC   bool
	}{
		{
			name:                 "lost commit ACK with DB unreachable preserves staged key on disk and keeps cluster readable",
			unreachableAfterLoss: true,
			wantActiveAfterRPC:   false,
		},
		{
			name:                 "lost commit ACK with DB reachable reconciles and activates committed staged key",
			unreachableAfterLoss: false,
			wantActiveAfterRPC:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyFilePath := filepath.Join(t.TempDir(), "sigils.key")
			fileKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("LoadOrCreateKeyFile: %v", err)
			}
			initialKeyID := fileKM.KeyID()

			rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "lost-ack.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = rawSt.Close() }()

			flakySt := &lostAckTxStore{Store: rawSt}
			adminTok, _, adminHash, _ := auth.GenerateServiceToken()
			chain, err := auth.NewChain(ctx, flakySt, auth.Config{
				StaticTokens: []auth.StaticBootstrapToken{{
					TokenHash: adminHash,
					Subject:   "admin-user",
					Roles:     []string{"admin"},
				}},
			})
			if err != nil {
				t.Fatalf("NewChain: %v", err)
			}
			authz, err := auth.NewAuthorizer(flakySt, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			auditLogger := auth.NewAuditLogger(flakySt, nil)
			ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				t.Fatalf("NewConnectInterceptor: %v", err)
			}

			stateMgr := state.NewManager(flakySt, fileKM, nil)
			svcs := api.NewServices(api.Dependencies{
				Store:        flakySt,
				KeyManager:   fileKM,
				StateManager: stateMgr,
				RenderAccess: api.RenderAccessFromAuthorizer(authz),
				OpAccess:     api.OpAccessFromAuthorizer(authz),
				AuthHandler:  api.NewAuthHandler(flakySt),
				CredHandler:  api.NewCredentialHandler(flakySt, fileKM, nil, authz, nil),
			})
			mux := api.NewMux(svcs, connect.WithInterceptors(ic))
			srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
			defer srv.Close()

			clustCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
			stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))

			cResp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "ack-cluster",
				Endpoint:          "https://ack.k8s.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			clusterID := cResp.Msg.GetCluster().GetId()

			flakySt.dropNextCommitAck = true
			flakySt.unreachableAfterLoss = tc.unreachableAfterLoss
			_, err = stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
			if connect.CodeOf(err) != connect.CodeInternal {
				t.Fatalf("RotateMasterKey code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
			}

			// The real SQLite transaction committed under the new staged key.
			committedCluster, err := rawSt.GetCluster(ctx, clusterID)
			if err != nil {
				t.Fatalf("GetCluster: %v", err)
			}
			if committedCluster.SecretsKeyID == initialKeyID {
				t.Fatalf("expected committed cluster to reference new staged key, still on %q", initialKeyID)
			}

			// Reload the keyfile from disk: the staged key MUST still exist and decrypt the cluster (no ErrUnknownKeyID!).
			reloadedKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("reload keyfile: %v", err)
			}
			if _, err := talos.OpenSecretsBundle(ctx, reloadedKM, committedCluster); err != nil {
				t.Fatalf("OpenSecretsBundle after lost commit ACK failed (data loss!): %v", err)
			}

			if tc.wantActiveAfterRPC {
				if fileKM.KeyID() != committedCluster.SecretsKeyID {
					t.Fatalf("expected reachable reconciliation to activate %q, got %q", committedCluster.SecretsKeyID, fileKM.KeyID())
				}
				if reloadedKM.KeyID() != committedCluster.SecretsKeyID {
					t.Fatalf("expected reloaded keyfile ActiveKeyID=%q, got %q", committedCluster.SecretsKeyID, reloadedKM.KeyID())
				}
			} else {
				// Once DB reconnects, ReconcileMasterKey activates the committed staged key cleanly.
				flakySt.unreachableAfterLoss = false
				activeID, err := stateMgr.ReconcileMasterKey(ctx)
				if err != nil {
					t.Fatalf("ReconcileMasterKey: %v", err)
				}
				if activeID != committedCluster.SecretsKeyID || fileKM.KeyID() != committedCluster.SecretsKeyID {
					t.Fatalf("expected reconciled active key %q, got activeID=%q km=%q", committedCluster.SecretsKeyID, activeID, fileKM.KeyID())
				}
			}
		})
	}
}

type hookAfterTxCommitStore struct {
	store.Store
	afterCommit func()
}

func (s *hookAfterTxCommitStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if err := s.Store.WithTx(ctx, fn); err != nil {
		return err
	}
	if s.afterCommit != nil {
		cb := s.afterCommit
		s.afterCommit = nil
		cb()
	}
	return nil
}

type failOnceCommitRotator struct {
	*sigilscrypto.LocalKeyManager
	failNextCommit bool
	commitDelay    time.Duration
}

type delayedOrFailingStagedRotation struct {
	sigilscrypto.StagedKeyRotation
	parent *failOnceCommitRotator
}

func (r *failOnceCommitRotator) StageRotateMasterKey(ctx context.Context) (sigilscrypto.StagedKeyRotation, error) {
	inner, err := r.LocalKeyManager.StageRotateMasterKey(ctx)
	if err != nil {
		return nil, err
	}
	return &delayedOrFailingStagedRotation{StagedKeyRotation: inner, parent: r}, nil
}

func (s *delayedOrFailingStagedRotation) Commit(ctx context.Context) error {
	if s.parent.commitDelay > 0 {
		time.Sleep(s.parent.commitDelay)
	}
	if s.parent.failNextCommit {
		s.parent.failNextCommit = false
		return errors.New("simulated post-commit keyfile activation I/O failure")
	}
	return s.StagedKeyRotation.Commit(ctx)
}

func TestRotateMasterKeyPostCommitActivationFailureIsLoggedAndRecoverable(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name     string
		recovery string // "retry_rpc" | "reconcile"
	}{
		{name: "recover failed activation by retrying RotateMasterKey RPC", recovery: "retry_rpc"},
		{name: "recover failed activation via ReconcileMasterKey", recovery: "reconcile"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyDir := filepath.Join(t.TempDir(), "keys")
			keyFilePath := filepath.Join(keyDir, "sigils.key")
			fileKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("LoadOrCreateKeyFile: %v", err)
			}
			initialKeyID := fileKM.KeyID()

			rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "act-fail.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = rawSt.Close() }()

			// Trigger a genuine keyfile write failure inside LocalKeyManager.Commit() right after
			// the SQLite transaction commits by making keyDir read-only for Commit().
			hookedSt := &hookAfterTxCommitStore{Store: rawSt}

			adminTok, _, adminHash, _ := auth.GenerateServiceToken()
			chain, err := auth.NewChain(ctx, hookedSt, auth.Config{
				StaticTokens: []auth.StaticBootstrapToken{{
					TokenHash: adminHash,
					Subject:   "admin-user",
					Roles:     []string{"admin"},
				}},
			})
			if err != nil {
				t.Fatalf("NewChain: %v", err)
			}
			authz, err := auth.NewAuthorizer(hookedSt, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			var logBuf bytes.Buffer
			auditLogger := auth.NewAuditLogger(hookedSt, slog.New(slog.NewJSONHandler(&logBuf, nil)))
			ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				t.Fatalf("NewConnectInterceptor: %v", err)
			}

			stateMgr := state.NewManager(hookedSt, fileKM, nil)
			svcs := api.NewServices(api.Dependencies{
				Store:        hookedSt,
				KeyManager:   fileKM,
				StateManager: stateMgr,
				RenderAccess: api.RenderAccessFromAuthorizer(authz),
				OpAccess:     api.OpAccessFromAuthorizer(authz),
				AuthHandler:  api.NewAuthHandler(hookedSt),
				CredHandler:  api.NewCredentialHandler(hookedSt, fileKM, nil, authz, nil),
			})
			mux := api.NewMux(svcs, connect.WithInterceptors(ic))
			srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
			defer srv.Close()

			clustCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
			stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))

			cResp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "act-cluster",
				Endpoint:          "https://act.k8s.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			clusterID := cResp.Msg.GetCluster().GetId()

			logBuf.Reset()
			// Right after DB commits, replace keyFilePath+".tmp" with a directory so LocalKeyManager.Commit()
			// fails cleanly even if tests ever run as root.
			blockerPath := keyFilePath + ".tmp"
			hookedSt.afterCommit = func() {
				_ = makeDirBlocker(blockerPath)
			}
			defer func() { _ = removeDirBlocker(blockerPath) }()

			_, err = stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
			if connect.CodeOf(err) != connect.CodeInternal {
				t.Fatalf("RotateMasterKey code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
			}

			// 1. Committed DB audit record AND matching structured audit log MUST both exist, plus error log.
			events, err := rawSt.ListAuditEvents(ctx, store.AuditFilter{
				Action: sigilsv1connect.StateServiceRotateMasterKeyProcedure,
				Limit:  10,
			})
			if err != nil || len(events) != 1 || events[0].Outcome != "success" {
				t.Fatalf("expected 1 committed success audit event, got %+v (err=%v)", events, err)
			}
			if !strings.Contains(logBuf.String(), `"msg":"audit"`) || !strings.Contains(logBuf.String(), `"outcome":"success"`) {
				t.Fatalf("expected structured audit log matching committed audit_events row, got:\n%s", logBuf.String())
			}
			if !strings.Contains(logBuf.String(), `"msg":"post_commit_hook_failed"`) {
				t.Fatalf("expected post_commit_hook_failed error log, got:\n%s", logBuf.String())
			}

			// 2. Staged key is tracked as pending activation and committed cluster remains decryptable.
			pendingID := fileKM.PendingActivationKeyID()
			if pendingID == "" || pendingID == initialKeyID {
				t.Fatalf("expected non-empty PendingActivationKeyID != %q, got %q", initialKeyID, pendingID)
			}
			committedCluster, err := rawSt.GetCluster(ctx, clusterID)
			if err != nil {
				t.Fatalf("GetCluster: %v", err)
			}
			if committedCluster.SecretsKeyID != pendingID {
				t.Fatalf("expected cluster SecretsKeyID %q, got %q", pendingID, committedCluster.SecretsKeyID)
			}
			if _, err := talos.OpenSecretsBundle(ctx, fileKM, committedCluster); err != nil {
				t.Fatalf("OpenSecretsBundle with pending staged key failed: %v", err)
			}

			// 3. Remove keyfile blocker and recover cleanly.
			if err := removeDirBlocker(blockerPath); err != nil {
				t.Fatalf("remove blocker: %v", err)
			}
			switch tc.recovery {
			case "retry_rpc":
				retryResp, err := stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
				if err != nil {
					t.Fatalf("retry RotateMasterKey: %v", err)
				}
				if retryResp.Msg.GetNewKeyId() != pendingID {
					t.Fatalf("expected retry to complete pending key %q, got %q", pendingID, retryResp.Msg.GetNewKeyId())
				}
			case "reconcile":
				activeID, err := stateMgr.ReconcileMasterKey(ctx)
				if err != nil {
					t.Fatalf("ReconcileMasterKey: %v", err)
				}
				if activeID != pendingID {
					t.Fatalf("expected ReconcileMasterKey to activate %q, got %q", pendingID, activeID)
				}
			}

			if fileKM.KeyID() != pendingID || fileKM.PendingActivationKeyID() != "" {
				t.Fatalf("post-recovery state mismatch: active=%q pending=%q want=%q", fileKM.KeyID(), fileKM.PendingActivationKeyID(), pendingID)
			}
			reloadedKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("reload keyfile: %v", err)
			}
			if reloadedKM.KeyID() != pendingID {
				t.Fatalf("reloaded keyfile ActiveKeyID=%q, want %q", reloadedKM.KeyID(), pendingID)
			}
			if _, err := talos.OpenSecretsBundle(ctx, reloadedKM, committedCluster); err != nil {
				t.Fatalf("OpenSecretsBundle after recovery failed: %v", err)
			}
		})
	}
}

func TestConcurrentRotateMasterKeyActivatesInCommitOrder(t *testing.T) {
	ctx := context.Background()
	keyFilePath := filepath.Join(t.TempDir(), "sigils.key")
	baseKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyFile: %v", err)
	}
	// Inject a delay in staged Commit() so unserialized concurrent rotations would
	// deterministically invert commit order vs activation order.
	delayedKM := &failOnceCommitRotator{
		LocalKeyManager: baseKM,
		commitDelay:     40 * time.Millisecond,
	}

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "concurrent-rot.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	adminTok, _, adminHash, _ := auth.GenerateServiceToken()
	chain, err := auth.NewChain(ctx, st, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{{
			TokenHash: adminHash,
			Subject:   "admin-user",
			Roles:     []string{"admin"},
		}},
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(st, nil)
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("NewConnectInterceptor: %v", err)
	}

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   delayedKM,
		StateManager: state.NewManager(st, delayedKM, nil),
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, delayedKM, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	clustCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))

	cResp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "conc-cluster",
		Endpoint:          "https://conc.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	const workers = 4
	errCh := make(chan error, workers)
	idCh := make(chan string, workers)
	start := make(chan struct{})
	for range workers {
		go func() {
			<-start
			resp, err := stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
			if err != nil {
				errCh <- err
				return
			}
			idCh <- resp.Msg.GetNewKeyId()
			errCh <- nil
		}()
	}
	close(start)

	for range workers {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent RotateMasterKey error: %v", err)
		}
	}
	close(idCh)

	cluster, err := st.GetCluster(ctx, clusterID)
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if cluster.SecretsKeyID != baseKM.KeyID() {
		t.Fatalf("out-of-order activation detected: cluster SecretsKeyID=%q != active KeyID=%q", cluster.SecretsKeyID, baseKM.KeyID())
	}
	reloadedKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
	if err != nil {
		t.Fatalf("reload keyfile: %v", err)
	}
	if reloadedKM.KeyID() != cluster.SecretsKeyID {
		t.Fatalf("reloaded keyfile ActiveKeyID=%q != cluster SecretsKeyID=%q", reloadedKM.KeyID(), cluster.SecretsKeyID)
	}
	if _, err := talos.OpenSecretsBundle(ctx, reloadedKM, cluster); err != nil {
		t.Fatalf("OpenSecretsBundle after concurrent rotations failed: %v", err)
	}
}

func makeDirBlocker(path string) error {
	return os.MkdirAll(path, 0o700)
}

func removeDirBlocker(path string) error {
	return os.RemoveAll(path)
}

// delayedCommitTxStore simulates a commit whose writes are not yet visible when WithTx
// returns an ambiguous connection-drop error, and only become visible afterwards (e.g.,
// a delayed PostgreSQL commit finishing on the server after the client saw EOF).
type delayedCommitTxStore struct {
	store.Store
	deferNextCommit bool
	pendingCluster  *store.Cluster
	pendingAudit    *store.AuditEvent
}

type deferredCaptureTx struct {
	store.Store
	parent *delayedCommitTxStore
}

func (t *deferredCaptureTx) WithTx(_ context.Context, fn func(tx store.Store) error) error {
	return fn(t)
}

func (t *deferredCaptureTx) UpdateCluster(_ context.Context, c *store.Cluster) error {
	cp := *c
	t.parent.pendingCluster = &cp
	return nil
}

func (t *deferredCaptureTx) InsertAuditEvent(_ context.Context, ev *store.AuditEvent) error {
	cp := *ev
	t.parent.pendingAudit = &cp
	return nil
}

func (s *delayedCommitTxStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if !s.deferNextCommit {
		return s.Store.WithTx(ctx, fn)
	}
	s.deferNextCommit = false
	capTx := &deferredCaptureTx{Store: s.Store, parent: s}
	if err := fn(capTx); err != nil {
		s.pendingCluster = nil
		s.pendingAudit = nil
		return err
	}
	// Closure succeeded, but return an ambiguous commit error BEFORE persisting the writes
	// so any immediate reconciliation lookup sees the old state (delayed commit visibility).
	return errors.New("EOF waiting for commit acknowledgement (delayed server commit)")
}

func (s *delayedCommitTxStore) FlushDelayedCommit(ctx context.Context) error {
	return s.Store.WithTx(ctx, func(tx store.Store) error {
		if s.pendingCluster != nil {
			if err := tx.UpdateCluster(ctx, s.pendingCluster); err != nil {
				return err
			}
		}
		if s.pendingAudit != nil {
			if err := tx.InsertAuditEvent(ctx, s.pendingAudit); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestRotateMasterKeyDelayedCommitVisibilityPreservesStagedKey(t *testing.T) {
	ctx := context.Background()
	keyFilePath := filepath.Join(t.TempDir(), "sigils.key")
	fileKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyFile: %v", err)
	}
	initialKeyID := fileKM.KeyID()

	rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "delayed-commit.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawSt.Close() }()

	delayedSt := &delayedCommitTxStore{Store: rawSt}
	adminTok, _, adminHash, _ := auth.GenerateServiceToken()
	chain, err := auth.NewChain(ctx, delayedSt, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{{
			TokenHash: adminHash,
			Subject:   "admin-user",
			Roles:     []string{"admin"},
		}},
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(delayedSt, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(delayedSt, nil)
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("NewConnectInterceptor: %v", err)
	}

	stateMgr := state.NewManager(delayedSt, fileKM, nil)
	svcs := api.NewServices(api.Dependencies{
		Store:        delayedSt,
		KeyManager:   fileKM,
		StateManager: stateMgr,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(delayedSt),
		CredHandler:  api.NewCredentialHandler(delayedSt, fileKM, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	clustCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))

	cResp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "delayed-cluster",
		Endpoint:          "https://delayed.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	// Rotation returns CodeInternal while commit is still in flight (not yet visible to immediate reads).
	delayedSt.deferNextCommit = true
	_, err = stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("RotateMasterKey code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
	}

	// Verify BOTH the cluster update and audit event were captured and remain invisible
	// in rawSt before FlushDelayedCommit runs (no nested WithTx bypass).
	if delayedSt.pendingCluster == nil || delayedSt.pendingAudit == nil {
		t.Fatalf("expected both cluster and audit writes to be deferred, got pendingCluster=%v pendingAudit=%v",
			delayedSt.pendingCluster != nil, delayedSt.pendingAudit != nil)
	}
	preFlushCluster, err := rawSt.GetCluster(ctx, clusterID)
	if err != nil {
		t.Fatalf("GetCluster pre-flush: %v", err)
	}
	if preFlushCluster.SecretsKeyID != initialKeyID {
		t.Fatalf("cluster SecretsKeyID already mutated before delayed commit flushed: got %q, want %q",
			preFlushCluster.SecretsKeyID, initialKeyID)
	}
	preFlushEvents, err := rawSt.ListAuditEvents(ctx, store.AuditFilter{
		Action: sigilsv1connect.StateServiceRotateMasterKeyProcedure,
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("ListAuditEvents pre-flush: %v", err)
	}
	if len(preFlushEvents) != 0 {
		t.Fatalf("expected 0 persisted rotation audit events before delayed commit flushed, got %d", len(preFlushEvents))
	}

	// Now the delayed database commit finishes on the server!
	if err := delayedSt.FlushDelayedCommit(ctx); err != nil {
		t.Fatalf("FlushDelayedCommit: %v", err)
	}

	committedCluster, err := rawSt.GetCluster(ctx, clusterID)
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if committedCluster.SecretsKeyID == initialKeyID {
		t.Fatalf("expected delayed commit to update cluster SecretsKeyID, still %q", initialKeyID)
	}

	// Reloading the keyfile from disk MUST still have the staged key so the cluster is readable!
	reloadedKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
	if err != nil {
		t.Fatalf("reload keyfile: %v", err)
	}
	if _, err := talos.OpenSecretsBundle(ctx, reloadedKM, committedCluster); err != nil {
		t.Fatalf("OpenSecretsBundle after delayed commit failed (staged key was prematurely deleted!): %v", err)
	}

	// ReconcileMasterKey on the reloaded manager activates the committed key cleanly.
	reloadedMgr := state.NewManager(rawSt, reloadedKM, nil)
	activeID, err := reloadedMgr.ReconcileMasterKey(ctx)
	if err != nil {
		t.Fatalf("ReconcileMasterKey: %v", err)
	}
	if activeID != committedCluster.SecretsKeyID || reloadedKM.KeyID() != committedCluster.SecretsKeyID {
		t.Fatalf("expected reconciled active key %q, got activeID=%q km=%q", committedCluster.SecretsKeyID, activeID, reloadedKM.KeyID())
	}
}

// singleConnRetryStore enforces a 1-connection pool semaphore across WithTx AND ListClusters
// AND simulates a PostgreSQL commit-time 40001 serialization conflict on the first attempt.
// If a retry ever calls ListClusters through the outer pool while the second tx holds the
// sole connection, the test immediately deadlocks until ctx timeout.
type singleConnRetryStore struct {
	store.Store
	connSem                  chan struct{}
	commitConflictsRemaining int
	attempts                 int
}

func newSingleConnRetryStore(inner store.Store, conflicts int) *singleConnRetryStore {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	return &singleConnRetryStore{
		Store:                    inner,
		connSem:                  sem,
		commitConflictsRemaining: conflicts,
	}
}

func (s *singleConnRetryStore) acquire(ctx context.Context) error {
	select {
	case <-s.connSem:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *singleConnRetryStore) release() {
	s.connSem <- struct{}{}
}

func (s *singleConnRetryStore) ListClusters(ctx context.Context) ([]*store.Cluster, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	return s.Store.ListClusters(ctx)
}

func (s *singleConnRetryStore) ListAuditEvents(ctx context.Context, filter store.AuditFilter) ([]*store.AuditEvent, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	return s.Store.ListAuditEvents(ctx, filter)
}

func (s *singleConnRetryStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	for attempt := 0; attempt < 5; attempt++ {
		if err := s.acquire(ctx); err != nil {
			return err
		}
		s.attempts++
		var forceConflict bool
		err := s.Store.WithTx(ctx, func(tx store.Store) error {
			if err := fn(tx); err != nil {
				return err
			}
			if s.commitConflictsRemaining > 0 {
				s.commitConflictsRemaining--
				forceConflict = true
				return &pgconn.PgError{Code: "40001", Message: "simulated serialization conflict on commit"}
			}
			return nil
		})
		s.release()
		if err == nil {
			return nil
		}
		if forceConflict || isSimulatedPGConflict(err) {
			continue
		}
		return err
	}
	return errors.New("exhausted simulated retries")
}

func TestRotateMasterKeyRetryDoesNotDeadlockSingleConnPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	keyFilePath := filepath.Join(t.TempDir(), "sigils.key")
	fileKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyFile: %v", err)
	}
	initialKeyID := fileKM.KeyID()

	rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "single-conn-retry.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawSt.Close() }()

	// Seed a cluster before enabling the serialization conflict.
	bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, fileKM, bundle)
	c := &store.Cluster{
		Name:              "pool1-rot",
		Endpoint:          "https://pool1.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	if err := rawSt.CreateCluster(ctx, c); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	pool1St := newSingleConnRetryStore(rawSt, 1)
	adminTok, _, adminHash, _ := auth.GenerateServiceToken()
	chain, err := auth.NewChain(ctx, pool1St, auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{{
			TokenHash: adminHash,
			Subject:   "admin-user",
			Roles:     []string{"admin"},
		}},
	})
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(pool1St, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(pool1St, nil)
	ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("NewConnectInterceptor: %v", err)
	}

	svcs := api.NewServices(api.Dependencies{
		Store:        pool1St,
		KeyManager:   fileKM,
		StateManager: state.NewManager(pool1St, fileKM, nil),
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(pool1St),
		CredHandler:  api.NewCredentialHandler(pool1St, fileKM, nil, authz, nil),
	})
	mux := api.NewMux(svcs, connect.WithInterceptors(ic))
	srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
	rotResp, err := stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
	if err != nil {
		t.Fatalf("RotateMasterKey stalled or failed on 1-connection pool retry: %v", err)
	}
	if pool1St.attempts != 2 {
		t.Fatalf("expected 2 tx attempts, got %d", pool1St.attempts)
	}
	newKeyID := rotResp.Msg.GetNewKeyId()
	if newKeyID == "" || newKeyID == initialKeyID || fileKM.KeyID() != newKeyID {
		t.Fatalf("unexpected active key after retry: resp=%q active=%q initial=%q", newKeyID, fileKM.KeyID(), initialKeyID)
	}
	afterCluster, err := rawSt.GetCluster(ctx, c.ID)
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if afterCluster.SecretsKeyID != newKeyID {
		t.Fatalf("expected cluster SecretsKeyID=%q, got %q", newKeyID, afterCluster.SecretsKeyID)
	}
}

func TestReconcileMasterKeyAfterRestartEmptyAndMixedDatabases(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name                   string
		seedInitialCluster     bool
		createPostFailCluster  bool
		interveningAuditEvents int
	}{
		{
			name:                  "empty database (0 clusters) recovers committed rotation after restart",
			seedInitialCluster:    false,
			createPostFailCluster: false,
		},
		{
			name:                   "empty database with >100 intervening audit events recovers committed rotation after restart",
			seedInitialCluster:     false,
			createPostFailCluster:  false,
			interveningAuditEvents: 150,
		},
		{
			name:                  "mixed-key database (cluster created under old key after activation failure) recovers after restart",
			seedInitialCluster:    true,
			createPostFailCluster: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyDir := filepath.Join(t.TempDir(), "keys")
			keyFilePath := filepath.Join(keyDir, "sigils.key")
			fileKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("LoadOrCreateKeyFile: %v", err)
			}
			initialKeyID := fileKM.KeyID()

			rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "restart-rec.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = rawSt.Close() }()

			hookedSt := &hookAfterTxCommitStore{Store: rawSt}
			adminTok, _, adminHash, _ := auth.GenerateServiceToken()
			chain, err := auth.NewChain(ctx, hookedSt, auth.Config{
				StaticTokens: []auth.StaticBootstrapToken{{
					TokenHash: adminHash,
					Subject:   "admin-user",
					Roles:     []string{"admin"},
				}},
			})
			if err != nil {
				t.Fatalf("NewChain: %v", err)
			}
			authz, err := auth.NewAuthorizer(hookedSt, nil)
			if err != nil {
				t.Fatalf("NewAuthorizer: %v", err)
			}
			auditLogger := auth.NewAuditLogger(hookedSt, nil)
			ic, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
			if err != nil {
				t.Fatalf("NewConnectInterceptor: %v", err)
			}

			svcs := api.NewServices(api.Dependencies{
				Store:        hookedSt,
				KeyManager:   fileKM,
				StateManager: state.NewManager(hookedSt, fileKM, nil),
				RenderAccess: api.RenderAccessFromAuthorizer(authz),
				OpAccess:     api.OpAccessFromAuthorizer(authz),
				AuthHandler:  api.NewAuthHandler(hookedSt),
				CredHandler:  api.NewCredentialHandler(hookedSt, fileKM, nil, authz, nil),
			})
			mux := api.NewMux(svcs, connect.WithInterceptors(ic))
			srv := newH2CTestServer(auth.HTTPContextMiddleware(mux))
			defer srv.Close()

			clustCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))
			stateCli := sigilsv1connect.NewStateServiceClient(srv.Client(), srv.URL, withBearerClientOpt(adminTok))

			var c1ID, c2ID string
			if tc.seedInitialCluster {
				cResp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
					Name:              "c1",
					Endpoint:          "https://c1.k8s.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
				}))
				if err != nil {
					t.Fatalf("CreateCluster c1: %v", err)
				}
				c1ID = cResp.Msg.GetCluster().GetId()
			}

			blockerPath := keyFilePath + ".tmp"
			hookedSt.afterCommit = func() {
				_ = makeDirBlocker(blockerPath)
			}
			defer func() { _ = removeDirBlocker(blockerPath) }()

			_, err = stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
			if connect.CodeOf(err) != connect.CodeInternal {
				t.Fatalf("RotateMasterKey code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
			}
			expectedNewKeyID := fileKM.PendingActivationKeyID()
			if expectedNewKeyID == "" || expectedNewKeyID == initialKeyID {
				t.Fatalf("expected pending key != %q, got %q", initialKeyID, expectedNewKeyID)
			}
			if fileKM.KeyID() != initialKeyID {
				t.Fatalf("expected active key to still be %q after failed activation, got %q", initialKeyID, fileKM.KeyID())
			}

			if tc.createPostFailCluster {
				c2Resp, err := clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
					Name:              "c2",
					Endpoint:          "https://c2.k8s.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
				}))
				if err != nil {
					t.Fatalf("CreateCluster c2 under old key: %v", err)
				}
				c2ID = c2Resp.Msg.GetCluster().GetId()
			}

			if tc.interveningAuditEvents > 0 {
				baseTime := time.Now().UTC().Add(time.Second)
				for i := 0; i < tc.interveningAuditEvents; i++ {
					if err := rawSt.InsertAuditEvent(ctx, &store.AuditEvent{
						Timestamp:    baseTime.Add(time.Duration(i) * time.Millisecond),
						Subject:      "admin-user",
						AuthMethod:   "token",
						Action:       sigilsv1connect.ClusterServiceListClustersProcedure,
						ResourceType: "cluster",
						Outcome:      "success",
					}); err != nil {
						t.Fatalf("InsertAuditEvent intervening %d: %v", i, err)
					}
				}
			}

			// Remove the blocker and simulate a FULL server restart: reload a brand-new
			// LocalKeyManager from disk (zero in-memory pendingActiveKeyID!) and a fresh Manager.
			if err := removeDirBlocker(blockerPath); err != nil {
				t.Fatalf("remove blocker: %v", err)
			}
			restartedKM, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("reload keyfile on restart: %v", err)
			}
			if restartedKM.KeyID() != initialKeyID || restartedKM.PendingActivationKeyID() != "" {
				t.Fatalf("expected restarted KM to start with active=%q and empty pending, got active=%q pending=%q",
					initialKeyID, restartedKM.KeyID(), restartedKM.PendingActivationKeyID())
			}

			restartedMgr := state.NewManager(rawSt, restartedKM, nil)
			activeID, err := restartedMgr.ReconcileMasterKey(ctx)
			if err != nil {
				t.Fatalf("ReconcileMasterKey after restart: %v", err)
			}
			if activeID != expectedNewKeyID || restartedKM.KeyID() != expectedNewKeyID {
				t.Fatalf("expected ReconcileMasterKey to activate %q, got activeID=%q km=%q", expectedNewKeyID, activeID, restartedKM.KeyID())
			}

			// Confirm activation persisted to keyfile and all clusters remain decryptable.
			reloadedAfterRec, err := sigilscrypto.LoadOrCreateKeyFile(keyFilePath)
			if err != nil {
				t.Fatalf("reload keyfile after reconcile: %v", err)
			}
			if reloadedAfterRec.KeyID() != expectedNewKeyID {
				t.Fatalf("persisted keyfile ActiveKeyID=%q, want %q", reloadedAfterRec.KeyID(), expectedNewKeyID)
			}
			for _, id := range []string{c1ID, c2ID} {
				if id == "" {
					continue
				}
				c, err := rawSt.GetCluster(ctx, id)
				if err != nil {
					t.Fatalf("GetCluster %s: %v", id, err)
				}
				if _, err := talos.OpenSecretsBundle(ctx, reloadedAfterRec, c); err != nil {
					t.Fatalf("OpenSecretsBundle %s after restart recovery failed: %v", id, err)
				}
			}
		})
	}
}
