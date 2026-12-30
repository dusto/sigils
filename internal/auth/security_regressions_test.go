package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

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
			name: "RotateMasterKey rolls back cluster key rewrap on audit failure",
			run: func(t *testing.T, env *testEnv) {
				cResp, err := env.clustCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
					Name:              "rot-cluster",
					Endpoint:          "https://rot.k8s.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
				}))
				if err != nil {
					t.Fatalf("CreateCluster: %v", err)
				}
				before, err := env.rawStore.GetCluster(ctx, cResp.Msg.GetCluster().GetId())
				if err != nil {
					t.Fatalf("GetCluster before: %v", err)
				}

				*env.failAudit = true
				_, err = env.stateCli.RotateMasterKey(ctx, connect.NewRequest(&sigilsv1.RotateMasterKeyRequest{}))
				if connect.CodeOf(err) != connect.CodeInternal {
					t.Fatalf("RotateMasterKey code=%v (err=%v), want CodeInternal", connect.CodeOf(err), err)
				}
				after, err := env.rawStore.GetCluster(ctx, before.ID)
				if err != nil {
					t.Fatalf("GetCluster after: %v", err)
				}
				if after.SecretsKeyID != before.SecretsKeyID {
					t.Fatalf("expected cluster SecretsKeyID %q to roll back, got %q", before.SecretsKeyID, after.SecretsKeyID)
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
		name               string
		trigger            string // "get" | "list" | "watch"
		opKind             string
		execStatus         string
		wantFinalStatus    string
		wantReleasedClaim  bool
		wantVersionUpdated bool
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
			name:               "ListOperations reconciles UPGRADE_TALOS SUCCEEDED, updates cluster version, and audits",
			trigger:            "list",
			opKind:             "UPGRADE_TALOS",
			execStatus:         "SUCCEEDED",
			wantFinalStatus:    "SUCCEEDED",
			wantVersionUpdated: true,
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
			if tc.wantVersionUpdated {
				targetVer = "v1.15.0"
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
			if tc.wantVersionUpdated {
				afterC, err := st.GetCluster(ctx, c.ID)
				if err != nil {
					t.Fatalf("GetCluster: %v", err)
				}
				if afterC.TalosVersion != "v1.15.0" {
					t.Fatalf("expected cluster TalosVersion v1.15.0, got %q", afterC.TalosVersion)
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
			if tc.wantVersionUpdated {
				if ev.Detail["cluster_version_updated"] != true || ev.Detail["target_version"] != "v1.15.0" {
					t.Fatalf("expected cluster_version_updated=true and target_version=v1.15.0 in audit detail, got %+v", ev.Detail)
				}
			}
		})
	}
}
