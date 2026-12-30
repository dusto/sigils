package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/durationpb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func TestAuditRecordsCaptureResourceIDsAndCredentialMintDetails(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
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
	devTok, _, devHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken dev: %v", err)
	}

	authCfg := auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{
			{TokenHash: adminHash, Subject: "admin-user", Roles: []string{"admin"}},
			{TokenHash: devHash, Subject: "dev-user", Groups: []string{"devs"}, Roles: []string{"operator"}},
		},
		Policies: []store.ClusterAccessPolicy{
			{
				Name:               "dev-policy",
				GroupName:          "devs",
				ClusterIDPattern:   "*",
				ManagementRoles:    []string{"operator"},
				AllowedTalosRoles:  []string{"os:reader"},
				AllowedK8sGroups:   []string{"devs:edit"},
				MaxTalosTTLSeconds: 900,
				MaxK8sTTLSeconds:   900,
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

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		CELEngine:    celEng,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
	})
	interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("auth.NewConnectInterceptor: %v", err)
	}
	mux := api.NewMux(svcs, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	withBearer := func(tok string) connect.ClientOption {
		return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+tok)
				return next(ctx, req)
			}
		}))
	}

	adminClusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearer(adminTok))
	adminAuth := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL, withBearer(adminTok))
	devCreds := sigilsv1connect.NewCredentialServiceClient(srv.Client(), srv.URL, withBearer(devTok))
	badCreds := sigilsv1connect.NewCredentialServiceClient(srv.Client(), srv.URL, withBearer("sgl_invalid_secret_value_12345"))

	// 1. State mutation: CreateCluster -> audit must capture resource_type="cluster" and created cluster ID.
	cResp, err := adminClusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	const badSecret = "sgl_invalid_secret_value_12345"
	_ = badCreds
	badCreds = sigilsv1connect.NewCredentialServiceClient(srv.Client(), srv.URL, withBearer(badSecret))

	tests := []struct {
		name           string
		invoke         func() error
		wantCode       connect.Code
		wantActionSuf  string
		wantOutcome    string
		wantResType    string
		wantResID      string
		wantTTL        string
		wantSerial     bool
		wantDetailSubs []string
	}{
		{
			name: "allowed MintKubeconfig audits cluster ID, groups, TTL, and serial",
			invoke: func() error {
				_, err := devCreds.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
					ClusterId: clusterID,
					Groups:    []string{"devs:edit"},
					Ttl:       durationpb.New(10 * time.Minute),
					Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL,
				}))
				return err
			},
			wantCode:       0,
			wantActionSuf:  "/MintKubeconfig",
			wantOutcome:    "success",
			wantResType:    "cluster",
			wantResID:      clusterID,
			wantTTL:        "10m0s",
			wantSerial:     true,
			wantDetailSubs: []string{"devs:edit"},
		},
		{
			name: "denied MintKubeconfig audits outcome, groups, and TTL",
			invoke: func() error {
				_, err := devCreds.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
					ClusterId: clusterID,
					Groups:    []string{"system:masters"},
					Ttl:       durationpb.New(2 * time.Hour),
				}))
				return err
			},
			wantCode:       connect.CodePermissionDenied,
			wantActionSuf:  "/MintKubeconfig",
			wantOutcome:    "denied",
			wantResType:    "cluster",
			wantResID:      clusterID,
			wantTTL:        "2h0m0s",
			wantDetailSubs: []string{"system:masters"},
		},
		{
			name: "denied MintTalosConfig audits requested roles and TTL",
			invoke: func() error {
				_, err := devCreds.MintTalosConfig(ctx, connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
					ClusterId: clusterID,
					Roles:     []string{"os:admin"},
					Ttl:       durationpb.New(5 * time.Minute),
					Endpoints: []string{"10.0.0.1"},
				}))
				return err
			},
			wantCode:       connect.CodePermissionDenied,
			wantActionSuf:  "/MintTalosConfig",
			wantOutcome:    "denied",
			wantResType:    "cluster",
			wantResID:      clusterID,
			wantTTL:        "5m0s",
			wantDetailSubs: []string{"os:admin"},
		},
		{
			name: "unauthenticated MintKubeconfig audited without leaking raw token",
			invoke: func() error {
				_, err := badCreds.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
					ClusterId: clusterID,
					Groups:    []string{"devs:edit"},
				}))
				return err
			},
			wantCode:      connect.CodeUnauthenticated,
			wantActionSuf: "/MintKubeconfig",
			wantOutcome:   "unauthenticated",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.invoke()
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			auditResp, err := adminAuth.ListAuditEvents(ctx, connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 50}))
			if err != nil {
				t.Fatalf("ListAuditEvents: %v", err)
			}
			var matched bool
			for _, ev := range auditResp.Msg.GetEvents() {
				if strings.Contains(ev.GetDetailJson(), badSecret) {
					t.Fatalf("audit detail leaked raw bearer token: %s", ev.GetDetailJson())
				}
				if !strings.HasSuffix(ev.GetAction(), tc.wantActionSuf) || ev.GetOutcome() != tc.wantOutcome {
					continue
				}
				var detail map[string]any
				_ = json.Unmarshal([]byte(ev.GetDetailJson()), &detail)
				if tc.wantResType != "" && (ev.GetResourceType() != tc.wantResType || ev.GetResourceId() != tc.wantResID) {
					continue
				}
				if tc.wantTTL != "" && detail["requested_ttl"] != tc.wantTTL {
					continue
				}
				if tc.wantSerial && detail["serial"] == nil {
					continue
				}
				allSubs := true
				for _, sub := range tc.wantDetailSubs {
					if !strings.Contains(ev.GetDetailJson(), sub) {
						allSubs = false
						break
					}
				}
				if allSubs {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("missing expected audit event (actionSuffix=%q outcome=%q) in %+v",
					tc.wantActionSuf, tc.wantOutcome, auditResp.Msg.GetEvents())
			}
		})
	}

	t.Run("CreateCluster mutation audited with cluster ID", func(t *testing.T) {
		auditResp, err := adminAuth.ListAuditEvents(ctx, connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 50}))
		if err != nil {
			t.Fatalf("ListAuditEvents: %v", err)
		}
		for _, ev := range auditResp.Msg.GetEvents() {
			if strings.HasSuffix(ev.GetAction(), "/CreateCluster") &&
				ev.GetOutcome() == "success" &&
				ev.GetResourceType() == "cluster" &&
				ev.GetResourceId() == clusterID {
				return
			}
		}
		t.Fatalf("missing CreateCluster audit event for %q", clusterID)
	})
	_ = http.StatusOK
}

func TestRenderBootstrapConfigMarkAppliedAuditedAndDeniedForViewer(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "audit-bootstrap.db"))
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
	opTok, _, opHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken operator: %v", err)
	}
	viewerTok, _, viewerHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken viewer: %v", err)
	}

	authCfg := auth.Config{
		StaticTokens: []auth.StaticBootstrapToken{
			{TokenHash: adminHash, Subject: "admin-user", Roles: []string{"admin"}},
			{TokenHash: opHash, Subject: "operator-user", Roles: []string{"operator"}},
			{TokenHash: viewerHash, Subject: "viewer-user", Roles: []string{"viewer"}},
		},
	}
	chain, err := auth.NewChain(ctx, st, authCfg)
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(st, nil)

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		CELEngine:    celEng,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, nil),
	})
	interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("auth.NewConnectInterceptor: %v", err)
	}
	mux := api.NewMux(svcs, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(auth.HTTPContextMiddleware(mux))
	defer srv.Close()

	withBearer := func(tok string) connect.ClientOption {
		return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+tok)
				return next(ctx, req)
			}
		}))
	}

	adminClusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL, withBearer(adminTok))
	adminMachines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL, withBearer(adminTok))
	adminAuth := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL, withBearer(adminTok))
	opConfig := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL, withBearer(opTok))
	viewerConfig := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL, withBearer(viewerTok))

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
		Name:              "w-01",
		ManagementAddress: "10.0.1.10",
		ManualLabels:      map[string]string{"role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	machineID := mResp.Msg.GetMachine().GetId()

	tests := []struct {
		name             string
		client           sigilsv1connect.ConfigServiceClient
		req              *sigilsv1.RenderBootstrapConfigRequest
		wantCode         connect.Code
		wantAuditOutcome string
		wantAuditSubject string
		wantResolvedMeta bool
	}{
		{
			name:   "viewer preview render allowed without mutation",
			client: viewerConfig,
			req: &sigilsv1.RenderBootstrapConfigRequest{
				ClusterId:            clusterID,
				Role:                 "worker",
				MachineId:            machineID,
				MarkBootstrapApplied: false,
			},
			wantCode: 0,
		},
		{
			name:   "viewer mark_bootstrap_applied denied and audited",
			client: viewerConfig,
			req: &sigilsv1.RenderBootstrapConfigRequest{
				ClusterId:            clusterID,
				Role:                 "worker",
				MachineId:            machineID,
				MarkBootstrapApplied: true,
			},
			wantCode:         connect.CodePermissionDenied,
			wantAuditOutcome: "denied",
			wantAuditSubject: "viewer-user",
		},
		{
			name:   "operator machine_id-only confirmation succeeds and audits resolved cluster and role",
			client: opConfig,
			req: &sigilsv1.RenderBootstrapConfigRequest{
				MachineId:            machineID,
				MarkBootstrapApplied: true,
			},
			wantCode:         0,
			wantAuditOutcome: "success",
			wantAuditSubject: "operator-user",
			wantResolvedMeta: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.client.RenderBootstrapConfig(ctx, connect.NewRequest(tc.req))
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("RenderBootstrapConfig code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("RenderBootstrapConfig unexpected error: %v", err)
			}
			if tc.wantAuditOutcome == "" {
				return
			}

			auditResp, err := adminAuth.ListAuditEvents(ctx, connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 50}))
			if err != nil {
				t.Fatalf("ListAuditEvents: %v", err)
			}
			for _, ev := range auditResp.Msg.GetEvents() {
				if !strings.HasSuffix(ev.GetAction(), "/RenderBootstrapConfig") || ev.GetOutcome() != tc.wantAuditOutcome {
					continue
				}
				var detail map[string]any
				_ = json.Unmarshal([]byte(ev.GetDetailJson()), &detail)
				if ev.GetSubject() != tc.wantAuditSubject ||
					ev.GetResourceType() != "machine" ||
					ev.GetResourceId() != machineID ||
					detail["mark_bootstrap_applied"] != true {
					continue
				}
				if tc.wantResolvedMeta && (detail["cluster_id"] != clusterID || detail["role"] != "worker") {
					continue
				}
				return
			}
			t.Fatalf("missing RenderBootstrapConfig audit event for subject=%q outcome=%q in %+v",
				tc.wantAuditSubject, tc.wantAuditOutcome, auditResp.Msg.GetEvents())
		})
	}
}
