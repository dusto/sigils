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
	authz := auth.NewAuthorizer(st, authCfg.Policies)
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
	mux := api.NewMux(svcs, connect.WithInterceptors(auth.NewConnectInterceptor(chain, authz, auditLogger)))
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

	// 2. Allowed MintKubeconfig -> audit must capture cluster ID, requested_groups, requested_ttl, serial.
	if _, err := devCreds.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    []string{"devs:edit"},
		Ttl:       durationpb.New(10 * time.Minute),
		Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL,
	})); err != nil {
		t.Fatalf("MintKubeconfig allowed failed: %v", err)
	}

	// 3. Denied MintKubeconfig (disallowed group system:masters + excessive TTL) -> audit must capture outcome="denied", cluster ID, requested_groups, requested_ttl.
	if _, err := devCreds.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    []string{"system:masters"},
		Ttl:       durationpb.New(2 * time.Hour),
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for disallowed MintKubeconfig, got %v", err)
	}

	// 4. Denied MintTalosConfig (disallowed role os:admin) -> audit must capture requested_roles and requested_ttl.
	if _, err := devCreds.MintTalosConfig(ctx, connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
		ClusterId: clusterID,
		Roles:     []string{"os:admin"},
		Ttl:       durationpb.New(5 * time.Minute),
		Endpoints: []string{"10.0.0.1"},
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected PermissionDenied for disallowed MintTalosConfig, got %v", err)
	}

	// 5. Unauthenticated request -> must audit without leaking raw token.
	if _, err := badCreds.MintKubeconfig(ctx, connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    []string{"devs:edit"},
	})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}

	// Query audit trail via AuthService.ListAuditEvents.
	auditResp, err := adminAuth.ListAuditEvents(ctx, connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 50}))
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}

	var sawCreateCluster, sawK8sOK, sawK8sDenied, sawTalosDenied, sawUnauth bool
	for _, ev := range auditResp.Msg.GetEvents() {
		if strings.Contains(ev.GetDetailJson(), "sgl_invalid_secret_value_12345") {
			t.Fatalf("audit detail leaked raw bearer token: %s", ev.GetDetailJson())
		}
		var detail map[string]any
		_ = json.Unmarshal([]byte(ev.GetDetailJson()), &detail)

		switch {
		case strings.HasSuffix(ev.GetAction(), "/CreateCluster") && ev.GetOutcome() == "success":
			if ev.GetResourceType() == "cluster" && ev.GetResourceId() == clusterID {
				sawCreateCluster = true
			}
		case strings.HasSuffix(ev.GetAction(), "/MintKubeconfig") && ev.GetOutcome() == "success":
			if ev.GetResourceType() == "cluster" && ev.GetResourceId() == clusterID &&
				detail["requested_ttl"] == "10m0s" && detail["serial"] != nil &&
				strings.Contains(ev.GetDetailJson(), "devs:edit") {
				sawK8sOK = true
			}
		case strings.HasSuffix(ev.GetAction(), "/MintKubeconfig") && ev.GetOutcome() == "denied":
			if ev.GetResourceType() == "cluster" && ev.GetResourceId() == clusterID &&
				detail["requested_ttl"] == "2h0m0s" &&
				strings.Contains(ev.GetDetailJson(), "system:masters") {
				sawK8sDenied = true
			}
		case strings.HasSuffix(ev.GetAction(), "/MintTalosConfig") && ev.GetOutcome() == "denied":
			if ev.GetResourceType() == "cluster" && ev.GetResourceId() == clusterID &&
				detail["requested_ttl"] == "5m0s" &&
				strings.Contains(ev.GetDetailJson(), "os:admin") {
				sawTalosDenied = true
			}
		case strings.HasSuffix(ev.GetAction(), "/MintKubeconfig") && ev.GetOutcome() == "unauthenticated":
			sawUnauth = true
		}
	}

	if !sawCreateCluster || !sawK8sOK || !sawK8sDenied || !sawTalosDenied || !sawUnauth {
		t.Fatalf("missing expected audit records: createCluster=%v k8sOK=%v k8sDenied=%v talosDenied=%v unauth=%v (events=%+v)",
			sawCreateCluster, sawK8sOK, sawK8sDenied, sawTalosDenied, sawUnauth, auditResp.Msg.GetEvents())
	}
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
	authz := auth.NewAuthorizer(st, nil)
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
	mux := api.NewMux(svcs, connect.WithInterceptors(auth.NewConnectInterceptor(chain, authz, auditLogger)))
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

	// 1. Viewer preview (mark_bootstrap_applied=false) is allowed (read-only).
	if _, err := viewerConfig.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            clusterID,
		Role:                 "worker",
		MachineId:            machineID,
		MarkBootstrapApplied: false,
	})); err != nil {
		t.Fatalf("viewer preview RenderBootstrapConfig should succeed: %v", err)
	}

	// 2. Viewer with mark_bootstrap_applied=true MUST be denied as a mutation.
	if _, err := viewerConfig.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            clusterID,
		Role:                 "worker",
		MachineId:            machineID,
		MarkBootstrapApplied: true,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer mark_bootstrap_applied=true expected PermissionDenied, got %v", err)
	}

	// 3. Operator with mark_bootstrap_applied=true supplying ONLY machine_id (omitting cluster_id
	// and role) succeeds AND MUST emit an audit event with resolved cluster_id and role (S-0009 R3).
	if _, err := opConfig.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		MachineId:            machineID,
		MarkBootstrapApplied: true,
	})); err != nil {
		t.Fatalf("operator RenderBootstrapConfig(machine_id only, mark_bootstrap_applied=true): %v", err)
	}

	auditResp, err := adminAuth.ListAuditEvents(ctx, connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 50}))
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}

	var sawBootstrapSuccess, sawViewerDenied bool
	for _, ev := range auditResp.Msg.GetEvents() {
		if !strings.HasSuffix(ev.GetAction(), "/RenderBootstrapConfig") {
			continue
		}
		var detail map[string]any
		_ = json.Unmarshal([]byte(ev.GetDetailJson()), &detail)
		switch ev.GetOutcome() {
		case "success":
			if ev.GetSubject() == "operator-user" &&
				ev.GetResourceType() == "machine" &&
				ev.GetResourceId() == machineID &&
				detail["mark_bootstrap_applied"] == true &&
				detail["cluster_id"] == clusterID &&
				detail["role"] == "worker" {
				sawBootstrapSuccess = true
			}
		case "denied":
			if ev.GetSubject() == "viewer-user" &&
				ev.GetResourceType() == "machine" &&
				ev.GetResourceId() == machineID &&
				detail["mark_bootstrap_applied"] == true {
				sawViewerDenied = true
			}
		}
	}
	if !sawBootstrapSuccess || !sawViewerDenied {
		t.Fatalf("missing expected RenderBootstrapConfig audit events: success=%v viewerDenied=%v (events=%+v)",
			sawBootstrapSuccess, sawViewerDenied, auditResp.Msg.GetEvents())
	}
}
