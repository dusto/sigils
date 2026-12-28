package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"google.golang.org/protobuf/types/known/durationpb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

func signTestJWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(jose.ES384)}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign JWT: %v", err)
	}
	compact, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize: %v", err)
	}
	return compact
}

func makeSelfSignedCert(t *testing.T, cn string, orgs []string) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, Organization: orgs},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestFlexibleAuthOIDCExtAuthzMTLSServiceTokensRBACCredentialsAndAudit(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	km, _ := sigilscrypto.NewEphemeralKeyManager()

	// 1. Mock OIDC Discovery + JWKS server.
	oidcKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	oidcJWK := jose.JSONWebKey{Key: &oidcKey.PublicKey, KeyID: "oidc-k1", Algorithm: string(jose.ES384), Use: "sig"}
	var oidcSrv *httptest.Server
	oidcMux := http.NewServeMux()
	oidcMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                oidcSrv.URL,
			"jwks_uri":                              oidcSrv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES384"},
		})
	})
	oidcMux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{oidcJWK}})
	})
	oidcSrv = httptest.NewServer(oidcMux)
	defer oidcSrv.Close()

	// 2. Internal ext_authz JWT minter using static public key PEM (no OIDC discovery, non-URL issuer, custom header).
	internalKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&internalKey.PublicKey)
	internalPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// 3. Configure flexible auth chain + declarative RBAC + default OIDC kubeconfig.
	authCfg := auth.Config{
		JWTIssuers: []auth.JWTIssuerConfig{
			{
				Name:        "corp-oidc",
				Mode:        auth.JWTModeOIDCDiscovery,
				Issuer:      oidcSrv.URL,
				Audiences:   []string{"sigils-cli"},
				AllowedAlgs: []string{"ES384"},
				HTTPClient:  oidcSrv.Client(),
			},
			{
				Name:                    "envoy-ext-authz",
				Mode:                    auth.JWTModeStaticKeys,
				Issuer:                  "internal-auth-service",
				PublicKeyPEM:            internalPubPEM,
				Header:                  "X-Internal-JWT",
				Audiences:               []string{"sigils.internal"},
				AllowedAlgs:             []string{"ES384"},
				GroupsClaim:             "roles",
				RequireTrustedProxyMTLS: true,
			},
		},
		MTLS: auth.MTLSConfig{
			Enabled:        true,
			TrustedProxies: []string{"envoy-gateway"},
		},
		Policies: []store.ClusterAccessPolicy{
			{
				Name:               "platform-admins",
				GroupName:          "platform-admins",
				ClusterIDPattern:   "*",
				ManagementRoles:    []string{"admin"},
				AllowedTalosRoles:  []string{"os:reader", "os:admin"},
				AllowedK8sGroups:   []string{"system:masters"},
				MaxTalosTTLSeconds: 3600,
				MaxK8sTTLSeconds:   1800,
			},
			{
				Name:               "dev-readers",
				GroupName:          "developers",
				ClusterIDPattern:   "*",
				ManagementRoles:    []string{"viewer"},
				AllowedTalosRoles:  []string{"os:reader"},
				MaxTalosTTLSeconds: 1800,
			},
		},
		DefaultKubeconfigAuth: &store.KubeconfigAuthConfig{
			OIDC: &store.KubeconfigOIDCConfig{
				IssuerURL:   "https://idp.example.com",
				ClientID:    "default-kubectl",
				ExtraScopes: []string{"groups"},
			},
		},
	}

	chain, err := auth.NewChain(ctx, st, authCfg)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz := auth.NewAuthorizer(st, authCfg.Policies)
	auditLogger := auth.NewAuditLogger(st, nil)
	interceptor := auth.NewConnectInterceptor(chain, authz, auditLogger)

	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
		CredHandler:  api.NewCredentialHandler(st, km, nil, authz, authCfg.DefaultKubeconfigAuth),
	})

	// Test helper middleware injecting simulated TLS peer cert from a test header X-Test-Peer-Cert-Role.
	envoyCert := makeSelfSignedCert(t, "envoy-gateway", []string{"mesh-proxies"})
	workerCert := makeSelfSignedCert(t, "temporal-worker", []string{"executor-worker"})
	worker2Cert := makeSelfSignedCert(t, "temporal-worker-2", []string{"executor-worker"})
	mux := api.NewMux(svcs, connect.WithInterceptors(interceptor))
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := auth.WithRemoteAddr(r.Context(), r.RemoteAddr)
		switch r.Header.Get("X-Test-Peer") {
		case "envoy":
			ctx = auth.WithPeerCertificates(ctx, []*x509.Certificate{envoyCert})
		case "worker":
			ctx = auth.WithPeerCertificates(ctx, []*x509.Certificate{workerCert})
		case "worker2":
			ctx = auth.WithPeerCertificates(ctx, []*x509.Certificate{worker2Cert})
		}
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(wrapped)
	defer srv.Close()

	authClient := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL)
	clusterClient := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machineClient := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	poolClient := sigilsv1connect.NewMachinePoolServiceClient(srv.Client(), srv.URL)
	configClient := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL)
	opsClient := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	credClient := sigilsv1connect.NewCredentialServiceClient(srv.Client(), srv.URL)

	// --- Test 1: OIDC Discovery JWT ---
	adminJWT := signTestJWT(t, oidcKey, "oidc-k1", map[string]any{
		"iss":    oidcSrv.URL,
		"sub":    "alice",
		"email":  "alice@example.com",
		"aud":    "sigils-cli",
		"groups": []string{"platform-admins"},
		"exp":    time.Now().Add(time.Hour).Unix(),
		"iat":    time.Now().Unix(),
	})
	whoReq := connect.NewRequest(&sigilsv1.WhoAmIRequest{})
	whoReq.Header().Set("Authorization", "Bearer "+adminJWT)
	whoResp, err := authClient.WhoAmI(ctx, whoReq)
	if err != nil || whoResp.Msg.GetPrincipal().GetSubject() != "alice" {
		t.Fatalf("OIDC WhoAmI failed: resp=%+v err=%v", whoResp, err)
	}

	// Create a cluster as admin with per-cluster kubeconfig OIDC override.
	cReq := connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "prod",
		Endpoint:             "https://prod.k8s.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"cluster": "prod", "role": "cp"},
		WorkerSelector:       map[string]string{"cluster": "prod", "role": "worker"},
		KubeconfigAuthJson:   `{"oidc":{"client_id":"prod-kubectl"}}`,
	})
	cReq.Header().Set("Authorization", "Bearer "+adminJWT)
	cResp, err := clusterClient.CreateCluster(ctx, cReq)
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	// --- Test 2: Envoy ext_authz internal JWT over trusted-proxy mTLS ---
	devInternalJWT := signTestJWT(t, internalKey, "int-k1", map[string]any{
		"iss":   "internal-auth-service",
		"sub":   "bob",
		"email": "bob@example.com",
		"aud":   "sigils.internal",
		"roles": []string{"developers"},
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
		"iat":   time.Now().Unix(),
	})
	// 2a. Valid Envoy mTLS + X-Internal-JWT -> resolves as bob (NOT envoy-gateway!).
	fedWhoReq := connect.NewRequest(&sigilsv1.WhoAmIRequest{})
	fedWhoReq.Header().Set("X-Test-Peer", "envoy")
	fedWhoReq.Header().Set("X-Internal-JWT", devInternalJWT)
	fedResp, err := authClient.WhoAmI(ctx, fedWhoReq)
	if err != nil || fedResp.Msg.GetPrincipal().GetSubject() != "bob" {
		t.Fatalf("Federated ext_authz WhoAmI failed: resp=%+v err=%v", fedResp, err)
	}
	// 2b. Envoy mTLS WITHOUT X-Internal-JWT -> MUST fail with CodeUnauthenticated (never authenticate as Envoy!).
	noJWTReq := connect.NewRequest(&sigilsv1.WhoAmIRequest{})
	noJWTReq.Header().Set("X-Test-Peer", "envoy")
	if _, err := authClient.WhoAmI(ctx, noJWTReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated when Envoy sends no forwarded JWT, got %v", err)
	}
	// 2c. Developer (viewer) fetches cluster-configured OIDC kubeconfig via GetKubeconfig (zero cert minting!).
	kcReq := connect.NewRequest(&sigilsv1.GetKubeconfigRequest{ClusterId: clusterID})
	kcReq.Header().Set("X-Test-Peer", "envoy")
	kcReq.Header().Set("X-Internal-JWT", devInternalJWT)
	kcResp, err := credClient.GetKubeconfig(ctx, kcReq)
	if err != nil {
		t.Fatalf("GetKubeconfig: %v", err)
	}
	kcYAML := string(kcResp.Msg.GetKubeconfigYaml())
	if !strings.Contains(kcYAML, "--oidc-client-id=prod-kubectl") || !strings.Contains(kcYAML, "--oidc-issuer-url=https://idp.example.com") {
		t.Fatalf("unexpected OIDC kubeconfig:\n%s", kcYAML)
	}
	if strings.Contains(kcYAML, "client-key-data") {
		t.Fatalf("GetKubeconfig must not embed client private keys")
	}

	// --- Test 3: Direct mTLS executor-worker scoped RBAC & least-privilege cluster policy ---
	// 3a. WITHOUT a matching cluster policy, executor-worker MUST be denied even for 5m TTL!
	wMintDenied := connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    []string{"system:masters"},
		Ttl:       durationpb.New(5 * time.Minute),
		Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL,
	})
	wMintDenied.Header().Set("X-Test-Peer", "worker")
	if _, err := credClient.MintKubeconfig(ctx, wMintDenied); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for executor-worker without cluster policy, got %v", err)
	}

	// Create a second cluster to prove a grant on clusterID does NOT authorize clusterB.
	cBReq := connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "other-cluster",
		Endpoint:          "https://other.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
	})
	cBReq.Header().Set("Authorization", "Bearer "+adminJWT)
	cBResp, err := clusterClient.CreateCluster(ctx, cBReq)
	if err != nil {
		t.Fatalf("CreateCluster other: %v", err)
	}
	clusterBID := cBResp.Msg.GetCluster().GetId()

	// Grant executor-worker a scoped policy on clusterID ONLY for sigils:drainer / os:operator.
	polReq := connect.NewRequest(&sigilsv1.UpsertClusterPolicyRequest{
		Policy: &sigilsv1.ClusterAccessPolicy{
			Name:               "worker-prod-scoped",
			GroupName:          "executor-worker",
			ClusterIdPattern:   clusterID,
			AllowedTalosRoles:  []string{"os:operator"},
			AllowedK8SGroups:   []string{"sigils:drainer"},
			MaxTalosTtlSeconds: 600, // executor-worker cap still clamps to 5m
			MaxK8STtlSeconds:   600,
		},
	})
	polReq.Header().Set("Authorization", "Bearer "+adminJWT)
	if _, err := authClient.UpsertClusterPolicy(ctx, polReq); err != nil {
		t.Fatalf("UpsertClusterPolicy: %v", err)
	}

	// 3b. Escalated group (system:masters) on clusterID must STILL be denied.
	if _, err := credClient.MintKubeconfig(ctx, wMintDenied); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for unapproved group system:masters, got %v", err)
	}

	// 3c. Cross-cluster mint on clusterB must be denied.
	wCrossCluster := connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterBID,
		Groups:    []string{"sigils:drainer"},
		Ttl:       durationpb.New(5 * time.Minute),
	})
	wCrossCluster.Header().Set("X-Test-Peer", "worker")
	if _, err := credClient.MintKubeconfig(ctx, wCrossCluster); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for cross-cluster executor mint, got %v", err)
	}

	// 3d. Exceeding 5m executor cap even though policy allows 600s must be denied.
	wOverTTL := connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    []string{"sigils:drainer"},
		Ttl:       durationpb.New(6 * time.Minute),
	})
	wOverTTL.Header().Set("X-Test-Peer", "worker")
	if _, err := credClient.MintKubeconfig(ctx, wOverTTL); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when executor-worker exceeds 5m cap, got %v", err)
	}

	// 3e. Approved group & 5m TTL on clusterID succeeds.
	wMintReq := connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
		ClusterId: clusterID,
		Groups:    []string{"sigils:drainer"},
		Ttl:       durationpb.New(5 * time.Minute),
		Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL,
	})
	wMintReq.Header().Set("X-Test-Peer", "worker")
	wMintResp, err := credClient.MintKubeconfig(ctx, wMintReq)
	if err != nil || !strings.Contains(string(wMintResp.Msg.GetData()), "ExecCredential") {
		t.Fatalf("executor-worker 5m MintKubeconfig failed: err=%v", err)
	}

	// 3f. Denied DeleteCluster with CodePermissionDenied.
	wDelReq := connect.NewRequest(&sigilsv1.DeleteClusterRequest{Id: clusterID})
	wDelReq.Header().Set("X-Test-Peer", "worker")
	if _, err := clusterClient.DeleteCluster(ctx, wDelReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for executor-worker DeleteCluster, got %v", err)
	}

	// --- Test 3g: Control-plane config secret redaction & executor-worker isolation (S-0008 R3) ---
	cpReq := connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name:         "cp-01",
		Fqdn:         "cp-01.prod.internal",
		ManualLabels: map[string]string{"cluster": "prod", "role": "cp"},
	})
	cpReq.Header().Set("Authorization", "Bearer "+adminJWT)
	cpResp, err := machineClient.UpsertMachine(ctx, cpReq)
	if err != nil {
		t.Fatalf("UpsertMachine cp-01: %v", err)
	}
	workerMReq := connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name:         "w-01",
		Fqdn:         "w-01.prod.internal",
		ManualLabels: map[string]string{"cluster": "prod", "role": "worker"},
	})
	workerMReq.Header().Set("Authorization", "Bearer "+adminJWT)
	workerMResp, err := machineClient.UpsertMachine(ctx, workerMReq)
	if err != nil {
		t.Fatalf("UpsertMachine w-01: %v", err)
	}

	// Viewer gets redacted control-plane YAML (zero CA private keys).
	vRender := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: cpResp.Msg.GetMachine().GetId()})
	vRender.Header().Set("X-Test-Peer", "envoy")
	vRender.Header().Set("X-Internal-JWT", devInternalJWT)
	vRenderResp, err := configClient.RenderMachineConfig(ctx, vRender)
	if err != nil {
		t.Fatalf("viewer RenderMachineConfig cp-01 failed: %v", err)
	}
	if talos.ContainsIssuingPrivateKeys(vRenderResp.Msg.GetYaml()) || strings.Contains(string(vRenderResp.Msg.GetYaml()), "PRIVATE KEY") {
		t.Fatalf("viewer received unredacted CA private key in RenderMachineConfig!")
	}

	// Viewer calling RenderPoolConfig on a control-plane pool MUST also receive redacted YAML (zero CA private keys).
	cpPoolReq := connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:      "prod-cp-pool",
		ClusterId: clusterID,
		Role:      "controlplane",
	})
	cpPoolReq.Header().Set("Authorization", "Bearer "+adminJWT)
	cpPoolResp, err := poolClient.CreatePool(ctx, cpPoolReq)
	if err != nil {
		t.Fatalf("CreatePool cp: %v", err)
	}
	vPoolRender := connect.NewRequest(&sigilsv1.RenderPoolConfigRequest{PoolId: cpPoolResp.Msg.GetPool().GetId()})
	vPoolRender.Header().Set("X-Test-Peer", "envoy")
	vPoolRender.Header().Set("X-Internal-JWT", devInternalJWT)
	vPoolResp, err := poolClient.RenderPoolConfig(ctx, vPoolRender)
	if err != nil {
		t.Fatalf("viewer RenderPoolConfig on controlplane pool failed: %v", err)
	}
	if talos.ContainsIssuingPrivateKeys(vPoolResp.Msg.GetYaml()) || strings.Contains(string(vPoolResp.Msg.GetYaml()), "PRIVATE KEY") {
		t.Fatalf("viewer received unredacted CA private key via RenderPoolConfig!")
	}
	if !strings.Contains(string(vPoolResp.Msg.GetYaml()), "<REDACTED>") {
		t.Fatalf("expected <REDACTED> markers in viewer RenderPoolConfig output")
	}
	// External executor-worker MUST be denied RenderPoolConfig on controlplane pool.
	exPoolRender := connect.NewRequest(&sigilsv1.RenderPoolConfigRequest{PoolId: cpPoolResp.Msg.GetPool().GetId()})
	exPoolRender.Header().Set("X-Test-Peer", "worker")
	if _, err := poolClient.RenderPoolConfig(ctx, exPoolRender); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for executor-worker RenderPoolConfig on controlplane pool, got %v", err)
	}

	// External executor-worker MUST be denied RenderMachineConfig for control-plane machines (S-0008 R3).
	exCPRender := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: cpResp.Msg.GetMachine().GetId()})
	exCPRender.Header().Set("X-Test-Peer", "worker")
	if _, err := configClient.RenderMachineConfig(ctx, exCPRender); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for executor-worker RenderMachineConfig on controlplane, got %v", err)
	}

	// External executor-worker with cluster grant may render worker configs (which contain zero issuing CA private keys).
	exWRender := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: workerMResp.Msg.GetMachine().GetId()})
	exWRender.Header().Set("X-Test-Peer", "worker")
	exWResp, err := configClient.RenderMachineConfig(ctx, exWRender)
	if err != nil {
		t.Fatalf("executor-worker RenderMachineConfig on worker failed: %v", err)
	}
	if talos.ContainsIssuingPrivateKeys(exWResp.Msg.GetYaml()) {
		t.Fatalf("worker config returned to executor-worker contained issuing CA private key!")
	}

	// --- Test 3h: Progress callbacks MUST bind BOTH assigned executor identity AND cluster scope ---
	opInScope := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  clusterID,
		MachineIDs: []string{workerMResp.Msg.GetMachine().GetId()},
		Status:     "RUNNING",
		Progress: map[string]any{
			"assigned_executor": map[string]any{
				"issuer":  "sigils:mtls",
				"subject": "temporal-worker",
			},
		},
	}
	if err := st.CreateOperation(ctx, opInScope); err != nil {
		t.Fatalf("CreateOperation opInScope: %v", err)
	}
	opUnassigned := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  clusterID,
		MachineIDs: []string{workerMResp.Msg.GetMachine().GetId()},
		Status:     "RUNNING",
	}
	if err := st.CreateOperation(ctx, opUnassigned); err != nil {
		t.Fatalf("CreateOperation opUnassigned: %v", err)
	}
	opOutOfScope := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  clusterBID,
		MachineIDs: []string{workerMResp.Msg.GetMachine().GetId()},
		Status:     "RUNNING",
		Progress: map[string]any{
			"assigned_executor": map[string]any{
				"issuer":  "sigils:mtls",
				"subject": "temporal-worker",
			},
		},
	}
	if err := st.CreateOperation(ctx, opOutOfScope); err != nil {
		t.Fatalf("CreateOperation opOutOfScope: %v", err)
	}
	opCrossMove := &store.Operation{
		Kind:       "MOVE_MACHINE",
		ClusterID:  clusterBID,
		MachineIDs: []string{workerMResp.Msg.GetMachine().GetId()},
		Status:     "RUNNING",
		Progress: map[string]any{
			"assigned_executor": map[string]any{
				"issuer":  "sigils:mtls",
				"subject": "temporal-worker",
			},
			"move": map[string]any{
				"source_cluster_id": clusterID,
				"target_cluster_id": clusterBID,
			},
		},
	}
	if err := st.CreateOperation(ctx, opCrossMove); err != nil {
		t.Fatalf("CreateOperation opCrossMove: %v", err)
	}

	// Second distinct worker principal (temporal-worker-2) with IDENTICAL cluster grants MUST be
	// denied reporting progress or reading an operation assigned to temporal-worker!
	wrongOwnerProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opInScope.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "RUNNING",
		Step:        "apply_config",
	})
	wrongOwnerProg.Header().Set("X-Test-Peer", "worker2")
	if _, err := opsClient.ReportOperationProgress(ctx, wrongOwnerProg); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when temporal-worker-2 reports on temporal-worker's operation, got %v", err)
	}
	wrongOwnerGet := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opInScope.ID})
	wrongOwnerGet.Header().Set("X-Test-Peer", "worker2")
	if _, err := opsClient.GetOperation(ctx, wrongOwnerGet); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when temporal-worker-2 reads temporal-worker's operation, got %v", err)
	}

	// Same subject ("temporal-worker") + identical cluster grants from a DIFFERENT trusted issuer
	// (service token issuer "sigils:service_token" vs assigned "sigils:mtls") MUST be denied!
	sameSubTokReq := connect.NewRequest(&sigilsv1.CreateServiceTokenRequest{
		Name:    "worker-alt-issuer",
		Subject: "temporal-worker",
		Groups:  []string{"executor-worker"},
		Roles:   []string{"executor-worker"},
	})
	sameSubTokReq.Header().Set("Authorization", "Bearer "+adminJWT)
	sameSubTokResp, err := authClient.CreateServiceToken(ctx, sameSubTokReq)
	if err != nil {
		t.Fatalf("CreateServiceToken same-subject alt-issuer: %v", err)
	}
	sameSubDiffIssuerProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opInScope.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "RUNNING",
		Step:        "apply_config",
	})
	sameSubDiffIssuerProg.Header().Set("Authorization", "Bearer "+sameSubTokResp.Msg.GetRawToken())
	if _, err := opsClient.ReportOperationProgress(ctx, sameSubDiffIssuerProg); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for same-subject different-issuer callback, got %v", err)
	}
	sameSubDiffIssuerGet := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opInScope.ID})
	sameSubDiffIssuerGet.Header().Set("Authorization", "Bearer "+sameSubTokResp.Msg.GetRawToken())
	if _, err := opsClient.GetOperation(ctx, sameSubDiffIssuerGet); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for same-subject different-issuer GetOperation, got %v", err)
	}

	// Operation with missing assigned issuer (subject-only) MUST fail closed.
	opMissingIssuer := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  clusterID,
		MachineIDs: []string{workerMResp.Msg.GetMachine().GetId()},
		Status:     "RUNNING",
		Progress: map[string]any{
			"assigned_executor": map[string]any{
				"subject": "temporal-worker",
			},
		},
	}
	if err := st.CreateOperation(ctx, opMissingIssuer); err != nil {
		t.Fatalf("CreateOperation opMissingIssuer: %v", err)
	}
	missingIssuerProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opMissingIssuer.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "RUNNING",
		Step:        "apply_config",
	})
	missingIssuerProg.Header().Set("X-Test-Peer", "worker")
	if _, err := opsClient.ReportOperationProgress(ctx, missingIssuerProg); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when assigned_executor lacks issuer, got %v", err)
	}

	// Unassigned operation MUST fail closed for executor-worker progress reports.
	unassignedProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opUnassigned.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "RUNNING",
		Step:        "apply_config",
	})
	unassignedProg.Header().Set("X-Test-Peer", "worker")
	if _, err := opsClient.ReportOperationProgress(ctx, unassignedProg); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for unassigned operation progress callback, got %v", err)
	}

	// Assigned worker (temporal-worker) scoped to clusterID may report progress on opInScope.
	okProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opInScope.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "RUNNING",
		Step:        "apply_config",
	})
	okProg.Header().Set("X-Test-Peer", "worker")
	if _, err := opsClient.ReportOperationProgress(ctx, okProg); err != nil {
		t.Fatalf("expected assigned executor-worker progress callback on authorized cluster to succeed, got %v", err)
	}

	// Assigned worker MUST STILL be denied reporting progress on clusterBID (out of cluster scope).
	deniedProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opOutOfScope.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "SUCCEEDED",
		Step:        "apply_config",
	})
	deniedProg.Header().Set("X-Test-Peer", "worker")
	if _, err := opsClient.ReportOperationProgress(ctx, deniedProg); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for out-of-scope worker progress callback, got %v", err)
	}

	// Assigned worker scoped only to source clusterID MUST be denied reporting maintenance_ready on a move to clusterBID!
	deniedMoveProg := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opCrossMove.ID,
		MachineId:   workerMResp.Msg.GetMachine().GetId(),
		Status:      "RUNNING",
		Step:        "maintenance_ready",
	})
	deniedMoveProg.Header().Set("X-Test-Peer", "worker")
	if _, err := opsClient.ReportOperationProgress(ctx, deniedMoveProg); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for cross-cluster MOVE_MACHINE maintenance_ready callback, got %v", err)
	}

	// Direct unauthenticated call to CredentialHandler without interceptor MUST fail closed.
	directCredHandler := api.NewCredentialHandler(st, km, nil, authz, authCfg.DefaultKubeconfigAuth)
	if _, err := directCredHandler.MintTalosConfig(ctx, connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
		ClusterId: clusterID,
		Roles:     []string{"os:admin"},
	})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected direct CredentialHandler.MintTalosConfig without principal to fail closed with CodeUnauthenticated, got %v", err)
	}

	// --- Test 4: Service token create + use + revoke ---
	tokCreateReq := connect.NewRequest(&sigilsv1.CreateServiceTokenRequest{
		Name:    "ci-bot",
		Subject: "ci-bot",
		Roles:   []string{"viewer"},
	})
	tokCreateReq.Header().Set("Authorization", "Bearer "+adminJWT)
	tokResp, err := authClient.CreateServiceToken(ctx, tokCreateReq)
	if err != nil {
		t.Fatalf("CreateServiceToken: %v", err)
	}
	rawSvcTok := tokResp.Msg.GetRawToken()

	svcWho := connect.NewRequest(&sigilsv1.WhoAmIRequest{})
	svcWho.Header().Set("Authorization", "Bearer "+rawSvcTok)
	if _, err := authClient.WhoAmI(ctx, svcWho); err != nil {
		t.Fatalf("service token WhoAmI failed: %v", err)
	}

	revReq := connect.NewRequest(&sigilsv1.RevokeServiceTokenRequest{Id: tokResp.Msg.GetToken().GetId()})
	revReq.Header().Set("Authorization", "Bearer "+adminJWT)
	if _, err := authClient.RevokeServiceToken(ctx, revReq); err != nil {
		t.Fatalf("RevokeServiceToken: %v", err)
	}
	if _, err := authClient.WhoAmI(ctx, svcWho); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated after token revocation, got %v", err)
	}

	// --- Test 5: Credential TTL/role policy denial + Audit trail verification ---
	badMint := connect.NewRequest(&sigilsv1.MintTalosConfigRequest{
		ClusterId: clusterID,
		Roles:     []string{"os:admin"},
		Ttl:       durationpb.New(4 * time.Hour), // exceeds 1h max!
	})
	badMint.Header().Set("Authorization", "Bearer "+adminJWT)
	if _, err := credClient.MintTalosConfig(ctx, badMint); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for excess TTL, got %v", err)
	}

	auditReq := connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 100})
	auditReq.Header().Set("Authorization", "Bearer "+adminJWT)
	auditResp, err := authClient.ListAuditEvents(ctx, auditReq)
	if err != nil || len(auditResp.Msg.GetEvents()) == 0 {
		t.Fatalf("expected persisted audit_events, got len=%d err=%v", len(auditResp.Msg.GetEvents()), err)
	}
	for _, ev := range auditResp.Msg.GetEvents() {
		if strings.Contains(ev.GetDetailJson(), rawSvcTok) {
			t.Fatalf("audit event leaked raw secret token!")
		}
	}

	// Silence unused import check if any.
	_ = talos.KubeconfigFormatYAML
}

// singleConnStore simulates a saturated 1-connection pool: WithTx holds the sole
// connection token, so any call to outer ListClusterAccessPolicies from inside WithTx
// stalls until ctx.Done().
type singleConnStore struct {
	store.Store
	connSem chan struct{}
}

func newSingleConnStore(inner store.Store) *singleConnStore {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	return &singleConnStore{Store: inner, connSem: sem}
}

func (s *singleConnStore) acquire(ctx context.Context) error {
	select {
	case <-s.connSem:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *singleConnStore) release() {
	s.connSem <- struct{}{}
}

func (s *singleConnStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	return s.Store.WithTx(ctx, fn)
}

func (s *singleConnStore) ListClusterAccessPolicies(ctx context.Context) ([]*store.ClusterAccessPolicy, error) {
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	defer s.release()
	return s.Store.ListClusterAccessPolicies(ctx)
}

func runSingleConnCallbackAuthTest(t *testing.T, st store.Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	b, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
	c := &store.Cluster{
		Name:              "pool1-cluster",
		Endpoint:          "https://pool1.k8s.internal:6443",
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
		Name:              "pool1-worker",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.8.0.10",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	if err := st.UpsertClusterAccessPolicy(ctx, &store.ClusterAccessPolicy{
		Name:               "pool1-worker-grant",
		GroupName:          "executor-worker",
		ClusterIDPattern:   c.ID,
		AllowedTalosRoles:  []string{"os:admin", "os:reader"},
		MaxTalosTTLSeconds: 300,
	}); err != nil {
		t.Fatalf("UpsertClusterAccessPolicy: %v", err)
	}
	op := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  c.ID,
		MachineIDs: []string{m.ID},
		Status:     "RUNNING",
		Progress: map[string]any{
			"assigned_executor": map[string]any{
				"issuer":  "sigils:mtls",
				"subject": "worker-owner",
			},
		},
	}
	if err := st.CreateOperation(ctx, op); err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}

	authz := auth.NewAuthorizer(st, nil)
	svcs := api.NewServices(api.Dependencies{
		Store:      st,
		KeyManager: km,
		OpAccess:   api.OpAccessFromAuthorizer(authz),
	})

	workerCtx := auth.WithPrincipal(ctx, &auth.Principal{
		Issuer:     "sigils:mtls",
		Subject:    "worker-owner",
		Groups:     []string{"executor-worker"},
		AuthMethod: "mtls",
	})
	resp, err := svcs.Operations.ReportOperationProgress(workerCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:       op.ID,
		MachineId:         m.ID,
		Status:            "SUCCEEDED",
		Step:              "apply_config",
		AppliedConfigHash: "sha384:pool1ok",
	}))
	if err != nil {
		t.Fatalf("ReportOperationProgress stalled or failed on 1-connection pool: %v", err)
	}
	if resp.Msg.GetOperation().GetStatus() != "SUCCEEDED" {
		t.Fatalf("expected SUCCEEDED, got %q", resp.Msg.GetOperation().GetStatus())
	}
}

func TestCallbackAuthorizationSingleConnPoolDoesNotStall(t *testing.T) {
	t.Run("SingleConnWrapper", func(t *testing.T) {
		raw, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "singleconn.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() { _ = raw.Close() }()
		runSingleConnCallbackAuthTest(t, newSingleConnStore(raw))
	})

	t.Run("PostgresSingleConnPool", func(t *testing.T) {
		dsn := os.Getenv("SIGILS_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("SIGILS_TEST_POSTGRES_DSN not set")
		}
		ctx := context.Background()
		pgStore, err := postgres.Open(ctx, postgres.OpenOptions{
			DSN:                    dsn,
			AllowInsecurePlaintext: strings.Contains(dsn, "sslmode=disable"),
			MaxConns:               1,
		})
		if err != nil {
			t.Fatalf("postgres.Open(MaxConns=1): %v", err)
		}
		defer func() { _ = pgStore.Close() }()
		if _, err := pgStore.Pool().Exec(ctx, `TRUNCATE TABLE audit_events, operations, cluster_access_policies, service_tokens, patch_bindings, patches, schematic_rules, label_rules, machine_topology_links, machine_identifiers, machines, machine_pools, clusters, topology_nodes CASCADE`); err != nil {
			t.Fatalf("truncate postgres tables: %v", err)
		}
		runSingleConnCallbackAuthTest(t, pgStore)
	})
}
