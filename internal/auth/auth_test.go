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
	"sync"
	"sync/atomic"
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
	authz, err := auth.NewAuthorizer(st, authCfg.Policies)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	auditLogger := auth.NewAuditLogger(st, nil)
	interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("NewConnectInterceptor: %v", err)
	}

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

	// 3b-3e. Executor-worker MintKubeconfig policy matrix.
	t.Run("executor-worker MintKubeconfig policy matrix", func(t *testing.T) {
		tests := []struct {
			name         string
			clusterID    string
			groups       []string
			ttl          time.Duration
			wantCode     connect.Code
			wantContains string
		}{
			{
				name:      "escalated group system:masters denied",
				clusterID: clusterID,
				groups:    []string{"system:masters"},
				ttl:       5 * time.Minute,
				wantCode:  connect.CodePermissionDenied,
			},
			{
				name:      "cross-cluster mint on unauthorized cluster denied",
				clusterID: clusterBID,
				groups:    []string{"sigils:drainer"},
				ttl:       5 * time.Minute,
				wantCode:  connect.CodePermissionDenied,
			},
			{
				name:      "TTL exceeding 5m executor cap denied",
				clusterID: clusterID,
				groups:    []string{"sigils:drainer"},
				ttl:       6 * time.Minute,
				wantCode:  connect.CodePermissionDenied,
			},
			{
				name:         "approved group within 5m cap succeeds",
				clusterID:    clusterID,
				groups:       []string{"sigils:drainer"},
				ttl:          5 * time.Minute,
				wantContains: "ExecCredential",
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				req := connect.NewRequest(&sigilsv1.MintKubeconfigRequest{
					ClusterId: tc.clusterID,
					Groups:    tc.groups,
					Ttl:       durationpb.New(tc.ttl),
					Format:    sigilsv1.KubeconfigFormat_KUBECONFIG_FORMAT_EXEC_CREDENTIAL,
				})
				req.Header().Set("X-Test-Peer", "worker")
				resp, err := credClient.MintKubeconfig(ctx, req)
				if tc.wantCode != 0 {
					if connect.CodeOf(err) != tc.wantCode {
						t.Fatalf("MintKubeconfig code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
					}
					return
				}
				if err != nil {
					t.Fatalf("MintKubeconfig unexpected error: %v", err)
				}
				if tc.wantContains != "" && !strings.Contains(string(resp.Msg.GetData()), tc.wantContains) {
					t.Fatalf("expected output to contain %q", tc.wantContains)
				}
			})
		}
	})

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

	t.Run("config rendering redaction and isolation matrix", func(t *testing.T) {
		tests := []struct {
			name            string
			invoke          func() ([]byte, error)
			wantCode        connect.Code
			wantRedactedTag bool
		}{
			{
				name: "viewer RenderMachineConfig on controlplane returns redacted YAML",
				invoke: func() ([]byte, error) {
					req := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: cpResp.Msg.GetMachine().GetId()})
					req.Header().Set("X-Test-Peer", "envoy")
					req.Header().Set("X-Internal-JWT", devInternalJWT)
					resp, err := configClient.RenderMachineConfig(ctx, req)
					if err != nil {
						return nil, err
					}
					return resp.Msg.GetYaml(), nil
				},
			},
			{
				name: "viewer RenderPoolConfig on controlplane pool returns redacted YAML",
				invoke: func() ([]byte, error) {
					req := connect.NewRequest(&sigilsv1.RenderPoolConfigRequest{PoolId: cpPoolResp.Msg.GetPool().GetId()})
					req.Header().Set("X-Test-Peer", "envoy")
					req.Header().Set("X-Internal-JWT", devInternalJWT)
					resp, err := poolClient.RenderPoolConfig(ctx, req)
					if err != nil {
						return nil, err
					}
					return resp.Msg.GetYaml(), nil
				},
				wantRedactedTag: true,
			},
			{
				name: "executor-worker denied RenderPoolConfig on controlplane pool",
				invoke: func() ([]byte, error) {
					req := connect.NewRequest(&sigilsv1.RenderPoolConfigRequest{PoolId: cpPoolResp.Msg.GetPool().GetId()})
					req.Header().Set("X-Test-Peer", "worker")
					resp, err := poolClient.RenderPoolConfig(ctx, req)
					if err != nil {
						return nil, err
					}
					return resp.Msg.GetYaml(), nil
				},
				wantCode: connect.CodePermissionDenied,
			},
			{
				name: "executor-worker denied RenderMachineConfig on controlplane machine",
				invoke: func() ([]byte, error) {
					req := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: cpResp.Msg.GetMachine().GetId()})
					req.Header().Set("X-Test-Peer", "worker")
					resp, err := configClient.RenderMachineConfig(ctx, req)
					if err != nil {
						return nil, err
					}
					return resp.Msg.GetYaml(), nil
				},
				wantCode: connect.CodePermissionDenied,
			},
			{
				name: "executor-worker allowed RenderMachineConfig on worker without CA keys",
				invoke: func() ([]byte, error) {
					req := connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: workerMResp.Msg.GetMachine().GetId()})
					req.Header().Set("X-Test-Peer", "worker")
					resp, err := configClient.RenderMachineConfig(ctx, req)
					if err != nil {
						return nil, err
					}
					return resp.Msg.GetYaml(), nil
				},
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				yamlBytes, err := tc.invoke()
				if tc.wantCode != 0 {
					if connect.CodeOf(err) != tc.wantCode {
						t.Fatalf("code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if talos.ContainsIssuingPrivateKeys(yamlBytes) || strings.Contains(string(yamlBytes), "PRIVATE KEY") {
					t.Fatalf("rendered YAML leaked issuing CA private key")
				}
				if tc.wantRedactedTag && !strings.Contains(string(yamlBytes), "<REDACTED>") {
					t.Fatalf("expected <REDACTED> markers in rendered YAML")
				}
			})
		}
	})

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
	altIssuerBearer := "Bearer " + sameSubTokResp.Msg.GetRawToken()

	t.Run("executor-worker operation callback and read binding matrix", func(t *testing.T) {
		workerMID := workerMResp.Msg.GetMachine().GetId()
		tests := []struct {
			name     string
			opID     string
			step     string
			status   string
			peer     string
			authHdr  string
			checkGet bool
			wantCode connect.Code
		}{
			{
				name:     "different worker subject denied even with identical cluster grant",
				opID:     opInScope.ID,
				step:     "apply_config",
				status:   "RUNNING",
				peer:     "worker2",
				checkGet: true,
				wantCode: connect.CodePermissionDenied,
			},
			{
				name:     "same subject from different issuer denied",
				opID:     opInScope.ID,
				step:     "apply_config",
				status:   "RUNNING",
				authHdr:  altIssuerBearer,
				checkGet: true,
				wantCode: connect.CodePermissionDenied,
			},
			{
				name:     "assigned_executor missing issuer fails closed",
				opID:     opMissingIssuer.ID,
				step:     "apply_config",
				status:   "RUNNING",
				peer:     "worker",
				wantCode: connect.CodePermissionDenied,
			},
			{
				name:     "unassigned operation fails closed",
				opID:     opUnassigned.ID,
				step:     "apply_config",
				status:   "RUNNING",
				peer:     "worker",
				wantCode: connect.CodePermissionDenied,
			},
			{
				name:     "assigned worker on authorized cluster succeeds",
				opID:     opInScope.ID,
				step:     "apply_config",
				status:   "RUNNING",
				peer:     "worker",
				wantCode: 0,
			},
			{
				name:     "assigned worker on out-of-scope cluster denied",
				opID:     opOutOfScope.ID,
				step:     "apply_config",
				status:   "SUCCEEDED",
				peer:     "worker",
				wantCode: connect.CodePermissionDenied,
			},
			{
				name:     "cross-cluster MOVE_MACHINE maintenance_ready denied when target cluster unauthorized",
				opID:     opCrossMove.ID,
				step:     "maintenance_ready",
				status:   "RUNNING",
				peer:     "worker",
				wantCode: connect.CodePermissionDenied,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				progReq := connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: tc.opID,
					MachineId:   workerMID,
					Status:      tc.status,
					Step:        tc.step,
				})
				if tc.peer != "" {
					progReq.Header().Set("X-Test-Peer", tc.peer)
				}
				if tc.authHdr != "" {
					progReq.Header().Set("Authorization", tc.authHdr)
				}
				_, err := opsClient.ReportOperationProgress(ctx, progReq)
				if tc.wantCode != 0 {
					if connect.CodeOf(err) != tc.wantCode {
						t.Fatalf("ReportOperationProgress code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
					}
				} else if err != nil {
					t.Fatalf("ReportOperationProgress unexpected error: %v", err)
				}

				if tc.checkGet {
					getReq := connect.NewRequest(&sigilsv1.GetOperationRequest{Id: tc.opID})
					if tc.peer != "" {
						getReq.Header().Set("X-Test-Peer", tc.peer)
					}
					if tc.authHdr != "" {
						getReq.Header().Set("Authorization", tc.authHdr)
					}
					if _, err := opsClient.GetOperation(ctx, getReq); connect.CodeOf(err) != tc.wantCode {
						t.Fatalf("GetOperation code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
					}
				}
			})
		}
	})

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

	authz, err := auth.NewAuthorizer(st, nil)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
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

func TestAtomicAuthAndPolicySnapshotAcrossReload(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "atomic-auth.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	km, _ := sigilscrypto.NewEphemeralKeyManager()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Config V1: maps claim "v1_groups" and grants admin ONLY to "role-a".
	// Config V2: maps claim "v2_groups" and grants admin ONLY to "role-b".
	// A token with v1_groups=["role-b"] and v2_groups=["role-a"] MUST be denied under
	// BOTH V1 and V2; only a torn auth/policy read could ever falsely grant admin!
	cfgV1 := auth.Config{
		JWTIssuers: []auth.JWTIssuerConfig{{
			Name:         "internal",
			Mode:         auth.JWTModeStaticKeys,
			Issuer:       "https://issuer.local",
			PublicKeyPEM: pubPEM,
			AllowedAlgs:  []string{"ES384"},
			GroupsClaim:  "v1_groups",
		}},
		Policies: []store.ClusterAccessPolicy{{
			Name:            "v1-admin",
			Issuer:          "https://issuer.local",
			GroupName:       "role-a",
			ManagementRoles: []string{"admin"},
		}},
	}
	cfgV2 := auth.Config{
		JWTIssuers: []auth.JWTIssuerConfig{{
			Name:         "internal",
			Mode:         auth.JWTModeStaticKeys,
			Issuer:       "https://issuer.local",
			PublicKeyPEM: pubPEM,
			AllowedAlgs:  []string{"ES384"},
			GroupsClaim:  "v2_groups",
		}},
		Policies: []store.ClusterAccessPolicy{{
			Name:            "v2-admin",
			Issuer:          "https://issuer.local",
			GroupName:       "role-b",
			ManagementRoles: []string{"admin"},
		}},
	}

	chain, err := auth.NewChain(ctx, st, cfgV1)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, cfgV1.Policies)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	authz.BindChain(chain)

	prepV1, err := auth.PrepareChain(ctx, st, cfgV1)
	if err != nil {
		t.Fatalf("PrepareChain V1: %v", err)
	}
	prepV2, err := auth.PrepareChain(ctx, st, cfgV2)
	if err != nil {
		t.Fatalf("PrepareChain V2: %v", err)
	}

	auditLogger := auth.NewAuditLogger(st, nil)
	interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
	if err != nil {
		t.Fatalf("NewConnectInterceptor: %v", err)
	}
	svcs := api.NewServices(api.Dependencies{
		Store:        st,
		KeyManager:   km,
		RenderAccess: api.RenderAccessFromAuthorizer(authz),
		OpAccess:     api.OpAccessFromAuthorizer(authz),
		AuthHandler:  api.NewAuthHandler(st),
	})
	srv := httptest.NewServer(auth.HTTPContextMiddleware(api.NewMux(svcs, connect.WithInterceptors(interceptor))))
	defer srv.Close()

	// Cross-claim token: denied under V1 AND denied under V2.
	crossJWT := signTestJWT(t, key, "k1", map[string]any{
		"iss":       "https://issuer.local",
		"sub":       "mallory",
		"v1_groups": []string{"role-b"},
		"v2_groups": []string{"role-a"},
		"iat":       time.Now().Add(-time.Minute).Unix(),
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	// Legitimate admin token: authorized under V1 AND authorized under V2.
	legitJWT := signTestJWT(t, key, "k1", map[string]any{
		"iss":       "https://issuer.local",
		"sub":       "alice",
		"v1_groups": []string{"role-a"},
		"v2_groups": []string{"role-b"},
		"iat":       time.Now().Add(-time.Minute).Unix(),
		"exp":       time.Now().Add(time.Hour).Unix(),
	})

	clusterClient := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	authClient := sigilsv1connect.NewAuthServiceClient(srv.Client(), srv.URL)

	var (
		stopReload  atomic.Bool
		falseGrants atomic.Int32
		legitDenies atomic.Int32
		wg          sync.WaitGroup
	)

	// Rapidly flip between V1 and V2 while concurrent RPCs authenticate and authorize.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stopReload.Load(); i++ {
			if i%2 == 0 {
				chain.ApplyPrepared(prepV2)
			} else {
				chain.ApplyPrepared(prepV1)
			}
		}
	}()

	const workers = 6
	const iters = 25
	var reqWG sync.WaitGroup
	for w := range workers {
		reqWG.Add(1)
		go func(worker int) {
			defer reqWG.Done()
			for j := range iters {
				if worker%2 == 0 {
					req := connect.NewRequest(&sigilsv1.DeleteClusterRequest{Id: "nonexistent"})
					req.Header().Set("Authorization", "Bearer "+crossJWT)
					_, err := clusterClient.DeleteCluster(ctx, req)
					if connect.CodeOf(err) != connect.CodePermissionDenied {
						falseGrants.Add(1)
					}
				} else {
					req := connect.NewRequest(&sigilsv1.ListAuditEventsRequest{Limit: 1})
					req.Header().Set("Authorization", "Bearer "+legitJWT)
					if _, err := authClient.ListAuditEvents(ctx, req); err != nil {
						legitDenies.Add(1)
					}
				}
				_ = j
			}
		}(w)
	}
	reqWG.Wait()
	stopReload.Store(true)
	wg.Wait()

	if got := falseGrants.Load(); got != 0 {
		t.Fatalf("torn auth/policy snapshot granted unauthorized access %d times", got)
	}
	if got := legitDenies.Load(); got != 0 {
		t.Fatalf("torn auth/policy snapshot denied legitimate admin %d times", got)
	}
}

func TestChainOrderValidationAndBootstrapTokenPreservation(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "chain-order.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	bootRaw, _, bootHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken bootstrap: %v", err)
	}
	dbRaw, dbPrefix, dbHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken db: %v", err)
	}
	if err := st.CreateServiceToken(ctx, &store.ServiceToken{
		Name:      "db-svc",
		Prefix:    dbPrefix,
		TokenHash: dbHash,
		Subject:   "db-bot",
		Roles:     []string{"viewer"},
	}); err != nil {
		t.Fatalf("CreateServiceToken: %v", err)
	}

	bootTokens := []auth.StaticBootstrapToken{{
		TokenHash: bootHash,
		Subject:   "bootstrap-admin",
		Roles:     []string{"admin"},
	}}

	tests := []struct {
		name           string
		chainOrder     []string
		staticTokens   []auth.StaticBootstrapToken
		wantErr        bool
		wantBootAuthOK bool
		wantDBTokenOK  bool
	}{
		{
			name:         "unknown chain_order typo fails closed",
			chainOrder:   []string{"service_tokne", "jwt"},
			staticTokens: bootTokens,
			wantErr:      true,
		},
		{
			name:       "empty chain_order entry fails closed",
			chainOrder: []string{""},
			wantErr:    true,
		},
		{
			name:           "omitting service_token preserves bootstrap token without enabling DB tokens",
			chainOrder:     []string{"jwt", "mtls"},
			staticTokens:   bootTokens,
			wantErr:        false,
			wantBootAuthOK: true,
			wantDBTokenOK:  false,
		},
		{
			name:           "explicit service_token enables both bootstrap and DB tokens",
			chainOrder:     []string{"jwt", "service_token"},
			staticTokens:   bootTokens,
			wantErr:        false,
			wantBootAuthOK: true,
			wantDBTokenOK:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			chain, err := auth.NewChain(ctx, st, auth.Config{
				ChainOrder:   tc.chainOrder,
				StaticTokens: tc.staticTokens,
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewChain err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}

			hdr := func(tok string) http.Header {
				h := http.Header{}
				h.Set("Authorization", "Bearer "+tok)
				return h
			}
			pBoot, bootErr := chain.Authenticate(ctx, hdr(bootRaw))
			if (bootErr == nil) != tc.wantBootAuthOK {
				t.Fatalf("bootstrap token auth err=%v, wantOK=%v", bootErr, tc.wantBootAuthOK)
			}
			if tc.wantBootAuthOK && (pBoot == nil || pBoot.AuthMethod != "bootstrap_token") {
				t.Fatalf("expected bootstrap_token principal, got %+v", pBoot)
			}

			_, dbErr := chain.Authenticate(ctx, hdr(dbRaw))
			if (dbErr == nil) != tc.wantDBTokenOK {
				t.Fatalf("DB service token auth err=%v, wantOK=%v", dbErr, tc.wantDBTokenOK)
			}
		})
	}
}
