package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func TestBootstrapInitStateMigrateAndKubeconfigCLI(t *testing.T) {
	ctx := context.Background()

	// 1. Test Day-0 --bootstrap initialization (S-0007 R1).
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	dbPath, keyPath, rawTok, _, err := BootstrapInit(dir, cfgPath)
	if err != nil {
		t.Fatalf("BootstrapInit: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("expected PQC keyfile %s to exist: %v", keyPath, err)
	}
	if info, err := os.Stat(cfgPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected config.yaml with 0600 perms, got err=%v mode=%v", err, info.Mode().Perm())
	}
	if !strings.HasPrefix(rawTok, "sgl_") {
		t.Fatalf("expected prefixed bootstrap token, got %q", rawTok)
	}
	_ = dbPath

	// 2. Spin up two live authenticated h2c Sigils servers (Source A & Target B with different KeyManagers).
	adminTok, _, adminTokHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken: %v", err)
	}
	makeServer := func(name string) (*httptest.Server, func()) {
		st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), name+".db"))
		if err != nil {
			t.Fatalf("sqlite.Open %s: %v", name, err)
		}
		km, _ := sigilscrypto.NewEphemeralKeyManager()
		celEng, _ := inventory.NewCELEngine()
		authz, err := auth.NewAuthorizer(st, nil)
		if err != nil {
			t.Fatalf("auth.NewAuthorizer %s: %v", name, err)
		}
		auditLogger := auth.NewAuditLogger(st, slog.Default())
		chain, err := auth.NewChain(ctx, st, auth.Config{
			StaticTokens: []auth.StaticBootstrapToken{{
				TokenHash: adminTokHash,
				Subject:   "test-admin",
				Roles:     []string{"admin"},
			}},
		})
		if err != nil {
			t.Fatalf("auth.NewChain %s: %v", name, err)
		}
		defaultKC := &store.KubeconfigAuthConfig{
			OIDC: &store.KubeconfigOIDCConfig{
				IssuerURL: "https://idp.example.com",
				ClientID:  "sigils-kubectl",
			},
		}
		svcs := api.NewServices(api.Dependencies{
			Store:        st,
			KeyManager:   km,
			CELEngine:    celEng,
			RenderAccess: api.RenderAccessFromAuthorizer(authz),
			AuthHandler:  api.NewAuthHandler(st),
			CredHandler:  api.NewCredentialHandler(st, km, nil, authz, defaultKC),
		})
		interceptor, err := auth.NewConnectInterceptor(chain, authz, auditLogger)
		if err != nil {
			t.Fatalf("auth.NewConnectInterceptor %s: %v", name, err)
		}
		mux := api.NewMux(svcs, connect.WithInterceptors(interceptor))
		p := new(http.Protocols)
		p.SetHTTP1(true)
		p.SetUnencryptedHTTP2(true)
		srv := httptest.NewUnstartedServer(auth.HTTPContextMiddleware(mux))
		srv.Config.Protocols = p
		srv.Start()
		return srv, func() {
			srv.Close()
			_ = st.Close()
		}
	}

	srvA, closeA := makeServer("src")
	defer closeA()
	srvB, closeB := makeServer("dst")
	defer closeB()

	// Seed Source A with a cluster and machine (authenticated with adminTok).
	ccA := ClientContext{Endpoint: srvA.URL, Token: adminTok, H2C: true}
	hcA, _ := newConnectHTTPClient(ccA)
	cCliA := sigilsv1connect.NewClusterServiceClient(hcA, srvA.URL, clientOpts(ccA)...)
	mCliA := sigilsv1connect.NewMachineServiceClient(hcA, srvA.URL, clientOpts(ccA)...)

	cResp, err := cCliA.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "mgmt",
		Endpoint:             "https://mgmt.k8s.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"cluster": "mgmt"},
		AutoHostnameConfig:   true,
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	if _, err := mCliA.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:         "cp-01",
		Fqdn:         "cp-01.dc1.internal",
		ManualLabels: map[string]string{"cluster": "mgmt"},
	})); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// 3. Test `sigils state migrate --to <target-url>` end-to-end with zero config-hash drift verification!
	root := NewRoot(slog.Default(), prometheus.NewRegistry())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{
		"--endpoint", srvA.URL, "--token", adminTok, "--h2c",
		"state", "migrate", "--to", srvB.URL, "--target-token", adminTok, "--target-h2c",
	})
	if err := root.Execute(); err != nil {
		t.Fatalf("sigils state migrate failed: %v\noutput: %s", err, out.String())
	}
	if !strings.Contains(out.String(), "zero config-hash drift") {
		t.Fatalf("expected zero drift message, got: %s", out.String())
	}

	// 4. Test `sigils kubeconfig --cluster mgmt` (OIDC exec config) on Target B.
	out.Reset()
	root = NewRoot(slog.Default(), prometheus.NewRegistry())
	root.SetOut(&out)
	root.SetArgs([]string{"--endpoint", srvB.URL, "--token", adminTok, "--h2c", "kubeconfig", "--cluster", cResp.Msg.GetCluster().GetName()})
	if err := root.Execute(); err != nil {
		t.Fatalf("sigils kubeconfig failed: %v", err)
	}
	if !strings.Contains(out.String(), "--oidc-issuer-url=https://idp.example.com") {
		t.Fatalf("expected OIDC exec kubeconfig output, got:\n%s", out.String())
	}

	// 5. Test `sigils exec-credential --cluster mgmt` prints valid ExecCredential JSON.
	out.Reset()
	root = NewRoot(slog.Default(), prometheus.NewRegistry())
	root.SetOut(&out)
	root.SetArgs([]string{"--endpoint", srvB.URL, "--token", adminTok, "--h2c", "exec-credential", "--cluster", "mgmt"})
	if err := root.Execute(); err != nil {
		t.Fatalf("sigils exec-credential failed: %v", err)
	}
	var cred map[string]any
	if err := json.Unmarshal(out.Bytes(), &cred); err != nil || cred["kind"] != "ExecCredential" {
		t.Fatalf("expected ExecCredential JSON, got: %s", out.String())
	}

	// 6. Verify `sigils server` fails closed when TLS is missing or incomplete outside --bootstrap / --h2c.
	t.Run("server CLI fails closed on missing or partial TLS", func(t *testing.T) {
		tmpSrvDir := t.TempDir()
		cases := []struct {
			name string
			args []string
		}{
			{
				name: "missing TLS and H2C",
				args: []string{
					"server",
					"--sqlite", filepath.Join(tmpSrvDir, "s.db"),
					"--key-file", filepath.Join(tmpSrvDir, "s.key"),
				},
			},
			{
				name: "partial TLS cert without key",
				args: []string{
					"server",
					"--sqlite", filepath.Join(tmpSrvDir, "s2.db"),
					"--key-file", filepath.Join(tmpSrvDir, "s2.key"),
					"--tls-cert", "/tmp/only-cert.pem",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := NewRoot(slog.Default(), prometheus.NewRegistry())
				r.SetOut(&bytes.Buffer{})
				r.SetErr(&bytes.Buffer{})
				r.SetArgs(tc.args)
				if err := r.Execute(); err == nil {
					t.Fatalf("expected `sigils server` to fail closed for %s", tc.name)
				}
			})
		}
	})
}

func TestResolveExecutorSettingsYAMLAndCLIOverrides(t *testing.T) {
	baseYAML := func() ServerConfigFile {
		cfg := ServerConfigFile{}
		cfg.Executor.Mode = "grpc"
		cfg.Executor.Endpoint = "https://temporal-bridge.internal:9450"
		cfg.Executor.Issuer = "sigils:mtls"
		cfg.Executor.Subject = "temporal-worker"
		return cfg
	}

	tests := []struct {
		name            string
		mutateCfg       func(*ServerConfigFile)
		modeFlagChanged bool
		cliMode         string
		wantMode        string
		wantEndpoint    string
		wantIssuer      string
		wantSubject     string
		wantErrContains string
	}{
		{
			name:            "YAML-only grpc config honored when --executor flag unchanged",
			modeFlagChanged: false,
			cliMode:         "local",
			wantMode:        "grpc",
			wantEndpoint:    "https://temporal-bridge.internal:9450",
			wantIssuer:      "sigils:mtls",
			wantSubject:     "temporal-worker",
		},
		{
			name:            "explicit --executor=local overrides YAML grpc mode",
			modeFlagChanged: true,
			cliMode:         "local",
			wantMode:        "local",
			wantIssuer:      "sigils:internal",
			wantSubject:     "sigils-local-executor",
		},
		{
			name:            "rejects grpc mode without endpoint",
			mutateCfg:       func(c *ServerConfigFile) { c.Executor.Endpoint = "" },
			modeFlagChanged: false,
			cliMode:         "local",
			wantErrContains: "endpoint",
		},
		{
			name:            "rejects grpc mode without issuer",
			mutateCfg:       func(c *ServerConfigFile) { c.Executor.Issuer = "" },
			modeFlagChanged: false,
			cliMode:         "local",
			wantErrContains: "issuer",
		},
		{
			name:            "rejects grpc mode without subject",
			mutateCfg:       func(c *ServerConfigFile) { c.Executor.Subject = "" },
			modeFlagChanged: false,
			cliMode:         "local",
			wantErrContains: "subject",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseYAML()
			if tc.mutateCfg != nil {
				tc.mutateCfg(&cfg)
			}
			mode, ep, iss, sub, err := resolveExecutorSettings(cfg, tc.modeFlagChanged, tc.cliMode, "", "", "")
			if tc.wantErrContains != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Fatalf("resolveExecutorSettings err=%v, want substring %q", err, tc.wantErrContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveExecutorSettings unexpected error: %v", err)
			}
			if mode != tc.wantMode || ep != tc.wantEndpoint || iss != tc.wantIssuer || sub != tc.wantSubject {
				t.Fatalf("got (mode=%q ep=%q iss=%q sub=%q), want (mode=%q ep=%q iss=%q sub=%q)",
					mode, ep, iss, sub, tc.wantMode, tc.wantEndpoint, tc.wantIssuer, tc.wantSubject)
			}
		})
	}

	t.Run("server CLI with YAML grpc missing endpoint fails closed", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfgPath := filepath.Join(tmpDir, "server.yaml")
		if err := os.WriteFile(cfgPath, []byte("executor:\n  mode: grpc\n  issuer: sigils:mtls\n  subject: worker-1\n"), 0o600); err != nil {
			t.Fatalf("write server.yaml: %v", err)
		}
		root := NewRoot(slog.Default(), prometheus.NewRegistry())
		root.SetOut(&bytes.Buffer{})
		root.SetErr(&bytes.Buffer{})
		root.SetArgs([]string{
			"server",
			"--server-config", cfgPath,
			"--sqlite", filepath.Join(tmpDir, "s.db"),
			"--key-file", filepath.Join(tmpDir, "s.key"),
			"--h2c",
		})
		if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "endpoint") {
			t.Fatalf("expected `sigils server` with YAML grpc missing endpoint to fail, got: %v", err)
		}
	})
}

type conflictingCommitStateHandler struct {
	sigilsv1connect.UnimplementedStateServiceHandler
	pubKey   []byte
	keyID    string
	dryCalls atomic.Int32
}

func (h *conflictingCommitStateHandler) GetEncryptionPublicKey(_ context.Context, _ *connect.Request[sigilsv1.GetEncryptionPublicKeyRequest]) (*connect.Response[sigilsv1.GetEncryptionPublicKeyResponse], error) {
	return connect.NewResponse(&sigilsv1.GetEncryptionPublicKeyResponse{
		KeyId:     h.keyID,
		PublicKey: h.pubKey,
		Algorithm: sigilscrypto.AlgMLKEM1024,
	}), nil
}

func (h *conflictingCommitStateHandler) ImportState(_ context.Context, req *connect.Request[sigilsv1.ImportStateRequest]) (*connect.Response[sigilsv1.ImportStateResponse], error) {
	if req.Msg.GetDryRun() {
		h.dryCalls.Add(1)
		return connect.NewResponse(&sigilsv1.ImportStateResponse{Applied: false}), nil
	}
	// Simulate conflict appearing between dry-run and final commit: Applied=false with conflicts!
	return connect.NewResponse(&sigilsv1.ImportStateResponse{
		Applied:   false,
		Conflicts: []string{`cluster "prod" already exists`},
	}), nil
}

func newH2CTestServer(h http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = p
	srv.Start()
	return srv
}

func TestMigrateStateFailsWhenFinalImportNotAppliedWithZeroAssignedMachines(t *testing.T) {
	ctx := context.Background()

	// Source server with 0 assigned machines (previously passed VerifyZeroDrift vacuously!).
	srcStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "src.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = srcStore.Close() }()
	srcKM, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	srcSvcs := api.NewServices(api.Dependencies{Store: srcStore, KeyManager: srcKM, CELEngine: celEng})
	srcSrv := newH2CTestServer(api.NewMux(srcSvcs))
	defer srcSrv.Close()

	// Target server whose dry-run passes but commit returns Applied=false + Conflicts.
	dstKM, _ := sigilscrypto.NewEphemeralKeyManager()
	dstPub, _ := dstKM.PublicKey()
	dstMux := http.NewServeMux()
	dstMux.Handle(sigilsv1connect.NewStateServiceHandler(&conflictingCommitStateHandler{
		pubKey: dstPub,
		keyID:  dstKM.KeyID(),
	}))
	dstSrv := newH2CTestServer(dstMux)
	defer dstSrv.Close()

	_, err = MigrateState(ctx,
		ClientContext{Endpoint: srcSrv.URL, H2C: true},
		ClientContext{Endpoint: dstSrv.URL, H2C: true},
	)
	if err == nil {
		t.Fatalf("expected MigrateState to fail when final ImportState returns Applied=false/Conflicts")
	}
	if !strings.Contains(err.Error(), "conflict") && !strings.Contains(err.Error(), "applied=false") {
		t.Fatalf("expected conflict/applied error, got: %v", err)
	}
}

func TestBuildEnricherRouterFromYAMLConfig(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "enrich.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	celEng, _ := inventory.NewCELEngine()

	// Write a static enricher file and spin up an HTTP webhook enricher.
	staticFile := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(staticFile, []byte(`
node-01:
  topology_path: "site:dc1/cabinet:cab-01"
  facts:
    vendor: dell
  suggested_auto_labels:
    rack: cab-01
`), 0o600); err != nil {
		t.Fatalf("WriteFile static: %v", err)
	}

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hook-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(inventory.EnrichResponse{
			FactsPatch:          map[string]any{"gpu": "h100"},
			SuggestedAutoLabels: map[string]string{"tier": "gpu"},
			ManagementAddress:   "10.20.0.5",
		})
	}))
	defer webhookSrv.Close()

	rawYAML := `
enrichers:
  - name: static-inv
    type: static_file
    path: ` + staticFile + `
  - name: cmdb-hook
    type: http_webhook
    url: ` + webhookSrv.URL + `
    token: hook-secret
`
	var fileCfg ServerConfigFile
	if err := yaml.Unmarshal([]byte(rawYAML), &fileCfg); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	router, cleanup, err := buildEnricherRouter(ctx, ctx, st, celEng, fileCfg.Enrichers, nil)
	if err != nil {
		t.Fatalf("buildEnricherRouter: %v", err)
	}
	defer func() { _ = cleanup() }()

	if len(router.Enrichers()) != 2 {
		t.Fatalf("expected 2 registered enrichers, got %d", len(router.Enrichers()))
	}

	m := &store.Machine{Name: "node-01"}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	res, err := router.EnrichMachine(ctx, m.ID, false)
	if err != nil {
		t.Fatalf("EnrichMachine: %v", err)
	}
	if res.Machine.ManagementAddress != "10.20.0.5" || res.Machine.AutoLabels["rack"] != "cab-01" || res.Machine.AutoLabels["tier"] != "gpu" {
		t.Fatalf("unexpected enriched machine state: %+v", res.Machine)
	}
	if res.Machine.Facts["vendor"] != "dell" || res.Machine.Facts["gpu"] != "h100" {
		t.Fatalf("unexpected merged facts: %+v", res.Machine.Facts)
	}
}

func TestOIDCLoginPKCEFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var expectedChallenge string
	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(oidcDiscoveryDoc{
			Issuer:                idpURL,
			AuthorizationEndpoint: idpURL + "/authorize",
			TokenEndpoint:         idpURL + "/token",
		})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "missing PKCE S256 challenge", http.StatusBadRequest)
			return
		}
		expectedChallenge = q.Get("code_challenge")
		cb, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cq := cb.Query()
		cq.Set("code", "auth-code-123")
		cq.Set("state", q.Get("state"))
		cb.RawQuery = cq.Encode()
		http.Redirect(w, r, cb.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "auth-code-123" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		verifier := r.Form.Get("code_verifier")
		if pkceS256Challenge(verifier) != expectedChallenge {
			http.Error(w, "PKCE verifier mismatch", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(oidcTokenResponse{
			IDToken:      "eyJ.pkce.idtoken",
			RefreshToken: "ref-pkce-1",
			TokenType:    "Bearer",
		})
	})

	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	var out bytes.Buffer
	tok, err := PerformOIDCLogin(ctx, OIDCLoginOptions{
		Issuer:     idpURL,
		ClientID:   "sigils-cli",
		NoBrowser:  true,
		HTTPClient: idp.Client(),
		Out:        &out,
		OnAuthorizeURL: func(authURL string) {
			go func() {
				resp, err := idp.Client().Get(authURL)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
		},
	})
	if err != nil {
		t.Fatalf("PerformOIDCLogin PKCE failed: %v", err)
	}
	if tok.IDToken != "eyJ.pkce.idtoken" || tok.RefreshToken != "ref-pkce-1" {
		t.Fatalf("unexpected PKCE token response: %+v", tok)
	}
}

func TestOIDCLoginDeviceFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var polls atomic.Int32
	var idpURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(oidcDiscoveryDoc{
			Issuer:                      idpURL,
			TokenEndpoint:               idpURL + "/token",
			DeviceAuthorizationEndpoint: idpURL + "/device",
		})
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != "sigils-cli" {
			http.Error(w, "bad device request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(oidcDeviceAuthResponse{
			DeviceCode:              "dev-code-xyz",
			UserCode:                "ABCD-1234",
			VerificationURI:         idpURL + "/activate",
			VerificationURIComplete: idpURL + "/activate?user_code=ABCD-1234",
			ExpiresIn:               120,
			Interval:                1,
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || r.Form.Get("device_code") != "dev-code-xyz" {
			http.Error(w, "bad device token request", http.StatusBadRequest)
			return
		}
		if polls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(oidcTokenResponse{Error: "authorization_pending"})
			return
		}
		_ = json.NewEncoder(w).Encode(oidcTokenResponse{
			IDToken:      "eyJ.device.idtoken",
			RefreshToken: "ref-dev-1",
			TokenType:    "Bearer",
		})
	})

	idp := httptest.NewServer(mux)
	defer idp.Close()
	idpURL = idp.URL

	var out bytes.Buffer
	tok, err := PerformOIDCLogin(ctx, OIDCLoginOptions{
		Issuer:     idpURL,
		ClientID:   "sigils-cli",
		DeviceFlow: true,
		HTTPClient: idp.Client(),
		Out:        &out,
	})
	if err != nil {
		t.Fatalf("PerformOIDCLogin DeviceFlow failed: %v", err)
	}
	if tok.IDToken != "eyJ.device.idtoken" || !strings.Contains(out.String(), "ABCD-1234") {
		t.Fatalf("unexpected device flow result: tok=%+v out=%q", tok, out.String())
	}
}
