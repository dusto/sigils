package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	"github.com/dusto/sigils/internal/boothttp"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

func TestResolveTLSOptionsAndDurationsTable(t *testing.T) {
	t.Run("resolveTLSOptions", func(t *testing.T) {
		tests := []struct {
			name      string
			yamlTLS   ServerTLSConfigFile
			overrides reloadCLIOverrides
			wantNil   bool
			wantErr   bool
			wantCert  string
			wantPQC   bool
			wantReqC  bool
		}{
			{
				name:      "h2c disables TLS even when YAML sets files",
				yamlTLS:   ServerTLSConfigFile{CertFile: "/a.crt", KeyFile: "/a.key"},
				overrides: reloadCLIOverrides{h2cOrBootstrap: true},
				wantNil:   true,
			},
			{
				name:    "empty YAML and no CLI returns nil",
				wantNil: true,
			},
			{
				name:    "YAML cert without key fails closed",
				yamlTLS: ServerTLSConfigFile{CertFile: "/a.crt"},
				wantErr: true,
			},
			{
				name:    "YAML require_client_cert without client_ca_file fails closed",
				yamlTLS: ServerTLSConfigFile{CertFile: "/a.crt", KeyFile: "/a.key", RequireClientCert: true},
				wantErr: true,
			},
			{
				name:     "YAML TLS settings applied when CLI flags unset",
				yamlTLS:  ServerTLSConfigFile{CertFile: "/y.crt", KeyFile: "/y.key", ClientCAFile: "/y-ca.crt", PQCOnly: true, RequireClientCert: true},
				wantCert: "/y.crt",
				wantPQC:  true,
				wantReqC: true,
			},
			{
				name:    "CLI pins override YAML TLS settings",
				yamlTLS: ServerTLSConfigFile{CertFile: "/y.crt", KeyFile: "/y.key", PQCOnly: true, RequireClientCert: true},
				overrides: reloadCLIOverrides{
					tlsCertPin:               true,
					flagTLSCert:              "/cli.crt",
					tlsPQCOnlyPin:            true,
					flagTLSPQCOnly:           false,
					tlsRequireClientCertPin:  true,
					flagTLSRequireClientCert: false,
				},
				wantCert: "/cli.crt",
				wantPQC:  false,
				wantReqC: false,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := resolveTLSOptions(tc.yamlTLS, tc.overrides)
				if (err != nil) != tc.wantErr {
					t.Fatalf("resolveTLSOptions err=%v, wantErr=%v", err, tc.wantErr)
				}
				if tc.wantErr {
					return
				}
				if (got == nil) != tc.wantNil {
					t.Fatalf("resolveTLSOptions got=%+v, wantNil=%v", got, tc.wantNil)
				}
				if tc.wantNil {
					return
				}
				if got.CertFile != tc.wantCert || got.PQCOnly != tc.wantPQC || got.RequireClientC != tc.wantReqC {
					t.Fatalf("unexpected resolved TLS options: %+v", got)
				}
			})
		}
	})

	t.Run("resolveDurationSetting", func(t *testing.T) {
		tests := []struct {
			name        string
			flagChanged bool
			flagVal     time.Duration
			yamlVal     string
			want        time.Duration
			wantErr     bool
		}{
			{
				name:        "YAML applied when CLI flag unchanged",
				flagChanged: false,
				flagVal:     25 * time.Second,
				yamlVal:     "12s",
				want:        12 * time.Second,
			},
			{
				name:        "CLI flag overrides YAML",
				flagChanged: true,
				flagVal:     7 * time.Second,
				yamlVal:     "12s",
				want:        7 * time.Second,
			},
			{
				name:    "negative duration rejected",
				yamlVal: "-5s",
				wantErr: true,
			},
			{
				name:    "malformed duration rejected",
				yamlVal: "not-a-duration",
				wantErr: true,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, err := resolveDurationSetting(tc.flagChanged, tc.flagVal, tc.yamlVal, "server.shutdown_delay")
				if (err != nil) != tc.wantErr {
					t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
				}
				if !tc.wantErr && got != tc.want {
					t.Fatalf("got=%v, want=%v", got, tc.want)
				}
			})
		}
	})
}

func generateTestECDSAKeyAndJWT(t *testing.T, issuer, subject string) (pubPEM []byte, token string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: priv}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("jose.NewSigner: %v", err)
	}
	now := time.Now().UTC()
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   issuer,
		Subject:  subject,
		IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
	}).Serialize()
	if err != nil {
		t.Fatalf("jwt.Serialize: %v", err)
	}
	return pubPEM, raw
}

func generateTestTLSCertKey(t *testing.T, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Duration(serial) * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func writeK8sMountVersion(t *testing.T, dir, versionDir string, files map[string][]byte) {
	t.Helper()
	verPath := filepath.Join(dir, versionDir)
	if err := os.MkdirAll(verPath, 0o755); err != nil {
		t.Fatalf("MkdirAll %s: %v", verPath, err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(verPath, name), content, 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", name, err)
		}
	}
	tmpLink := filepath.Join(dir, "..data_tmp")
	_ = os.Remove(tmpLink)
	if err := os.Symlink(versionDir, tmpLink); err != nil {
		t.Fatalf("Symlink tmp: %v", err)
	}
	if err := os.Rename(tmpLink, filepath.Join(dir, "..data")); err != nil {
		t.Fatalf("Rename ..data: %v", err)
	}
	for name := range files {
		linkPath := filepath.Join(dir, name)
		if _, err := os.Lstat(linkPath); os.IsNotExist(err) {
			if err := os.Symlink(filepath.Join("..data", name), linkPath); err != nil {
				t.Fatalf("Symlink %s: %v", name, err)
			}
		}
	}
}

func counterMetricValue(t *testing.T, reg *prometheus.Registry, metricName, labelVal string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != metricName {
			continue
		}
		for _, m := range mf.GetMetric() {
			if matchesResultLabel(m.GetLabel(), labelVal) {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func matchesResultLabel(labels []*dto.LabelPair, want string) bool {
	for _, lp := range labels {
		if lp.GetName() == "result" && lp.GetValue() == want {
			return true
		}
	}
	return false
}

func TestFSNotifyHotReloadConfigTLSBootHTTPAndReconcile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)

	// Prepare K8s-style ConfigMap dir for server.yaml + JWT public key, and Secret dir for TLS.
	cfgDir := t.TempDir()
	tlsDir := t.TempDir()

	pubKey1, jwt1 := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "alice")
	pubKey2, jwt2 := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "bob")
	bootRawTok, _, bootTokHash, err := auth.GenerateServiceToken()
	if err != nil {
		t.Fatalf("GenerateServiceToken: %v", err)
	}
	bootstrapTokens := []auth.StaticBootstrapToken{{
		TokenHash: bootTokHash,
		Subject:   "bootstrap-admin",
		Roles:     []string{"admin"},
	}}

	pubKeyPath := filepath.Join(cfgDir, "jwt.pub")
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	yamlV1 := `
auth:
  jwt_issuers:
    - name: internal
      mode: static_keys
      issuer: https://issuer.local
      public_key_file: ` + pubKeyPath + `
      allowed_algs: ["ES384"]
  policies:
    - name: alice-viewer
      issuer: https://issuer.local
      subject: alice
      management_roles: ["viewer"]
reconcile:
  interval: 30s
  disabled: false
boot_http:
  enabled: true
  listen: ":8888"
  cidr_allowlist: ["10.0.0.0/8"]
  provisioning_token: "token-v1"
`
	writeK8sMountVersion(t, cfgDir, "..v1", map[string][]byte{
		"server.yaml": []byte(yamlV1),
		"jwt.pub":     pubKey1,
	})

	cert1, key1 := generateTestTLSCertKey(t, 10)
	writeK8sMountVersion(t, tlsDir, "..v1", map[string][]byte{
		"tls.crt": cert1,
		"tls.key": key1,
	})

	tlsReloader, err := sigilscrypto.NewServerTLSReloader(sigilscrypto.TLSOptions{
		CertFile: filepath.Join(tlsDir, "tls.crt"),
		KeyFile:  filepath.Join(tlsDir, "tls.key"),
	}, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloader: %v", err)
	}

	var initCfg ServerConfigFile
	initCfg.Auth.StaticTokens = append([]auth.StaticBootstrapToken(nil), bootstrapTokens...)
	initCfg.Auth.JWTIssuers = []auth.JWTIssuerConfig{{
		Name:          "internal",
		Mode:          auth.JWTModeStaticKeys,
		Issuer:        "https://issuer.local",
		PublicKeyFile: pubKeyPath,
		AllowedAlgs:   []string{"ES384"},
	}}
	initCfg.Auth.Policies = []store.ClusterAccessPolicy{{
		Name:            "alice-viewer",
		Issuer:          "https://issuer.local",
		Subject:         "alice",
		ManagementRoles: []string{"viewer"},
	}}
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.Listen = ":8888"
	initCfg.BootHTTP.CIDRAllowlist = []string{"10.0.0.0/8"}
	initCfg.BootHTTP.ProvisioningToken = "token-v1"

	chain, err := auth.NewChain(ctx, st, initCfg.Auth)
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, initCfg.Auth.Policies)
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	credHandler := api.NewCredentialHandler(st, km, nil, authz, nil)
	router := inventory.NewEnricherRouter(st, celEng)
	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		CIDRAllowlist:     []string{"10.0.0.0/8"},
		ProvisioningToken: "token-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}
	reconcileUpdates := make(chan local.ReconcileSettings, 1)
	reg := prometheus.NewRegistry()

	// Set ReloadInterval=0 so ONLY fsnotify events trigger automatic reloads (proving fsnotify works!).
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:      cfgPath,
		InitialCfg:      initCfg,
		BootstrapTokens: bootstrapTokens,
		Overrides: reloadCLIOverrides{
			tlsCertPin:  true,
			flagTLSCert: filepath.Join(tlsDir, "tls.crt"),
			tlsKeyPin:   true,
			flagTLSKey:  filepath.Join(tlsDir, "tls.key"),
		},
		ActiveExecutorMode: "local",
		BootEnabled:        true,
		BootListen:         ":8888",
		Store:              st,
		CELEngine:          celEng,
		Chain:              chain,
		Authorizer:         authz,
		CredHandler:        credHandler,
		EnricherRouter:     router,
		BootHandler:        bootHandler,
		ReconcileUpdates:   reconcileUpdates,
		TLSReloader:        tlsReloader,
		ReloadInterval:     0,
		Debounce:           50 * time.Millisecond,
		Registry:           reg,
	})
	defer func() { _ = rc.Close() }()

	runDone := make(chan error, 1)
	go func() {
		runDone <- rc.Run(ctx)
	}()
	// Give fsnotify a moment to register parent directory watches.
	time.Sleep(100 * time.Millisecond)

	// Verify initial auth: jwt1 authenticates, jwt2 fails, bootstrap token authenticates.
	hdr := func(tok string) http.Header {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+tok)
		return h
	}
	if _, err := chain.Authenticate(ctx, hdr(jwt1)); err != nil {
		t.Fatalf("expected jwt1 to authenticate initially: %v", err)
	}
	if _, err := chain.Authenticate(ctx, hdr(jwt2)); err == nil {
		t.Fatalf("expected jwt2 to fail before key rotation")
	}

	// 1. Atomic K8s ..data swap updating JWT public key, RBAC policies, boot_http guard, and reconcile schedule.
	yamlV2 := `
auth:
  jwt_issuers:
    - name: internal
      mode: static_keys
      issuer: https://issuer.local
      public_key_file: ` + pubKeyPath + `
      allowed_algs: ["ES384"]
  policies:
    - name: bob-admin
      issuer: https://issuer.local
      subject: bob
      management_roles: ["admin"]
reconcile:
  interval: 15s
  disabled: true
boot_http:
  enabled: true
  listen: ":8888"
  cidr_allowlist: ["192.168.0.0/16"]
  provisioning_token: "token-v2"
`
	writeK8sMountVersion(t, cfgDir, "..v2", map[string][]byte{
		"server.yaml": []byte(yamlV2),
		"jwt.pub":     pubKey2,
	})

	// Wait for fsnotify-triggered config reload.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "success") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 1 {
		t.Fatalf("expected fsnotify config reload success metric >= 1, got %v", got)
	}

	// Verify jwt2 now authenticates and has admin RBAC role, while bootstrap static token stays valid (S-0013 R3).
	pBob, err := chain.Authenticate(ctx, hdr(jwt2))
	if err != nil {
		t.Fatalf("expected jwt2 to authenticate after fsnotify hot-reload: %v", err)
	}
	if err := authz.AuthorizeRPC(ctx, pBob, "/sigils.v1.ClusterService/CreateCluster"); err != nil {
		t.Fatalf("expected bob admin policy to authorize CreateCluster after hot-reload: %v", err)
	}
	if _, err := chain.Authenticate(ctx, hdr(bootRawTok)); err != nil {
		t.Fatalf("expected --bootstrap static token to remain valid after hot-reload: %v", err)
	}

	// Verify boot_http CIDR + provisioning token updated immediately.
	req := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	rec := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected old CIDR 10.0.0.5 to be rejected with 403 after reload, got %d", rec.Code)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req2.RemoteAddr = "192.168.1.5:1234"
	req2.Header.Set("X-Sigils-Provisioning-Token", "token-v2")
	rec2 := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest { // passed CIDR & token checks, hit missing lookup param 400
		t.Fatalf("expected new CIDR + token-v2 to pass guards and return 400, got %d (%s)", rec2.Code, rec2.Body.String())
	}

	// Verify reconcile schedule update delivered.
	select {
	case upd := <-reconcileUpdates:
		if !upd.Disabled || upd.Interval != 15*time.Second {
			t.Fatalf("unexpected reconcile update: %+v", upd)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected reconcile update on channel after config reload")
	}

	// 2. Atomic K8s ..data swap on TLS Secret dir MUST trigger fsnotify TLS reload automatically (S-0013 R2).
	prevExp := tlsReloader.LeafNotAfter()
	cert2, key2 := generateTestTLSCertKey(t, 48)
	writeK8sMountVersion(t, tlsDir, "..v2", map[string][]byte{
		"tls.crt": cert2,
		"tls.key": key2,
	})
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_tls_reloads_total", "success") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_tls_reloads_total", "success"); got < 1 {
		t.Fatalf("expected fsnotify TLS reload success metric >= 1, got %v", got)
	}
	if !tlsReloader.LeafNotAfter().After(prevExp) {
		t.Fatalf("expected TLS leaf expiry to advance after rotation: prev=%v cur=%v", prevExp, tlsReloader.LeafNotAfter())
	}

	// 3. Malformed YAML MUST fail reload, increment error counter, and preserve LKG auth/boot config (S-0013 R3).
	writeK8sMountVersion(t, cfgDir, "..v3-bad", map[string][]byte{
		"server.yaml": []byte("auth:\n  jwt_issuers: [broken: : :\n"),
		"jwt.pub":     pubKey2,
	})
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "error") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got < 1 {
		t.Fatalf("expected config reload error metric >= 1 on malformed YAML, got %v", got)
	}
	if _, err := chain.Authenticate(ctx, hdr(jwt2)); err != nil {
		t.Fatalf("expected LKG jwt2 auth to remain active after malformed config reload: %v", err)
	}

	// Verify Run stops cleanly on context cancellation.
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("reloadController.Run exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("reloadController.Run did not exit on cancel")
	}
}

func TestEnvVarFallbackForSensitiveFlags(t *testing.T) {
	t.Setenv("SIGILS_POSTGRES_DSN", "postgres://user:secret@db.internal:5432/sigils?sslmode=verify-full")
	cmd := newServerCmd(nil, prometheus.NewRegistry(), &globalFlags{})
	got, pinned := resolveFlagOrEnvPinned(cmd, "postgres-dsn", "", "SIGILS_POSTGRES_DSN")
	if !pinned || !strings.Contains(got, "db.internal:5432") {
		t.Fatalf("expected env fallback for postgres-dsn, got=%q pinned=%v", got, pinned)
	}
	if err := cmd.Flags().Set("postgres-dsn", "postgres://cli-override@db2/sigils"); err != nil {
		t.Fatalf("Set flag: %v", err)
	}
	got, pinned = resolveFlagOrEnvPinned(cmd, "postgres-dsn", "postgres://cli-override@db2/sigils", "SIGILS_POSTGRES_DSN")
	if !pinned || !strings.Contains(got, "cli-override") {
		t.Fatalf("expected explicit CLI flag to override env, got=%q pinned=%v", got, pinned)
	}
}

type cmdHelperEnricherHandler struct {
	version string
}

func (h cmdHelperEnricherHandler) Enrich(_ context.Context, _ *connect.Request[pluginv1.EnrichRequest]) (*connect.Response[pluginv1.EnrichResponse], error) {
	return connect.NewResponse(&pluginv1.EnrichResponse{
		SuggestedAutoLabels: map[string]string{"enricher_version": h.version},
	}), nil
}

// TestHelperCmdSubprocessEnricher acts as a subprocess enricher plugin binary for hot-reload tests.
func TestHelperCmdSubprocessEnricher(t *testing.T) {
	version := os.Getenv("SIGILS_TEST_CMD_SUBPROCESS_ENRICHER")
	if version == "" {
		return
	}
	sockPath := os.Getenv("SIGILS_PLUGIN_SOCKET")
	if sockPath == "" {
		os.Exit(2)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		os.Exit(3)
	}

	mux := http.NewServeMux()
	mux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(cmdHelperEnricherHandler{version: version}))
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: mux, Protocols: p}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = srv.Close()
	}()
	_ = srv.Serve(ln)
	_ = ln.Close()
	os.Exit(0)
}

func TestReloadConfigKeepsReplacementSubprocessEnricherAlive(t *testing.T) {
	ctx := context.Background()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	celEng, _ := inventory.NewCELEngine()
	router := inventory.NewEnricherRouter(st, celEng)

	m := &store.Machine{Name: "subproc-node"}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	if err := os.WriteFile(cfgPath, []byte("enrichers: []\n"), 0o600); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}

	rc := newReloadController(reloadControllerConfig{
		ConfigFile:     cfgPath,
		InitialCfg:     ServerConfigFile{},
		Store:          st,
		CELEngine:      celEng,
		EnricherRouter: router,
	})
	defer func() { _ = rc.Close() }()

	// Update server.yaml to install a subprocess enricher and reload.
	yamlV2 := `
enrichers:
  - name: helper-subproc
    type: subprocess
    binary: ` + exe + `
    args: ["-test.run=^TestHelperCmdSubprocessEnricher$", "--"]
    env: ["SIGILS_TEST_CMD_SUBPROCESS_ENRICHER=v2"]
`
	if err := os.WriteFile(cfgPath, []byte(yamlV2), 0o600); err != nil {
		t.Fatalf("WriteFile v2: %v", err)
	}

	reloaded, err := rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("reloadConfig subprocess enricher: reloaded=%v err=%v", reloaded, err)
	}

	// reloadConfig has returned and cancelled its internal reloadCtx; the replacement subprocess MUST stay alive.
	time.Sleep(100 * time.Millisecond)

	res, err := router.EnrichMachine(ctx, m.ID, false)
	if err != nil {
		t.Fatalf("EnrichMachine after reload failed (replacement subprocess died?): %v", err)
	}
	if got := res.Machine.AutoLabels["enricher_version"]; got != "v2" {
		t.Fatalf("expected enricher_version=v2 from live replacement subprocess, got %q", got)
	}
}

func TestReloadConfigAtomicallyValidatesTLSAndRetriesOnNextPoll(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	talosEng := talos.NewEngine(st, km)

	tlsDir1 := t.TempDir()
	tlsDir2 := t.TempDir()
	cert1, key1 := generateTestTLSCertKey(t, 10)
	cert2, key2 := generateTestTLSCertKey(t, 48)

	cert1Path := filepath.Join(tlsDir1, "tls.crt")
	key1Path := filepath.Join(tlsDir1, "tls.key")
	_ = os.WriteFile(cert1Path, cert1, 0o600)
	_ = os.WriteFile(key1Path, key1, 0o600)

	cert2Path := filepath.Join(tlsDir2, "tls.crt")
	key2Path := filepath.Join(tlsDir2, "tls.key")
	// Start tlsDir2 with an empty cert file so the first reload MUST fail atomically.
	_ = os.WriteFile(cert2Path, nil, 0o600)
	_ = os.WriteFile(key2Path, key2, 0o600)

	tlsReloader, err := sigilscrypto.NewServerTLSReloader(sigilscrypto.TLSOptions{
		CertFile: cert1Path,
		KeyFile:  key1Path,
	}, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloader: %v", err)
	}
	prevExp := tlsReloader.LeafNotAfter()

	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		ProvisioningToken: "token-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "server.yaml")
	yamlV1 := "tls:\n  cert_file: " + cert1Path + "\n  key_file: " + key1Path + "\nboot_http:\n  enabled: true\n  provisioning_token: token-v1\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV1), 0o600)

	var initCfg ServerConfigFile
	initCfg.TLS.CertFile = cert1Path
	initCfg.TLS.KeyFile = key1Path
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.ProvisioningToken = "token-v1"

	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		BootEnabled:      true,
		BootListen:       ":8888",
		Store:            st,
		BootHandler:      bootHandler,
		TLSReloader:      tlsReloader,
		Registry:         reg,
	})
	defer func() { _ = rc.Close() }()

	// Point server.yaml to tlsDir2 (empty cert) + update boot_http token to token-v2.
	yamlV2 := "tls:\n  cert_file: " + cert2Path + "\n  key_file: " + key2Path + "\nboot_http:\n  enabled: true\n  provisioning_token: token-v2\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV2), 0o600)

	if reloaded, err := rc.reloadConfig(ctx, false, false); err == nil || reloaded {
		t.Fatalf("expected reloadConfig to fail when updated TLS cert is empty, got reloaded=%v err=%v", reloaded, err)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got != 1 {
		t.Fatalf("expected config reload error counter=1, got %v", got)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 0 {
		t.Fatalf("expected config reload success counter=0 after TLS failure, got %v", got)
	}
	// Boot handler MUST still enforce token-v1 (no partial handler update on failed TLS validation).
	req := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.Header.Set("X-Sigils-Provisioning-Token", "token-v2")
	rec := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected token-v2 to be rejected with 401 after failed reload, got %d", rec.Code)
	}

	// Now fix tlsDir2 WITHOUT touching server.yaml again; next poll (force=false) MUST retry and succeed!
	_ = os.WriteFile(cert2Path, cert2, 0o600)
	reloaded, err := rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("expected next poll reloadConfig to succeed after fixing TLS files, got reloaded=%v err=%v", reloaded, err)
	}
	if !tlsReloader.LeafNotAfter().After(prevExp) {
		t.Fatalf("expected TLS leaf expiry to advance after retry: prev=%v cur=%v", prevExp, tlsReloader.LeafNotAfter())
	}
	if watched := tlsReloader.WatchedFiles(); len(watched) != 2 || watched[0] != cert2Path {
		t.Fatalf("expected TLSReloader to watch updated cert path %s, got %v", cert2Path, watched)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req2.Header.Set("X-Sigils-Provisioning-Token", "token-v2")
	rec2 := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusBadRequest { // passed token guard, hit missing lookup param
		t.Fatalf("expected token-v2 to be accepted after retry reload, got %d", rec2.Code)
	}
}

func TestReloadConfigFingerprintsParsedBytesNotRereadFile(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	talosEng := talos.NewEngine(st, km)

	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		ProvisioningToken: "token-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	yamlV1 := "boot_http:\n  enabled: true\n  provisioning_token: token-v1\n"
	yamlV2 := "boot_http:\n  enabled: true\n  provisioning_token: token-v2\n"
	yamlV3 := "boot_http:\n  enabled: true\n  provisioning_token: token-v3\n"
	writeK8sMountVersion(t, cfgDir, "..v1", map[string][]byte{"server.yaml": []byte(yamlV1)})

	var initCfg ServerConfigFile
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.ProvisioningToken = "token-v1"

	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		BootEnabled:      true,
		BootListen:       ":8888",
		Store:            st,
		BootHandler:      bootHandler,
	})
	defer func() { _ = rc.Close() }()

	// Swap to v2, and simulate a concurrent Kubernetes ..data swap to v3 immediately after
	// reloadConfig reads v2 (before fingerprinting completes).
	writeK8sMountVersion(t, cfgDir, "..v2", map[string][]byte{"server.yaml": []byte(yamlV2)})
	swapped := false
	rc.afterConfigRead = func() {
		if !swapped {
			swapped = true
			writeK8sMountVersion(t, cfgDir, "..v3", map[string][]byte{"server.yaml": []byte(yamlV3)})
		}
	}

	reloaded, err := rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("first reloadConfig (v2): reloaded=%v err=%v", reloaded, err)
	}
	// First reload applied v2.
	req := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.Header.Set("X-Sigils-Provisioning-Token", "token-v2")
	rec := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected v2 token to be active after first reload, got %d", rec.Code)
	}

	// Next poll (force=false) MUST detect v3 because the first reload fingerprinted v2's parsed bytes, NOT v3!
	reloaded, err = rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("second reloadConfig MUST detect v3 rotation instead of missing it: reloaded=%v err=%v", reloaded, err)
	}
	req3 := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req3.Header.Set("X-Sigils-Provisioning-Token", "token-v3")
	rec3 := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected v3 token to be active after second reload, got %d", rec3.Code)
	}
}

func TestReloadConfigDisablingBootHTTPPreservesActiveGuards(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	talosEng := talos.NewEngine(st, km)

	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		CIDRAllowlist:     []string{"10.0.0.0/8"},
		ProvisioningToken: "secret-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "server.yaml")
	yamlV1 := "boot_http:\n  enabled: true\n  listen: \":8888\"\n  cidr_allowlist: [\"10.0.0.0/8\"]\n  provisioning_token: secret-v1\nreconcile:\n  disabled: false\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV1), 0o600)

	var initCfg ServerConfigFile
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.Listen = ":8888"
	initCfg.BootHTTP.CIDRAllowlist = []string{"10.0.0.0/8"}
	initCfg.BootHTTP.ProvisioningToken = "secret-v1"

	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		BootEnabled:      true,
		BootListen:       ":8888",
		Store:            st,
		BootHandler:      bootHandler,
	})
	defer func() { _ = rc.Close() }()

	// Remove the entire boot_http section (disabling it in YAML while the listener stays open until restart).
	yamlV2 := "reconcile:\n  disabled: true\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV2), 0o600)
	if reloaded, err := rc.reloadConfig(ctx, false, false); err != nil || !reloaded {
		t.Fatalf("reloadConfig removing boot_http: reloaded=%v err=%v", reloaded, err)
	}

	assertGuardsIntact := func(stage string) {
		t.Helper()
		// Disallowed CIDR MUST still receive 403.
		reqBadIP := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
		reqBadIP.RemoteAddr = "192.168.1.5:1234"
		reqBadIP.Header.Set("X-Sigils-Provisioning-Token", "secret-v1")
		recBadIP := httptest.NewRecorder()
		bootHandler.ServeHTTP(recBadIP, reqBadIP)
		if recBadIP.Code != http.StatusForbidden {
			t.Fatalf("%s: expected disallowed CIDR to stay blocked (403), got %d", stage, recBadIP.Code)
		}
		// Missing token on allowed CIDR MUST still receive 401.
		reqNoTok := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
		reqNoTok.RemoteAddr = "10.0.0.5:1234"
		recNoTok := httptest.NewRecorder()
		bootHandler.ServeHTTP(recNoTok, reqNoTok)
		if recNoTok.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected missing provisioning token to stay rejected (401), got %d", stage, recNoTok.Code)
		}
	}
	assertGuardsIntact("after first reload disabling boot_http")

	// Perform a second reload while boot_http remains removed; guards MUST STILL stay intact!
	yamlV3 := "reconcile:\n  disabled: false\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV3), 0o600)
	if reloaded, err := rc.reloadConfig(ctx, false, false); err != nil || !reloaded {
		t.Fatalf("second reloadConfig with boot_http absent: reloaded=%v err=%v", reloaded, err)
	}
	assertGuardsIntact("after second reload with boot_http still absent")
}

func TestStartupWatchedFileRotationDetectedByReloadController(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfgDir := t.TempDir()
	pubKeyPath := filepath.Join(cfgDir, "jwt.pub")
	cfgPath := filepath.Join(cfgDir, "server.yaml")

	pubKey1, jwt1 := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "alice")
	pubKey2, jwt2 := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "bob")

	yamlCfg := `
auth:
  jwt_issuers:
    - name: internal
      mode: static_keys
      issuer: https://issuer.local
      public_key_file: ` + pubKeyPath + `
      allowed_algs: ["ES384"]
`
	writeK8sMountVersion(t, cfgDir, "..v1", map[string][]byte{
		"server.yaml": []byte(yamlCfg),
		"jwt.pub":     pubKey1,
	})

	// Simulate cmd/server.go startup: read config + referenced files ONCE before building Chain.
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile server.yaml: %v", err)
	}
	var initCfg ServerConfigFile
	initCfg.Auth.JWTIssuers = []auth.JWTIssuerConfig{{
		Name:          "internal",
		Mode:          auth.JWTModeStaticKeys,
		Issuer:        "https://issuer.local",
		PublicKeyFile: pubKeyPath,
		AllowedAlgs:   []string{"ES384"},
	}}
	_, initialWatchedFiles, err := computeFilesFingerprint(configWatchedFiles(cfgPath, initCfg), map[string][]byte{
		cfgPath: rawCfg,
	})
	if err != nil {
		t.Fatalf("computeFilesFingerprint startup: %v", err)
	}
	startupAuth, err := materializeAuthConfig(initCfg.Auth, initialWatchedFiles)
	if err != nil {
		t.Fatalf("materializeAuthConfig: %v", err)
	}
	chain, err := auth.NewChain(ctx, st, startupAuth)
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}

	// Rotate jwt.pub on disk AFTER Chain was built with pubKey1 and BEFORE newReloadController runs!
	writeK8sMountVersion(t, cfgDir, "..v2", map[string][]byte{
		"server.yaml": []byte(yamlCfg),
		"jwt.pub":     pubKey2,
	})

	rc := newReloadController(reloadControllerConfig{
		ConfigFile:          cfgPath,
		InitialCfg:          initCfg,
		InitialConfigRaw:    rawCfg,
		InitialWatchedFiles: initialWatchedFiles,
		Store:               st,
		Chain:               chain,
	})
	defer func() { _ = rc.Close() }()

	hdr := func(tok string) http.Header {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+tok)
		return h
	}
	if _, err := chain.Authenticate(ctx, hdr(jwt1)); err != nil {
		t.Fatalf("expected jwt1 to authenticate before reload: %v", err)
	}
	if _, err := chain.Authenticate(ctx, hdr(jwt2)); err == nil {
		t.Fatalf("expected jwt2 to fail before reload")
	}

	// Non-forced reload MUST detect the startup-window jwt.pub rotation instead of missing it!
	reloaded, err := rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("expected reloadConfig to detect jwt.pub rotation during startup, got reloaded=%v err=%v", reloaded, err)
	}
	if _, err := chain.Authenticate(ctx, hdr(jwt2)); err != nil {
		t.Fatalf("expected jwt2 to authenticate after reload: %v", err)
	}
}

func TestReloadConfigRejectsDroppingYAMLTLSKeypair(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	talosEng := talos.NewEngine(st, km)

	tlsDir := t.TempDir()
	cert1, key1 := generateTestTLSCertKey(t, 10)
	certPath := filepath.Join(tlsDir, "tls.crt")
	keyPath := filepath.Join(tlsDir, "tls.key")
	_ = os.WriteFile(certPath, cert1, 0o600)
	_ = os.WriteFile(keyPath, key1, 0o600)

	tlsReloader, err := sigilscrypto.NewServerTLSReloader(sigilscrypto.TLSOptions{
		CertFile: certPath,
		KeyFile:  keyPath,
	}, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloader: %v", err)
	}
	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		ProvisioningToken: "token-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "server.yaml")
	yamlV1 := "tls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\nboot_http:\n  enabled: true\n  provisioning_token: token-v1\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV1), 0o600)

	var initCfg ServerConfigFile
	initCfg.TLS.CertFile = certPath
	initCfg.TLS.KeyFile = keyPath
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.ProvisioningToken = "token-v1"

	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		BootEnabled:      true,
		BootListen:       ":8888",
		Store:            st,
		BootHandler:      bootHandler,
		TLSReloader:      tlsReloader,
		Registry:         reg,
	})
	defer func() { _ = rc.Close() }()

	// Drop BOTH cert_file and key_file on an active YAML-configured TLS listener.
	yamlV2 := "tls:\n  require_client_cert: true\nboot_http:\n  enabled: true\n  provisioning_token: token-v2\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV2), 0o600)

	if reloaded, err := rc.reloadConfig(ctx, false, false); err == nil || reloaded {
		t.Fatalf("expected reloadConfig to fail when both YAML TLS paths are dropped, got reloaded=%v err=%v", reloaded, err)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got != 1 {
		t.Fatalf("expected config reload error counter=1, got %v", got)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 0 {
		t.Fatalf("expected config reload success counter=0, got %v", got)
	}
	// Boot HTTP token MUST remain token-v1 (atomic rejection).
	req := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.Header.Set("X-Sigils-Provisioning-Token", "token-v2")
	rec := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected token-v2 to remain rejected after failed TLS-drop reload, got %d", rec.Code)
	}
}

func TestFSNotifyWatchesCandidateTLSDirectoryAfterFailedReloadWithPollingDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfgDir := t.TempDir()
	tlsDir1 := t.TempDir()
	tlsDir2 := t.TempDir()

	cert1, key1 := generateTestTLSCertKey(t, 10)
	cert2, key2 := generateTestTLSCertKey(t, 48)
	cert1Path := filepath.Join(tlsDir1, "tls.crt")
	key1Path := filepath.Join(tlsDir1, "tls.key")
	_ = os.WriteFile(cert1Path, cert1, 0o600)
	_ = os.WriteFile(key1Path, key1, 0o600)

	cert2Path := filepath.Join(tlsDir2, "tls.crt")
	key2Path := filepath.Join(tlsDir2, "tls.key")
	// Start tlsDir2 with an empty cert file so the initial reload fails.
	_ = os.WriteFile(cert2Path, nil, 0o600)
	_ = os.WriteFile(key2Path, key2, 0o600)

	tlsReloader, err := sigilscrypto.NewServerTLSReloader(sigilscrypto.TLSOptions{
		CertFile: cert1Path,
		KeyFile:  key1Path,
	}, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloader: %v", err)
	}
	prevExp := tlsReloader.LeafNotAfter()

	cfgPath := filepath.Join(cfgDir, "server.yaml")
	yamlV1 := "tls:\n  cert_file: " + cert1Path + "\n  key_file: " + key1Path + "\n"
	writeK8sMountVersion(t, cfgDir, "..v1", map[string][]byte{"server.yaml": []byte(yamlV1)})

	var initCfg ServerConfigFile
	initCfg.TLS.CertFile = cert1Path
	initCfg.TLS.KeyFile = key1Path

	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		Store:            st,
		TLSReloader:      tlsReloader,
		ReloadInterval:   0, // polling disabled: ONLY fsnotify can trigger recovery!
		Debounce:         50 * time.Millisecond,
		Registry:         reg,
	})
	defer func() { _ = rc.Close() }()

	runDone := make(chan error, 1)
	go func() {
		runDone <- rc.Run(ctx)
	}()
	time.Sleep(100 * time.Millisecond)

	// Point server.yaml to tlsDir2 (currently invalid empty cert); reload MUST fail and start watching tlsDir2.
	yamlV2 := "tls:\n  cert_file: " + cert2Path + "\n  key_file: " + key2Path + "\n"
	writeK8sMountVersion(t, cfgDir, "..v2", map[string][]byte{"server.yaml": []byte(yamlV2)})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "error") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got < 1 {
		t.Fatalf("expected initial reload to tlsDir2 to fail with error metric >= 1, got %v", got)
	}

	// Fix tlsDir2/tls.crt WITHOUT touching server.yaml and with ReloadInterval=0.
	// Because tlsDir2 is watched as a candidate directory, fsnotify MUST detect the fix and succeed!
	_ = os.WriteFile(cert2Path, cert2, 0o600)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "success") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 1 {
		t.Fatalf("expected fsnotify on candidate tlsDir2 to trigger recovery reload with polling disabled, got success=%v", got)
	}
	if !tlsReloader.LeafNotAfter().After(prevExp) {
		t.Fatalf("expected TLS leaf expiry to advance after candidate dir recovery: prev=%v cur=%v", prevExp, tlsReloader.LeafNotAfter())
	}
	if watched := tlsReloader.WatchedFiles(); len(watched) != 2 || watched[0] != cert2Path {
		t.Fatalf("expected TLSReloader to watch %s after recovery, got %v", cert2Path, watched)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("reloadController.Run exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("reloadController.Run did not exit on cancel")
	}
}

func TestRunRechecksStartupEditsImmediatelyWithPollingDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	talosEng := talos.NewEngine(st, km)

	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		ProvisioningToken: "token-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	yamlV1 := "boot_http:\n  enabled: true\n  provisioning_token: token-v1\n"
	yamlV2 := "boot_http:\n  enabled: true\n  provisioning_token: token-v2\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV1), 0o600)

	var initCfg ServerConfigFile
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.ProvisioningToken = "token-v1"

	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		BootEnabled:      true,
		BootListen:       ":8888",
		Store:            st,
		BootHandler:      bootHandler,
		ReloadInterval:   0, // polling disabled
		Debounce:         50 * time.Millisecond,
		Registry:         reg,
	})
	defer func() { _ = rc.Close() }()

	// Edit server.yaml BEFORE Run registers fsnotify watches!
	_ = os.WriteFile(cfgPath, []byte(yamlV2), 0o600)

	runDone := make(chan error, 1)
	go func() {
		runDone <- rc.Run(ctx)
	}()

	// Run MUST recheck once immediately after installing watches and apply token-v2!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "success") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 1 {
		t.Fatalf("expected startup recheck in Run to apply pre-Run edit with polling disabled, got success=%v", got)
	}

	req := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.Header.Set("X-Sigils-Provisioning-Token", "token-v2")
	rec := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected token-v2 to be active after startup recheck, got %d", rec.Code)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("reloadController.Run exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("reloadController.Run did not exit on cancel")
	}
}

func TestFSNotifyReRegistersReplacedWatchedDirectoryWithPollingDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	talosEng := talos.NewEngine(st, km)

	bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
		Enabled:           true,
		ProvisioningToken: "token-v1",
	})
	if err != nil {
		t.Fatalf("boothttp.NewHandler: %v", err)
	}

	parentDir := t.TempDir()
	cfgDir := filepath.Join(parentDir, "config")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatalf("MkdirAll cfgDir: %v", err)
	}
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	yamlV1 := "boot_http:\n  enabled: true\n  provisioning_token: token-v1\n"
	yamlV2 := "boot_http:\n  enabled: true\n  provisioning_token: token-v2\n"
	yamlV3 := "boot_http:\n  enabled: true\n  provisioning_token: token-v3\n"
	_ = os.WriteFile(cfgPath, []byte(yamlV1), 0o600)

	var initCfg ServerConfigFile
	initCfg.BootHTTP.Enabled = true
	initCfg.BootHTTP.ProvisioningToken = "token-v1"

	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:       cfgPath,
		InitialCfg:       initCfg,
		InitialConfigRaw: []byte(yamlV1),
		BootEnabled:      true,
		BootListen:       ":8888",
		Store:            st,
		BootHandler:      bootHandler,
		ReloadInterval:   0, // polling disabled
		Debounce:         50 * time.Millisecond,
		Registry:         reg,
	})
	defer func() { _ = rc.Close() }()

	runDone := make(chan error, 1)
	go func() {
		runDone <- rc.Run(ctx)
	}()
	time.Sleep(100 * time.Millisecond)

	// Replace the watched directory itself (rename old away, move replacement into its path).
	replacementDir := filepath.Join(parentDir, "config.next")
	if err := os.MkdirAll(replacementDir, 0o755); err != nil {
		t.Fatalf("MkdirAll replacementDir: %v", err)
	}
	_ = os.WriteFile(filepath.Join(replacementDir, "server.yaml"), []byte(yamlV2), 0o600)
	if err := os.Rename(cfgDir, filepath.Join(parentDir, "config.old")); err != nil {
		t.Fatalf("rename old cfgDir: %v", err)
	}
	if err := os.Rename(replacementDir, cfgDir); err != nil {
		t.Fatalf("rename replacementDir -> cfgDir: %v", err)
	}

	// Wait for v2 reload and watch re-registration on the replacement directory.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "success") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 1 {
		t.Fatalf("expected replacement dir swap to trigger reload (v2), got success=%v", got)
	}

	// Now edit server.yaml INSIDE the replacement directory; watch MUST have been re-registered!
	_ = os.WriteFile(cfgPath, []byte(yamlV3), 0o600)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "success") >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 2 {
		t.Fatalf("expected edit inside replaced directory to trigger reload (v3) with polling disabled, got success=%v", got)
	}

	req := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.Header.Set("X-Sigils-Provisioning-Token", "token-v3")
	rec := httptest.NewRecorder()
	bootHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected token-v3 to be active after edit in replaced directory, got %d", rec.Code)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("reloadController.Run exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("reloadController.Run did not exit on cancel")
	}
}

func TestStartupSubprocessEnricherSurvivesSIGTERMUntilDrainFinishes(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	celEng, _ := inventory.NewCELEngine()

	m := &store.Machine{Name: "drain-node"}
	if err := st.CreateMachine(context.Background(), m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// Simulate cmd/server.go: signalCtx cancels on SIGTERM, while subprocLifeCtx lives until post-drain cleanup.
	signalCtx, cancelSignal := context.WithCancel(context.Background())
	defer cancelSignal()
	subprocLifeCtx, cancelSubprocLife := context.WithCancel(context.Background())
	defer cancelSubprocLife()

	router, rawCleanup, err := buildEnricherRouter(subprocLifeCtx, signalCtx, st, celEng, []EnricherConfig{{
		Name:   "startup-subproc",
		Type:   "subprocess",
		Binary: exe,
		Args:   []string{"-test.run=^TestHelperCmdSubprocessEnricher$", "--"},
		Env:    []string{"SIGILS_TEST_CMD_SUBPROCESS_ENRICHER=startup-v1"},
	}}, nil)
	if err != nil {
		t.Fatalf("buildEnricherRouter: %v", err)
	}
	defer func() {
		cancelSubprocLife()
		_ = rawCleanup()
	}()

	// Cancel signalCtx (simulating SIGTERM during --shutdown-delay / in-flight RPC drain).
	cancelSignal()
	time.Sleep(100 * time.Millisecond)

	// Startup-created subprocess MUST remain alive to serve draining requests.
	res, err := router.EnrichMachine(context.Background(), m.ID, false)
	if err != nil {
		t.Fatalf("EnrichMachine during SIGTERM drain failed (startup subprocess killed prematurely?): %v", err)
	}
	if got := res.Machine.AutoLabels["enricher_version"]; got != "startup-v1" {
		t.Fatalf("expected enricher_version=startup-v1 during drain, got %q", got)
	}

	// Post-drain cleanup MUST terminate the subprocess cleanly.
	cancelSubprocLife()
	if err := rawCleanup(); err != nil {
		t.Fatalf("post-drain cleanup failed: %v", err)
	}
}

func TestReloadConfigReadsConsistentK8sGenerationAcrossDataSwap(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	pubKeyPath := filepath.Join(cfgDir, "jwt.pub")

	pubKey1, _ := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "alice")
	pubKey2, _ := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "alice")
	pubKey3, jwt3 := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "alice")

	makeYAML := func(role string) string {
		return `
auth:
  jwt_issuers:
    - name: internal
      mode: static_keys
      issuer: https://issuer.local
      public_key_file: ` + pubKeyPath + `
      allowed_algs: ["ES384"]
  policies:
    - name: alice-policy
      issuer: https://issuer.local
      subject: alice
      management_roles: ["` + role + `"]
`
	}

	writeK8sMountVersion(t, cfgDir, "..v1", map[string][]byte{
		"server.yaml": []byte(makeYAML("admin")),
		"jwt.pub":     pubKey1,
	})

	rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, nil, nil)
	if err != nil {
		t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
	}
	startupAuth, err := materializeAuthConfig(initCfg.Auth, initialFiles)
	if err != nil {
		t.Fatalf("materializeAuthConfig: %v", err)
	}
	chain, err := auth.NewChain(ctx, st, startupAuth)
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}
	authz, err := auth.NewAuthorizer(st, initCfg.Auth.Policies)
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	authz.BindChain(chain)

	rc := newReloadController(reloadControllerConfig{
		ConfigFile:          cfgPath,
		InitialCfg:          initCfg,
		InitialConfigRaw:    rawV1,
		InitialWatchedFiles: initialFiles,
		Store:               st,
		Chain:               chain,
		Authorizer:          authz,
	})
	defer func() { _ = rc.Close() }()

	// Stage v2 (alice=admin, pubKey2), then swap ..data to v3 (alice=viewer, pubKey3)
	// immediately after reloadConfig reads v2/server.yaml and before it reads jwt.pub!
	writeK8sMountVersion(t, cfgDir, "..v2", map[string][]byte{
		"server.yaml": []byte(makeYAML("admin")),
		"jwt.pub":     pubKey2,
	})
	swapped := false
	rc.afterConfigRead = func() {
		if !swapped {
			swapped = true
			writeK8sMountVersion(t, cfgDir, "..v3", map[string][]byte{
				"server.yaml": []byte(makeYAML("viewer")),
				"jwt.pub":     pubKey3,
			})
		}
	}

	reloaded, err := rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("reloadConfig across ..data swap: reloaded=%v err=%v", reloaded, err)
	}

	// Consistent v3 generation MUST be published: jwt3 authenticates alice as viewer ONLY,
	// NEVER combining pubKey3 with v2's admin policy!
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+jwt3)
	p, err := chain.Authenticate(ctx, hdr)
	if err != nil {
		t.Fatalf("expected jwt3 to authenticate under consistent v3 generation: %v", err)
	}
	if err := authz.AuthorizeRPC(ctx, p, "/sigils.v1.AuthService/ListAuditEvents"); err == nil {
		t.Fatalf("torn ..data generation allowed viewer alice to pass admin-only ListAuditEvents!")
	}
}

func TestReloadConfigRejectsEmptyYAMLAndPreservesBootHTTPGuards(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		content string
	}{
		{name: "zero-byte truncated file", content: ""},
		{name: "whitespace-only file", content: "   \n\t\n"},
		{name: "comment-only file", content: "# truncated config\n"},
		{name: "empty YAML document marker", content: "---\n"},
		{name: "empty YAML mapping", content: "{}\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = st.Close() }()
			km, _ := sigilscrypto.NewEphemeralKeyManager()
			talosEng := talos.NewEngine(st, km)

			bootHandler, err := boothttp.NewHandler(st, talosEng, boothttp.Options{
				Enabled:           true,
				CIDRAllowlist:     []string{"10.0.0.0/8"},
				ProvisioningToken: "secret-v1",
			})
			if err != nil {
				t.Fatalf("boothttp.NewHandler: %v", err)
			}

			cfgPath := filepath.Join(t.TempDir(), "server.yaml")
			yamlV1 := "boot_http:\n  cidr_allowlist: [\"10.0.0.0/8\"]\n  provisioning_token: secret-v1\n"
			_ = os.WriteFile(cfgPath, []byte(yamlV1), 0o600)

			var initCfg ServerConfigFile
			initCfg.BootHTTP.CIDRAllowlist = []string{"10.0.0.0/8"}
			initCfg.BootHTTP.ProvisioningToken = "secret-v1"

			reg := prometheus.NewRegistry()
			rc := newReloadController(reloadControllerConfig{
				ConfigFile:       cfgPath,
				InitialCfg:       initCfg,
				InitialConfigRaw: []byte(yamlV1),
				Overrides:        reloadCLIOverrides{bootListenPin: true}, // --boot-http-listen active
				BootEnabled:      true,
				BootListen:       ":8888",
				Store:            st,
				BootHandler:      bootHandler,
				Registry:         reg,
			})
			defer func() { _ = rc.Close() }()

			_ = os.WriteFile(cfgPath, []byte(tc.content), 0o600)
			if reloaded, err := rc.reloadConfig(ctx, false, false); err == nil || reloaded {
				t.Fatalf("expected reloadConfig to reject %s, got reloaded=%v err=%v", tc.name, reloaded, err)
			}
			if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got != 1 {
				t.Fatalf("expected error counter=1, got %v", got)
			}
			if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 0 {
				t.Fatalf("expected success counter=0, got %v", got)
			}

			// Provisioning token and CIDR guards MUST remain active.
			reqNoTok := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
			reqNoTok.RemoteAddr = "10.0.0.5:1234"
			recNoTok := httptest.NewRecorder()
			bootHandler.ServeHTTP(recNoTok, reqNoTok)
			if recNoTok.Code != http.StatusUnauthorized {
				t.Fatalf("empty YAML stripped provisioning token guard: got status %d, want 401", recNoTok.Code)
			}
			reqBadIP := httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
			reqBadIP.RemoteAddr = "192.168.1.5:1234"
			reqBadIP.Header.Set("X-Sigils-Provisioning-Token", "secret-v1")
			recBadIP := httptest.NewRecorder()
			bootHandler.ServeHTTP(recBadIP, reqBadIP)
			if recBadIP.Code != http.StatusForbidden {
				t.Fatalf("empty YAML stripped CIDR guard: got status %d, want 403", recBadIP.Code)
			}
		})
	}
}

func TestReloadConfigRejectsUnknownFieldsAndMultipleYAMLDocuments(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name    string
		content string
	}{
		{
			name:    "unknown reconcile field",
			content: "reconcile:\n  disabled_typo: true\n",
		},
		{
			name:    "unknown top-level key",
			content: "reconcile:\n  disabled: true\nunknown_section:\n  enabled: true\n",
		},
		{
			name:    "second YAML document with content",
			content: "reconcile:\n  disabled: true\n---\nreconcile:\n  disabled: false\n",
		},
		{
			name:    "trailing second document separator",
			content: "reconcile:\n  disabled: true\n---\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "server.yaml")
			yamlV1 := "reconcile:\n  disabled: true\n"
			if err := os.WriteFile(cfgPath, []byte(yamlV1), 0o600); err != nil {
				t.Fatalf("WriteFile v1: %v", err)
			}

			var initCfg ServerConfigFile
			initCfg.Reconcile.Disabled = true

			reconcileCh := make(chan local.ReconcileSettings, 4)
			reg := prometheus.NewRegistry()
			rc := newReloadController(reloadControllerConfig{
				ConfigFile:         cfgPath,
				InitialCfg:         initCfg,
				InitialConfigRaw:   []byte(yamlV1),
				ActiveExecutorMode: "local",
				ReconcileUpdates:   reconcileCh,
				Registry:           reg,
			})
			defer func() { _ = rc.Close() }()

			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("WriteFile candidate: %v", err)
			}
			if reloaded, err := rc.reloadConfig(ctx, false, false); err == nil || reloaded {
				t.Fatalf("expected reloadConfig to reject %s, got reloaded=%v err=%v", tc.name, reloaded, err)
			}
			if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got != 1 {
				t.Fatalf("expected error counter=1, got %v", got)
			}
			if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 0 {
				t.Fatalf("expected success counter=0, got %v", got)
			}
			select {
			case upd := <-reconcileCh:
				t.Fatalf("rejected config unexpectedly published reconcile update %+v", upd)
			default:
			}
		})
	}
}

func TestReloadConfigReadsConsistentGenerationAcrossYAMLAndServerTLS(t *testing.T) {
	ctx := context.Background()

	mountDir := t.TempDir()
	cfgPath := filepath.Join(mountDir, "server.yaml")
	certPath := filepath.Join(mountDir, "tls.crt")
	keyPath := filepath.Join(mountDir, "tls.key")

	cert1, key1 := generateTestTLSCertKey(t, 12)
	cert2, key2 := generateTestTLSCertKey(t, 36)
	cert3, key3 := generateTestTLSCertKey(t, 72)

	makeYAML := func(disabled bool, interval string) []byte {
		val := "false"
		if disabled {
			val = "true"
		}
		return []byte("reconcile:\n  disabled: " + val + "\n  interval: " + interval + "\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
	}

	writeK8sMountVersion(t, mountDir, "..v1", map[string][]byte{
		"server.yaml": makeYAML(false, "30s"),
		"tls.crt":     cert1,
		"tls.key":     key1,
	})

	extraTLSFn := func(cfg ServerConfigFile) []string {
		return candidateTLSFiles(cfg.TLS, reloadCLIOverrides{})
	}
	rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, extraTLSFn, nil)
	if err != nil {
		t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
	}
	initTLSOpts, err := resolveTLSOptions(initCfg.TLS, reloadCLIOverrides{})
	if err != nil || initTLSOpts == nil {
		t.Fatalf("resolveTLSOptions v1: opts=%v err=%v", initTLSOpts, err)
	}
	prepV1, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, initialFiles[certPath], initialFiles[keyPath], nil)
	if err != nil {
		t.Fatalf("PrepareServerTLSFromBytes v1: %v", err)
	}
	tlsReloader, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV1, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloaderFromPrepared v1: %v", err)
	}

	// Capture expected leaf NotAfter for cert3 so we can verify generation 3 was published.
	prepV3, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, cert3, key3, nil)
	if err != nil {
		t.Fatalf("PrepareServerTLSFromBytes v3: %v", err)
	}
	tlsV3Ref, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV3, nil)
	if err != nil {
		t.Fatalf("NewServerTLSReloaderFromPrepared v3: %v", err)
	}
	wantV3NotAfter := tlsV3Ref.LeafNotAfter()

	reconcileCh := make(chan local.ReconcileSettings, 4)
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:          cfgPath,
		InitialCfg:          initCfg,
		InitialConfigRaw:    rawV1,
		InitialWatchedFiles: initialFiles,
		TLSReloader:         tlsReloader,
		ActiveExecutorMode:  "local",
		ReconcileUpdates:    reconcileCh,
	})
	defer func() { _ = rc.Close() }()

	// Stage v2 (reconcile.disabled=true, interval=30s, cert2), then swap ..data to v3
	// (reconcile.disabled=false, interval=15s, cert3) immediately after reloadConfig reads
	// v2/server.yaml and before it reads tls.crt/tls.key.
	writeK8sMountVersion(t, mountDir, "..v2", map[string][]byte{
		"server.yaml": makeYAML(true, "30s"),
		"tls.crt":     cert2,
		"tls.key":     key2,
	})
	swapped := false
	rc.afterConfigRead = func() {
		if !swapped {
			swapped = true
			writeK8sMountVersion(t, mountDir, "..v3", map[string][]byte{
				"server.yaml": makeYAML(false, "15s"),
				"tls.crt":     cert3,
				"tls.key":     key3,
			})
		}
	}

	reloaded, err := rc.reloadConfig(ctx, false, false)
	if err != nil || !reloaded {
		t.Fatalf("reloadConfig across YAML+TLS ..data swap: reloaded=%v err=%v", reloaded, err)
	}

	// Consistent v3 generation MUST be published: reconcile.disabled=false & interval=15s paired
	// with cert3, NEVER v2's reconcile.disabled=true paired with v3's cert3!
	select {
	case upd := <-reconcileCh:
		if upd.Disabled || upd.Interval != 15*time.Second {
			t.Fatalf("torn ..data generation published %+v alongside v3 certificate, want disabled=false interval=15s", upd)
		}
	default:
		t.Fatalf("expected reconcile update for consistent v3 generation")
	}
	if got := tlsReloader.LeafNotAfter(); !got.Equal(wantV3NotAfter) {
		t.Fatalf("expected v3 certificate LeafNotAfter=%v, got %v", wantV3NotAfter, got)
	}
}

func TestReloadConfigRejectsInvalidLifecycleDurationsTable(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name         string
		yamlContent  string
		executorMode string
		overrides    reloadCLIOverrides
		wantErr      bool
	}{
		{
			name:        "invalid server.shutdown_timeout",
			yamlContent: "server:\n  shutdown_timeout: bad\n",
			wantErr:     true,
		},
		{
			name:        "negative server.shutdown_delay",
			yamlContent: "server:\n  shutdown_delay: -5s\n",
			wantErr:     true,
		},
		{
			name:        "invalid server.reload_interval",
			yamlContent: "server:\n  reload_interval: nope\n",
			wantErr:     true,
		},
		{
			name:         "invalid reconcile.interval rejected even with CLI override",
			yamlContent:  "reconcile:\n  interval: bad\n",
			executorMode: "local",
			overrides:    reloadCLIOverrides{reconcileIntervalChanged: true, flagReconcileInterval: 15 * time.Second},
			wantErr:      true,
		},
		{
			name:         "non-positive reconcile.interval rejected in grpc mode",
			yamlContent:  "reconcile:\n  interval: 0s\n",
			executorMode: "grpc",
			overrides: reloadCLIOverrides{
				executorModeChanged:  true,
				flagExecutorMode:     "grpc",
				flagExecutorEndpoint: "http://127.0.0.1:9999",
				flagExecutorIssuer:   "https://exec.local",
				flagExecutorSubject:  "worker-1",
			},
			wantErr: true,
		},
		{
			name:        "valid lifecycle durations accepted",
			yamlContent: "server:\n  shutdown_timeout: 30s\n  shutdown_delay: 5s\n  reload_interval: 15s\n",
			wantErr:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "server.yaml")
			yamlV1 := "reconcile:\n  disabled: false\n"
			if err := os.WriteFile(cfgPath, []byte(yamlV1), 0o600); err != nil {
				t.Fatalf("WriteFile v1: %v", err)
			}

			mode := tc.executorMode
			if mode == "" {
				mode = "local"
			}
			reg := prometheus.NewRegistry()
			rc := newReloadController(reloadControllerConfig{
				ConfigFile:         cfgPath,
				InitialCfg:         ServerConfigFile{},
				InitialConfigRaw:   []byte(yamlV1),
				Overrides:          tc.overrides,
				ActiveExecutorMode: mode,
				Registry:           reg,
			})
			defer func() { _ = rc.Close() }()

			if err := os.WriteFile(cfgPath, []byte(tc.yamlContent), 0o600); err != nil {
				t.Fatalf("WriteFile candidate: %v", err)
			}
			reloaded, err := rc.reloadConfig(ctx, false, false)
			if tc.wantErr {
				if err == nil || reloaded {
					t.Fatalf("expected reloadConfig error for %s, got reloaded=%v err=%v", tc.name, reloaded, err)
				}
				if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got != 1 {
					t.Fatalf("expected error counter=1, got %v", got)
				}
				if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 0 {
					t.Fatalf("expected success counter=0, got %v", got)
				}
				return
			}
			if err != nil || !reloaded {
				t.Fatalf("expected valid lifecycle durations to reload cleanly, got reloaded=%v err=%v", reloaded, err)
			}
			if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 1 {
				t.Fatalf("expected success counter=1, got %v", got)
			}
		})
	}
}

func TestRecheckCoordinatesTLSWithConfigReload(t *testing.T) {
	t.Run("rejected config update does not install new TLS certificate", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mountDir := t.TempDir()
		cfgPath := filepath.Join(mountDir, "server.yaml")
		certPath := filepath.Join(mountDir, "tls.crt")
		keyPath := filepath.Join(mountDir, "tls.key")

		cert1, key1 := generateTestTLSCertKey(t, 12)
		cert2, key2 := generateTestTLSCertKey(t, 48)

		yamlV1 := []byte("reconcile:\n  disabled: false\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
		writeK8sMountVersion(t, mountDir, "..v1", map[string][]byte{
			"server.yaml": yamlV1,
			"tls.crt":     cert1,
			"tls.key":     key1,
		})

		extraTLSFn := func(cfg ServerConfigFile) []string {
			return candidateTLSFiles(cfg.TLS, reloadCLIOverrides{})
		}
		rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, extraTLSFn, nil)
		if err != nil {
			t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
		}
		initTLSOpts, err := resolveTLSOptions(initCfg.TLS, reloadCLIOverrides{})
		if err != nil || initTLSOpts == nil {
			t.Fatalf("resolveTLSOptions v1: opts=%v err=%v", initTLSOpts, err)
		}
		prepV1, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, initialFiles[certPath], initialFiles[keyPath], nil)
		if err != nil {
			t.Fatalf("PrepareServerTLSFromBytes v1: %v", err)
		}
		tlsReloader, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV1, nil)
		if err != nil {
			t.Fatalf("NewServerTLSReloaderFromPrepared v1: %v", err)
		}
		wantV1NotAfter := tlsReloader.LeafNotAfter()

		reg := prometheus.NewRegistry()
		rc := newReloadController(reloadControllerConfig{
			ConfigFile:          cfgPath,
			InitialCfg:          initCfg,
			InitialConfigRaw:    rawV1,
			InitialWatchedFiles: initialFiles,
			TLSReloader:         tlsReloader,
			ActiveExecutorMode:  "local",
			ReloadInterval:      0,
			Debounce:            25 * time.Millisecond,
			Registry:            reg,
		})
		defer func() { _ = rc.Close() }()

		runDone := make(chan error, 1)
		go func() { runDone <- rc.Run(ctx) }()
		time.Sleep(100 * time.Millisecond)

		// Swap ..data to v2 with an invalid config update AND a valid new certificate.
		yamlV2Bad := []byte("server:\n  shutdown_timeout: bad\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
		writeK8sMountVersion(t, mountDir, "..v2", map[string][]byte{
			"server.yaml": yamlV2Bad,
			"tls.crt":     cert2,
			"tls.key":     key2,
		})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if counterMetricValue(t, reg, "sigils_config_reloads_total", "error") >= 1 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got < 1 {
			t.Fatalf("expected config reload error >= 1, got %v", got)
		}
		if got := tlsReloader.LeafNotAfter(); !got.Equal(wantV1NotAfter) {
			t.Fatalf("rejected config update installed new TLS certificate: got=%v want=%v", got, wantV1NotAfter)
		}
		if got := counterMetricValue(t, reg, "sigils_tls_reloads_total", "success"); got != 0 {
			t.Fatalf("expected tls reload success counter=0 after rejected config, got %v", got)
		}

		cancel()
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("Run exited with error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Run did not exit on cancel")
		}
	})

	t.Run("concurrent volume swap after config reload does not mix generations", func(t *testing.T) {
		ctx := context.Background()

		mountDir := t.TempDir()
		cfgPath := filepath.Join(mountDir, "server.yaml")
		certPath := filepath.Join(mountDir, "tls.crt")
		keyPath := filepath.Join(mountDir, "tls.key")

		cert1, key1 := generateTestTLSCertKey(t, 12)
		cert2, key2 := generateTestTLSCertKey(t, 36)
		cert3, key3 := generateTestTLSCertKey(t, 72)

		makeYAML := func(disabled bool, interval string) []byte {
			val := "false"
			if disabled {
				val = "true"
			}
			return []byte("reconcile:\n  disabled: " + val + "\n  interval: " + interval + "\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
		}

		writeK8sMountVersion(t, mountDir, "..v1", map[string][]byte{
			"server.yaml": makeYAML(false, "30s"),
			"tls.crt":     cert1,
			"tls.key":     key1,
		})

		extraTLSFn := func(cfg ServerConfigFile) []string {
			return candidateTLSFiles(cfg.TLS, reloadCLIOverrides{})
		}
		rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, extraTLSFn, nil)
		if err != nil {
			t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
		}
		initTLSOpts, err := resolveTLSOptions(initCfg.TLS, reloadCLIOverrides{})
		if err != nil || initTLSOpts == nil {
			t.Fatalf("resolveTLSOptions v1: opts=%v err=%v", initTLSOpts, err)
		}
		prepV1, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, initialFiles[certPath], initialFiles[keyPath], nil)
		if err != nil {
			t.Fatalf("PrepareServerTLSFromBytes v1: %v", err)
		}
		tlsReloader, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV1, nil)
		if err != nil {
			t.Fatalf("NewServerTLSReloaderFromPrepared v1: %v", err)
		}

		prepV2, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, cert2, key2, nil)
		if err != nil {
			t.Fatalf("PrepareServerTLSFromBytes v2: %v", err)
		}
		v2Ref, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV2, nil)
		if err != nil {
			t.Fatalf("NewServerTLSReloaderFromPrepared v2: %v", err)
		}
		wantV2NotAfter := v2Ref.LeafNotAfter()

		prepV3, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, cert3, key3, nil)
		if err != nil {
			t.Fatalf("PrepareServerTLSFromBytes v3: %v", err)
		}
		v3Ref, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV3, nil)
		if err != nil {
			t.Fatalf("NewServerTLSReloaderFromPrepared v3: %v", err)
		}
		wantV3NotAfter := v3Ref.LeafNotAfter()

		reconcileCh := make(chan local.ReconcileSettings, 4)
		rc := newReloadController(reloadControllerConfig{
			ConfigFile:          cfgPath,
			InitialCfg:          initCfg,
			InitialConfigRaw:    rawV1,
			InitialWatchedFiles: initialFiles,
			TLSReloader:         tlsReloader,
			ActiveExecutorMode:  "local",
			ReconcileUpdates:    reconcileCh,
		})
		defer func() { _ = rc.Close() }()

		// Stage v2, and swap ..data to v3 immediately after reloadConfig completes inside recheck.
		writeK8sMountVersion(t, mountDir, "..v2", map[string][]byte{
			"server.yaml": makeYAML(true, "30s"),
			"tls.crt":     cert2,
			"tls.key":     key2,
		})
		var swapped atomic.Bool
		rc.afterConfigReload = func() {
			if swapped.CompareAndSwap(false, true) {
				writeK8sMountVersion(t, mountDir, "..v3", map[string][]byte{
					"server.yaml": makeYAML(false, "15s"),
					"tls.crt":     cert3,
					"tls.key":     key3,
				})
			}
		}

		// First recheck MUST publish v2 config paired with v2 cert (never v2 config + v3 cert).
		rc.recheck(ctx, nil, false)
		select {
		case upd := <-reconcileCh:
			if !upd.Disabled || upd.Interval != 30*time.Second {
				t.Fatalf("expected v2 reconcile update (disabled=true, 30s), got %+v", upd)
			}
		default:
			t.Fatalf("expected v2 reconcile update")
		}
		if got := tlsReloader.LeafNotAfter(); !got.Equal(wantV2NotAfter) {
			t.Fatalf("recheck mixed v2 config with v3 TLS certificate: got=%v want=%v", got, wantV2NotAfter)
		}

		// Next recheck advances BOTH config and TLS atomically to v3.
		rc.recheck(ctx, nil, false)
		select {
		case upd := <-reconcileCh:
			if upd.Disabled || upd.Interval != 15*time.Second {
				t.Fatalf("expected v3 reconcile update (disabled=false, 15s), got %+v", upd)
			}
		default:
			t.Fatalf("expected v3 reconcile update")
		}
		if got := tlsReloader.LeafNotAfter(); !got.Equal(wantV3NotAfter) {
			t.Fatalf("expected v3 TLS certificate after next recheck: got=%v want=%v", got, wantV3NotAfter)
		}
	})

	t.Run("independent TLS rotation with unchanged config still reloads via Run", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mountDir := t.TempDir()
		cfgPath := filepath.Join(mountDir, "server.yaml")
		certPath := filepath.Join(mountDir, "tls.crt")
		keyPath := filepath.Join(mountDir, "tls.key")

		cert1, key1 := generateTestTLSCertKey(t, 12)
		cert2, key2 := generateTestTLSCertKey(t, 60)

		yamlV1 := []byte("reconcile:\n  disabled: false\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
		writeK8sMountVersion(t, mountDir, "..v1", map[string][]byte{
			"server.yaml": yamlV1,
			"tls.crt":     cert1,
			"tls.key":     key1,
		})

		extraTLSFn := func(cfg ServerConfigFile) []string {
			return candidateTLSFiles(cfg.TLS, reloadCLIOverrides{})
		}
		rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, extraTLSFn, nil)
		if err != nil {
			t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
		}
		initTLSOpts, err := resolveTLSOptions(initCfg.TLS, reloadCLIOverrides{})
		if err != nil || initTLSOpts == nil {
			t.Fatalf("resolveTLSOptions v1: opts=%v err=%v", initTLSOpts, err)
		}
		prepV1, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, initialFiles[certPath], initialFiles[keyPath], nil)
		if err != nil {
			t.Fatalf("PrepareServerTLSFromBytes v1: %v", err)
		}
		tlsReloader, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV1, nil)
		if err != nil {
			t.Fatalf("NewServerTLSReloaderFromPrepared v1: %v", err)
		}
		prevNotAfter := tlsReloader.LeafNotAfter()

		reg := prometheus.NewRegistry()
		rc := newReloadController(reloadControllerConfig{
			ConfigFile:          cfgPath,
			InitialCfg:          initCfg,
			InitialConfigRaw:    rawV1,
			InitialWatchedFiles: initialFiles,
			TLSReloader:         tlsReloader,
			ActiveExecutorMode:  "local",
			ReloadInterval:      0,
			Debounce:            25 * time.Millisecond,
			Registry:            reg,
		})
		defer func() { _ = rc.Close() }()

		runDone := make(chan error, 1)
		go func() { runDone <- rc.Run(ctx) }()
		time.Sleep(100 * time.Millisecond)

		// Rotate only tls.crt/tls.key while keeping server.yaml identical.
		writeK8sMountVersion(t, mountDir, "..v2", map[string][]byte{
			"server.yaml": yamlV1,
			"tls.crt":     cert2,
			"tls.key":     key2,
		})

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if counterMetricValue(t, reg, "sigils_tls_reloads_total", "success") >= 1 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if got := counterMetricValue(t, reg, "sigils_tls_reloads_total", "success"); got < 1 {
			t.Fatalf("expected independent TLS reload success >= 1, got %v", got)
		}
		if !tlsReloader.LeafNotAfter().After(prevNotAfter) {
			t.Fatalf("expected TLS leaf expiry to advance: prev=%v cur=%v", prevNotAfter, tlsReloader.LeafNotAfter())
		}
		if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got != 0 {
			t.Fatalf("expected config reload success=0 for TLS-only rotation, got %v", got)
		}

		cancel()
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("Run exited with error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("Run did not exit on cancel")
		}
	})
}

func TestRunRechecksImmediatelyAfterRegisteringNewWatchDir(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfgDir := t.TempDir()
	newKeyDir := t.TempDir() // Not watched initially!
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	pubKey1Path := filepath.Join(cfgDir, "jwt1.pub")
	pubKey2Path := filepath.Join(newKeyDir, "jwt2.pub")

	pubKey1, _ := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "alice")
	pubKey2, jwt2 := generateTestECDSAKeyAndJWT(t, "https://issuer.local", "bob")

	if err := os.WriteFile(pubKey1Path, pubKey1, 0o600); err != nil {
		t.Fatalf("WriteFile jwt1.pub: %v", err)
	}
	makeYAML := func(keyPath string) []byte {
		return []byte(`
auth:
  jwt_issuers:
    - name: internal
      mode: static_keys
      issuer: https://issuer.local
      public_key_file: ` + keyPath + `
      allowed_algs: ["ES384"]
`)
	}
	if err := os.WriteFile(cfgPath, makeYAML(pubKey1Path), 0o600); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}

	rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, nil, nil)
	if err != nil {
		t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
	}
	startupAuth, err := materializeAuthConfig(initCfg.Auth, initialFiles)
	if err != nil {
		t.Fatalf("materializeAuthConfig: %v", err)
	}
	chain, err := auth.NewChain(ctx, st, startupAuth)
	if err != nil {
		t.Fatalf("auth.NewChain: %v", err)
	}

	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:          cfgPath,
		InitialCfg:          initCfg,
		InitialConfigRaw:    rawV1,
		InitialWatchedFiles: initialFiles,
		Store:               st,
		Chain:               chain,
		ReloadInterval:      0, // Polling disabled: relies solely on watch + immediate post-watch recheck.
		Debounce:            25 * time.Millisecond,
		Registry:            reg,
	})
	defer func() { _ = rc.Close() }()

	// Arm a hook that creates newKeyDir/jwt2.pub in the exact race window between the
	// failed read of v2 and syncWatchedDirs registering newKeyDir with fsnotify.
	var v2Written atomic.Bool
	var key2Created atomic.Bool
	rc.beforeWatchSync = func() {
		if v2Written.Load() && key2Created.CompareAndSwap(false, true) {
			_ = os.WriteFile(pubKey2Path, pubKey2, 0o600)
		}
	}

	runDone := make(chan error, 1)
	go func() { runDone <- rc.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)

	// Update server.yaml to reference the missing file in the unwatched directory.
	v2Written.Store(true)
	if err := os.WriteFile(cfgPath, makeYAML(pubKey2Path), 0o600); err != nil {
		t.Fatalf("WriteFile v2: %v", err)
	}

	// Without a post-watch recheck, jwt2.pub was created before watcher.Add(newKeyDir)
	// and Run() with ReloadInterval=0 would stay stale forever.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if counterMetricValue(t, reg, "sigils_config_reloads_total", "success") >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 1 {
		t.Fatalf("expected post-watch recheck to apply config after jwt2.pub appeared before watcher.Add, got success=%v", got)
	}

	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+jwt2)
	if _, err := chain.Authenticate(ctx, hdr); err != nil {
		t.Fatalf("expected jwt2 to authenticate after post-watch recheck: %v", err)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Run did not exit on cancel")
	}
}

func TestRunBoundedDebounceAppliesReloadUnderContinuousUnrelatedWrites(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "server.yaml")
	noisePath := filepath.Join(cfgDir, "unrelated.log")

	yamlV1 := "reconcile:\n  disabled: false\n"
	if err := os.WriteFile(cfgPath, []byte(yamlV1), 0o600); err != nil {
		t.Fatalf("WriteFile v1: %v", err)
	}

	reconcileCh := make(chan local.ReconcileSettings, 4)
	reg := prometheus.NewRegistry()
	rc := newReloadController(reloadControllerConfig{
		ConfigFile:         cfgPath,
		InitialCfg:         ServerConfigFile{},
		InitialConfigRaw:   []byte(yamlV1),
		ActiveExecutorMode: "local",
		ReconcileUpdates:   reconcileCh,
		ReloadInterval:     0, // Polling disabled: relies solely on fsnotify + bounded debounce.
		Debounce:           100 * time.Millisecond,
		MaxDebounce:        250 * time.Millisecond,
		Registry:           reg,
	})
	defer func() { _ = rc.Close() }()

	runDone := make(chan error, 1)
	go func() { runDone <- rc.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)

	// Continuously write to an unrelated file in the watched directory every 20ms (< 100ms debounce).
	noiseCtx, stopNoise := context.WithCancel(ctx)
	noiseDone := make(chan struct{})
	go func() {
		defer close(noiseDone)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for i := 0; ; i++ {
			select {
			case <-noiseCtx.Done():
				return
			case <-ticker.C:
				_ = os.WriteFile(noisePath, []byte("log-line\n"), 0o600)
			}
		}
	}()
	defer func() {
		stopNoise()
		<-noiseDone
	}()

	// Let unrelated writes start flowing, then update server.yaml while noise continues.
	time.Sleep(60 * time.Millisecond)
	if err := os.WriteFile(cfgPath, []byte("reconcile:\n  disabled: true\n"), 0o600); err != nil {
		t.Fatalf("WriteFile v2: %v", err)
	}

	// Reload MUST fire within the bounded max-debounce window while unrelated writes are still active.
	select {
	case upd := <-reconcileCh:
		if !upd.Disabled {
			t.Fatalf("expected reconcile.disabled=true after reload, got %+v", upd)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("continuous unrelated writes starved config reload beyond max debounce bound")
	}

	stopNoise()
	<-noiseDone
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Run did not exit on cancel")
	}
	if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "success"); got < 1 {
		t.Fatalf("expected config reload success >= 1, got %v", got)
	}
}

func TestReloadConfigRecordsTLSErrorMetricOnCorruptCertAcrossPaths(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name            string
		force           bool
		modifyYAML      bool
		wantConfigError float64
		wantTLSError    float64
	}{
		{
			name:            "SIGHUP force reload with corrupt cert",
			force:           true,
			modifyYAML:      false,
			wantConfigError: 1,
			wantTLSError:    1,
		},
		{
			name:            "simultaneous YAML update with corrupt cert",
			force:           false,
			modifyYAML:      true,
			wantConfigError: 1,
			wantTLSError:    1,
		},
		{
			name:            "unchanged YAML with corrupt cert",
			force:           false,
			modifyYAML:      false,
			wantConfigError: 0,
			wantTLSError:    1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mountDir := t.TempDir()
			cfgPath := filepath.Join(mountDir, "server.yaml")
			certPath := filepath.Join(mountDir, "tls.crt")
			keyPath := filepath.Join(mountDir, "tls.key")

			cert1, key1 := generateTestTLSCertKey(t, 24)
			yamlV1 := []byte("reconcile:\n  disabled: false\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
			writeK8sMountVersion(t, mountDir, "..v1", map[string][]byte{
				"server.yaml": yamlV1,
				"tls.crt":     cert1,
				"tls.key":     key1,
			})

			extraTLSFn := func(cfg ServerConfigFile) []string {
				return candidateTLSFiles(cfg.TLS, reloadCLIOverrides{})
			}
			rawV1, initCfg, _, initialFiles, err := readConsistentConfigSnapshot(cfgPath, extraTLSFn, nil)
			if err != nil {
				t.Fatalf("readConsistentConfigSnapshot v1: %v", err)
			}
			initTLSOpts, err := resolveTLSOptions(initCfg.TLS, reloadCLIOverrides{})
			if err != nil || initTLSOpts == nil {
				t.Fatalf("resolveTLSOptions v1: opts=%v err=%v", initTLSOpts, err)
			}
			prepV1, err := sigilscrypto.PrepareServerTLSFromBytes(*initTLSOpts, initialFiles[certPath], initialFiles[keyPath], nil)
			if err != nil {
				t.Fatalf("PrepareServerTLSFromBytes v1: %v", err)
			}
			tlsReloader, err := sigilscrypto.NewServerTLSReloaderFromPrepared(prepV1, nil)
			if err != nil {
				t.Fatalf("NewServerTLSReloaderFromPrepared v1: %v", err)
			}
			wantNotAfter := tlsReloader.LeafNotAfter()

			reg := prometheus.NewRegistry()
			rc := newReloadController(reloadControllerConfig{
				ConfigFile:          cfgPath,
				InitialCfg:          initCfg,
				InitialConfigRaw:    rawV1,
				InitialWatchedFiles: initialFiles,
				TLSReloader:         tlsReloader,
				ActiveExecutorMode:  "local",
				Registry:            reg,
			})
			defer func() { _ = rc.Close() }()

			nextYAML := yamlV1
			if tc.modifyYAML {
				nextYAML = []byte("reconcile:\n  disabled: true\ntls:\n  cert_file: " + certPath + "\n  key_file: " + keyPath + "\n")
			}
			writeK8sMountVersion(t, mountDir, "..v2", map[string][]byte{
				"server.yaml": nextYAML,
				"tls.crt":     []byte("-----BEGIN CERTIFICATE-----\ncorrupt-data\n-----END CERTIFICATE-----\n"),
				"tls.key":     key1,
			})

			rc.recheck(ctx, nil, tc.force)

			if got := counterMetricValue(t, reg, "sigils_tls_reloads_total", "error"); got != tc.wantTLSError {
				t.Fatalf("sigils_tls_reloads_total{result=error}: got %v, want %v", got, tc.wantTLSError)
			}
			if got := counterMetricValue(t, reg, "sigils_config_reloads_total", "error"); got != tc.wantConfigError {
				t.Fatalf("sigils_config_reloads_total{result=error}: got %v, want %v", got, tc.wantConfigError)
			}
			if got := tlsReloader.LeafNotAfter(); !got.Equal(wantNotAfter) {
				t.Fatalf("expected LKG TLS cert to remain active: got=%v want=%v", got, wantNotAfter)
			}
		})
	}
}
