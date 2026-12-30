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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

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
		ConfigFile:         cfgPath,
		InitialCfg:         initCfg,
		BootstrapTokens:    bootstrapTokens,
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
