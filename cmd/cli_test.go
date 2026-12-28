package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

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
		authz := auth.NewAuthorizer(st, nil)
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
		mux := api.NewMux(svcs, connect.WithInterceptors(auth.NewConnectInterceptor(chain, authz, auditLogger)))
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
	tmpSrvDir := t.TempDir()
	root = NewRoot(slog.Default(), prometheus.NewRegistry())
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{
		"server",
		"--sqlite", filepath.Join(tmpSrvDir, "s.db"),
		"--key-file", filepath.Join(tmpSrvDir, "s.key"),
	})
	if err := root.Execute(); err == nil {
		t.Fatalf("expected `sigils server` without TLS or --h2c/--bootstrap to fail closed")
	}

	root = NewRoot(slog.Default(), prometheus.NewRegistry())
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{
		"server",
		"--sqlite", filepath.Join(tmpSrvDir, "s2.db"),
		"--key-file", filepath.Join(tmpSrvDir, "s2.key"),
		"--tls-cert", "/tmp/only-cert.pem",
	})
	if err := root.Execute(); err == nil {
		t.Fatalf("expected `sigils server` with partial TLS flags to fail closed")
	}
}

func TestResolveExecutorSettingsYAMLAndCLIOverrides(t *testing.T) {
	yamlGRPC := ServerConfigFile{}
	yamlGRPC.Executor.Mode = "grpc"
	yamlGRPC.Executor.Endpoint = "https://temporal-bridge.internal:9450"
	yamlGRPC.Executor.Issuer = "sigils:mtls"
	yamlGRPC.Executor.Subject = "temporal-worker"

	// 1. YAML-only grpc config with default --executor=local (modeFlagChanged=false) MUST select grpc.
	mode, ep, iss, sub, err := resolveExecutorSettings(yamlGRPC, false, "local", "", "", "")
	if err != nil {
		t.Fatalf("expected YAML-only grpc config to succeed, got: %v", err)
	}
	if mode != "grpc" || ep != "https://temporal-bridge.internal:9450" || iss != "sigils:mtls" || sub != "temporal-worker" {
		t.Fatalf("unexpected resolved YAML grpc settings: mode=%q ep=%q iss=%q sub=%q", mode, ep, iss, sub)
	}

	// 2. Explicit --executor=local (modeFlagChanged=true) overrides YAML mode: grpc.
	mode, _, iss, sub, err = resolveExecutorSettings(yamlGRPC, true, "local", "", "", "")
	if err != nil || mode != "local" || iss != "sigils:internal" || sub != "sigils-local-executor" {
		t.Fatalf("expected explicit --executor=local to override YAML grpc, got mode=%q iss=%q sub=%q err=%v", mode, iss, sub, err)
	}

	// 3. Reject gRPC mode without endpoint.
	noEP := yamlGRPC
	noEP.Executor.Endpoint = ""
	if _, _, _, _, err := resolveExecutorSettings(noEP, false, "local", "", "", ""); err == nil || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("expected grpc mode without endpoint to fail, got: %v", err)
	}

	// 4. Reject gRPC mode without issuer (ambiguous cross-issuer ownership).
	noIss := yamlGRPC
	noIss.Executor.Issuer = ""
	if _, _, _, _, err := resolveExecutorSettings(noIss, false, "local", "", "", ""); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("expected grpc mode without issuer to fail, got: %v", err)
	}

	// 5. Reject gRPC mode without subject.
	noSub := yamlGRPC
	noSub.Executor.Subject = ""
	if _, _, _, _, err := resolveExecutorSettings(noSub, false, "local", "", "", ""); err == nil || !strings.Contains(err.Error(), "subject") {
		t.Fatalf("expected grpc mode without subject to fail, got: %v", err)
	}

	// 6. Verify `sigils server` CLI with YAML-only grpc config missing endpoint fails closed instead of falling back to local.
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
		t.Fatalf("expected `sigils server` with YAML grpc missing endpoint to fail (not silently select local), got: %v", err)
	}
}
