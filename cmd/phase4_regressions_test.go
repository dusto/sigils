package cmd

import (
	"bytes"
	"context"
	"encoding/json"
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
	"gopkg.in/yaml.v3"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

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
	router, cleanup, err := BuildEnricherRouter(ctx, st, celEng, fileCfg.Enrichers)
	if err != nil {
		t.Fatalf("BuildEnricherRouter: %v", err)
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
