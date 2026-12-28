package boothttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

func TestBootHTTPIdentifiersPoolTokenCIDRAndPending503(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	bundle, err := talos.GenerateSecretsBundle("v1.14.9")
	if err != nil {
		t.Fatalf("GenerateSecretsBundle: %v", err)
	}
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
	cluster := &store.Cluster{
		Name:               "prod",
		Endpoint:           "https://prod.k8s.internal:6443",
		TalosVersion:       "v1.14.9",
		KubernetesVersion:  "v1.33.0",
		AutoHostnameConfig: true,
		SecretsBundleEnc:   enc,
		SecretsNonce:       nonce,
		SecretsKeyID:       keyID,
	}
	_ = st.CreateCluster(ctx, cluster)

	m := &store.Machine{
		Name:              "srv-01",
		FQDN:              "srv-01.dc1.internal",
		ClusterID:         &cluster.ID,
		Role:              "worker",
		ProvisioningState: "enriched",
		Identifiers: []store.MachineIdentifier{
			{Kind: "mac", Value: "aa:bb:cc:dd:ee:02"},
			{Kind: "instance_id", Value: "i-abc123"},
		},
	}
	_ = st.CreateMachine(ctx, m)

	pending := &store.Machine{
		Name:              "srv-pending",
		ProvisioningState: "pending_enrichment",
		Identifiers:       []store.MachineIdentifier{{Kind: "serial", Value: "SN-999"}},
	}
	_ = st.CreateMachine(ctx, pending)

	pool := &store.MachinePool{
		Name:               "gpu-workers",
		ClusterID:          &cluster.ID,
		Role:               "worker",
		BootstrapTokenHash: sigilscrypto.SHA384Hex([]byte("pool-secret-token")),
	}
	_ = st.CreateMachinePool(ctx, pool)

	h, err := NewHandler(st, talos.NewEngine(st, km), Options{
		Enabled:       true,
		CIDRAllowlist: []string{"10.0.0.0/8", "127.0.0.0/8"},
		AutoDiscover:  true,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. Reject caller outside CIDR allowlist -> 403.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/machineconfig?mac=aa:bb:cc:dd:ee:02", nil)
	req.RemoteAddr = "192.168.1.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 outside CIDR allowlist, got %d", rec.Code)
	}

	// 2. Missing lookup params -> 400 (no panic!).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing params, got %d", rec.Code)
	}

	// 3. Lookup by MAC without UUID -> 200 YAML + X-Sigils-Config-Hash.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig?mac=AA:BB:CC:DD:EE:02", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("X-Sigils-Config-Hash"), "sha384:") {
		t.Fatalf("expected 200 + sha384 hash, got code=%d hash=%q body=%s", rec.Code, rec.Header().Get("X-Sigils-Config-Hash"), rec.Body.String())
	}

	// 4. Lookup by instance_id -> 200.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig?instance_id=i-abc123", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for instance_id lookup, got %d", rec.Code)
	}

	// 5. Pending enrichment -> 503 + Retry-After: 5.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig?serial=SN-999", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected 503 + Retry-After: 5, got %d / %q", rec.Code, rec.Header().Get("Retry-After"))
	}

	// 6. MachinePool lookup with valid/invalid token.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig?pool=gpu-workers&token=bad", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad pool token, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig?pool=gpu-workers&token=pool-secret-token", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid pool token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Unknown host auto-discovery returns 404 and persists discovered machine.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/machineconfig?mac=de:ad:be:ef:00:01", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown host, got %d", rec.Code)
	}
	disc, err := st.FindMachineByIdentifier(ctx, "mac", "de:ad:be:ef:00:01")
	if err != nil || disc.ProvisioningState != "discovered" {
		t.Fatalf("expected auto-discovered machine, got %+v err=%v", disc, err)
	}

	// 8. Healthz.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %d", rec.Code)
	}
}
