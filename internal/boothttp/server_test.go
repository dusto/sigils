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

	tests := []struct {
		name             string
		target           string
		remoteAddr       string
		wantCode         int
		wantHeaderKey    string
		wantHeaderPrefix string
		checkAfter       func(t *testing.T)
	}{
		{
			name:       "rejects caller outside CIDR allowlist",
			target:     "/machineconfig?mac=aa:bb:cc:dd:ee:02",
			remoteAddr: "192.168.1.5:12345",
			wantCode:   http.StatusForbidden,
		},
		{
			name:       "missing lookup params returns 400",
			target:     "/machineconfig",
			remoteAddr: "10.0.0.5:12345",
			wantCode:   http.StatusBadRequest,
		},
		{
			name:             "lookup by MAC returns YAML and sha384 hash",
			target:           "/machineconfig?mac=AA:BB:CC:DD:EE:02",
			remoteAddr:       "10.0.0.5:12345",
			wantCode:         http.StatusOK,
			wantHeaderKey:    "X-Sigils-Config-Hash",
			wantHeaderPrefix: "sha384:",
		},
		{
			name:       "lookup by instance_id succeeds",
			target:     "/machineconfig?instance_id=i-abc123",
			remoteAddr: "10.0.0.5:12345",
			wantCode:   http.StatusOK,
		},
		{
			name:             "pending enrichment returns 503 with Retry-After",
			target:           "/machineconfig?serial=SN-999",
			remoteAddr:       "10.0.0.5:12345",
			wantCode:         http.StatusServiceUnavailable,
			wantHeaderKey:    "Retry-After",
			wantHeaderPrefix: "5",
		},
		{
			name:       "pool lookup with invalid token returns 401",
			target:     "/machineconfig?pool=gpu-workers&token=bad",
			remoteAddr: "10.0.0.5:12345",
			wantCode:   http.StatusUnauthorized,
		},
		{
			name:       "pool lookup with valid token succeeds",
			target:     "/machineconfig?pool=gpu-workers&token=pool-secret-token",
			remoteAddr: "10.0.0.5:12345",
			wantCode:   http.StatusOK,
		},
		{
			name:       "unknown host auto-discovers and returns 404",
			target:     "/machineconfig?mac=de:ad:be:ef:00:01",
			remoteAddr: "10.0.0.5:12345",
			wantCode:   http.StatusNotFound,
			checkAfter: func(t *testing.T) {
				t.Helper()
				disc, err := st.FindMachineByIdentifier(ctx, "mac", "de:ad:be:ef:00:01")
				if err != nil || disc.ProvisioningState != "discovered" {
					t.Fatalf("expected auto-discovered machine, got %+v err=%v", disc, err)
				}
			},
		},
		{
			name:     "healthz returns 200",
			target:   "/healthz",
			wantCode: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.remoteAddr != "" {
				req.RemoteAddr = tc.remoteAddr
			}
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantHeaderKey != "" {
				gotHdr := rec.Header().Get(tc.wantHeaderKey)
				if !strings.HasPrefix(gotHdr, tc.wantHeaderPrefix) {
					t.Fatalf("header %s = %q, want prefix %q", tc.wantHeaderKey, gotHdr, tc.wantHeaderPrefix)
				}
			}
			if tc.checkAfter != nil {
				tc.checkAfter(t)
			}
		})
	}
}
