package boothttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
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

type hookOnGetMachineStore struct {
	store.Store
	targetID string
	once     sync.Once
	onGet    func(ctx context.Context)
}

func (s *hookOnGetMachineStore) GetMachine(ctx context.Context, id string) (*store.Machine, error) {
	if id == s.targetID && s.onGet != nil {
		s.once.Do(func() { s.onGet(ctx) })
	}
	return s.Store.GetMachine(ctx, id)
}

func TestBootHTTPDoesNotRollbackGenerationOrEraseActiveOwnership(t *testing.T) {
	ctx := context.Background()
	rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "boothttp-race.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawSt.Close() }()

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
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	if err := rawSt.CreateCluster(ctx, cluster); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	m := &store.Machine{
		Name:              "boot-race-01",
		ClusterID:         &cluster.ID,
		Role:              "worker",
		ProvisioningState: "enriched",
		SyncStatus:        "pending_bootstrap",
		Identifiers:       []store.MachineIdentifier{{Kind: "mac", Value: "aa:bb:cc:dd:ee:99"}},
	}
	if err := rawSt.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// Simulate a concurrent operation claiming ownership and advancing operation_generation to 2
	// AFTER boothttp's FindMachineByIdentifier snapshot and DURING RenderMachineConfig.
	hookedSt := &hookOnGetMachineStore{
		Store:    rawSt,
		targetID: m.ID,
		onGet: func(hookCtx context.Context) {
			cur, gErr := rawSt.GetMachine(hookCtx, m.ID)
			if gErr != nil {
				t.Errorf("hook GetMachine: %v", gErr)
				return
			}
			cur.SyncStatus = "applying"
			cur.ApplyingOwner = store.ApplyOwnerOperation("op-concurrent-apply")
			cur.OperationGeneration = 2
			if uErr := rawSt.UpdateMachine(hookCtx, cur); uErr != nil {
				t.Errorf("hook UpdateMachine: %v", uErr)
			}
		},
	}

	h, err := NewHandler(hookedSt, talos.NewEngine(hookedSt, km), Options{
		Enabled:       true,
		CIDRAllowlist: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/machineconfig?mac=aa:bb:cc:dd:ee:99", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	after, err := rawSt.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine after: %v", err)
	}
	if after.SyncStatus != "applying" || after.ApplyingOwner != "op:op-concurrent-apply" || after.OperationGeneration != 2 {
		t.Fatalf("boothttp clobbered concurrent ownership/generation: status=%q owner=%q gen=%d, want applying / op:op-concurrent-apply / 2",
			after.SyncStatus, after.ApplyingOwner, after.OperationGeneration)
	}
}

type hookAfterGetMachineStore struct {
	store.Store
	targetID string
	afterGet func(ctx context.Context, call int)
	mu       sync.Mutex
	calls    int
}

func (s *hookAfterGetMachineStore) GetMachine(ctx context.Context, id string) (*store.Machine, error) {
	m, err := s.Store.GetMachine(ctx, id)
	if err == nil && id == s.targetID && s.afterGet != nil {
		s.mu.Lock()
		s.calls++
		call := s.calls
		s.mu.Unlock()
		s.afterGet(ctx, call)
	}
	return m, err
}

func TestBootHTTPRerendersOrAbortsOnConcurrentMembershipChange(t *testing.T) {
	ctx := context.Background()

	seedTwoClusters := func(t *testing.T) (*sqlite.Store, sigilscrypto.KeyManager, *store.Cluster, *store.Cluster, *store.Machine) {
		t.Helper()
		rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "boothttp-reassign.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		t.Cleanup(func() { _ = rawSt.Close() })
		km, err := sigilscrypto.NewEphemeralKeyManager()
		if err != nil {
			t.Fatalf("NewEphemeralKeyManager: %v", err)
		}
		mkCluster := func(name string) *store.Cluster {
			b, bErr := talos.GenerateSecretsBundle("v1.14.9")
			if bErr != nil {
				t.Fatalf("GenerateSecretsBundle: %v", bErr)
			}
			enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
			c := &store.Cluster{
				Name:              name,
				Endpoint:          "https://" + name + ".k8s.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				SecretsBundleEnc:  enc,
				SecretsNonce:      nonce,
				SecretsKeyID:      keyID,
			}
			if err := rawSt.CreateCluster(ctx, c); err != nil {
				t.Fatalf("CreateCluster %s: %v", name, err)
			}
			return c
		}
		cA := mkCluster("cluster-a")
		cB := mkCluster("cluster-b")
		m := &store.Machine{
			Name:              "boot-move-01",
			ClusterID:         &cA.ID,
			Role:              "worker",
			ProvisioningState: "enriched",
			SyncStatus:        "pending_bootstrap",
			Identifiers:       []store.MachineIdentifier{{Kind: "mac", Value: "aa:bb:cc:dd:ee:77"}},
		}
		if err := rawSt.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		return rawSt, km, cA, cB, m
	}

	t.Run("rerenders destination cluster config instead of serving obsolete source YAML", func(t *testing.T) {
		rawSt, km, cA, cB, m := seedTwoClusters(t)
		plainEng := talos.NewEngine(rawSt, km)
		resA, err := plainEng.RenderMachineConfig(ctx, m.ID)
		if err != nil {
			t.Fatalf("RenderMachineConfig cluster-a: %v", err)
		}

		hookedSt := &hookAfterGetMachineStore{
			Store:    rawSt,
			targetID: m.ID,
			afterGet: func(hookCtx context.Context, call int) {
				if call != 1 {
					return
				}
				// Reassign machine from cluster-a to cluster-b AFTER RenderMachineConfig read cluster-a
				// so the first render produces cluster-a YAML and the confirm tx detects the reassignment.
				cur, gErr := rawSt.GetMachine(hookCtx, m.ID)
				if gErr != nil {
					t.Errorf("hook GetMachine: %v", gErr)
					return
				}
				cur.ClusterID = &cB.ID
				cur.OperationGeneration++
				if uErr := rawSt.UpdateMachine(hookCtx, cur); uErr != nil {
					t.Errorf("hook UpdateMachine: %v", uErr)
				}
			},
		}
		h, err := NewHandler(hookedSt, talos.NewEngine(hookedSt, km), Options{
			Enabled:       true,
			CIDRAllowlist: []string{"10.0.0.0/8"},
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/machineconfig?mac=aa:bb:cc:dd:ee:77", nil)
		req.RemoteAddr = "10.0.0.5:12345"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}

		resB, err := plainEng.RenderMachineConfig(ctx, m.ID)
		if err != nil {
			t.Fatalf("RenderMachineConfig cluster-b: %v", err)
		}
		if resA.DesiredConfigHash == resB.DesiredConfigHash {
			t.Fatalf("expected distinct hashes for cluster-a and cluster-b")
		}
		gotHash := rec.Header().Get("X-Sigils-Config-Hash")
		if gotHash != resB.DesiredConfigHash {
			t.Fatalf("X-Sigils-Config-Hash = %q, want cluster-b hash %q (cluster-a was %q)", gotHash, resB.DesiredConfigHash, resA.DesiredConfigHash)
		}
		if strings.Contains(rec.Body.String(), cA.Endpoint) || !strings.Contains(rec.Body.String(), cB.Endpoint) {
			t.Fatalf("expected response YAML for %s, not %s", cB.Endpoint, cA.Endpoint)
		}
		after, err := rawSt.GetMachine(ctx, m.ID)
		if err != nil {
			t.Fatalf("GetMachine after: %v", err)
		}
		if after.SyncStatus != "bootstrap_applied" || after.DesiredConfigHash != resB.DesiredConfigHash {
			t.Fatalf("machine after = (sync=%q desired=%q), want (bootstrap_applied, %q)", after.SyncStatus, after.DesiredConfigHash, resB.DesiredConfigHash)
		}
	})

	t.Run("aborts with 503 when machine is unassigned mid-render", func(t *testing.T) {
		rawSt, km, cA, _, m := seedTwoClusters(t)
		hookedSt := &hookAfterGetMachineStore{
			Store:    rawSt,
			targetID: m.ID,
			afterGet: func(hookCtx context.Context, call int) {
				if call != 1 {
					return
				}
				cur, gErr := rawSt.GetMachine(hookCtx, m.ID)
				if gErr != nil {
					t.Errorf("hook GetMachine: %v", gErr)
					return
				}
				cur.ClusterID = nil
				cur.Role = ""
				cur.OperationGeneration++
				if uErr := rawSt.UpdateMachine(hookCtx, cur); uErr != nil {
					t.Errorf("hook UpdateMachine: %v", uErr)
				}
			},
		}
		h, err := NewHandler(hookedSt, talos.NewEngine(hookedSt, km), Options{
			Enabled:       true,
			CIDRAllowlist: []string{"10.0.0.0/8"},
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/machineconfig?mac=aa:bb:cc:dd:ee:77", nil)
		req.RemoteAddr = "10.0.0.5:12345"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), cA.Endpoint) {
			t.Fatalf("boothttp leaked obsolete cluster-a YAML on 503")
		}
	})

	t.Run("aborts with 503 when membership keeps changing across all retry attempts", func(t *testing.T) {
		rawSt, km, cA, cB, m := seedTwoClusters(t)
		hookedSt := &hookAfterGetMachineStore{
			Store:    rawSt,
			targetID: m.ID,
			afterGet: func(hookCtx context.Context, call int) {
				cur, gErr := rawSt.GetMachine(hookCtx, m.ID)
				if gErr != nil {
					t.Errorf("hook GetMachine: %v", gErr)
					return
				}
				if call%2 == 1 {
					cur.ClusterID = &cB.ID
				} else {
					cur.ClusterID = &cA.ID
				}
				cur.OperationGeneration++
				if uErr := rawSt.UpdateMachine(hookCtx, cur); uErr != nil {
					t.Errorf("hook UpdateMachine: %v", uErr)
				}
			},
		}
		h, err := NewHandler(hookedSt, talos.NewEngine(hookedSt, km), Options{
			Enabled:       true,
			CIDRAllowlist: []string{"10.0.0.0/8"},
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/machineconfig?mac=aa:bb:cc:dd:ee:77", nil)
		req.RemoteAddr = "10.0.0.5:12345"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("Retry-After = %q, want 1", rec.Header().Get("Retry-After"))
		}
	})
}
