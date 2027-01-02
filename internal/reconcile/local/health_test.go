package local

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type fakeProber struct {
	mu     sync.Mutex
	byAddr map[string]func() (*NodeProbe, error)
	calls  int
}

func (f *fakeProber) ProbeNode(_ context.Context, addr string, _ []byte, _ bool) (*NodeProbe, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.byAddr[addr]()
}

func TestHealthObserverRecordsTalosOnlyHealth(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "health.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	b, _ := talos.GenerateSecretsBundle("v1.14.0")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
	c := &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
		SecretsBundleEnc: enc, SecretsNonce: nonce, SecretsKeyID: keyID}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	earlier := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	type want struct {
		health    string
		observed  string
		lastSeen  bool // last_seen_at is now
		keepCatch bool
		probed    bool
	}
	tests := []struct {
		name  string
		role  string
		addr  string
		probe func() (*NodeProbe, error)
		want  want
	}{
		{name: "healthy", role: "controlplane", addr: "10.0.0.1",
			probe: func() (*NodeProbe, error) { return &NodeProbe{TalosVersion: "v1.14.9", Healthy: true}, nil },
			want:  want{health: store.HealthHealthy, observed: "v1.14.9", lastSeen: true, probed: true}},
		{name: "degraded keeps reporting its version", role: "worker", addr: "10.0.0.2",
			probe: func() (*NodeProbe, error) {
				return &NodeProbe{TalosVersion: "1.13.5", Detail: "kubelet unhealthy"}, nil
			},
			want: want{health: store.HealthDegraded, observed: "v1.13.5", lastSeen: true, probed: true}},
		{name: "unreachable keeps the last observation", role: "worker", addr: "10.0.0.3",
			probe: func() (*NodeProbe, error) { return nil, errors.New("connection refused") },
			want:  want{health: store.HealthUnreachable, observed: "v1.12.4", keepCatch: true, probed: true}},
		{name: "no management address is not probed", role: "worker",
			want: want{observed: "v1.12.4"}},
	}
	prober := &fakeProber{byAddr: map[string]func() (*NodeProbe, error){}}
	ids := map[string]string{}
	for _, tt := range tests {
		m := &store.Machine{Name: tt.name, ClusterID: &c.ID, Role: tt.role, ManagementAddress: tt.addr, ObservedTalosVersion: "v1.12.4"}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatal(err)
		}
		ids[tt.name] = m.ID
		if tt.want.keepCatch {
			if err := st.UpsertMachineStatus(ctx, &store.MachineStatus{MachineID: m.ID, ClusterID: c.ID, Health: store.HealthHealthy, LastSeenAt: &earlier, CatchupK8sVersion: "v1.34.1"}); err != nil {
				t.Fatal(err)
			}
		}
		if tt.addr != "" {
			prober.byAddr[tt.addr] = tt.probe
		}
	}
	reg := prometheus.NewRegistry()
	obs := NewHealthObserver(st, km, nil, prober, rollout.NewMetrics(reg))
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	obs.now = func() time.Time { return now }
	if err := obs.ObserveOnce(ctx); err != nil {
		t.Fatalf("ObserveOnce: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := st.GetMachine(ctx, ids[tt.name])
			if m.ObservedTalosVersion != tt.want.observed {
				t.Fatalf("observed_talos_version = %q, want %q", m.ObservedTalosVersion, tt.want.observed)
			}
			s, err := st.GetMachineStatus(ctx, m.ID)
			if !tt.want.probed {
				if err == nil {
					t.Fatalf("unprobed machine has status %+v", s)
				}
				return
			}
			if err != nil || s.Health != tt.want.health {
				t.Fatalf("status = %+v, %v; want health %s", s, err, tt.want.health)
			}
			if tt.want.lastSeen != (s.LastSeenAt != nil && s.LastSeenAt.Equal(now)) {
				t.Fatalf("last_seen_at = %v (now %v, want now: %v)", s.LastSeenAt, now, tt.want.lastSeen)
			}
			if tt.want.keepCatch && (s.CatchupK8sVersion != "v1.34.1" || !s.LastSeenAt.Equal(earlier)) {
				t.Fatalf("observation lost catch-up state or last_seen_at: %+v", s)
			}
		})
	}
	if prober.calls != 3 {
		t.Fatalf("probes = %d, want 3", prober.calls)
	}

	col := rollout.NewCollector(st, nil)
	colReg := prometheus.NewRegistry()
	colReg.MustRegister(col)
	if n, err := testutil.GatherAndCount(colReg, "sigils_machine_health_machines"); err != nil || n != 4 {
		t.Fatalf("health gauge series = %d, %v; want one per state", n, err)
	}
	if err := testutil.GatherAndCompare(colReg, strings.NewReader(`
# HELP sigils_etcd_quorum_margin Control-plane nodes not known to be down minus etcd quorum; 0 means no control-plane disruption is allowed.
# TYPE sigils_etcd_quorum_margin gauge
sigils_etcd_quorum_margin{cluster="prod"} 0
`), "sigils_etcd_quorum_margin"); err != nil {
		t.Fatal(err)
	}
	if got := gatheredCounter(t, reg, "sigils_health_probes_total", map[string]string{"result": rollout.ProbeError}); got != 1 {
		t.Fatalf("probe errors = %v, want 1", got)
	}
}

func TestEvaluateServices(t *testing.T) {
	svc := func(id, state string, healthy bool) *talosmachine.ServiceInfo {
		return &talosmachine.ServiceInfo{Id: id, State: state, Health: &talosmachine.ServiceHealth{Healthy: healthy}}
	}
	tests := []struct {
		name     string
		services []*talosmachine.ServiceInfo
		cp       bool
		want     bool
	}{
		{name: "worker healthy without kubelet", services: []*talosmachine.ServiceInfo{svc("apid", "Running", true), svc("machined", "Running", true)}, want: true},
		{name: "kubelet present must be healthy", services: []*talosmachine.ServiceInfo{svc("apid", "Running", true), svc("machined", "Running", true), svc("kubelet", "Running", false)}},
		{name: "control plane needs etcd", services: []*talosmachine.ServiceInfo{svc("apid", "Running", true), svc("machined", "Running", true)}, cp: true},
		{name: "stopped service", services: []*talosmachine.ServiceInfo{svc("apid", "Running", true), svc("machined", "Finished", true)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, detail := evaluateServices(tt.services, tt.cp); got != tt.want {
				t.Fatalf("evaluateServices = %v (%s), want %v", got, detail, tt.want)
			}
		})
	}
}

func TestCheckWipeLayout(t *testing.T) {
	sys := []SystemVolume{
		{ID: "EFI", Partition: true, Ready: true, ParentLocation: "/dev/sda"},
		{ID: "META", Partition: true, Ready: true, ParentLocation: "/dev/sda"},
		{ID: "STATE", Partition: true, Ready: true, ParentLocation: "/dev/sda"},
		{ID: "EPHEMERAL", Partition: true, Ready: true, ParentLocation: "/dev/sda"},
		{ID: "u-local-pv", Partition: true, Ready: true, ParentLocation: "/dev/sdb"},
	}
	tests := []struct {
		name    string
		vols    []SystemVolume
		labels  []string
		wantErr string
	}{
		{name: "state and ephemeral on the system disk", vols: sys, labels: []string{"STATE", "EPHEMERAL"}},
		{name: "user volumes are never wiped", vols: sys, labels: []string{"STATE", "u-local-pv"}, wantErr: "only [STATE EPHEMERAL]"},
		{name: "missing ephemeral", vols: sys[:3], labels: []string{"STATE", "EPHEMERAL"}, wantErr: "not found"},
		{name: "ephemeral on another disk", vols: append(append([]SystemVolume{}, sys[:3]...), SystemVolume{ID: "EPHEMERAL", Partition: true, Ready: true, ParentLocation: "/dev/sdc"}), labels: []string{"STATE", "EPHEMERAL"}, wantErr: "different disks"},
		{name: "nothing to wipe", vols: sys, wantErr: "no system partitions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkWipeLayout(tt.vols, tt.labels)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkWipeLayout: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkWipeLayout = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestHealthObserverRecordsAndClearsSchematic(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "health-schem.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	b, _ := talos.GenerateSecretsBundle("v1.14.0")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
	c := &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
		SecretsBundleEnc: enc, SecretsNonce: nonce, SecretsKeyID: keyID}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	m := &store.Machine{Name: "w-1", ClusterID: &c.ID, Role: "worker", ManagementAddress: "10.0.0.1",
		ObservedTalosVersion: "v1.14.2", ObservedSchematicID: "stale-schem"}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatal(err)
	}
	schematic := "fresh-schem"
	prober := &fakeProber{byAddr: map[string]func() (*NodeProbe, error){
		"10.0.0.1": func() (*NodeProbe, error) {
			return &NodeProbe{TalosVersion: "v1.14.2", SchematicID: schematic, Healthy: true}, nil
		},
	}}
	obs := NewHealthObserver(st, km, nil, prober, nil)
	if err := obs.ObserveOnce(ctx); err != nil {
		t.Fatalf("ObserveOnce: %v", err)
	}
	got, _ := st.GetMachine(ctx, m.ID)
	if got.ObservedSchematicID != "fresh-schem" {
		t.Fatalf("ObservedSchematicID = %q, want fresh-schem", got.ObservedSchematicID)
	}
	// When a fresh probe cannot observe a schematic, the stale schematic is cleared.
	schematic = ""
	if err := obs.ObserveOnce(ctx); err != nil {
		t.Fatalf("ObserveOnce (empty schematic): %v", err)
	}
	got, _ = st.GetMachine(ctx, m.ID)
	if got.ObservedSchematicID != "" {
		t.Fatalf("ObservedSchematicID = %q, want empty when probe could not observe schematic", got.ObservedSchematicID)
	}
	// A probe reporting an empty or unparsable Talos version must not keep the stale version or mark healthy.
	prober.byAddr["10.0.0.1"] = func() (*NodeProbe, error) {
		return &NodeProbe{TalosVersion: "not-a-version", SchematicID: "fresh-schem", Healthy: true}, nil
	}
	if err := obs.ObserveOnce(ctx); err != nil {
		t.Fatalf("ObserveOnce (unparsable version): %v", err)
	}
	got, _ = st.GetMachine(ctx, m.ID)
	if got.ObservedTalosVersion != "" {
		t.Fatalf("ObservedTalosVersion = %q, want empty on unparsable probe version", got.ObservedTalosVersion)
	}
	ms, err := st.GetMachineStatus(ctx, m.ID)
	if err != nil || ms.Health != store.HealthDegraded {
		t.Fatalf("status = %+v (%v), want degraded on unparsable probe version", ms, err)
	}
}
