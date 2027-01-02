package local

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// concurrentUpgradeClient is a goroutine-safe node client that records which machines upgrade,
// the peak number of upgrades in flight per failure domain, and whether two domains ever overlap.
type concurrentUpgradeClient struct {
	*fakeNodeClient

	mu        sync.Mutex
	domainOf  map[string]string // management address -> domain
	failAddr  string
	upgraded  []string
	inFlight  map[string]int
	released  map[string]int
	peak      map[string]int
	overlap   bool
	holdDelay time.Duration
	// waitPeers makes each upgrade wait (up to 5s) until that many upgrades of its domain are in
	// flight, so concurrency is observed deterministically rather than by timing.
	waitPeers int
}

func (c *concurrentUpgradeClient) Upgrade(_ context.Context, addr string, _ []byte, _ string) error {
	c.mu.Lock()
	dom := c.domainOf[addr]
	for d, n := range c.inFlight {
		if d != dom && n > 0 {
			c.overlap = true
		}
	}
	c.inFlight[dom]++
	c.peak[dom] = max(c.peak[dom], c.inFlight[dom])
	c.upgraded = append(c.upgraded, addr)
	c.mu.Unlock()

	time.Sleep(c.holdDelay)
	for deadline := time.Now().Add(5 * time.Second); c.waitPeers > 0 && time.Now().Before(deadline); {
		c.mu.Lock()
		n := c.inFlight[dom] + c.released[dom]
		c.mu.Unlock()
		if n >= c.waitPeers {
			break
		}
		time.Sleep(time.Millisecond)
	}

	c.mu.Lock()
	c.inFlight[dom]--
	c.released[dom]++
	if c.released[dom] >= c.waitPeers {
		c.released[dom] = 0
	}
	c.mu.Unlock()
	if addr == c.failAddr {
		return errors.New("installer failed")
	}
	return nil
}

func (c *concurrentUpgradeClient) VerifyEtcdQuorumForDisruption(context.Context, string, []byte, []string) error {
	return nil
}

func (c *concurrentUpgradeClient) VerifyNodeUpgrade(_ context.Context, _ string, _ []byte, target string, _ bool, _ []string, _ int) (string, error) {
	return target, nil
}

func TestRunUpgradeTalosHonorsMachineIDsAndDomainConcurrency(t *testing.T) {
	ctx := context.Background()

	type fixture struct {
		st      store.Store
		exec    *Executor
		client  *concurrentUpgradeClient
		cluster *store.Cluster
		byName  map[string]*store.Machine
		reg     *prometheus.Registry
	}
	// Two cab-pair domains (pair-01: w1..w4, pair-02: w5, w6) plus two control planes.
	setup := func(t *testing.T, failName string) *fixture {
		t.Helper()
		st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "waves.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		km, _ := sigilscrypto.NewEphemeralKeyManager()
		eng := talos.NewEngine(st, km)
		b, _ := talos.GenerateSecretsBundle("v1.14.0")
		enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
		c := &store.Cluster{
			Name: "prod", Endpoint: "https://prod.k8s.internal:6443",
			TalosVersion: "v1.14.0", KubernetesVersion: "v1.33.0",
			SecretsBundleEnc: enc, SecretsNonce: nonce, SecretsKeyID: keyID,
		}
		if err := st.CreateCluster(ctx, c); err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		site := &store.TopologyNode{Kind: "site", Name: "dc1"}
		if err := st.CreateTopologyNode(ctx, site); err != nil {
			t.Fatal(err)
		}
		pairs := map[string]*store.TopologyNode{}
		for _, name := range []string{"pair-01", "pair-02"} {
			n := &store.TopologyNode{Kind: "cab-pair", Name: name, ParentID: &site.ID}
			if err := st.CreateTopologyNode(ctx, n); err != nil {
				t.Fatal(err)
			}
			pairs[name] = n
		}
		f := &fixture{st: st, cluster: c, byName: map[string]*store.Machine{}, reg: prometheus.NewRegistry()}
		f.client = &concurrentUpgradeClient{
			fakeNodeClient: &fakeNodeClient{}, domainOf: map[string]string{},
			inFlight: map[string]int{}, released: map[string]int{}, peak: map[string]int{}, holdDelay: 5 * time.Millisecond,
		}
		add := func(name, role, pair, addr string) {
			m := &store.Machine{Name: name, ClusterID: &c.ID, Role: role, ManagementAddress: addr}
			if pair != "" {
				m.TopologyNodeID = &pairs[pair].ID
			}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine %s: %v", name, err)
			}
			f.byName[name] = m
			f.client.domainOf[addr] = pair
			if name == failName {
				f.client.failAddr = addr
			}
		}
		add("cp-1", "controlplane", "", "10.0.0.1")
		add("cp-2", "controlplane", "", "10.0.0.2")
		for i, n := range []string{"w1", "w2", "w3", "w4"} {
			add(n, "worker", "pair-01", "10.0.1."+string(rune('1'+i)))
		}
		add("w5", "worker", "pair-02", "10.0.2.1")
		add("w6", "worker", "pair-02", "10.0.2.2")
		f.exec = NewExecutor(st, km, nil, eng, f.client, nil)
		f.exec.SetMetrics(rollout.NewMetrics(f.reg))
		f.exec.SetSyncMode(true)
		return f
	}

	tests := []struct {
		name         string
		machines     []string // empty: every cluster machine
		concurrency  int32
		failName     string
		wantStatus   string
		wantUpgraded []string // set of machine names
		wantPeak     map[string]int
		wantFailed   float64 // sigils_rollout_machine_attempts_total{step=upgrade,result=exhausted}
	}{
		{
			name:         "only the requested machines upgrade",
			machines:     []string{"w2", "w5"},
			wantStatus:   "SUCCEEDED",
			wantUpgraded: []string{"w2", "w5"},
			wantPeak:     map[string]int{"pair-01": 1, "pair-02": 1},
		},
		{
			name:         "empty machine_ids keeps the whole-cluster behavior",
			wantStatus:   "SUCCEEDED",
			wantUpgraded: []string{"cp-1", "cp-2", "w1", "w2", "w3", "w4", "w5", "w6"},
			wantPeak:     map[string]int{"": 1, "pair-01": 1, "pair-02": 1},
		},
		{
			name:         "max_concurrency_per_domain bounds parallel workers inside one domain",
			machines:     []string{"w1", "w2", "w3", "w4", "w5", "w6"},
			concurrency:  2,
			wantStatus:   "SUCCEEDED",
			wantUpgraded: []string{"w1", "w2", "w3", "w4", "w5", "w6"},
			wantPeak:     map[string]int{"pair-01": 2, "pair-02": 2},
		},
		{
			name:         "a failure stops the wave from starting more workers",
			machines:     []string{"w1", "w2", "w3", "w4", "w5"},
			concurrency:  1,
			failName:     "w2",
			wantStatus:   "FAILED",
			wantUpgraded: []string{"w1", "w2"},
			wantPeak:     map[string]int{"pair-01": 1},
			wantFailed:   1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t, tc.failName)
			f.client.waitPeers = int(tc.concurrency)
			ids := make([]string, 0, len(tc.machines))
			for _, n := range tc.machines {
				ids = append(ids, f.byName[n].ID)
			}
			opID := "op-" + tc.name
			_, _ = f.exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId: opID, Kind: "UPGRADE_TALOS", ClusterId: f.cluster.ID,
				TargetVersion: "v1.14.1", MachineIds: ids,
				FailureDomainKind: "cab-pair", MaxConcurrencyPerDomain: tc.concurrency,
			})
			st, _ := f.exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: opID})
			if st.GetStatus() != tc.wantStatus {
				t.Fatalf("status = %s (%s), want %s", st.GetStatus(), st.GetErrorDetail(), tc.wantStatus)
			}
			addrToName := map[string]string{}
			for n, m := range f.byName {
				addrToName[m.ManagementAddress] = n
			}
			var got []string
			for _, a := range f.client.upgraded {
				got = append(got, addrToName[a])
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.wantUpgraded) {
				t.Fatalf("upgraded = %v, want %v", got, tc.wantUpgraded)
			}
			for dom, want := range tc.wantPeak {
				if f.client.peak[dom] != want {
					t.Fatalf("peak in flight for domain %q = %d, want %d (all: %v)", dom, f.client.peak[dom], want, f.client.peak)
				}
			}
			if f.client.overlap {
				t.Fatal("two failure domains upgraded at the same time")
			}
			failed := gatheredCounter(t, f.reg, "sigils_rollout_machine_attempts_total",
				map[string]string{"kind": rollout.KindTalos, "step": rollout.StepUpgrade, "result": rollout.AttemptExhausted})
			if failed != tc.wantFailed {
				t.Fatalf("exhausted upgrade attempts = %v, want %v", failed, tc.wantFailed)
			}
		})
	}

	t.Run("a machine outside the cluster fails the operation before any upgrade", func(t *testing.T) {
		f := setup(t, "")
		_, _ = f.exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
			OperationId: "op-foreign", Kind: "UPGRADE_TALOS", ClusterId: f.cluster.ID,
			TargetVersion: "v1.14.1", MachineIds: []string{f.byName["w1"].ID, "not-a-machine"},
		})
		st, _ := f.exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: "op-foreign"})
		if st.GetStatus() != "FAILED" || len(f.client.upgraded) != 0 {
			t.Fatalf("status = %s, upgraded = %v; want FAILED with no upgrades", st.GetStatus(), f.client.upgraded)
		}
	})
}

// gatheredCounter returns the value of the counter series name{labels} on reg (0 when absent).
func gatheredCounter(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	metrics:
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, lp := range m.GetLabel() {
				got[lp.GetName()] = lp.GetValue()
			}
			for k, v := range labels {
				if got[k] != v {
					continue metrics
				}
			}
			return m.GetCounter().GetValue()
		}
	}
	return 0
}
