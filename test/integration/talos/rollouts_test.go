//go:build integration

package talos

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
)

// The Talos container platform cannot run OS upgrades, so the rollout scenarios drive the real
// control plane (ConnectRPC, store, planner, rollout controller, local executor, health
// observer, reconcile loop) against a simulated Talos fleet that upgrades, fails, reboots into
// the previous version, or becomes unreachable on demand. Live Kubernetes upgrades on real
// containers stay covered by TestKubernetesUpgradeLive.

type simNode struct {
	talos     string
	schematic string
	kubelet   string
	reachable bool
	healthy   bool
	// failUpgrades fails that many upgrades; afterFail is "revert" (A/B fallback) or "unreachable".
	failUpgrades int
	afterFail    string
	maintenance  bool
}

// simFleet implements local.NodeClient and local.NodeProber.
type simFleet struct {
	mu       sync.Mutex
	nodes    map[string]*simNode
	upgrades []string // "addr=version" in dispatch order
	resets   []string // "addr=LABEL,LABEL"
	// bootTalos is what a wiped node boots into (the platform's PXE/ISO boot source).
	bootTalos string
}

func newSimFleet() *simFleet { return &simFleet{nodes: map[string]*simNode{}} }

func (f *simFleet) add(addr, talos, k8s string) *simNode {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := &simNode{talos: talos, schematic: "376567988ad370138ad8b2698212367b8edcb69b5fd68c80be1f2ec7d603b4ba", kubelet: k8s, reachable: true, healthy: true}
	f.nodes[addr] = n
	return n
}

func (f *simFleet) node(addr string) *simNode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nodes[stripSimPort(addr)]
}

func (f *simFleet) set(addr string, fn func(*simNode)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.nodes[addr])
}

func stripSimPort(addr string) string {
	if i := strings.LastIndex(addr, ":"); i > 0 && strings.Count(addr, ":") == 1 {
		return addr[:i]
	}
	return addr
}

var errSimUnreachable = errors.New("sim: node unreachable")

func (f *simFleet) reach(addr string) (*simNode, error) {
	n := f.node(addr)
	if n == nil || !n.reachable {
		return n, errSimUnreachable
	}
	return n, nil
}

func (f *simFleet) WaitReachable(_ context.Context, addr string, _ time.Duration) error {
	_, err := f.reach(addr)
	return err
}
func (f *simFleet) WaitMaintenanceReady(context.Context, string, time.Duration) error { return nil }
func (f *simFleet) ApplyConfiguration(_ context.Context, addr string, _ []byte, opts local.ApplyOptions) (*local.ApplyOutcome, error) {
	n, err := f.reach(addr)
	if err != nil {
		return nil, err
	}
	if opts.InsecureMaintenanceMode && n.maintenance {
		f.mu.Lock()
		n.talos, n.maintenance = f.bootTalos, false
		f.mu.Unlock()
	}
	return &local.ApplyOutcome{Message: "applied"}, nil
}

func (f *simFleet) SystemVolumes(_ context.Context, addr string, _ []byte) ([]local.SystemVolume, error) {
	if _, err := f.reach(addr); err != nil {
		return nil, err
	}
	return []local.SystemVolume{
		{ID: "STATE", Partition: true, Ready: true, ParentLocation: "/dev/vda"},
		{ID: "EPHEMERAL", Partition: true, Ready: true, ParentLocation: "/dev/vda"},
		{ID: "u-local-pv", Partition: true, Ready: true, ParentLocation: "/dev/vdb"},
	}, nil
}

func (f *simFleet) ResetSystemPartitions(_ context.Context, addr string, _ []byte, labels []string) error {
	n, err := f.reach(addr)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets = append(f.resets, stripSimPort(addr)+"="+strings.Join(labels, ","))
	n.maintenance = true
	return nil
}
func (f *simFleet) Bootstrap(context.Context, string, []byte) error   { return nil }
func (f *simFleet) EtcdLeave(context.Context, string, []byte) error   { return nil }
func (f *simFleet) Reset(context.Context, string, []byte, bool) error { return nil }
func (f *simFleet) HealthCheck(_ context.Context, a string, _ []byte) error {
	_, err := f.reach(a)
	return err
}
func (f *simFleet) VerifyEtcdQuorumForDisruption(context.Context, string, []byte, []string) error {
	return nil
}

func (f *simFleet) Upgrade(_ context.Context, addr string, _ []byte, image string) error {
	n, err := f.reach(addr)
	if err != nil {
		return err
	}
	version := image[strings.LastIndex(image, ":")+1:]
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgrades = append(f.upgrades, stripSimPort(addr)+"="+version)
	if n.failUpgrades > 0 {
		n.failUpgrades--
		if n.afterFail == "unreachable" {
			n.reachable, n.healthy = false, false
		}
		return errors.New("sim: installer failed")
	}
	n.talos = version
	return nil
}

func (f *simFleet) VerifyNodeUpgrade(_ context.Context, addr string, _ []byte, _ string, _ bool, _ []string, _ int) (string, error) {
	n, err := f.reach(addr)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return n.talos, nil
}

func (f *simFleet) UpgradeKubernetes(_ context.Context, _ string, _ []byte, target string, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nodes {
		n.kubelet = target
	}
	return nil
}

func (f *simFleet) ProbeNode(_ context.Context, addr string, _ []byte, _ bool) (*local.NodeProbe, error) {
	n, err := f.reach(addr)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return &local.NodeProbe{TalosVersion: n.talos, SchematicID: n.schematic, Healthy: n.healthy}, nil
}

// rolloutEnv is one control plane plus a simulated cluster.
type rolloutEnv struct {
	t        *testing.T
	ctx      context.Context
	s        *Sigils
	fleet    *simFleet
	observer *local.HealthObserver
	cluster  *sigilsv1.Cluster
	byName   map[string]*sigilsv1.Machine
	addrOf   map[string]string
}

type simMachine struct {
	name, role, talos, topology string
}

func newRolloutEnv(t *testing.T, talos, k8s, policyYAML string, machines []simMachine, releases ...string) *rolloutEnv {
	t.Helper()
	ctx := t.Context()
	fleet := newSimFleet()
	s := StartSigils(t, SigilsOptions{NodeClient: fleet})
	e := &rolloutEnv{t: t, ctx: ctx, s: s, fleet: fleet, byName: map[string]*sigilsv1.Machine{}, addrOf: map[string]string{}}
	for _, v := range releases {
		if _, err := s.Versions.AddRelease(ctx, connect.NewRequest(&sigilsv1.AddReleaseRequest{Kind: releaseKind(v), Version: v})); err != nil {
			t.Fatalf("AddRelease %s: %v", v, err)
		}
	}
	var policyID string
	if policyYAML != "" {
		p, err := s.Rollouts.CreateRolloutPolicy(ctx, connect.NewRequest(&sigilsv1.CreateRolloutPolicyRequest{Name: "it", Spec: policyYAML}))
		if err != nil {
			t.Fatalf("CreateRolloutPolicy: %v", err)
		}
		policyID = p.Msg.GetPolicy().GetId()
	}
	c, err := s.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "rollouts", Endpoint: "https://10.99.0.1:6443", TalosVersion: talos, KubernetesVersion: k8s,
		ControlplaneSelector: map[string]string{"tier": "cp"}, WorkerSelector: map[string]string{"tier": "worker"},
		ReconcilePolicy: "auto", RolloutPolicyId: policyID,
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	e.cluster = c.Msg.GetCluster()
	for i, m := range machines {
		addr := fmt.Sprintf("10.99.%d.%d", i/200+1, i%200+10)
		tier := "worker"
		if m.role == "controlplane" {
			tier = "cp"
		}
		resp, err := s.Machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name: m.name, ManagementAddress: addr, TopologyPath: m.topology, ManualLabels: map[string]string{"tier": tier},
		}))
		if err != nil {
			t.Fatalf("CreateMachine %s: %v", m.name, err)
		}
		e.byName[m.name] = resp.Msg.GetMachine()
		e.addrOf[m.name] = addr
		fleet.add(addr, m.talos, k8s)
		// The machine already runs its applied config (as after bootstrap and enrichment).
		sm, err := s.Store.GetMachine(ctx, resp.Msg.GetMachine().GetId())
		if err != nil {
			t.Fatal(err)
		}
		sm.Role, sm.ObservedTalosVersion = m.role, m.talos
		if m.role == "controlplane" {
			sm.ObservedK8sVersion = k8s
		}
		if err := s.Store.UpdateMachine(ctx, sm); err != nil {
			t.Fatal(err)
		}
		sm, _ = s.Store.GetMachine(ctx, sm.ID)
		sm.SyncStatus = "in_sync"
		// Talos SDK v1.14 refuses to render Kubernetes older than v1.32, so a cluster still on an
		// older Kubernetes starts without a rendered hash; waves never render.
		if res, err := s.Engine.RenderMachineConfig(ctx, sm.ID); err == nil {
			sm.DesiredConfigHash, sm.AppliedConfigHash = res.DesiredConfigHash, res.DesiredConfigHash
		} else {
			t.Logf("render %s: %v", m.name, err)
		}
		if err := s.Store.UpdateMachine(ctx, sm); err != nil {
			t.Fatal(err)
		}
	}
	e.observer = local.NewHealthObserver(s.Store, s.KeyManager, nil, fleet, nil)
	return e
}

func releaseKind(v string) sigilsv1.ReleaseKind {
	if strings.HasPrefix(v, "v1.3") {
		return sigilsv1.ReleaseKind_RELEASE_KIND_KUBERNETES
	}
	return sigilsv1.ReleaseKind_RELEASE_KIND_TALOS
}

// step runs one observer sweep and one reconcile sweep (which ticks rollouts), then lets
// asynchronous local operations report back.
func (e *rolloutEnv) step() {
	e.t.Helper()
	if err := e.observer.ObserveOnce(e.ctx); err != nil {
		e.t.Fatalf("ObserveOnce: %v", err)
	}
	_ = e.s.Reconciler.ReconcileAllOnce(e.ctx)
	time.Sleep(25 * time.Millisecond)
}

// until steps until cond holds, checking the budget invariant after every step.
func (e *rolloutEnv) until(what string, cond func(*sigilsv1.Rollout) bool) *sigilsv1.Rollout {
	e.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		e.step()
		e.assertNoSafetyViolation()
		r := e.latest()
		if r != nil && cond(r) {
			return r
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for %s; latest rollout %+v", what, r)
		}
	}
}

func (e *rolloutEnv) latest() *sigilsv1.Rollout {
	e.t.Helper()
	resp, err := e.s.Rollouts.ListRollouts(e.ctx, connect.NewRequest(&sigilsv1.ListRolloutsRequest{ClusterId: e.cluster.GetId(), Limit: 1}))
	if err != nil {
		e.t.Fatal(err)
	}
	if len(resp.Msg.GetRollouts()) == 0 {
		return nil
	}
	return resp.Msg.GetRollouts()[0]
}

func (e *rolloutEnv) update(req *sigilsv1.UpdateClusterRequest) error {
	req.Id = e.cluster.GetId()
	_, err := e.s.Clusters.UpdateCluster(e.ctx, connect.NewRequest(req))
	return err
}

func stateIs(state string) func(*sigilsv1.Rollout) bool {
	return func(r *sigilsv1.Rollout) bool { return r.GetState() == state }
}

func (e *rolloutEnv) metric(name string, labels map[string]string) float64 {
	e.t.Helper()
	return gatherValue(e.t, e.s.Registry, name, labels)
}

func (e *rolloutEnv) assertNoSafetyViolation() {
	e.t.Helper()
	if v := e.metric("sigils_rollout_safety_violations_total", nil); v != 0 {
		e.t.Fatalf("sigils_rollout_safety_violations_total = %v, must stay 0", v)
	}
	if v := e.metric("sigils_rollout_budget_utilization_ratio", map[string]string{"level": "cluster"}); v > 1 {
		e.t.Fatalf("cluster budget utilization %v > 1", v)
	}
}

// gatherValue sums the series of name matching labels on reg.
func gatherValue(t testing.TB, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	total := 0.0
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	next:
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, l := range m.GetLabel() {
				got[l.GetName()] = l.GetValue()
			}
			for k, v := range labels {
				if got[k] != v {
					continue next
				}
			}
			total += m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return total
}

func twoSitesTwoRacks() []simMachine {
	ms := []simMachine{{"cp-1", "controlplane", "v1.14.2", "site:dc1"}}
	for _, site := range []string{"dc1", "dc2"} {
		for _, rack := range []string{"r1", "r2"} {
			for _, n := range []string{"a", "b"} {
				ms = append(ms, simMachine{fmt.Sprintf("%s-%s-%s", site, rack, n), "worker", "v1.14.2", "site:" + site + "/rack:" + rack})
			}
		}
	}
	return ms
}

const nestedIT = `
trigger: auto
failure: {max_attempts_per_machine: 1}
workers:
  max_unavailable: 100%
  levels:
    - {kind: site, max_concurrent: 1}
    - {kind: rack, max_concurrent_per_parent: 2, max_unavailable_per_node: 1}
`

func TestRolloutNestedLimitsAcrossSitesAndRacks(t *testing.T) {
	e := newRolloutEnv(t, "v1.14.2", "v1.36.2", nestedIT, twoSitesTwoRacks(), "v1.14.9")
	if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
		t.Fatal(err)
	}
	var maxRacks int
	r := e.until("rollout succeeded", func(r *sigilsv1.Rollout) bool {
		ops, _ := e.s.Store.ListOperations(e.ctx, e.cluster.GetId())
		for _, op := range ops {
			if op.Status == "RUNNING" {
				racks := map[string]bool{}
				sites := map[string]bool{}
				for _, id := range op.MachineIDs {
					for name, m := range e.byName {
						if m.GetId() == id && strings.Contains(name, "-r") {
							parts := strings.Split(name, "-")
							sites[parts[0]] = true
							racks[parts[0]+parts[1]] = true
						}
					}
				}
				if len(sites) > 1 {
					t.Fatalf("a wave spans sites: %v", op.MachineIDs)
				}
				maxRacks = max(maxRacks, len(racks))
			}
		}
		return r.GetState() == store.RolloutSucceeded
	})
	if maxRacks > 2 {
		t.Fatalf("a wave spanned %d racks of one site, want ≤ 2", maxRacks)
	}
	if got := len(e.fleet.upgrades); got != 9 {
		t.Fatalf("upgrades = %d, want 9 (each machine once): %v", got, e.fleet.upgrades)
	}
	if v := e.metric("sigils_rollouts_completed_total", map[string]string{"outcome": "succeeded"}); v != 1 {
		t.Fatalf("completed succeeded = %v", v)
	}
	if c, _ := e.s.Store.GetCluster(e.ctx, e.cluster.GetId()); c.TalosVersion != "v1.14.9" {
		t.Fatalf("desired changed: %s", c.TalosVersion)
	}
	_ = r
}

func TestRolloutBlocksOnPreFailedNodeAndResumes(t *testing.T) {
	policy := "trigger: auto\nworkers: {max_unavailable: 100%, levels: [{kind: rack, max_unavailable_per_node: 1}]}\n"
	e := newRolloutEnv(t, "v1.14.2", "v1.36.2", policy, []simMachine{
		{"w-down", "worker", "v1.14.9", "rack:r07"}, {"w-ok", "worker", "v1.14.2", "rack:r07"},
	}, "v1.14.9")
	e.fleet.set(e.addrOf["w-down"], func(n *simNode) { n.reachable = false })
	if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
		t.Fatal(err)
	}
	e.until("blocked on the rack budget", func(r *sigilsv1.Rollout) bool {
		return r.GetState() == "blocked" && r.GetStateReason() == rollout.ConstraintBudget
	})
	if v := e.metric("sigils_rollout_blocked_violations", map[string]string{"constraint": "budget"}); v != 1 {
		t.Fatalf("blocked_violations{budget} = %v, want 1", v)
	}
	e.fleet.set(e.addrOf["w-down"], func(n *simNode) { n.reachable = true })
	e.until("resumed and succeeded", stateIs(store.RolloutSucceeded))
	if v := e.metric("sigils_rollout_blocked_violations", map[string]string{"constraint": "budget"}); v != 0 {
		t.Fatalf("blocked_violations{budget} = %v after recovery, want 0", v)
	}
}

func TestRolloutCanaryFailureRules(t *testing.T) {
	const canaryPolicy = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncanary: {selector: {count: 1}}\n"
	machines := []simMachine{{"w-1", "worker", "v1.14.2", "rack:r1"}, {"w-2", "worker", "v1.14.2", "rack:r2"}}
	tests := []struct {
		name      string
		afterFail string
		want      string
		reason    string
	}{
		{name: "fallback to the previous version aborts and suppresses", afterFail: "revert", want: store.RolloutAborted, reason: rollout.ReasonCanaryFailed},
		{name: "an unreachable canary pauses", afterFail: "unreachable", want: store.RolloutPaused, reason: rollout.ReasonCanaryUnrecovered},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newRolloutEnv(t, "v1.14.2", "v1.36.2", canaryPolicy, machines, "v1.14.9")
			e.fleet.set(e.addrOf["w-1"], func(n *simNode) { n.failUpgrades, n.afterFail = 1, tt.afterFail })
			if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
				t.Fatal(err)
			}
			r := e.until(tt.want, stateIs(tt.want))
			if r.GetStateReason() != tt.reason {
				t.Fatalf("reason = %s, want %s", r.GetStateReason(), tt.reason)
			}
			if tt.want == store.RolloutAborted {
				if v := e.metric("sigils_cluster_target_suppressed", map[string]string{"kind": "talos"}); v != 1 {
					t.Fatalf("target_suppressed = %v, want 1", v)
				}
				e.step()
				if got := e.latest(); got.GetId() != r.GetId() {
					t.Fatal("a suppressed target was retried automatically")
				}
			}
			if slices.ContainsFunc(e.fleet.upgrades, func(u string) bool { return strings.HasPrefix(u, e.addrOf["w-2"]+"=") }) {
				t.Fatal("a failed canary let the next wave run")
			}
		})
	}
}

func TestRolloutLaterWaveFailurePauses(t *testing.T) {
	e := newRolloutEnv(t, "v1.14.2", "v1.36.2", "trigger: auto\nfailure: {max_attempts_per_machine: 1}\n",
		[]simMachine{{"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}}, "v1.14.9")
	e.fleet.set(e.addrOf["w-2"], func(n *simNode) { n.failUpgrades = 1 })
	if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
		t.Fatal(err)
	}
	r := e.until("paused", stateIs(store.RolloutPaused))
	if r.GetStateReason() != rollout.ReasonWaveFailed {
		t.Fatalf("reason = %s, want wave_failed", r.GetStateReason())
	}
}

func TestRolloutMaintenanceWindowGating(t *testing.T) {
	// A one-hour daily window that opened two hours ago is closed now.
	start := time.Now().UTC().Add(-2 * time.Hour).Format("15:04")
	policy := fmt.Sprintf("trigger: maintenance_window\nwindows: [{rrule: FREQ=DAILY, start: %q, duration: 1h}]\n", start)
	e := newRolloutEnv(t, "v1.14.2", "v1.36.2", policy, []simMachine{{"w-1", "worker", "v1.14.2", ""}}, "v1.14.9")
	if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
		t.Fatal(err)
	}
	e.until("waiting for the window", stateIs(store.RolloutWaitingForWindow))
	if len(e.fleet.upgrades) != 0 {
		t.Fatalf("upgrades outside the window: %v", e.fleet.upgrades)
	}
}

func TestRolloutDesiredChangeSupersedes(t *testing.T) {
	e := newRolloutEnv(t, "v1.14.2", "v1.36.2", "trigger: auto\nsoak_between_waves: 1h\n",
		[]simMachine{{"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}}, "v1.14.5", "v1.14.9")
	if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.5"}); err != nil {
		t.Fatal(err)
	}
	first := e.until("soaking after the first wave", stateIs(store.RolloutSoaking))
	// The edit succeeds mid-rollout (no FailedPrecondition) and supersedes the rollout.
	if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
		t.Fatalf("UpdateCluster mid-rollout: %v", err)
	}
	e.until("a new rollout", func(r *sigilsv1.Rollout) bool { return r.GetId() != first.GetId() })
	got, _ := e.s.Rollouts.GetRollout(e.ctx, connect.NewRequest(&sigilsv1.GetRolloutRequest{Id: first.GetId()}))
	if got.Msg.GetRollout().GetState() != store.RolloutSuperseded {
		t.Fatalf("first rollout = %s, want superseded", got.Msg.GetRollout().GetState())
	}
}

func TestRolloutEditGates(t *testing.T) {
	t.Run("two minors ahead of the lowest observed machine is a minor skip", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.13.5", "v1.34.1", "", []simMachine{{"w-old", "worker", "v1.12.4", ""}, {"w-new", "worker", "v1.13.5", ""}}, "v1.14.9")
		before := e.metric("sigils_version_check_rejections_total", map[string]string{"reason": "minor_skip"})
		err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"})
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("UpdateCluster = %v, want InvalidArgument (minor_skip)", err)
		}
		if after := e.metric("sigils_version_check_rejections_total", map[string]string{"reason": "minor_skip"}); after != before+1 {
			t.Fatalf("minor_skip rejections %v → %v, want +1", before, after)
		}
	})
	t.Run("a required extension proven absent rejects the edit; missing data blocks until imported", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.2", "v1.36.2", "trigger: auto\n", []simMachine{{"gpu-1", "worker", "v1.14.2", ""}}, "v1.14.8", "v1.14.9")
		if _, err := e.s.Schematics.CreateSchematicRule(e.ctx, connect.NewRequest(&sigilsv1.CreateSchematicRuleRequest{
			Name: "gpu", ScopeKind: "cluster", ClusterId: e.cluster.GetId(), SchematicId: "gpu-schematic",
			Extensions: []string{"siderolabs/nvidia-container-toolkit"},
		})); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Versions.ImportTalosArtifacts(e.ctx, connect.NewRequest(&sigilsv1.ImportTalosArtifactsRequest{
			Version: "v1.14.8", Extensions: []*sigilsv1.ReleaseArtifact{{Name: "siderolabs/iscsi-tools"}},
		})); err != nil {
			t.Fatal(err)
		}
		err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.8"})
		if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "missing_extension") {
			t.Fatalf("UpdateCluster = %v, want FailedPrecondition missing_extension", err)
		}
		// v1.14.9 has no artifact data: accepted, then blocked until data is imported.
		if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}); err != nil {
			t.Fatalf("UpdateCluster without artifact data: %v", err)
		}
		e.until("blocked on missing artifact data", func(r *sigilsv1.Rollout) bool {
			return r.GetState() == "blocked" && r.GetStateReason() == rollout.ConstraintExtensionDataMissing
		})
		if _, err := e.s.Versions.ImportTalosArtifacts(e.ctx, connect.NewRequest(&sigilsv1.ImportTalosArtifactsRequest{
			Version: "v1.14.9", Extensions: []*sigilsv1.ReleaseArtifact{{Name: "siderolabs/nvidia-container-toolkit"}},
		})); err != nil {
			t.Fatal(err)
		}
		e.until("resumed and succeeded", stateIs(store.RolloutSucceeded))
	})
}

func TestRolloutCatchUp(t *testing.T) {
	t.Run("a worker two minors behind catches up through the intermediate minor in one slot", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.34.1", "trigger: auto\n",
			[]simMachine{{"cp-1", "controlplane", "v1.14.9", ""}, {"w-lag", "worker", "v1.12.4", ""}}, "v1.13.0", "v1.13.5", "v1.14.9")
		e.until("succeeded", stateIs(store.RolloutSucceeded))
		want := []string{e.addrOf["w-lag"] + "=v1.13.5", e.addrOf["w-lag"] + "=v1.14.9"}
		if !slices.Equal(e.fleet.upgrades, want) {
			t.Fatalf("upgrades = %v, want %v", e.fleet.upgrades, want)
		}
		if v := e.metric("sigils_rollout_catchup_hops_total", map[string]string{"result": "success"}); v != 1 {
			t.Fatalf("catchup_hops_total = %v, want 1", v)
		}
		if v := e.metric("sigils_cluster_lagging_machines", map[string]string{"status": "catching_up"}); v != 0 {
			t.Fatalf("lagging catching_up = %v after the rollout", v)
		}
	})
	t.Run("no known intermediate release blocks until one is added", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.34.1", "trigger: auto\n", []simMachine{{"w-lag", "worker", "v1.12.4", ""}}, "v1.14.9")
		e.until("blocked", func(r *sigilsv1.Rollout) bool { return r.GetStateReason() == rollout.ConstraintNoIntermediateRelease })
		if _, err := e.s.Versions.AddRelease(e.ctx, connect.NewRequest(&sigilsv1.AddReleaseRequest{Kind: sigilsv1.ReleaseKind_RELEASE_KIND_TALOS, Version: "v1.13.5"})); err != nil {
			t.Fatal(err)
		}
		e.until("succeeded", stateIs(store.RolloutSucceeded))
	})
}

func TestRolloutKubernetes(t *testing.T) {
	t.Run("kubernetes goes first when the new Talos drops the old Kubernetes", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.13.5", "v1.31.4", "trigger: auto\n",
			[]simMachine{{"cp-1", "controlplane", "v1.13.5", ""}, {"w-1", "worker", "v1.13.5", ""}}, "v1.14.9", "v1.32.3")
		if err := e.update(&sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9", KubernetesVersion: "v1.32.3"}); err != nil {
			t.Fatalf("UpdateCluster: %v", err)
		}
		first := e.until("a kubernetes rollout", func(r *sigilsv1.Rollout) bool { return r.GetKind() == rollout.KindKubernetes })
		if len(e.fleet.upgrades) != 0 {
			t.Fatalf("Talos upgraded before Kubernetes: %v", e.fleet.upgrades)
		}
		e.until("the talos rollout succeeds", func(r *sigilsv1.Rollout) bool {
			return r.GetKind() == rollout.KindTalos && r.GetState() == store.RolloutSucceeded
		})
		got, _ := e.s.Rollouts.GetRollout(e.ctx, connect.NewRequest(&sigilsv1.GetRolloutRequest{Id: first.GetId()}))
		if got.Msg.GetRollout().GetState() != store.RolloutSucceeded {
			t.Fatalf("kubernetes rollout = %s", got.Msg.GetRollout().GetState())
		}
	})
	t.Run("a desired Kubernetes bump does not change rendered kubelet images before the rollout", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.36.2", "trigger: manual\n", []simMachine{{"cp-1", "controlplane", "v1.14.9", ""}}, "v1.37.1")
		cp := e.byName["cp-1"]
		before, err := e.s.Engine.RenderMachineConfig(e.ctx, cp.GetId())
		if err != nil {
			t.Fatal(err)
		}
		if err := e.update(&sigilsv1.UpdateClusterRequest{KubernetesVersion: "v1.37.1"}); err != nil {
			t.Fatal(err)
		}
		e.step()
		after, err := e.s.Engine.RenderMachineConfig(e.ctx, cp.GetId())
		if err != nil {
			t.Fatal(err)
		}
		if after.DesiredConfigHash != before.DesiredConfigHash || strings.Contains(string(after.YAML), "kubelet:v1.37.1") {
			t.Fatal("a desired Kubernetes bump changed the rendered config before the Kubernetes rollout")
		}
		if r := e.latest(); r == nil || r.GetKind() != rollout.KindKubernetes || r.GetState() != store.RolloutPending {
			t.Fatalf("manual policy rollout = %+v, want a pending kubernetes rollout", r)
		}
	})
}

func TestRolloutLegacyFailureDomainRequest(t *testing.T) {
	e := newRolloutEnv(t, "v1.14.9", "v1.36.2", "", []simMachine{
		{"p2-w1", "worker", "v1.14.2", "site:dc2/cab-pair:pair-01"},
		{"p1-w1", "worker", "v1.14.2", "site:dc1/cab-pair:pair-01"},
		{"p1-w2", "worker", "v1.14.2", "site:dc1/cab-pair:pair-01"},
	}, "v1.14.9")
	if _, err := e.s.Operations.UpgradeTalos(e.ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId: e.cluster.GetId(), TargetTalosVersion: "v1.14.9", FailureDomainKind: "cab-pair",
	})); err != nil {
		t.Fatalf("UpgradeTalos: %v", err)
	}
	e.until("succeeded", stateIs(store.RolloutSucceeded))
	// Same order as the pre-rollout executor: one cab-pair at a time, machines by name.
	want := []string{e.addrOf["p1-w1"] + "=v1.14.9", e.addrOf["p1-w2"] + "=v1.14.9", e.addrOf["p2-w1"] + "=v1.14.9"}
	if !slices.Equal(e.fleet.upgrades, want) {
		t.Fatalf("upgrade order = %v, want %v", e.fleet.upgrades, want)
	}
}

func TestRolloutReprovision(t *testing.T) {
	t.Run("never (the default) hops a worker three minors behind with an older kubelet and no reset", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.37.1", "trigger: auto\n",
			[]simMachine{{"cp-1", "controlplane", "v1.14.9", ""}, {"w-old", "worker", "v1.11.6", ""}},
			"v1.12.5", "v1.13.5", "v1.14.9", "v1.35.4", "v1.36.2")
		e.until("succeeded", stateIs(store.RolloutSucceeded))
		want := []string{e.addrOf["w-old"] + "=v1.12.5", e.addrOf["w-old"] + "=v1.13.5", e.addrOf["w-old"] + "=v1.14.9"}
		if !slices.Equal(e.fleet.upgrades, want) || len(e.fleet.resets) != 0 {
			t.Fatalf("upgrades %v, resets %v; want %v and no reset", e.fleet.upgrades, e.fleet.resets, want)
		}
		if v := e.metric("sigils_rollout_catchup_hops_total", map[string]string{"result": "success"}); v != 2 {
			t.Fatalf("catch-up hops = %v, want 2", v)
		}
		if st, err := e.s.Store.GetMachineStatus(e.ctx, e.byName["w-old"].GetId()); err != nil || st.CatchupK8sVersion != "" {
			t.Fatalf("catch-up kubelet left behind: %+v, %v", st, err)
		}
	})

	const onFailure = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
	t.Run("on_failure reinstalls a worker whose hop failed, wiping only system partitions", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.34.1", onFailure, []simMachine{{"w-old", "worker", "v1.12.4", ""}}, "v1.13.5", "v1.14.9")
		e.fleet.bootTalos = "v1.14.9"
		e.fleet.set(e.addrOf["w-old"], func(n *simNode) { n.failUpgrades = 1 })
		e.until("succeeded", stateIs(store.RolloutSucceeded))
		if want := []string{e.addrOf["w-old"] + "=STATE,EPHEMERAL"}; !slices.Equal(e.fleet.resets, want) {
			t.Fatalf("resets = %v, want %v (never the user volume)", e.fleet.resets, want)
		}
		if v := e.metric("sigils_rollout_reprovisions_total", map[string]string{"trigger": "on_failure", "result": "success"}); v != 1 {
			t.Fatalf("reprovisions = %v", v)
		}
	})

	t.Run("the opt-out label beats the policy", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.34.1", onFailure, []simMachine{{"w-old", "worker", "v1.12.4", ""}}, "v1.13.5", "v1.14.9")
		m, _ := e.s.Store.GetMachine(e.ctx, e.byName["w-old"].GetId())
		m.ManualLabels[rollout.ReprovisionOptOutLabel] = "never"
		if err := e.s.Store.UpdateMachine(e.ctx, m); err != nil {
			t.Fatal(err)
		}
		e.fleet.set(e.addrOf["w-old"], func(n *simNode) { n.failUpgrades = 1 })
		e.until("paused", stateIs(store.RolloutPaused))
		if len(e.fleet.resets) != 0 {
			t.Fatalf("an opted-out machine was reset: %v", e.fleet.resets)
		}
		if v := e.metric("sigils_rollout_reprovisions_total", map[string]string{"result": "refused"}); v != 1 {
			t.Fatalf("refused = %v, want 1", v)
		}
	})

	t.Run("a control plane is never reprovisioned", func(t *testing.T) {
		e := newRolloutEnv(t, "v1.14.9", "v1.34.1", onFailure, []simMachine{{"cp-old", "controlplane", "v1.13.5", ""}}, "v1.14.9")
		e.fleet.set(e.addrOf["cp-old"], func(n *simNode) { n.failUpgrades = 1 })
		e.until("paused", stateIs(store.RolloutPaused))
		if len(e.fleet.resets) != 0 {
			t.Fatalf("a control plane was reset: %v", e.fleet.resets)
		}
	})

	t.Run("require_approval holds only that machine while other waves continue", func(t *testing.T) {
		policy := "trigger: auto\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral}\n"
		e := newRolloutEnv(t, "v1.14.9", "v1.34.1", policy,
			[]simMachine{{"w-old", "worker", "v1.12.4", ""}, {"w-a", "worker", "v1.14.2", ""}, {"w-b", "worker", "v1.14.2", ""}}, "v1.14.9")
		e.fleet.bootTalos = "v1.14.9"
		e.until("the other workers upgraded", func(*sigilsv1.Rollout) bool { return len(e.fleet.upgrades) == 2 })
		r := e.latest()
		if r.GetState() != "progressing" || len(e.fleet.resets) != 0 {
			t.Fatalf("rollout %s, resets %v; want progressing with w-old awaiting approval", r.GetState(), e.fleet.resets)
		}
		if v := e.metric("sigils_cluster_lagging_machines", map[string]string{"status": "awaiting_reprovision"}); v != 1 {
			t.Fatalf("awaiting_reprovision = %v, want 1", v)
		}
		if _, err := e.s.Rollouts.ApproveRolloutMachine(e.ctx, connect.NewRequest(&sigilsv1.ApproveRolloutMachineRequest{Id: r.GetId(), MachineId: e.byName["w-old"].GetId()})); err != nil {
			t.Fatalf("ApproveRolloutMachine: %v", err)
		}
		e.until("succeeded", stateIs(store.RolloutSucceeded))
		if len(e.fleet.resets) != 1 {
			t.Fatalf("resets = %v, want one approved reprovision", e.fleet.resets)
		}
		events, _ := e.s.Store.ListAuditEvents(e.ctx, store.AuditFilter{Action: "rollout.transition", Limit: 50})
		if !slices.ContainsFunc(events, func(ev *store.AuditEvent) bool {
			return ev.Detail["reason"] == "reprovision" && ev.Detail["approved_by"] != ""
		}) {
			t.Fatal("the reprovision was not audited with its approver")
		}
	})

	t.Run("keep_ephemeral is not available until validated on real hardware", func(t *testing.T) {
		s := StartSigils(t, SigilsOptions{NodeClient: newSimFleet()})
		_, err := s.Rollouts.CreateRolloutPolicy(t.Context(), connect.NewRequest(&sigilsv1.CreateRolloutPolicyRequest{
			Name: "keep", Spec: "catchup: {reprovision: prefer, reprovision_mode: keep_ephemeral}",
		}))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("keep_ephemeral policy = %v, want InvalidArgument", err)
		}
	})
}
