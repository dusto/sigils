package rollout_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

type fakeDispatcher struct {
	st   store.Store
	reqs []rollout.DispatchRequest
}

func (f *fakeDispatcher) ExecutorName() string { return "fake" }

func (f *fakeDispatcher) DispatchRolloutStep(ctx context.Context, req rollout.DispatchRequest) (string, error) {
	states := map[string]any{}
	for _, id := range req.MachineIDs {
		states[id] = "PENDING"
	}
	op := &store.Operation{Kind: req.OperationKind, ClusterID: req.ClusterID, MachineIDs: req.MachineIDs, TargetVersion: req.TargetVersion,
		Status: "RUNNING", Progress: map[string]any{"machine_states": states}}
	if err := f.st.CreateOperation(ctx, op); err != nil {
		return "", err
	}
	f.reqs = append(f.reqs, req)
	return op.ID, nil
}

type env struct {
	t       *testing.T
	ctx     context.Context
	st      store.Store
	cluster *store.Cluster
	byName  map[string]*store.Machine
	disp    *fakeDispatcher
	ctrl    *rollout.Controller
	now     time.Time
	reg     *prometheus.Registry
}

type machineSpec struct {
	name, role, talos, rack string
}

func newEnv(t *testing.T, policyYAML string, machines []machineSpec) *env {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "ctrl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{t: t, ctx: ctx, st: st, byName: map[string]*store.Machine{}, now: time.Date(2027, 1, 5, 10, 0, 0, 0, time.UTC), reg: prometheus.NewRegistry()}
	pol := &store.RolloutPolicy{Name: "p"}
	p, err := rollout.ParsePolicy([]byte(policyYAML))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	pol.SpecJSON = p.JSON()
	if err := st.CreateRolloutPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	e.cluster = &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.2", KubernetesVersion: "v1.34.1",
		RolloutPolicyID: &pol.ID, SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
	if err := st.CreateCluster(ctx, e.cluster); err != nil {
		t.Fatal(err)
	}
	racks := map[string]*store.TopologyNode{}
	for _, ms := range machines {
		m := &store.Machine{Name: ms.name, ClusterID: &e.cluster.ID, Role: ms.role, ObservedTalosVersion: ms.talos, ObservedSchematicID: "schem-base", SyncStatus: "in_sync", AppliedConfigHash: "hash-init", DesiredConfigHash: "hash-init"}
		if ms.role == "controlplane" {
			m.ObservedK8sVersion = "v1.34.1"
		}
		if ms.rack != "" {
			n, ok := racks[ms.rack]
			if !ok {
				n = &store.TopologyNode{Kind: "rack", Name: ms.rack}
				if err := st.CreateTopologyNode(ctx, n); err != nil {
					t.Fatal(err)
				}
				racks[ms.rack] = n
			}
			m.TopologyNodeID = &n.ID
		}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatal(err)
		}
		e.byName[ms.name] = m
		e.setHealth(ms.name, store.HealthHealthy)
	}
	for _, v := range []string{"v1.13.5", "v1.14.2", "v1.14.9"} {
		if _, err := st.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: v, Minor: v[1:5], Source: store.ReleaseSourceManual}); err != nil {
			t.Fatal(err)
		}
	}
	e.disp = &fakeDispatcher{st: st}
	e.ctrl = rollout.NewController(st, e.disp, versions.NewChecker(versions.NewMetrics(e.reg)), rollout.NewMetrics(e.reg), "test-replica")
	e.ctrl.SetClock(func() time.Time { return e.now })
	return e
}

func (e *env) setHealth(name, h string) {
	e.t.Helper()
	m := e.byName[name]
	st, err := e.st.GetMachineStatus(e.ctx, m.ID)
	if errors.Is(err, store.ErrNotFound) {
		st = &store.MachineStatus{MachineID: m.ID, ClusterID: e.cluster.ID}
	}
	st.Health = h
	probed := e.now
	st.ProbedAt = &probed
	if err := e.st.UpsertMachineStatus(e.ctx, st); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) setDesired(talos string) {
	e.t.Helper()
	c, _ := e.st.GetCluster(e.ctx, e.cluster.ID)
	c.TalosVersion = talos
	if err := e.st.UpdateCluster(e.ctx, c); err != nil {
		e.t.Fatal(err)
	}
	e.cluster = c
}

func (e *env) tick() {
	e.t.Helper()
	e.now = e.now.Add(time.Second)
	if err := e.ctrl.TickCluster(e.ctx, e.cluster.ID); err != nil {
		e.t.Fatalf("TickCluster: %v", err)
	}
}

// finish completes every running operation: machines in fail get FAILED, others SUCCEEDED and
// report the target version (as an executor would). observed overrides what a failed machine reports.
func (e *env) finish(fail map[string]bool, observed map[string]string) {
	e.t.Helper()
	ops, err := e.st.ListOperations(e.ctx, e.cluster.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, op := range ops {
		if op.Status != "RUNNING" {
			continue
		}
		states := map[string]any{}
		status := "SUCCEEDED"
		for _, id := range op.MachineIDs {
			m, _ := e.st.GetMachine(e.ctx, id)
			if fail[m.Name] {
				states[id] = "FAILED"
				status = "FAILED"
				if v, ok := observed[m.Name]; ok {
					m.ObservedTalosVersion = v
					_ = e.st.UpdateMachine(e.ctx, m)
				}
				continue
			}
			states[id] = "SUCCEEDED"
			switch op.Kind {
			case "UPGRADE_TALOS", "REPROVISION":
				m.ObservedTalosVersion = op.TargetVersion
				m.SyncStatus = "in_sync"
				_ = e.st.UpdateMachine(e.ctx, m)
			case "UPGRADE_KUBERNETES": // API finalization records observed Kubernetes on every machine
				m.ObservedK8sVersion = op.TargetVersion
				_ = e.st.UpdateMachine(e.ctx, m)
			}
		}
		op.Progress["machine_states"] = states
		op.Status = status
		if err := e.st.UpdateOperation(e.ctx, op); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) active() *store.Rollout {
	e.t.Helper()
	rs, err := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID})
	if err != nil || len(rs) == 0 {
		e.t.Fatalf("no rollout: %v", err)
	}
	return rs[0]
}

func (e *env) expectState(state, reason string) *store.Rollout {
	e.t.Helper()
	r := e.active()
	if r.State != state || (reason != "" && r.StateReason != reason) {
		e.t.Fatalf("rollout state = %s(%s), want %s(%s); progress %s", r.State, r.StateReason, state, reason, r.ProgressJSON)
	}
	return r
}

func (e *env) dispatchedNames(i int) []string {
	e.t.Helper()
	if i >= len(e.disp.reqs) {
		e.t.Fatalf("dispatch %d missing; have %d", i, len(e.disp.reqs))
	}
	var out []string
	for _, id := range e.disp.reqs[i].MachineIDs {
		for n, m := range e.byName {
			if m.ID == id {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestControllerRolloutLifecycle(t *testing.T) {
	const auto = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\n"
	base := []machineSpec{{"cp-1", "controlplane", "v1.14.2", ""}, {"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}}

	t.Run("an IaC bump rolls out on its own, control plane first", func(t *testing.T) {
		e := newEnv(t, auto, base)
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{}); len(rs) != 0 {
			t.Fatalf("rollout without drift: %v", rs)
		}
		e.setDesired("v1.14.9")
		e.tick()
		e.expectState(store.RolloutProgressing, "")
		if got := e.dispatchedNames(0); !slices.Equal(got, []string{"cp-1"}) || e.disp.reqs[0].TargetVersion != "v1.14.9" {
			t.Fatalf("first dispatch = %v → %s", got, e.disp.reqs[0].TargetVersion)
		}
		e.tick() // still running: nothing new
		if len(e.disp.reqs) != 1 {
			t.Fatalf("dispatched %d operations while the first was running", len(e.disp.reqs))
		}
		e.finish(nil, nil)
		e.tick() // wave done
		e.tick() // next wave
		if got := e.dispatchedNames(1); !slices.Equal(got, []string{"w-1"}) {
			t.Fatalf("second dispatch = %v, want w-1 (one worker at a time)", got)
		}
		for range 4 {
			e.finish(nil, nil)
			e.tick()
		}
		e.expectState(store.RolloutSucceeded, rollout.ReasonCompleted)
		if c, _ := e.st.GetCluster(e.ctx, e.cluster.ID); c.TalosVersion != "v1.14.9" {
			t.Fatalf("desired changed: %s", c.TalosVersion)
		}
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("a converged cluster started another rollout: %d", len(rs))
		}
	})

	t.Run("manual trigger waits for approval", func(t *testing.T) {
		e := newEnv(t, "trigger: manual\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		r := e.expectState(store.RolloutPending, rollout.ReasonAwaitingApproval)
		e.tick()
		if len(e.disp.reqs) != 0 {
			t.Fatal("manual rollout dispatched before approval")
		}
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionApprove, "", "", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatal("approved rollout did not dispatch")
		}
	})

	t.Run("a canary that falls back aborts and suppresses the target", func(t *testing.T) {
		e := newEnv(t, auto+"canary: {selector: {count: 1}}\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		if got := e.dispatchedNames(0); !slices.Equal(got, []string{"w-1"}) {
			t.Fatalf("canary = %v, want w-1", got)
		}
		e.finish(map[string]bool{"w-1": true}, map[string]string{"w-1": "v1.14.2"})
		e.tick()
		// No verdict before a health probe taken after the failure.
		e.expectState(store.RolloutProgressing, "")
		e.setHealth("w-1", store.HealthHealthy)
		e.tick()
		e.expectState(store.RolloutAborted, rollout.ReasonCanaryFailed)
		if _, err := e.st.GetRolloutSuppression(e.ctx, e.cluster.ID, rollout.KindTalos); err != nil {
			t.Fatalf("target not suppressed: %v", err)
		}
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("suppressed target was retried: %d rollouts", len(rs))
		}
		e.setDesired("v1.14.2") // desired reverted: the suppression no longer applies
		e.setDesired("v1.14.9")
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("same target after revert still suppressed? rollouts=%d", len(rs))
		}
	})

	t.Run("an unrecovered canary pauses", func(t *testing.T) {
		e := newEnv(t, auto+"canary: {selector: {count: 1}}\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-1": true}, map[string]string{"w-1": "v1.14.9"})
		e.tick()
		e.now = e.now.Add(time.Second)
		e.setHealth("w-1", store.HealthUnreachable)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonCanaryUnrecovered)
	})

	t.Run("a canary with no health probe after the failure pauses after the health timeout", func(t *testing.T) {
		e := newEnv(t, auto+"canary: {selector: {count: 1}}\nhealth: {timeout: 5m}\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-1": true}, map[string]string{"w-1": "v1.14.2"})
		e.tick()
		e.expectState(store.RolloutProgressing, "")
		e.now = e.now.Add(6 * time.Minute)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonCanaryUnrecovered)
	})

	t.Run("a later wave failure pauses for an operator", func(t *testing.T) {
		e := newEnv(t, auto, base)
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(nil, nil)
		e.tick()
		e.tick()
		e.finish(map[string]bool{"w-1": true}, nil)
		e.tick()
		r := e.expectState(store.RolloutPaused, rollout.ReasonWaveFailed)
		// Skipping the failed machine resumes the rollout.
		var wID string
		for id, m := range rollout.ParseProgress(r.ProgressJSON).Machines {
			if m.Name == "w-1" {
				wID = id
			}
		}
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionSkipMachine, wID, "", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			e.tick()
			e.finish(nil, nil)
		}
		e.tick()
		e.expectState(store.RolloutSucceededWithSkips, "")
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("a skipped machine's drift restarted the same target: %d rollouts", len(rs))
		}
	})

	t.Run("retries a failed step after the backoff", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nfailure: {max_attempts_per_machine: 2, backoff: 2m}\n", base[:1])
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"cp-1": true}, nil)
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatal("retried before the backoff elapsed")
		}
		e.now = e.now.Add(3 * time.Minute)
		e.tick()
		if len(e.disp.reqs) != 2 {
			t.Fatalf("retry not dispatched after the backoff: %d", len(e.disp.reqs))
		}
	})

	t.Run("blocked on a rack budget resumes when the machine recovers", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nworkers: {max_unavailable: 100%, levels: [{kind: rack, max_unavailable_per_node: 1}]}\n",
			[]machineSpec{{"w-a", "worker", "v1.14.9", "r07"}, {"w-b", "worker", "v1.14.2", "r07"}})
		e.setHealth("w-a", store.HealthUnreachable)
		e.setDesired("v1.14.9")
		e.tick()
		r := e.expectState(store.RolloutBlocked, rollout.ConstraintBudget)
		if len(rollout.ParseProgress(r.ProgressJSON).BlockedViolations) == 0 {
			t.Fatal("blocked without violations")
		}
		e.setHealth("w-a", store.HealthHealthy)
		e.tick()
		e.expectState(store.RolloutProgressing, rollout.ReasonResumed)
		if got := e.dispatchedNames(0); !slices.Equal(got, []string{"w-b"}) {
			t.Fatalf("dispatch after recovery = %v", got)
		}
	})

	t.Run("a desired change supersedes after the in-flight wave", func(t *testing.T) {
		e := newEnv(t, auto, base)
		e.setDesired("v1.14.9")
		e.tick()
		first := e.active()
		e.setDesired("v1.14.2")
		e.tick()
		e.expectState(store.RolloutProgressing, "") // cp-1 still in flight
		e.finish(nil, nil)
		e.tick()
		got, _ := e.st.GetRollout(e.ctx, first.ID)
		if got.State != store.RolloutSuperseded {
			t.Fatalf("rollout state = %s, want superseded", got.State)
		}
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 2 || rs[0].TargetTalosVersion != "v1.14.2" {
			t.Fatalf("rollouts after supersede = %+v", rs)
		}
	})

	t.Run("no new wave starts outside a maintenance window", func(t *testing.T) {
		e := newEnv(t, "trigger: maintenance_window\nwindows: [{rrule: FREQ=DAILY, start: \"02:00\", duration: 2h}]\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		e.expectState(store.RolloutWaitingForWindow, rollout.ReasonWindow)
		e.now = time.Date(2027, 1, 6, 2, 30, 0, 0, time.UTC)
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatal("no dispatch inside the window")
		}
	})

	t.Run("a lagging worker catches up hop by hop in one slot", func(t *testing.T) {
		e := newEnv(t, auto, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		if e.disp.reqs[0].TargetVersion != "v1.13.5" {
			t.Fatalf("first hop = %s, want v1.13.5", e.disp.reqs[0].TargetVersion)
		}
		e.finish(nil, nil)
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-lag"].ID)
		m.SyncStatus = "out_of_sync" // the observed version changed: config re-renders
		m.DesiredConfigHash = "hash-1.13.5"
		_ = e.st.UpdateMachine(e.ctx, m)
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatal("next hop dispatched before the re-rendered config applied")
		}
		m.SyncStatus = "in_sync"
		m.AppliedConfigHash = "hash-1.13.5"
		_ = e.st.UpdateMachine(e.ctx, m)
		e.tick()
		if len(e.disp.reqs) != 2 || e.disp.reqs[1].TargetVersion != "v1.14.9" {
			t.Fatalf("second hop = %+v", e.disp.reqs)
		}
		e.finish(nil, nil)
		e.tick()
		e.tick()
		e.expectState(store.RolloutSucceeded, "")
	})
}

func TestControllerLeaseSafetyAndGauges(t *testing.T) {
	base := []machineSpec{{"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}}

	t.Run("only the lease holder drives a rollout", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", base)
		other := rollout.NewController(e.st, e.disp, versions.NewChecker(nil), nil, "other-replica")
		other.SetClock(func() time.Time { return e.now })
		e.setDesired("v1.14.9")
		e.tick()
		if err := other.TickCluster(e.ctx, e.cluster.ID); err != nil {
			t.Fatal(err)
		}
		if len(e.disp.reqs) != 1 {
			t.Fatalf("dispatches = %d, want 1 (the second replica must not drive a leased rollout)", len(e.disp.reqs))
		}
		if got := gathered(t, e.reg, "sigils_rollout_lease_events_total", map[string]string{"event": "acquired"}); got != 1 {
			t.Fatalf("lease acquired = %v", got)
		}
		e.now = e.now.Add(5 * time.Minute) // lease expired: takeover
		if err := other.TickCluster(e.ctx, e.cluster.ID); err != nil {
			t.Fatal(err)
		}
		if r := e.active(); r.Owner != "other-replica" {
			t.Fatalf("owner after expiry = %q", r.Owner)
		}
	})

	t.Run("a budget breach in flight pauses and is counted", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		// Simulate a bug: a second worker in flight beyond max_unavailable 1.
		r := e.active()
		prog := rollout.ParseProgress(r.ProgressJSON)
		prog.Machines[e.byName["w-2"].ID] = &rollout.MachineProgress{Name: "w-2", Role: "worker", Status: rollout.MachineInProgress, OperationID: "x", Hops: []rollout.Hop{{Talos: "v1.14.9"}}, Attempts: []int{1}}
		r.ProgressJSON = prog.JSON()
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonSafetyViolation)
		if got := gathered(t, e.reg, "sigils_rollout_safety_violations_total", map[string]string{"cluster": "prod", "constraint": "budget"}); got < 1 {
			t.Fatalf("safety violations = %v, want ≥ 1", got)
		}
	})

	t.Run("scrape-time gauges describe the active rollout", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", base)
		e.setDesired("v1.14.9")
		e.tick()
		reg := prometheus.NewRegistry()
		reg.MustRegister(rollout.NewCollector(e.st, nil))
		if got := gathered(t, reg, "sigils_rollouts_active", map[string]string{"cluster": "prod", "kind": "talos", "state": "progressing"}); got != 1 {
			t.Fatalf("rollouts_active = %v", got)
		}
		if got := gathered(t, reg, "sigils_cluster_drift_machines", map[string]string{"cluster": "prod", "kind": "talos"}); got != 2 {
			t.Fatalf("drift machines = %v, want 2", got)
		}
		if got := gathered(t, reg, "sigils_rollout_budget_utilization_ratio", map[string]string{"cluster": "prod", "level": "cluster"}); got != 1 {
			t.Fatalf("budget utilization = %v, want 1 (one of one allowed in flight)", got)
		}
		mfs, _ := reg.Gather()
		for _, mf := range mfs {
			for _, m := range mf.GetMetric() {
				for _, l := range m.GetLabel() {
					if l.GetName() == "machine_id" || l.GetName() == "rollout_id" {
						t.Fatalf("%s carries high-cardinality label %s", mf.GetName(), l.GetName())
					}
				}
			}
		}
	})
}

func gathered(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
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
			if m.GetCounter() != nil {
				return m.GetCounter().GetValue()
			}
			return m.GetGauge().GetValue()
		}
	}
	return 0
}

func TestControllerHoldsAndImperativeRollouts(t *testing.T) {
	base := []machineSpec{{"w-1", "worker", "v1.14.2", ""}}

	t.Run("a hold suppresses declarative rollouts until desired changes", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", base)
		e.setDesired("v1.14.9")
		if err := e.st.UpsertClusterStatus(e.ctx, &store.ClusterStatus{ClusterID: e.cluster.ID, Hold: &store.RolloutHold{Reason: "freeze", Desired: "v1.14.9/v1.34.1"}}); err != nil {
			t.Fatal(err)
		}
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 0 {
			t.Fatalf("held cluster started a rollout: %d", len(rs))
		}
		e.setDesired("v1.14.2") // a desired change ends the hold
		e.tick()
		if st, _ := e.st.GetClusterStatus(e.ctx, e.cluster.ID); st.Hold != nil {
			t.Fatalf("hold survived a desired change: %+v", st.Hold)
		}
		e.setDesired("v1.14.9")
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("rollouts after the hold ended = %d, want 1", len(rs))
		}
	})

	t.Run("an imperative held target is not superseded until desired changes", func(t *testing.T) {
		e := newEnv(t, "trigger: manual\n", base)
		p, _ := rollout.EffectivePolicy(e.ctx, e.st, e.cluster)
		if _, err := e.ctrl.StartImperative(e.ctx, rollout.ImperativeRequest{Cluster: e.cluster, Kind: rollout.KindTalos, Target: "v1.14.9", Policy: p}); !errors.Is(err, rollout.ErrTargetNotDesired) {
			t.Fatalf("imperative without hold = %v, want ErrTargetNotDesired", err)
		}
		r, err := e.ctrl.StartImperative(e.ctx, rollout.ImperativeRequest{Cluster: e.cluster, Kind: rollout.KindTalos, Target: "v1.14.9", Policy: p, Hold: true, Principal: "ops"})
		if err != nil {
			t.Fatalf("StartImperative: %v", err)
		}
		if r.Trigger != store.RolloutTriggerImperative || len(e.disp.reqs) != 1 {
			t.Fatalf("imperative rollout = %+v, dispatches %d", r, len(e.disp.reqs))
		}
		if _, err := e.ctrl.StartImperative(e.ctx, rollout.ImperativeRequest{Cluster: e.cluster, Kind: rollout.KindTalos, Target: "v1.14.9", Policy: p, Hold: true}); !errors.Is(err, rollout.ErrActiveRollout) {
			t.Fatalf("overlapping imperative = %v, want ErrActiveRollout", err)
		}
		e.finish(nil, nil)
		e.tick()
		e.expectState(store.RolloutSucceeded, "")
		st, _ := e.st.GetClusterStatus(e.ctx, e.cluster.ID)
		if st == nil || st.Hold == nil || st.Hold.By != "ops" {
			t.Fatalf("hold = %+v", st)
		}
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("held cluster rolled back the imperative target: %d rollouts", len(rs))
		}
	})
}

func (e *env) setVersions(talos, k8s string, observe bool) {
	e.t.Helper()
	c, _ := e.st.GetCluster(e.ctx, e.cluster.ID)
	c.TalosVersion, c.KubernetesVersion = talos, k8s
	if err := e.st.UpdateCluster(e.ctx, c); err != nil {
		e.t.Fatal(err)
	}
	e.cluster = c
	if !observe {
		return
	}
	for _, m := range e.byName {
		fresh, _ := e.st.GetMachine(e.ctx, m.ID)
		fresh.ObservedTalosVersion = talos
		if fresh.Role == "controlplane" {
			fresh.ObservedK8sVersion = k8s
		}
		if err := e.st.UpdateMachine(e.ctx, fresh); err != nil {
			e.t.Fatal(err)
		}
	}
}

func TestControllerKubernetesReconciliation(t *testing.T) {
	base := []machineSpec{{"cp-1", "controlplane", "v1.14.2", ""}, {"w-1", "worker", "v1.14.2", ""}}

	t.Run("a desired Kubernetes bump rolls out cluster-wide", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", base)
		e.setVersions("v1.14.2", "v1.35.0", false)
		e.tick()
		r := e.expectState(store.RolloutProgressing, "")
		if r.Kind != rollout.KindKubernetes || e.disp.reqs[0].OperationKind != "UPGRADE_KUBERNETES" || len(e.disp.reqs[0].MachineIDs) != 2 {
			t.Fatalf("rollout %s dispatched %+v", r.Kind, e.disp.reqs[0])
		}
		e.finish(nil, nil)
		e.tick()
		e.expectState(store.RolloutSucceeded, "")
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 1 {
			t.Fatalf("converged Kubernetes started another rollout: %d", len(rs))
		}
	})

	t.Run("kubernetes goes first when the new Talos drops the old Kubernetes", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", base)
		e.setVersions("v1.13.5", "v1.31.4", true)
		e.setVersions("v1.14.9", "v1.32.3", false)
		e.tick()
		if r := e.active(); r.Kind != rollout.KindKubernetes {
			t.Fatalf("first rollout kind = %s, want kubernetes (Talos v1.14 does not run Kubernetes v1.31)", r.Kind)
		}
		e.finish(nil, nil)
		e.tick()
		e.tick()
		r := e.active()
		if r.Kind != rollout.KindTalos || r.State != store.RolloutProgressing {
			t.Fatalf("second rollout = %s %s, want a progressing talos rollout", r.Kind, r.State)
		}
		for range 4 {
			e.finish(nil, nil)
			e.tick()
		}
		e.expectState(store.RolloutSucceeded, "")
		for _, req := range e.disp.reqs {
			if req.OperationKind == "UPGRADE_TALOS" && versions.CheckPair(versions.CheckNamePair, req.TargetVersion, "v1.32.3") != nil {
				t.Fatalf("a Talos hop %s was dispatched with an unsupported pair", req.TargetVersion)
			}
		}
	})
}

func TestControllerReprovision(t *testing.T) {
	const prefer = "trigger: auto\nworkers: {max_unavailable: 2}\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral}\n"
	const onFailure = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: false}\n"

	t.Run("prefer holds only the lagging machine for approval, then reinstalls it", func(t *testing.T) {
		e := newEnv(t, prefer, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}, {"w-ok", "worker", "v1.14.2", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		r := e.active()
		prog := rollout.ParseProgress(r.ProgressJSON)
		lag := prog.Machines[e.byName["w-lag"].ID]
		if lag == nil || lag.Status != rollout.MachineAwaitingReprovision || lag.Action != rollout.ActionReprovision {
			t.Fatalf("lagging machine = %+v, want awaiting_reprovision", lag)
		}
		if got := e.dispatchedNames(0); !slices.Equal(got, []string{"w-ok"}) {
			t.Fatalf("dispatched %v, want only w-ok while w-lag awaits approval", got)
		}
		e.finish(nil, nil)
		e.tick()
		if r := e.active(); r.State == store.RolloutPaused || store.IsTerminalRolloutState(r.State) {
			t.Fatalf("rollout = %s while a reprovision awaits approval", r.State)
		}
		r = e.active()
		if err := rollout.ApproveReprovision(r, e.byName["w-lag"].ID, "ops@example", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		e.tick()
		last := e.disp.reqs[len(e.disp.reqs)-1]
		if last.OperationKind != "REPROVISION" || last.TargetVersion != "v1.14.9" || !slices.Equal(last.WipeLabels, []string{"STATE", "EPHEMERAL"}) {
			t.Fatalf("reprovision dispatch = %+v", last)
		}
		e.finish(nil, nil)
		e.tick()
		e.tick()
		e.expectState(store.RolloutSucceeded, "")
		if got := gathered(t, e.reg, "sigils_rollout_reprovisions_total", map[string]string{"mode": "wipe_ephemeral", "trigger": "prefer", "result": "success"}); got != 1 {
			t.Fatalf("reprovisions success = %v", got)
		}
	})

	t.Run("on_failure reinstalls a worker whose hop path failed", func(t *testing.T) {
		e := newEnv(t, onFailure, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-lag": true}, nil)
		e.tick()
		last := e.disp.reqs[len(e.disp.reqs)-1]
		if last.OperationKind != "REPROVISION" {
			t.Fatalf("after the failed hop dispatched %+v, want a reprovision", last)
		}
	})

	t.Run("guards refuse control planes and opted-out machines", func(t *testing.T) {
		e := newEnv(t, onFailure, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-lag"].ID)
		m.ManualLabels = map[string]string{rollout.ReprovisionOptOutLabel: "never"}
		if err := e.st.UpdateMachine(e.ctx, m); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-lag": true}, nil)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonWaveFailed)
		if got := gathered(t, e.reg, "sigils_rollout_reprovisions_total", map[string]string{"result": "refused"}); got != 1 {
			t.Fatalf("refused reprovisions = %v, want 1", got)
		}
		for _, req := range e.disp.reqs {
			if req.OperationKind == "REPROVISION" {
				t.Fatal("an opted-out machine was reprovisioned")
			}
		}
	})

	t.Run("keep_ephemeral is not available until validated", func(t *testing.T) {
		if _, err := rollout.ParsePolicy([]byte("catchup: {reprovision: prefer, reprovision_mode: keep_ephemeral}")); err == nil || !strings.Contains(err.Error(), "not available yet") {
			t.Fatalf("keep_ephemeral = %v, want rejected", err)
		}
	})
}

// hookDispatcher wraps fakeDispatcher and runs a callback during DispatchRolloutStep.
type hookDispatcher struct {
	*fakeDispatcher
	onDispatch func(req rollout.DispatchRequest)
}

func (h *hookDispatcher) DispatchRolloutStep(ctx context.Context, req rollout.DispatchRequest) (string, error) {
	opID, err := h.fakeDispatcher.DispatchRolloutStep(ctx, req)
	if h.onDispatch != nil {
		h.onDispatch(req)
	}
	return opID, err
}

func TestControllerReviewFixes(t *testing.T) {
	t.Run("pool-specific reprovision require_approval is enforced over cluster policy", func(t *testing.T) {
		const clusterAutoReprov = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, clusterAutoReprov, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		poolPolSpec, err := rollout.ParsePolicy([]byte("catchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: true}\n"))
		if err != nil {
			t.Fatal(err)
		}
		poolPol := &store.RolloutPolicy{Name: "pool-approval", SpecJSON: poolPolSpec.JSON()}
		if err := e.st.CreateRolloutPolicy(e.ctx, poolPol); err != nil {
			t.Fatal(err)
		}
		pool := &store.MachinePool{Name: "strict-pool", ClusterID: &e.cluster.ID, RolloutPolicyID: &poolPol.ID}
		if err := e.st.CreateMachinePool(e.ctx, pool); err != nil {
			t.Fatal(err)
		}
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-lag"].ID)
		m.PoolID = &pool.ID
		if err := e.st.UpdateMachine(e.ctx, m); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-lag": true}, nil)
		e.tick()
		prog := rollout.ParseProgress(e.active().ProgressJSON)
		if got := prog.Machines[m.ID].Status; got != rollout.MachineAwaitingReprovision {
			t.Fatalf("status = %s, want %s (pool requires approval)", got, rollout.MachineAwaitingReprovision)
		}
		for _, req := range e.disp.reqs {
			if req.OperationKind == "REPROVISION" {
				t.Fatal("reprovision dispatched without pool-required approval")
			}
		}
	})

	t.Run("inherited opt-out label from pool or topology blocks on_failure reprovision", func(t *testing.T) {
		const onFailure = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, onFailure, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		pool := &store.MachinePool{Name: "no-reprov-pool", ClusterID: &e.cluster.ID, Labels: map[string]string{rollout.ReprovisionOptOutLabel: "never"}}
		if err := e.st.CreateMachinePool(e.ctx, pool); err != nil {
			t.Fatal(err)
		}
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-lag"].ID)
		m.PoolID = &pool.ID
		if err := e.st.UpdateMachine(e.ctx, m); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-lag": true}, nil)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonWaveFailed)
		for _, req := range e.disp.reqs {
			if req.OperationKind == "REPROVISION" {
				t.Fatal("worker inheriting sigils.io/reprovision=never from pool was reprovisioned")
			}
		}
	})

	t.Run("in-flight safetyCheck pauses on observed worker unavailability and etcd quorum breach", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nworkers: {max_unavailable: 1}\n",
			[]machineSpec{{"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.expectState(store.RolloutProgressing, "")
		// w-1 is in flight; w-2 becomes unreachable -> total unavailable = 2 > max_unavailable 1.
		e.setHealth("w-2", store.HealthUnreachable)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonSafetyViolation)
		if got := gathered(t, e.reg, "sigils_rollout_safety_violations_total", map[string]string{"cluster": "prod", "constraint": "budget"}); got < 1 {
			t.Fatalf("safety violations = %v, want >= 1", got)
		}

		// Etcd quorum breach: 3 CPs, 1 in flight, 1 becomes unreachable -> healthy 1 < quorum 2.
		e2 := newEnv(t, "trigger: auto\n",
			[]machineSpec{{"cp-1", "controlplane", "v1.14.2", ""}, {"cp-2", "controlplane", "v1.14.2", ""}, {"cp-3", "controlplane", "v1.14.2", ""}})
		e2.setDesired("v1.14.9")
		e2.tick()
		e2.expectState(store.RolloutProgressing, "")
		e2.setHealth("cp-2", store.HealthUnreachable)
		e2.tick()
		e2.expectState(store.RolloutPaused, rollout.ReasonSafetyViolation)
		if got := gathered(t, e2.reg, "sigils_rollout_safety_violations_total", map[string]string{"cluster": "prod", "constraint": "etcd_margin"}); got < 1 {
			t.Fatalf("etcd safety violations = %v, want >= 1", got)
		}
	})

	t.Run("retries and continuation hops re-validate observed version before dispatch", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nfailure: {max_attempts_per_machine: 2, backoff: 1m}\n",
			[]machineSpec{{"w-1", "worker", "v1.14.2", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-1": true}, nil)
		e.tick()
		// Observed version changes during backoff to v1.12.4 (skipping v1.13 -> invalid step to v1.14.9).
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-1"].ID)
		m.ObservedTalosVersion = "v1.12.4"
		if err := e.st.UpdateMachine(e.ctx, m); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(2 * time.Minute)
		e.tick()
		e.expectState(store.RolloutBlocked, rollout.ConstraintVersionCheck)
		if len(e.disp.reqs) != 1 {
			t.Fatalf("dispatches = %d, want 1 (invalid retry must be blocked)", len(e.disp.reqs))
		}
	})

	t.Run("canary with empty or unverifiable schematic pauses as canary_unrecovered", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncanary: {selector: {count: 1}}\n",
			[]machineSpec{{"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}})
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-1"].ID)
		m.ObservedSchematicID = ""
		if err := e.st.UpdateMachine(e.ctx, m); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-1": true}, map[string]string{"w-1": "v1.14.2"})
		e.tick()
		e.setHealth("w-1", store.HealthHealthy)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonCanaryUnrecovered)
	})

	t.Run("catch-up waits for affirmative health and applied intermediate config hash", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nfailure: {max_attempts_per_machine: 1}\n",
			[]machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(nil, nil)
		// Unknown health must not advance even if sync status is in_sync with matching hashes.
		e.setHealth("w-lag", store.HealthUnknown)
		m, _ := e.st.GetMachine(e.ctx, e.byName["w-lag"].ID)
		m.SyncStatus, m.AppliedConfigHash, m.DesiredConfigHash = "in_sync", "h-1.13", "h-1.13"
		_ = e.st.UpdateMachine(e.ctx, m)
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatal("catch-up advanced with unknown health")
		}
		// Healthy but empty AppliedConfigHash must not advance.
		e.setHealth("w-lag", store.HealthHealthy)
		m.AppliedConfigHash = ""
		_ = e.st.UpdateMachine(e.ctx, m)
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatal("catch-up advanced without an applied config hash")
		}
		// Healthy and matching applied/desired hash advances.
		m.AppliedConfigHash, m.DesiredConfigHash = "h-1.13", "h-1.13"
		_ = e.st.UpdateMachine(e.ctx, m)
		e.tick()
		if len(e.disp.reqs) != 2 || e.disp.reqs[1].TargetVersion != "v1.14.9" {
			t.Fatalf("dispatches = %+v, want second hop to v1.14.9", e.disp.reqs)
		}
	})

	t.Run("supersession and skip wait for in-flight reprovisioning", func(t *testing.T) {
		const preferAuto = "trigger: auto\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, preferAuto, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		r := e.active()
		// Operator cannot skip while REPROVISION is in flight.
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionSkipMachine, e.byName["w-lag"].ID, "", e.now); !errors.Is(err, rollout.ErrActionNotAllowed) {
			t.Fatalf("skip during reprovision = %v, want ErrActionNotAllowed", err)
		}
		// Desired edit must not supersede while REPROVISION is in flight.
		e.setDesired("v1.14.2")
		e.tick()
		if got, _ := e.st.GetRollout(e.ctx, r.ID); got.State == store.RolloutSuperseded {
			t.Fatal("rollout superseded while REPROVISION operation was in flight")
		}
		e.finish(nil, nil)
		e.tick()
		if got, _ := e.st.GetRollout(e.ctx, r.ID); got.State != store.RolloutSuperseded {
			t.Fatalf("rollout state after reprovision finished = %s, want superseded", got.State)
		}
	})

	t.Run("parallel worker failure does not reprovision a still-running sibling", func(t *testing.T) {
		const parallelOnFailure = "trigger: auto\nworkers: {max_unavailable: 2}\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, parallelOnFailure, []machineSpec{{"w-1", "worker", "v1.12.4", ""}, {"w-2", "worker", "v1.12.4", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		// w-1 fails (making parent op.Status = FAILED), while w-2 is still RUNNING.
		ops, _ := e.st.ListOperations(e.ctx, e.cluster.ID)
		op := ops[0]
		op.Status = "FAILED"
		op.Progress["machine_states"] = map[string]any{
			e.byName["w-1"].ID: "FAILED",
			e.byName["w-2"].ID: "RUNNING",
		}
		if err := e.st.UpdateOperation(e.ctx, op); err != nil {
			t.Fatal(err)
		}
		e.tick()
		prog := rollout.ParseProgress(e.active().ProgressJSON)
		if prog.Machines[e.byName["w-1"].ID].Action != rollout.ActionReprovision {
			t.Fatalf("w-1 action = %s, want reprovision", prog.Machines[e.byName["w-1"].ID].Action)
		}
		if w2 := prog.Machines[e.byName["w-2"].ID]; w2.Action == rollout.ActionReprovision || w2.Status != rollout.MachineFailed {
			t.Fatalf("sibling w-2 = %+v, want failed upgrade (neither reprovisioned nor stalled in_progress)", w2)
		}
		e.expectState(store.RolloutPaused, rollout.ReasonWaveFailed)
	})

	t.Run("pause and resume on unapproved manual rollout does not bypass approval", func(t *testing.T) {
		r := &store.Rollout{State: store.RolloutPending, Approved: false}
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionPause, "", "", time.Now()); err != nil {
			t.Fatalf("pause: %v", err)
		}
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionResume, "", "", time.Now()); err != nil {
			t.Fatalf("resume: %v", err)
		}
		if r.State != store.RolloutPending || r.StateReason != rollout.ReasonAwaitingApproval {
			t.Fatalf("state after resume = %s(%s), want pending(awaiting_approval)", r.State, r.StateReason)
		}
	})

	t.Run("reverting desired to observed clears suppression even with no drift", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncanary: {selector: {count: 1}}\n",
			[]machineSpec{{"w-1", "worker", "v1.14.2", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-1": true}, map[string]string{"w-1": "v1.14.2"})
		e.tick()
		e.setHealth("w-1", store.HealthHealthy)
		e.tick()
		e.expectState(store.RolloutAborted, rollout.ReasonCanaryFailed)
		// Revert desired to observed (no drift) and tick -> clears suppression.
		e.setDesired("v1.14.2")
		e.tick()
		if _, err := e.st.GetRolloutSuppression(e.ctx, e.cluster.ID, rollout.KindTalos); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("suppression after revert tick = %v, want ErrNotFound", err)
		}
		// Re-selecting v1.14.9 starts a new rollout.
		e.setDesired("v1.14.9")
		e.tick()
		if rs, _ := e.st.ListRollouts(e.ctx, store.RolloutFilter{ClusterID: e.cluster.ID}); len(rs) != 2 {
			t.Fatalf("rollouts after re-selecting target = %d, want 2", len(rs))
		}
	})

	t.Run("concurrent operator pause during dispatch preserves dispatched operation ID", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", []machineSpec{{"w-1", "worker", "v1.14.2", ""}})
		pausedOnce := false
		hd := &hookDispatcher{fakeDispatcher: e.disp, onDispatch: func(rollout.DispatchRequest) {
			if pausedOnce {
				return
			}
			pausedOnce = true
			r := e.active()
			if _, err := rollout.ApplyOperatorAction(r, rollout.ActionPause, "", "", e.now); err != nil {
				t.Errorf("pause during dispatch: %v", err)
			}
			if err := e.st.UpdateRollout(e.ctx, r); err != nil {
				t.Errorf("update paused rollout: %v", err)
			}
		}}
		e.ctrl = rollout.NewController(e.st, hd, versions.NewChecker(versions.NewMetrics(e.reg)), rollout.NewMetrics(e.reg), "test-replica")
		e.ctrl.SetClock(func() time.Time { return e.now })
		e.setDesired("v1.14.9")
		e.tick()
		r := e.active()
		if r.State != store.RolloutPaused {
			t.Fatalf("state = %s, want paused", r.State)
		}
		prog := rollout.ParseProgress(r.ProgressJSON)
		if prog.Machines[e.byName["w-1"].ID].OperationID == "" {
			t.Fatal("dispatched operation ID was discarded on concurrent pause")
		}
		// Resume must not duplicate-dispatch w-1 while its operation is still running.
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionResume, "", "", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatalf("dispatches after resume = %d, want 1 (no duplicate dispatch)", len(e.disp.reqs))
		}
	})

	t.Run("machine above SDK ceiling blocks rollout instead of succeeding", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", []machineSpec{{"w-future", "worker", "v1.99.0", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.expectState(store.RolloutBlocked, rollout.ConstraintAboveCeiling)
	})

	t.Run("switching lagging worker to reprovision clears catchup_k8s_version", func(t *testing.T) {
		const onFailure = "trigger: auto\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: on_failure, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, onFailure, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		if _, err := e.st.InsertRelease(e.ctx, &store.Release{Kind: store.ReleaseKindKubernetes, Version: "v1.33.0", Minor: "1.33", Source: store.ReleaseSourceManual}); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		// Seed a catchup_k8s_version as recorded during a multi-hop catch-up.
		st, _ := e.st.GetMachineStatus(e.ctx, e.byName["w-lag"].ID)
		st.CatchupK8sVersion = "v1.33.0"
		if err := e.st.UpsertMachineStatus(e.ctx, st); err != nil {
			t.Fatal(err)
		}
		e.finish(map[string]bool{"w-lag": true}, nil)
		e.tick()
		after, _ := e.st.GetMachineStatus(e.ctx, e.byName["w-lag"].ID)
		if after.CatchupK8sVersion != "" {
			t.Fatalf("catchup_k8s_version = %q after switching to reprovision, want empty", after.CatchupK8sVersion)
		}
	})

	t.Run("pool policy changing to require_approval blocks auto-authorized reprovision retry", func(t *testing.T) {
		const polYAML = "trigger: auto\nfailure: {max_attempts_per_machine: 2, backoff: 10s}\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, polYAML, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		poolPol := &store.RolloutPolicy{Name: "pool-auto", SpecJSON: polYAML}
		if err := e.st.CreateRolloutPolicy(e.ctx, poolPol); err != nil {
			t.Fatal(err)
		}
		pool := &store.MachinePool{Name: "p1", ClusterID: &e.cluster.ID, Role: "worker", RolloutPolicyID: &poolPol.ID}
		if err := e.st.CreateMachinePool(e.ctx, pool); err != nil {
			t.Fatal(err)
		}
		w := e.byName["w-lag"]
		w.PoolID = &pool.ID
		if err := e.st.UpdateMachine(e.ctx, w); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		if len(e.disp.reqs) != 1 || e.disp.reqs[0].OperationKind != "REPROVISION" {
			t.Fatalf("reqs = %+v, want initial REPROVISION", e.disp.reqs)
		}
		// First reprovision attempt fails -> enters retry backoff.
		e.finish(map[string]bool{"w-lag": true}, nil)
		e.tick()
		// Pool policy is updated to require approval before retry fires.
		poolPol.SpecJSON = "trigger: auto\nfailure: {max_attempts_per_machine: 2, backoff: 10s}\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral, require_approval: true}\n"
		if err := e.st.UpdateRolloutPolicy(e.ctx, poolPol); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(15 * time.Second)
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatalf("dispatches = %d, want 1 (retry must await approval)", len(e.disp.reqs))
		}
		prog := rollout.ParseProgress(e.active().ProgressJSON)
		if mp := prog.Machines[w.ID]; mp.Status != rollout.MachineAwaitingReprovision {
			t.Fatalf("status = %s, want awaiting_reprovision", mp.Status)
		}
	})

	t.Run("reprovision dispatch validates live artifact inventory after approval", func(t *testing.T) {
		const polYAML = "trigger: auto\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral, require_approval: true}\n"
		e := newEnv(t, polYAML, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}})
		w := e.byName["w-lag"]
		if err := e.st.CreateSchematicRule(e.ctx, &store.SchematicRule{
			Name: "iscsi", ScopeKind: "machine", MachineID: &w.ID,
			SchematicID: "schem-iscsi", Extensions: []string{"siderolabs/iscsi-tools"},
		}); err != nil {
			t.Fatal(err)
		}
		// Seed artifact inventory containing iscsi-tools so planning succeeds and awaits approval.
		if err := e.st.ReplaceTalosReleaseArtifacts(e.ctx, "v1.14.9", []store.ReleaseArtifact{
			{TalosVersion: "v1.14.9", Kind: store.ArtifactKindExtension, Name: "siderolabs/iscsi-tools"},
		}); err != nil {
			t.Fatal(err)
		}
		e.setDesired("v1.14.9")
		e.tick()
		r := e.active()
		prog := rollout.ParseProgress(r.ProgressJSON)
		if prog.Machines[w.ID].Status != rollout.MachineAwaitingReprovision {
			t.Fatalf("status = %s, want awaiting_reprovision", prog.Machines[w.ID].Status)
		}
		// Artifact inventory changes while awaiting approval: iscsi-tools is no longer published.
		if err := e.st.ReplaceTalosReleaseArtifacts(e.ctx, "v1.14.9", []store.ReleaseArtifact{
			{TalosVersion: "v1.14.9", Kind: store.ArtifactKindExtension, Name: "siderolabs/other"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := rollout.ApproveReprovision(r, w.ID, "alice", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		e.tick()
		if len(e.disp.reqs) != 0 {
			t.Fatalf("dispatched %d reprovisions despite missing artifact", len(e.disp.reqs))
		}
		e.expectState(store.RolloutBlocked, rollout.ConstraintMissingExtension)
	})

	t.Run("operator retry respects disruption budget when another worker became unavailable", func(t *testing.T) {
		const polYAML = "trigger: auto\nworkers: {max_unavailable: 1}\nfailure: {max_attempts_per_machine: 1}\n"
		e := newEnv(t, polYAML, []machineSpec{{"w-1", "worker", "v1.14.2", ""}, {"w-2", "worker", "v1.14.2", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		e.finish(map[string]bool{"w-1": true}, nil)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonWaveFailed)
		// Another worker becomes unreachable while paused, exhausting max_unavailable: 1.
		e.setHealth("w-2", store.HealthUnreachable)
		r := e.active()
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionRetryMachine, e.byName["w-1"].ID, "", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		e.tick()
		if len(e.disp.reqs) != 1 {
			t.Fatalf("dispatches = %d, want 1 (retry must be blocked while w-2 is unreachable)", len(e.disp.reqs))
		}
		e.expectState(store.RolloutBlocked, rollout.ConstraintBudget)
	})

	t.Run("kubernetes rollout triggers safety pause on etcd margin breach", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\n", []machineSpec{
			{"cp-1", "controlplane", "v1.14.9", ""},
			{"cp-2", "controlplane", "v1.14.9", ""},
			{"cp-3", "controlplane", "v1.14.9", ""},
		})
		for _, name := range []string{"cp-1", "cp-2", "cp-3"} {
			m := e.byName[name]
			m.ObservedK8sVersion = "v1.34.1"
			if err := e.st.UpdateMachine(e.ctx, m); err != nil {
				t.Fatal(err)
			}
		}
		e.cluster.TalosVersion = "v1.14.9"
		e.cluster.KubernetesVersion = "v1.35.0"
		if err := e.st.UpdateCluster(e.ctx, e.cluster); err != nil {
			t.Fatal(err)
		}
		e.tick()
		if len(e.disp.reqs) != 1 || e.disp.reqs[0].OperationKind != "UPGRADE_KUBERNETES" {
			t.Fatalf("reqs = %+v, want UPGRADE_KUBERNETES", e.disp.reqs)
		}
		// One CP becomes unreachable during the active Kubernetes rollout -> etcd margin breached.
		e.setHealth("cp-2", store.HealthUnreachable)
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonSafetyViolation)
		if got := gathered(t, e.reg, "sigils_rollout_safety_violations_total", map[string]string{"cluster": "prod", "constraint": rollout.ConstraintEtcdMargin}); got < 1 {
			t.Fatalf("safety violations = %v, want >= 1", got)
		}
	})

	t.Run("retrying failed reprovision stays on reprovision path instead of ordinary upgrade", func(t *testing.T) {
		const polYAML = "trigger: auto\nworkers: {max_unavailable: 2}\nfailure: {max_attempts_per_machine: 1}\ncatchup: {reprovision: prefer, reprovision_mode: wipe_ephemeral, require_approval: false}\n"
		e := newEnv(t, polYAML, []machineSpec{{"w-lag", "worker", "v1.12.4", ""}, {"w-ok", "worker", "v1.14.2", ""}})
		e.setDesired("v1.14.9")
		e.tick()
		// w-lag was dispatched as REPROVISION, w-ok as UPGRADE_TALOS in the same active wave.
		// Fail w-lag's reprovision while w-ok is still running (so the wave remains active).
		ops, _ := e.st.ListOperations(e.ctx, e.cluster.ID)
		for _, op := range ops {
			if op.Kind == "REPROVISION" {
				op.Status = "FAILED"
				if err := e.st.UpdateOperation(e.ctx, op); err != nil {
					t.Fatal(err)
				}
			}
		}
		e.tick()
		e.expectState(store.RolloutPaused, rollout.ReasonWaveFailed)
		r := e.active()
		if _, err := rollout.ApplyOperatorAction(r, rollout.ActionRetryMachine, e.byName["w-lag"].ID, "", e.now); err != nil {
			t.Fatal(err)
		}
		if err := e.st.UpdateRollout(e.ctx, r); err != nil {
			t.Fatal(err)
		}
		before := len(e.disp.reqs)
		e.tick()
		if len(e.disp.reqs) != before+1 || e.disp.reqs[before].OperationKind != "REPROVISION" {
			t.Fatalf("retried reprovision dispatched %+v, want REPROVISION", e.disp.reqs[before:])
		}
	})

	t.Run("kubernetes retry validation blocks when observed Talos version is missing", func(t *testing.T) {
		e := newEnv(t, "trigger: auto\nfailure: {max_attempts_per_machine: 2, backoff: 10s}\n", []machineSpec{
			{"cp-1", "controlplane", "v1.14.9", ""},
		})
		cp := e.byName["cp-1"]
		cp.ObservedK8sVersion = "v1.34.1"
		if err := e.st.UpdateMachine(e.ctx, cp); err != nil {
			t.Fatal(err)
		}
		e.cluster.TalosVersion = "v1.14.9"
		e.cluster.KubernetesVersion = "v1.35.0"
		if err := e.st.UpdateCluster(e.ctx, e.cluster); err != nil {
			t.Fatal(err)
		}
		e.tick()
		e.finish(map[string]bool{rollout.ClusterStepID: true}, nil)
		e.tick()
		// Observed Talos version is cleared before retry fires.
		cp.ObservedTalosVersion = ""
		if err := e.st.UpdateMachine(e.ctx, cp); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(15 * time.Second)
		e.tick()
		e.expectState(store.RolloutBlocked, rollout.ConstraintVersionCheck)
	})
}
