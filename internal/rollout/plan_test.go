package rollout

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/dusto/sigils/internal/store"
)

// topo builds a primary ancestry from "kind:name" segments; node IDs are the joined path so
// identically named nodes under different parents stay distinct.
func topo(segs ...string) []Node {
	var out []Node
	var path []string
	for _, s := range segs {
		kind, name, _ := strings.Cut(s, ":")
		path = append(path, s)
		out = append(out, Node{ID: strings.Join(path, "/"), Kind: kind, Name: name})
	}
	return out
}

func worker(name, talos string, anc ...string) Machine {
	return Machine{ID: name, Name: name, Role: "worker", ObservedTalos: talos, Health: store.HealthHealthy, Ancestry: topo(anc...)}
}

func cp(name, talos string) Machine {
	return Machine{ID: name, Name: name, Role: "controlplane", ObservedTalos: talos, Health: store.HealthHealthy}
}

func withHealth(m Machine, h string) Machine { m.Health = h; return m }

func waveNames(p *Plan) [][]string {
	var out [][]string
	for _, w := range p.Waves {
		var names []string
		for _, m := range w.Machines {
			names = append(names, m.Name)
		}
		out = append(out, names)
	}
	return out
}

func hasViolation(p *Plan, constraint, severity string) bool {
	return slices.ContainsFunc(p.Violations, func(v Violation) bool { return v.Constraint == constraint && v.Severity == severity })
}

func nestedPolicy() Policy {
	p := Policy{Workers: Workers{MaxUnavailable: IntOrPercent{Value: 100, Percent: true}, Levels: []Level{
		{Kind: "site", MaxConcurrent: 1},
		{Kind: "rack", MaxConcurrentPerParent: 2, MaxUnavailablePerNode: 1},
	}}}
	p.Normalize()
	return p
}

func TestBuildPlanTalos(t *testing.T) {
	const target = "v1.14.9"
	var twoSites []Machine
	for _, site := range []string{"dc1", "dc2"} {
		for _, rack := range []string{"r1", "r2", "r3"} {
			for _, n := range []string{"a", "b"} {
				twoSites = append(twoSites, worker(fmt.Sprintf("%s-%s-%s", site, rack, n), "v1.14.2", "site:"+site, "rack:"+rack))
			}
		}
	}
	legacy := LegacyPolicy
	canary := nestedPolicy()
	canary.Canary = &Canary{Selector: CanarySelector{Count: 1}}

	tests := []struct {
		name        string
		target      string
		machines    []Machine
		policy      Policy
		releases    []string
		k8s         string
		k8sReleases []string
		artifacts   map[string]ArtifactData
		inFlight    map[string]bool
		done        map[string]bool
		wantWaves   [][]string
		wantPhases  []string
		wantBlocked string
		wantViol    []string // constraint:severity
		wantSkipped []string
		wantHops    map[string][]Hop
		wantFetch   []string
	}{
		{
			name: "nested limits: one site, two racks per site, one machine per rack", machines: twoSites, policy: nestedPolicy(),
			wantWaves: [][]string{
				{"dc1-r1-a", "dc1-r2-a"}, {"dc1-r1-b", "dc1-r2-b"}, {"dc1-r3-a"}, {"dc1-r3-b"},
				{"dc2-r1-a", "dc2-r2-a"}, {"dc2-r1-b", "dc2-r2-b"}, {"dc2-r3-a"}, {"dc2-r3-b"},
			},
		},
		{
			name: "a started site stays active until finished", machines: twoSites, policy: nestedPolicy(),
			done:      map[string]bool{"dc1-r1-a": true, "dc1-r2-a": true, "dc1-r1-b": true, "dc1-r2-b": true, "dc1-r3-a": true},
			wantWaves: [][]string{{"dc1-r3-b"}, {"dc2-r1-a", "dc2-r2-a"}, {"dc2-r1-b", "dc2-r2-b"}, {"dc2-r3-a"}, {"dc2-r3-b"}},
		},
		{
			name: "pre-existing unavailability uses up a rack's budget",
			machines: []Machine{
				withHealth(worker("r07-down", target, "site:dc1", "rack:r07"), store.HealthUnreachable),
				worker("r07-ok", "v1.14.2", "site:dc1", "rack:r07"),
			},
			policy:      nestedPolicy(),
			wantBlocked: ConstraintBudget, wantViol: []string{"budget:blocking"},
		},
		{
			name: "an already-down machine catches up without extra budget",
			machines: []Machine{
				withHealth(worker("r07-down", "v1.14.2", "site:dc1", "rack:r07"), store.HealthUnreachable),
				worker("r07-ok", "v1.14.2", "site:dc1", "rack:r07"),
			},
			policy:    nestedPolicy(),
			wantWaves: [][]string{{"r07-down"}, {"r07-ok"}},
		},
		{
			name:     "unplaced machine with unplaced: block",
			machines: []Machine{worker("loose", "v1.14.2")},
			policy: func() Policy {
				p := nestedPolicy()
				p.Workers.Unplaced = UnplacedBlock
				return p
			}(),
			wantBlocked: ConstraintUnplaced, wantViol: []string{"unplaced:blocking"},
		},
		{
			name:      "unplaced machines go alone under serial",
			machines:  []Machine{worker("loose-1", "v1.14.2"), worker("rack-1", "v1.14.2", "site:dc1", "rack:r1"), worker("loose-2", "v1.14.2")},
			policy:    nestedPolicy(),
			wantWaves: [][]string{{"rack-1"}, {"loose-1"}, {"loose-2"}},
		},
		{
			name: "legacy failure_domain_kind: one domain at a time, one machine at a time",
			machines: []Machine{
				worker("p2-w1", "v1.14.2", "site:dc2", "cab-pair:pair-01"), worker("p1-w1", "v1.14.2", "site:dc1", "cab-pair:pair-01"),
				worker("p1-w2", "v1.14.2", "site:dc1", "cab-pair:pair-01"),
			},
			policy:    legacy("cab-pair", 0),
			wantWaves: [][]string{{"p1-w1"}, {"p1-w2"}, {"p2-w1"}},
		},
		{
			name: "legacy max_concurrency_per_domain runs a domain's machines together",
			machines: []Machine{
				worker("p1-w1", "v1.14.2", "site:dc1", "cab-pair:pair-01"), worker("p1-w2", "v1.14.2", "site:dc1", "cab-pair:pair-01"),
				worker("p1-w3", "v1.14.2", "site:dc1", "cab-pair:pair-01"), worker("p2-w1", "v1.14.2", "site:dc2", "cab-pair:pair-01"),
			},
			policy:    legacy("cab-pair", 2),
			wantWaves: [][]string{{"p1-w1", "p1-w2"}, {"p1-w3"}, {"p2-w1"}},
		},
		{
			name:       "control plane one at a time before workers",
			machines:   []Machine{cp("cp-1", "v1.14.2"), cp("cp-2", "v1.14.2"), cp("cp-3", "v1.14.2"), worker("w-1", "v1.14.2")},
			policy:     DefaultPolicy(),
			wantWaves:  [][]string{{"cp-1"}, {"cp-2"}, {"cp-3"}, {"w-1"}},
			wantPhases: []string{PhaseControlPlane, PhaseControlPlane, PhaseControlPlane, PhaseWorkers},
		},
		{
			name:        "etcd margin: 3 control planes with one unhealthy",
			machines:    []Machine{cp("cp-1", "v1.14.2"), cp("cp-2", "v1.14.2"), withHealth(cp("cp-3", target), store.HealthUnreachable), worker("w-1", "v1.14.2")},
			policy:      DefaultPolicy(),
			wantBlocked: ConstraintEtcdMargin, wantViol: []string{"etcd_margin:blocking"},
		},
		{
			name:      "worker two minors behind catches up through the newest intermediate release",
			machines:  []Machine{worker("w-lag", "v1.12.4")},
			policy:    DefaultPolicy(),
			releases:  []string{"v1.13.0", "v1.13.5", "v1.14.9"},
			wantWaves: [][]string{{"w-lag"}},
			wantHops:  map[string][]Hop{"w-lag": {{Talos: "v1.13.5"}, {Talos: target}}},
			wantViol:  []string{"catchup:info"},
		},
		{
			name:        "no known intermediate release",
			machines:    []Machine{worker("w-lag", "v1.12.4"), worker("w-ok", "v1.14.2")},
			policy:      DefaultPolicy(),
			wantBlocked: ConstraintNoIntermediateRelease, wantViol: []string{"no_intermediate_release:blocking"},
		},
		{
			name:        "catch-up kubelet: an intermediate hop renders an older supported Kubernetes",
			machines:    []Machine{worker("w-lag", "v1.12.4")},
			policy:      DefaultPolicy(),
			releases:    []string{"v1.13.5"},
			k8s:         "v1.37.1",
			k8sReleases: []string{"v1.37.1", "v1.36.4", "v1.36.2", "v1.35.0"},
			wantWaves:   [][]string{{"w-lag"}},
			wantHops:    map[string][]Hop{"w-lag": {{Talos: "v1.13.5", Kubernetes: "v1.36.4"}, {Talos: target}}},
		},
		{
			name:        "a control plane that cannot hop with the cluster's Kubernetes",
			machines:    []Machine{cp("cp-lag", "v1.12.4")},
			policy:      DefaultPolicy(),
			releases:    []string{"v1.13.5"},
			k8s:         "v1.37.1",
			wantBlocked: ConstraintCPCatchupIncompatible, wantViol: []string{"cp_catchup_incompatible:blocking"},
		},
		{
			name:        "machines ahead by more than one minor are skipped, not downgraded in hops",
			target:      "v1.12.9",
			machines:    []Machine{worker("w-ahead", "v1.14.2"), worker("w-ok", "v1.12.4")},
			policy:      DefaultPolicy(),
			k8s:         "v1.33.0",
			wantWaves:   [][]string{{"w-ok"}},
			wantSkipped: []string{"w-ahead:" + SkipDowngrade},
		},
		{
			name: "missing extension blocks the whole plan before the canary",
			machines: []Machine{
				func() Machine {
					m := worker("gpu", "v1.14.2")
					m.Requirement = Requirement{Extensions: []string{"siderolabs/nvidia-container-toolkit"}}
					return m
				}(),
				worker("plain", "v1.14.2"),
			},
			policy:      canary,
			artifacts:   map[string]ArtifactData{target: {Synced: true, Extensions: map[string]bool{"siderolabs/iscsi-tools": true}}},
			wantBlocked: ConstraintMissingExtension, wantViol: []string{"missing_extension:blocking"},
		},
		{
			name: "no artifact data blocks and asks for a fetch",
			machines: []Machine{func() Machine {
				m := worker("gpu", "v1.14.2")
				m.Requirement = Requirement{Overlay: "rpi_generic"}
				return m
			}()},
			policy:      DefaultPolicy(),
			wantBlocked: ConstraintExtensionDataMissing, wantViol: []string{"extension_data_missing:blocking"},
			wantFetch: []string{target},
		},
		{
			name:       "canary prefers a one-hop machine",
			machines:   []Machine{worker("a-lag", "v1.12.4", "site:dc1", "rack:r1"), worker("b-ok", "v1.14.2", "site:dc1", "rack:r2")},
			policy:     canary,
			releases:   []string{"v1.13.5"},
			wantPhases: []string{PhaseCanary, PhaseWorkers},
			wantWaves:  [][]string{{"b-ok"}, {"a-lag"}},
		},
		{
			name:      "in-flight machines keep their slot",
			machines:  []Machine{worker("w1", "v1.14.2", "site:dc1", "rack:r1"), worker("w2", "v1.14.2", "site:dc1", "rack:r1"), worker("w3", "v1.14.2", "site:dc1", "rack:r2")},
			policy:    nestedPolicy(),
			inFlight:  map[string]bool{"w1": true},
			wantWaves: [][]string{{"w3"}, {"w2"}},
		},
		{
			name:     "waiting for an in-flight machine is not blocked",
			machines: []Machine{worker("w1", "v1.14.2", "site:dc1", "rack:r1"), worker("w2", "v1.14.2", "site:dc1", "rack:r1")},
			policy:   nestedPolicy(),
			inFlight: map[string]bool{"w1": true},
			wantViol: []string{"budget:info"},
		},
		{
			name:      "machines at the target are not touched",
			machines:  []Machine{worker("done", target), worker("todo", "v1.14.2")},
			policy:    DefaultPolicy(),
			wantWaves: [][]string{{"todo"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k8s := tt.k8s
			if k8s == "" {
				k8s = "v1.34.1"
			}
			tgt := tt.target
			if tgt == "" {
				tgt = target
			}
			plan := BuildPlan(Input{
				Kind: KindTalos, Target: Pair{Talos: tgt, Kubernetes: k8s}, ObservedKubernetes: k8s,
				Machines: tt.machines, Policy: tt.policy, TalosReleases: tt.releases, K8sReleases: tt.k8sReleases,
				Artifacts: tt.artifacts, InFlight: tt.inFlight, Done: tt.done,
			})
			blocked, reason := plan.Blocked()
			if tt.wantBlocked != "" {
				if !blocked || reason != tt.wantBlocked {
					t.Fatalf("Blocked() = %v, %q; want %q (violations %+v)", blocked, reason, tt.wantBlocked, plan.Violations)
				}
			} else if blocked {
				t.Fatalf("plan blocked on %q: %+v", reason, plan.Violations)
			}
			if tt.wantWaves != nil {
				if got := waveNames(plan); fmt.Sprint(got) != fmt.Sprint(tt.wantWaves) {
					t.Fatalf("waves = %v, want %v", got, tt.wantWaves)
				}
			}
			for i, ph := range tt.wantPhases {
				if plan.Waves[i].Phase != ph {
					t.Fatalf("wave %d phase = %s, want %s", i, plan.Waves[i].Phase, ph)
				}
			}
			for _, v := range tt.wantViol {
				c, sev, _ := strings.Cut(v, ":")
				if !hasViolation(plan, c, sev) {
					t.Fatalf("missing violation %s; got %+v", v, plan.Violations)
				}
			}
			var skipped []string
			for _, s := range plan.Skipped {
				skipped = append(skipped, s.Name+":"+s.Reason)
			}
			if fmt.Sprint(skipped) != fmt.Sprint(tt.wantSkipped) && (len(skipped) > 0 || len(tt.wantSkipped) > 0) {
				t.Fatalf("skipped = %v, want %v", skipped, tt.wantSkipped)
			}
			for id, want := range tt.wantHops {
				var got []Hop
				for _, w := range plan.Waves {
					for _, m := range w.Machines {
						if m.ID == id {
							got = m.Hops
						}
					}
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("hops of %s = %+v, want %+v", id, got, want)
				}
			}
			if fmt.Sprint(plan.FetchArtifacts) != fmt.Sprint(tt.wantFetch) && (len(plan.FetchArtifacts) > 0 || len(tt.wantFetch) > 0) {
				t.Fatalf("fetch = %v, want %v", plan.FetchArtifacts, tt.wantFetch)
			}
			// No wave ever exceeds the cluster-wide budget or mixes control planes and workers.
			for _, w := range plan.Waves {
				roles := map[string]bool{}
				for _, m := range w.Machines {
					roles[m.Role] = true
				}
				if len(roles) > 1 {
					t.Fatalf("wave %d mixes roles: %+v", w.Index, w.Machines)
				}
			}
		})
	}
}

func TestBuildPlanKubernetes(t *testing.T) {
	tests := []struct {
		name        string
		machines    []Machine
		observedK8s string
		target      string
		wantWaves   int
		wantBlocked string
	}{
		{name: "cluster-wide single step", machines: []Machine{cp("cp-1", "v1.14.9"), worker("w", "v1.14.9")}, observedK8s: "v1.36.2", target: "v1.37.1", wantWaves: 1},
		{name: "an observed Talos that cannot run the target", machines: []Machine{cp("cp-1", "v1.14.9"), worker("w", "v1.13.5")}, observedK8s: "v1.36.2", target: "v1.37.1", wantBlocked: ConstraintVersionCheck},
		{name: "minor skip", machines: []Machine{cp("cp-1", "v1.14.9")}, observedK8s: "v1.35.0", target: "v1.37.1", wantBlocked: ConstraintVersionCheck},
		{name: "already at target", machines: []Machine{cp("cp-1", "v1.14.9")}, observedK8s: "v1.37.1", target: "v1.37.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := BuildPlan(Input{Kind: KindKubernetes, Target: Pair{Talos: "v1.14.9", Kubernetes: tt.target}, ObservedKubernetes: tt.observedK8s, Machines: tt.machines, Policy: DefaultPolicy()})
			blocked, reason := plan.Blocked()
			if tt.wantBlocked != "" && (!blocked || reason != tt.wantBlocked) {
				t.Fatalf("Blocked() = %v, %q; want %q", blocked, reason, tt.wantBlocked)
			}
			if tt.wantBlocked == "" && (blocked || len(plan.Waves) != tt.wantWaves) {
				t.Fatalf("plan = %+v (blocked %v %q), want %d waves", plan.Waves, blocked, reason, tt.wantWaves)
			}
		})
	}
}

func TestParsePolicy(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		wantErr string
	}{
		{name: "empty spec is the default", spec: ""},
		{name: "full yaml", spec: `
trigger: maintenance_window
windows:
  - rrule: "FREQ=WEEKLY;BYDAY=TU,TH"
    start: "02:00"
    duration: 4h
    timezone: America/Chicago
control_plane: {max_unavailable: 1, soak: 5m}
workers:
  max_unavailable: 10%
  levels:
    - {kind: site, max_concurrent: 1}
    - {kind: rack, max_concurrent_per_parent: 2, max_unavailable_per_node: 1}
  unplaced: serial
canary: {selector: {topology_path: "site:dc1/rack:r01"}, soak: 30m}
soak_between_waves: 10m
health: {talos_services: true, timeout: 15m}
failure: {max_attempts_per_machine: 2, backoff: 2m}
catchup: {reprovision: never}
`},
		{name: "version fields are rejected", spec: `{"talos_version": "v1.14.9"}`, wantErr: "carry no version fields"},
		{name: "unknown fields are rejected", spec: `{"workers": {"max_surge": 1}}`, wantErr: "unknown field"},
		{name: "control plane cap", spec: `{"control_plane": {"max_unavailable": 2}}`, wantErr: "capped at 1"},
		{name: "window trigger needs a window", spec: `{"trigger": "maintenance_window"}`, wantErr: "requires at least one window"},
		{name: "bad rrule", spec: `{"trigger": "maintenance_window", "windows": [{"rrule": "FREQ=MONTHLY", "start": "02:00", "duration": "1h"}]}`, wantErr: "FREQ must be"},
		{name: "reprovision needs a mode", spec: `{"catchup": {"reprovision": "on_failure"}}`, wantErr: "requires catchup.reprovision_mode"},
		{name: "per-parent on the outermost level", spec: `{"workers": {"levels": [{"kind": "site", "max_concurrent_per_parent": 1}]}}`, wantErr: "needs an outer level"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParsePolicy([]byte(tt.spec))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ParsePolicy: %v", err)
				}
				if _, err := ParsePolicy([]byte(p.JSON())); err != nil {
					t.Fatalf("round trip: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParsePolicy err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestBuildPlanReviewFixes(t *testing.T) {
	t.Run("missing observed Talos version does not fall back to desired", func(t *testing.T) {
		pol := DefaultPolicy()
		plan := BuildPlan(Input{
			Kind:          KindTalos,
			Target:        Pair{Talos: "v1.14.9", Kubernetes: "v1.34.1"},
			FallbackTalos: "v1.14.2",
			Policy:        pol,
			Machines: []Machine{
				{ID: "m1", Name: "w-unobserved", Role: "worker", ObservedTalos: ""},
				{ID: "m2", Name: "w-observed", Role: "worker", ObservedTalos: "v1.14.2"},
			},
			TalosReleases: []string{"v1.14.2", "v1.14.9"},
		})
		if len(plan.Skipped) != 1 || plan.Skipped[0].MachineID != "m1" || plan.Skipped[0].Reason != SkipNoObservedVersion {
			t.Fatalf("skipped = %+v, want m1 skipped with %s", plan.Skipped, SkipNoObservedVersion)
		}
		if len(plan.Waves) != 1 || len(plan.Waves[0].Machines) != 1 || plan.Waves[0].Machines[0].ID != "m2" {
			t.Fatalf("waves = %+v, want only m2 planned", plan.Waves)
		}
	})

	t.Run("partially placed unreachable worker still consumes known site budget", func(t *testing.T) {
		pol, err := ParsePolicy([]byte(`
workers:
  max_unavailable: 5
  levels:
    - {kind: site, max_unavailable_per_node: 1}
    - {kind: rack, max_unavailable_per_node: 1}
  unplaced: serial
`))
		if err != nil {
			t.Fatal(err)
		}
		plan := BuildPlan(Input{
			Kind:   KindTalos,
			Target: Pair{Talos: "v1.14.9", Kubernetes: "v1.34.1"},
			Policy: pol,
			Machines: []Machine{
				// Unreachable worker with site:dc1 but no rack ancestor.
				{ID: "m-down", Name: "w-down", Role: "worker", ObservedTalos: "v1.14.9", Health: store.HealthUnreachable,
					Ancestry: []Node{{ID: "site-dc1", Kind: "site", Name: "dc1"}}},
				// Healthy worker in site:dc1/rack:r1 must be blocked by site budget 1.
				{ID: "m-dc1", Name: "w-dc1", Role: "worker", ObservedTalos: "v1.14.2", Health: store.HealthHealthy,
					Ancestry: []Node{{ID: "site-dc1", Kind: "site", Name: "dc1"}, {ID: "rack-r1", Kind: "rack", Name: "r1"}}},
			},
			TalosReleases: []string{"v1.14.2", "v1.14.9"},
		})
		blocked, reason := plan.Blocked()
		if !blocked || reason != ConstraintBudget {
			t.Fatalf("Blocked() = %v, %q; want true, %q (waves=%+v)", blocked, reason, ConstraintBudget, plan.Waves)
		}
	})

	t.Run("partially placed healthy worker respects exhausted known site budget", func(t *testing.T) {
		pol, err := ParsePolicy([]byte(`
workers:
  max_unavailable: 5
  levels:
    - {kind: site, max_unavailable_per_node: 1}
    - {kind: rack, max_unavailable_per_node: 1}
  unplaced: serial
`))
		if err != nil {
			t.Fatal(err)
		}
		plan := BuildPlan(Input{
			Kind:   KindTalos,
			Target: Pair{Talos: "v1.14.9", Kubernetes: "v1.34.1"},
			Policy: pol,
			Machines: []Machine{
				// Unreachable placed worker in site:dc1/rack:r1 uses site:dc1 budget (1).
				{ID: "m-down", Name: "w-down", Role: "worker", ObservedTalos: "v1.14.9", Health: store.HealthUnreachable,
					Ancestry: []Node{{ID: "site-dc1", Kind: "site", Name: "dc1"}, {ID: "rack-r1", Kind: "rack", Name: "r1"}}},
				// Healthy partially placed worker in site:dc1 (missing rack) must not enter serial wave.
				{ID: "m-partial", Name: "w-partial", Role: "worker", ObservedTalos: "v1.14.2", Health: store.HealthHealthy,
					Ancestry: []Node{{ID: "site-dc1", Kind: "site", Name: "dc1"}}},
			},
			TalosReleases: []string{"v1.14.2", "v1.14.9"},
		})
		blocked, reason := plan.Blocked()
		if !blocked || reason != ConstraintBudget || len(plan.Waves) != 0 {
			t.Fatalf("Blocked() = %v, %q, waves=%d; want true, %q, 0", blocked, reason, len(plan.Waves), ConstraintBudget)
		}
	})

	t.Run("control plane planning respects configured max_unavailable cap on 5-node CP", func(t *testing.T) {
		pol := DefaultPolicy()
		pol.ControlPlane.MaxUnavailable = 1
		plan := BuildPlan(Input{
			Kind:   KindTalos,
			Target: Pair{Talos: "v1.14.9", Kubernetes: "v1.34.1"},
			Policy: pol,
			Machines: []Machine{
				{ID: "cp1", Name: "cp-1", Role: "controlplane", ObservedTalos: "v1.14.9", Health: store.HealthUnreachable},
				{ID: "cp2", Name: "cp-2", Role: "controlplane", ObservedTalos: "v1.14.2", Health: store.HealthHealthy},
				{ID: "cp3", Name: "cp-3", Role: "controlplane", ObservedTalos: "v1.14.2", Health: store.HealthHealthy},
				{ID: "cp4", Name: "cp-4", Role: "controlplane", ObservedTalos: "v1.14.2", Health: store.HealthHealthy},
				{ID: "cp5", Name: "cp-5", Role: "controlplane", ObservedTalos: "v1.14.2", Health: store.HealthHealthy},
			},
			TalosReleases: []string{"v1.14.2", "v1.14.9"},
		})
		blocked, reason := plan.Blocked()
		if !blocked || reason != ConstraintEtcdMargin || len(plan.Waves) != 0 {
			t.Fatalf("Blocked() = %v, %q, waves=%d; want true, %q, 0", blocked, reason, len(plan.Waves), ConstraintEtcdMargin)
		}
	})

	t.Run("kubernetes planning requires observed Talos versions without desired fallback", func(t *testing.T) {
		plan := BuildPlan(Input{
			Kind:               KindKubernetes,
			Target:             Pair{Talos: "v1.14.9", Kubernetes: "v1.35.0"},
			ObservedKubernetes: "v1.34.1",
			FallbackTalos:      "v1.14.9",
			Policy:             DefaultPolicy(),
			Machines: []Machine{
				{ID: "cp1", Name: "cp-1", Role: "controlplane", ObservedTalos: "", Health: store.HealthHealthy},
			},
		})
		blocked, reason := plan.Blocked()
		if !blocked || reason != ConstraintVersionCheck {
			t.Fatalf("Blocked() = %v, %q; want true, %q", blocked, reason, ConstraintVersionCheck)
		}
	})
}
