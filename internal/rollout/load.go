package rollout

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
)

// ReprovisionOptOutLabel on a machine always refuses reprovisioning (S-0015 R8).
const ReprovisionOptOutLabel = "sigils.io/reprovision"

// PlanRequest describes a plan to compute against live store state.
type PlanRequest struct {
	Cluster *store.Cluster
	// Kind is KindTalos or KindKubernetes; empty chooses by the SDK order (§2).
	Kind string
	// Target overrides desired versions (hypothetical dry runs); empty fields use desired.
	Target Pair
	// Policy overrides the cluster's effective policy (inline dry runs, legacy mapping).
	Policy *Policy
	// Progress of the rollout being re-planned (nil for a fresh plan).
	Done       map[string]bool
	InFlight   map[string]bool
	Skip       map[string]string
	CanaryDone bool
	// Checker runs the SDK checks; nil uses an unmetered checker.
	Checker *versions.Checker
}

// PlanResult is a computed plan with the context it was computed in.
type PlanResult struct {
	Plan   *Plan
	Kind   string
	Order  string
	Policy Policy
	Input  Input
}

// EffectivePolicy returns the cluster's attached policy, or the built-in default.
func EffectivePolicy(ctx context.Context, s store.Store, c *store.Cluster) (Policy, error) {
	if c.RolloutPolicyID == nil || *c.RolloutPolicyID == "" {
		return DefaultPolicy(), nil
	}
	return loadPolicy(ctx, s, *c.RolloutPolicyID)
}

func loadPolicy(ctx context.Context, s store.Store, id string) (Policy, error) {
	rp, err := s.GetRolloutPolicy(ctx, id)
	if err != nil {
		return Policy{}, fmt.Errorf("load rollout policy %s: %w", id, err)
	}
	p, err := ParsePolicy([]byte(rp.SpecJSON))
	if err != nil {
		return Policy{}, fmt.Errorf("rollout policy %q: %w", rp.Name, err)
	}
	return p, nil
}

// BuildClusterPlan loads the planner input for req from the store and plans it. It performs
// I/O only through the store; planning itself is BuildPlan (pure).
func BuildClusterPlan(ctx context.Context, s store.Store, req PlanRequest) (*PlanResult, error) {
	c := req.Cluster
	machines, err := s.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return nil, err
	}
	base := baselineOf(c, machines)
	target := Pair{Talos: c.TalosVersion, Kubernetes: c.KubernetesVersion}
	if req.Target.Talos != "" {
		v, err := versions.Canonical(req.Target.Talos)
		if err != nil {
			return nil, &versions.CheckError{Check: versions.CheckNamePair, Reason: versions.ReasonInvalidVersion, Message: "invalid target Talos version", Err: err}
		}
		target.Talos = v
	}
	if req.Target.Kubernetes != "" {
		v, err := versions.Canonical(req.Target.Kubernetes)
		if err != nil {
			return nil, &versions.CheckError{Check: versions.CheckNamePair, Reason: versions.ReasonInvalidVersion, Message: "invalid target Kubernetes version", Err: err}
		}
		target.Kubernetes = v
	}
	order, orderOK := ChooseOrder(Pair{Talos: base.Talos, Kubernetes: base.Kubernetes}, target)
	kind := req.Kind
	if kind == "" {
		kind = KindTalos
		if order == OrderKubernetes || order == OrderKubernetesFirst {
			kind = KindKubernetes
		}
	}
	policy := req.Policy
	if policy == nil {
		p, err := EffectivePolicy(ctx, s, c)
		if err != nil {
			return nil, err
		}
		policy = &p
	}
	in := Input{
		Kind: kind, Target: target, ObservedKubernetes: base.Kubernetes, FallbackTalos: c.TalosVersion,
		Policy: *policy, MachinePolicies: map[string]*Policy{}, Artifacts: map[string]ArtifactData{},
		Done: req.Done, InFlight: req.InFlight, Skip: req.Skip, CanaryDone: req.CanaryDone, Checker: req.Checker,
	}
	if kind == KindTalos && (order == OrderTalosFirst || order == OrderKubernetesFirst) {
		// The Kubernetes side has not moved yet: workers keep rendering the observed version.
		in.Target.Kubernetes = base.Kubernetes
	}
	if err := loadMachines(ctx, s, c, machines, target.Talos, &in); err != nil {
		return nil, err
	}
	if err := loadReleases(ctx, s, &in); err != nil {
		return nil, err
	}
	plan := BuildPlan(in)
	if !orderOK {
		plan.Violations = append([]Violation{{Constraint: ConstraintVersionCheck, Severity: SeverityBlocking,
			Message: fmt.Sprintf("no upgrade order from Talos %s / Kubernetes %s to Talos %s / Kubernetes %s keeps every step supported",
				base.Talos, base.Kubernetes, target.Talos, target.Kubernetes)}}, plan.Violations...)
	} else if order == OrderTalosFirst || order == OrderKubernetesFirst {
		next := KindKubernetes
		if kind == KindKubernetes {
			next = KindTalos
		}
		plan.Violations = append(plan.Violations, Violation{Constraint: ConstraintOrder, Severity: SeverityInfo,
			Message: fmt.Sprintf("both versions change: this %s rollout goes first, then a %s rollout (%s)", kind, next, order)})
	}
	return &PlanResult{Plan: plan, Kind: kind, Order: order, Policy: *policy, Input: in}, nil
}

func baselineOf(c *store.Cluster, machines []*store.Machine) Baseline {
	var obs, cpK8s []string
	for _, m := range machines {
		obs = append(obs, m.ObservedTalosVersion)
		if strings.EqualFold(m.Role, "controlplane") {
			cpK8s = append(cpK8s, m.ObservedK8sVersion)
		}
	}
	return ObservedBaseline(Pair{Talos: c.TalosVersion, Kubernetes: c.KubernetesVersion}, obs, cpK8s)
}

func loadMachines(ctx context.Context, s store.Store, c *store.Cluster, machines []*store.Machine, targetTalos string, in *Input) error {
	statuses, err := s.ListMachineStatuses(ctx, c.ID)
	if err != nil {
		return err
	}
	health := map[string]string{}
	for _, st := range statuses {
		health[st.MachineID] = st.Health
	}
	ancestry := map[string][]Node{}
	poolPolicies := map[string]*Policy{}
	eng := talos.NewEngine(s, nil)
	for _, m := range machines {
		pm := Machine{
			ID: m.ID, Name: m.Name, Role: m.Role, ObservedTalos: m.ObservedTalosVersion,
			ObservedSchematic: m.ObservedSchematicID, Health: health[m.ID],
		}
		if pm.Health == "" {
			pm.Health = store.HealthUnknown
		}
		if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
			anc, ok := ancestry[*m.TopologyNodeID]
			if !ok {
				nodes, err := inventory.Ancestors(ctx, s, *m.TopologyNodeID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				for _, n := range nodes {
					anc = append(anc, Node{ID: n.ID, Kind: n.Kind, Name: n.Name})
				}
				ancestry[*m.TopologyNodeID] = anc
			}
			pm.Ancestry = anc
		}
		labels, err := inventory.ComputeEffectiveLabels(ctx, s, m)
		if err != nil {
			return err
		}
		pm.Labels = labels
		if strings.EqualFold(labels[ReprovisionOptOutLabel], ReprovisionNever) {
			pm.ReprovisionOptOut = true
		}
		if in.Kind == KindTalos && targetTalos != "" {
			res, err := eng.ResolveMachineUpgradeTarget(ctx, m.ID, targetTalos)
			if err != nil {
				return err
			}
			pm.DesiredSchematic = res.SchematicID
			pm.Requirement = Requirement{Extensions: res.Extensions, Overlay: res.Overlay}
		}
		if m.PoolID != nil && *m.PoolID != "" {
			pp, ok := poolPolicies[*m.PoolID]
			if !ok {
				pool, err := s.GetMachinePool(ctx, *m.PoolID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
				if err == nil && pool.RolloutPolicyID != nil && *pool.RolloutPolicyID != "" {
					p, err := loadPolicy(ctx, s, *pool.RolloutPolicyID)
					if err != nil {
						return err
					}
					pp = &p
				}
				poolPolicies[*m.PoolID] = pp
			}
			if pp != nil {
				in.MachinePolicies[m.ID] = pp
				if pp.Catchup.Reprovision == ReprovisionNever {
					pm.ReprovisionOptOut = true
				}
			}
		}
		in.Machines = append(in.Machines, pm)
	}
	return nil
}

func loadReleases(ctx context.Context, s store.Store, in *Input) error {
	for _, kind := range []string{store.ReleaseKindTalos, store.ReleaseKindKubernetes} {
		rels, err := s.ListReleases(ctx, kind)
		if err != nil {
			return err
		}
		for _, r := range rels {
			if kind == store.ReleaseKindTalos {
				in.TalosReleases = append(in.TalosReleases, r.Version)
			} else {
				in.K8sReleases = append(in.K8sReleases, r.Version)
			}
		}
	}
	needArtifacts := false
	for _, m := range in.Machines {
		if !m.Requirement.Empty() {
			needArtifacts = true
			break
		}
	}
	if !needArtifacts || in.Kind != KindTalos {
		return nil
	}
	// Artifact data for every release a hop may install: the target and every known release.
	seen := map[string]bool{}
	for _, v := range append([]string{in.Target.Talos}, in.TalosReleases...) {
		if seen[v] {
			continue
		}
		seen[v] = true
		d, err := LoadArtifactData(ctx, s, v)
		if err != nil {
			return err
		}
		in.Artifacts[v] = d
	}
	return nil
}

// ObservePlan records planner cost.
func (m *Metrics) ObservePlan(d time.Duration) {
	if m == nil {
		return
	}
	m.plannerDuration.Observe(d.Seconds())
}

func ancestorsOf(ctx context.Context, s store.Store, nodeID string) ([]*store.TopologyNode, error) {
	return inventory.Ancestors(ctx, s, nodeID)
}
