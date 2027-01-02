package rollout

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/blang/semver/v4"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Wave phases.
const (
	PhaseCanary       = "canary"
	PhaseControlPlane = "control_plane"
	PhaseWorkers      = "workers"
	PhaseCluster      = "cluster" // a Kubernetes rollout: one cluster-wide upgrade-k8s step
)

// Violation severities.
const (
	SeverityBlocking = "blocking"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Violation constraints. The blocked-state reason is the constraint of the first blocking
// violation; the same names label sigils_rollout_blocked_violations.
const (
	ConstraintBudget                = "budget"
	ConstraintEtcdMargin            = "etcd_margin"
	ConstraintUnplaced              = "unplaced"
	ConstraintVersionCheck          = "version_check"
	ConstraintAboveCeiling          = "above_ceiling"
	ConstraintNoIntermediateRelease = "no_intermediate_release"
	ConstraintMissingExtension      = "missing_extension"
	ConstraintExtensionDataMissing  = "extension_data_missing"
	ConstraintCPCatchupIncompatible = "cp_catchup_incompatible"
	ConstraintCanary                = "canary"
	ConstraintCatchup               = "catchup"
	ConstraintOrder                 = "order"
)

// planWide constraints block the whole rollout before the canary: a rollout that cannot
// complete never disrupts anything (S-0015 R6, S-0015 R7). The others only block the machines
// they name; the rollout blocks when no wave can be formed.
var planWide = []string{
	ConstraintVersionCheck, ConstraintAboveCeiling, ConstraintNoIntermediateRelease,
	ConstraintMissingExtension, ConstraintExtensionDataMissing,
}

// ClusterStepID keys a Kubernetes rollout's single cluster-wide step in Input.Done / InFlight.
const ClusterStepID = "cluster"

// Actions for a planned machine.
const (
	ActionUpgrade     = "upgrade"
	ActionReprovision = "reprovision"
)

// Skip reasons.
const (
	SkipOperator          = "operator"
	SkipDowngrade         = "version_check:downgrade"
	SkipNoObservedVersion = "no_observed_version"
)

// Node is one primary topology ancestor.
type Node struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Machine is the planner's view of a cluster machine: desired and observed state only.
type Machine struct {
	ID                string
	Name              string
	Role              string
	ObservedTalos     string
	ObservedSchematic string
	DesiredSchematic  string
	Health            string
	// Ancestry is the primary topology ancestry, root first (S-0004 R1). Secondary links are
	// ignored for grouping so planning is deterministic.
	Ancestry    []Node
	Labels      map[string]string
	Requirement Requirement
	// ReprovisionOptOut is set by the sigils.io/reprovision=never label or a pool override.
	ReprovisionOptOut bool
}

func (m *Machine) isCP() bool { return strings.EqualFold(m.Role, "controlplane") }

// unavailable reports whether health marks the machine as already down. Unknown (never probed)
// is not known-down.
func (m *Machine) unavailable() bool {
	return m.Health == store.HealthUnreachable || m.Health == store.HealthDegraded
}

func (m *Machine) path() string {
	parts := make([]string, 0, len(m.Ancestry))
	for _, n := range m.Ancestry {
		parts = append(parts, n.Kind+":"+n.Name)
	}
	return strings.Join(parts, "/")
}

// Input is everything the planner reads. The controller loads it (releases, artifacts, health)
// so the planner stays free of I/O and the same planner serves dry runs, the controller, and
// imperative upgrades (S-0015 R3).
type Input struct {
	Kind   string // KindTalos | KindKubernetes
	Target Pair
	// ObservedKubernetes is the control plane's observed Kubernetes version ("" falls back to
	// Target.Kubernetes).
	ObservedKubernetes string
	// FallbackTalos stands in for a machine that has not reported a Talos version yet.
	FallbackTalos string
	Machines      []Machine
	Policy        Policy
	// MachinePolicies overrides per-machine knobs (catchup) for machines in pools with their
	// own policy. Wave and budget constraints always come from Policy.
	MachinePolicies map[string]*Policy
	TalosReleases   []string
	K8sReleases     []string
	Artifacts       map[string]ArtifactData
	// Progress of the rollout being re-planned.
	Done       map[string]bool
	InFlight   map[string]bool
	Skip       map[string]string
	CanaryDone bool
	// Checker runs the SDK checks (S-0014 R1). Pass an unmetered checker for repeated re-plans.
	Checker *versions.Checker
}

// Hop is one install step of a machine's chain.
type Hop struct {
	Talos string `json:"talos"`
	// Kubernetes is the version rendered during the hop when it differs from the cluster's
	// (the catch-up kubelet contract).
	Kubernetes string `json:"kubernetes,omitempty"`
}

// PlannedMachine is one machine in a wave.
type PlannedMachine struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Role   string `json:"role"`
	From   string `json:"from"`
	Hops   []Hop  `json:"hops"`
	Action string `json:"action"`
	Domain string `json:"domain,omitempty"`
}

// Wave is one dispatch unit.
type Wave struct {
	Index      int              `json:"index"`
	Phase      string           `json:"phase"`
	Machines   []PlannedMachine `json:"machines"`
	Domains    []string         `json:"domains,omitempty"`
	BudgetUsed int              `json:"budget_used"`
}

// Skipped is a machine the rollout will not touch.
type Skipped struct {
	MachineID string `json:"machine_id"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
}

// Violation is a constraint finding, returned as data (never as an error).
type Violation struct {
	Constraint string   `json:"constraint"`
	Severity   string   `json:"severity"`
	Message    string   `json:"message"`
	MachineIDs []string `json:"machine_ids,omitempty"`
	// Err is the underlying SDK rejection, recorded once by the controller on a transition.
	Err error `json:"-"`
}

// Plan is the planner's output.
type Plan struct {
	Kind       string      `json:"kind"`
	Target     Pair        `json:"target"`
	Waves      []Wave      `json:"waves"`
	Skipped    []Skipped   `json:"skipped,omitempty"`
	Violations []Violation `json:"violations,omitempty"`
	// FetchArtifacts lists releases whose artifact data is missing; the controller fetches them.
	FetchArtifacts []string `json:"fetch_artifacts,omitempty"`
	// Remaining counts machines still to upgrade (planned or blocked).
	Remaining int `json:"remaining"`
	// Targeted counts machines the rollout covers (done, remaining, in flight; not skipped).
	Targeted int `json:"targeted"`
	// InFlight counts targeted machines currently being upgraded.
	InFlight int `json:"in_flight"`
}

// Blocked reports whether the rollout cannot dispatch a wave now, and the constraint to report.
func (p *Plan) Blocked() (bool, string) {
	for _, c := range planWide {
		for _, v := range p.Violations {
			if v.Severity == SeverityBlocking && v.Constraint == c {
				return true, c
			}
		}
	}
	if len(p.Waves) == 0 && p.Remaining > p.InFlight {
		for _, v := range p.Violations {
			if v.Severity == SeverityBlocking {
				return true, v.Constraint
			}
		}
		if p.InFlight > 0 {
			return false, "" // waiting for in-flight machines, not blocked
		}
		return true, ConstraintBudget
	}
	return false, ""
}

// BlockingViolations returns the blocking violations.
func (p *Plan) BlockingViolations() []Violation {
	var out []Violation
	for _, v := range p.Violations {
		if v.Severity == SeverityBlocking {
			out = append(out, v)
		}
	}
	return out
}

type planner struct {
	in           Input
	plan         *Plan
	checker      *versions.Checker
	target       semver.Version
	clusterK8s   string
	talosByMinor map[versions.Minor][]semver.Version
	k8sRels      []semver.Version
}

// BuildPlan computes a rollout plan. It is deterministic for a given Input.
func BuildPlan(in Input) *Plan {
	p := &planner{in: in, plan: &Plan{Kind: in.Kind, Target: in.Target, Waves: []Wave{}}, checker: in.Checker}
	if p.checker == nil {
		p.checker = versions.NewChecker(nil)
	}
	p.clusterK8s = in.ObservedKubernetes
	if p.clusterK8s == "" {
		p.clusterK8s = in.Target.Kubernetes
	}
	ms := slices.Clone(in.Machines)
	sort.SliceStable(ms, func(i, j int) bool {
		if pi, pj := ms[i].path(), ms[j].path(); pi != pj {
			return pi < pj
		}
		return ms[i].Name < ms[j].Name
	})
	p.in.Machines = ms
	if in.Kind == KindKubernetes {
		p.planKubernetes()
	} else {
		p.planTalos()
	}
	return p.plan
}

func (p *planner) violate(constraint, severity, msg string, ids []string, err error) {
	p.plan.Violations = append(p.plan.Violations, Violation{Constraint: constraint, Severity: severity, Message: msg, MachineIDs: ids, Err: err})
}

// --- Kubernetes rollouts -----------------------------------------------------------------

func (p *planner) planKubernetes() {
	target := p.in.Target.Kubernetes
	cur := p.clusterK8s
	var cps []Machine
	talosSeen := map[string]bool{}
	var talosVs []string
	var invalidObs []Violation
	for _, m := range p.in.Machines {
		if m.isCP() {
			cps = append(cps, m)
		}
		obs := m.ObservedTalos
		if obs == "" {
			invalidObs = append(invalidObs, Violation{
				Constraint: ConstraintVersionCheck, Severity: SeverityBlocking,
				Message:    fmt.Sprintf("%s has no observed Talos version; cannot validate Kubernetes %s → %s", m.Name, cur, target),
				MachineIDs: []string{m.ID},
			})
			continue
		}
		v, err := versions.Parse(obs)
		if err != nil {
			invalidObs = append(invalidObs, Violation{
				Constraint: ConstraintVersionCheck, Severity: SeverityBlocking,
				Message:    fmt.Sprintf("%s reports an unparsable Talos version %q", m.Name, obs),
				MachineIDs: []string{m.ID}, Err: err,
			})
			continue
		}
		if versions.AboveCeiling(v) {
			err := versions.CheckTalosCeiling(versions.CheckNamePair, obs)
			invalidObs = append(invalidObs, Violation{
				Constraint: ConstraintAboveCeiling, Severity: SeverityBlocking,
				Message:    fmt.Sprintf("%s observes Talos %s: %v", m.Name, obs, err),
				MachineIDs: []string{m.ID}, Err: err,
			})
			continue
		}
		c := "v" + v.String()
		if !talosSeen[c] {
			talosSeen[c] = true
			talosVs = append(talosVs, c)
		}
	}
	slices.Sort(talosVs)
	if cur == target || len(p.in.Machines) == 0 {
		return
	}
	p.plan.Targeted, p.plan.Remaining = 1, 1
	if p.in.Done[ClusterStepID] {
		p.plan.Remaining = 0
		return
	}
	if len(invalidObs) > 0 {
		p.plan.Violations = append(p.plan.Violations, invalidObs...)
		return
	}
	// Every observed Talos version must run the target (S-0014 R1, R2).
	for _, t := range talosVs {
		if err := p.checker.CheckKubernetesUpgrade(t, cur, target); err != nil {
			p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("Kubernetes %s → %s with Talos %s: %v", cur, target, t, err), nil, err)
			return
		}
	}
	if !p.etcdMarginAllows(cps, nil) {
		return
	}
	// One cluster-wide step: upgrade-k8s runs against a control plane and rolls every node.
	planned := []PlannedMachine{{ID: ClusterStepID, Name: "cluster", Role: "cluster", From: cur, Hops: []Hop{{Kubernetes: target}}, Action: ActionUpgrade}}
	if p.in.InFlight[ClusterStepID] {
		p.plan.InFlight = 1
		return
	}
	p.plan.Waves = append(p.plan.Waves, Wave{Index: 0, Phase: PhaseCluster, Machines: planned, BudgetUsed: 0})
}

// etcdMarginAllows checks that disrupting target (nil: any one control plane) keeps etcd above
// quorum. A single-member etcd cannot keep quorum and is allowed with a warning, as before.
func (p *planner) etcdMarginAllows(cps []Machine, target *Machine) bool {
	total := len(cps)
	if total <= 1 {
		if total == 1 {
			p.violate(ConstraintEtcdMargin, SeverityWarning, "single control-plane node: its upgrade interrupts the Kubernetes API", nil, nil)
		}
		return true
	}
	healthy := 0
	for _, m := range cps {
		if !m.unavailable() && !p.in.InFlight[m.ID] {
			healthy++
		}
	}
	quorum := total/2 + 1
	need := quorum + 1
	cost := 1
	if target != nil && (target.unavailable() || p.in.InFlight[target.ID]) {
		need = quorum
		cost = 0
	}
	if healthy < need {
		p.violate(ConstraintEtcdMargin, SeverityBlocking,
			fmt.Sprintf("%d control-plane nodes with %d healthy: etcd quorum is %d, so the margin is insufficient", total, healthy, quorum), nil, nil)
		return false
	}
	unavailable := total - healthy
	if maxUnavail := p.in.Policy.ControlPlane.MaxUnavailable; maxUnavail > 0 && unavailable+cost > maxUnavail {
		p.violate(ConstraintEtcdMargin, SeverityBlocking,
			fmt.Sprintf("%d control-plane nodes with %d unavailable: control_plane.max_unavailable (%d) is used up", total, unavailable, maxUnavail), nil, nil)
		return false
	}
	return true
}

// --- Talos rollouts ----------------------------------------------------------------------

type candidate struct {
	m       Machine
	pm      PlannedMachine
	oneHop  bool
	preDown bool // already unavailable (down or in flight): costs no extra budget
}

func (p *planner) planTalos() {
	target, err := versions.Parse(p.in.Target.Talos)
	if err != nil {
		p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("invalid target Talos version %q", p.in.Target.Talos), nil, err)
		return
	}
	p.target = target
	if err := versions.CheckTalosCeiling(versions.CheckNamePair, p.in.Target.Talos); err != nil {
		p.violate(ConstraintAboveCeiling, SeverityBlocking, err.Error(), nil, err)
		return
	}
	p.indexReleases()

	var cps, workers []candidate
	var allCPs []Machine
	totalWorkers := 0
	for _, m := range p.in.Machines {
		if m.isCP() {
			allCPs = append(allCPs, m)
		} else {
			totalWorkers++
		}
		c, ok := p.prepare(m)
		if !ok {
			continue
		}
		if m.isCP() {
			cps = append(cps, c)
		} else {
			workers = append(workers, c)
		}
	}
	p.checkArtifacts(append(slices.Clone(cps), workers...))
	// Plan-wide violations stop planning before the canary (S-0015 R6, R7).
	for _, v := range p.plan.Violations {
		if v.Severity == SeverityBlocking && slices.Contains(planWide, v.Constraint) {
			return
		}
	}

	// In-flight machines keep their slot; they are not re-planned.
	var pending, pendingCP []candidate
	cpInFlight := false
	for _, c := range workers {
		if !p.in.InFlight[c.m.ID] {
			pending = append(pending, c)
		}
	}
	for _, c := range cps {
		if p.in.InFlight[c.m.ID] {
			cpInFlight = true
		} else {
			pendingCP = append(pendingCP, c)
		}
	}
	// Control plane one at a time, never in the same wave as workers, and only while etcd keeps
	// its quorum margin; a blocked control plane blocks the whole rollout (S-0015 R4).
	if len(pendingCP) > 0 && !cpInFlight && !p.etcdMarginAllows(allCPs, &pendingCP[0].m) {
		return
	}

	budget := p.in.Policy.Workers.MaxUnavailable.Resolve(totalWorkers)
	var waves []Wave
	if p.in.Policy.Canary != nil && !p.in.CanaryDone {
		var canary []candidate
		canary, pending = p.selectCanary(pending, budget)
		if len(canary) > 0 {
			saved := len(p.plan.Violations)
			cw := p.planWorkers(canary, budget)
			p.plan.Violations = p.plan.Violations[:saved]
			placed := map[string]bool{}
			if len(cw) > 0 {
				cw[0].Phase = PhaseCanary
				waves = append(waves, cw[0])
				for _, pm := range cw[0].Machines {
					placed[pm.ID] = true
				}
			}
			var back []candidate
			for _, c := range canary {
				if !placed[c.m.ID] {
					back = append(back, c)
				}
			}
			pending = append(back, pending...)
		}
	}
	for _, c := range pendingCP {
		waves = append(waves, Wave{Phase: PhaseControlPlane, Machines: []PlannedMachine{c.pm}, BudgetUsed: 1})
	}
	waves = append(waves, p.planWorkers(pending, budget)...)
	for i := range waves {
		waves[i].Index = i
	}
	p.plan.Waves = waves
}

func (p *planner) indexReleases() {
	p.talosByMinor = map[versions.Minor][]semver.Version{}
	add := func(s string) {
		v, err := versions.Parse(s)
		if err != nil || len(v.Pre) > 0 || versions.AboveCeiling(v) {
			return
		}
		m := versions.MinorOf(v)
		if !slices.ContainsFunc(p.talosByMinor[m], func(o semver.Version) bool { return o.EQ(v) }) {
			p.talosByMinor[m] = append(p.talosByMinor[m], v)
		}
	}
	for _, r := range p.in.TalosReleases {
		add(r)
	}
	add(p.in.Target.Talos)
	for m := range p.talosByMinor {
		slices.SortFunc(p.talosByMinor[m], func(a, b semver.Version) int { return b.Compare(a) })
	}
	for _, r := range p.in.K8sReleases {
		if v, err := versions.Parse(r); err == nil && len(v.Pre) == 0 {
			p.k8sRels = append(p.k8sRels, v)
		}
	}
	if v, err := versions.Parse(p.clusterK8s); err == nil {
		p.k8sRels = append(p.k8sRels, v)
	}
	slices.SortFunc(p.k8sRels, func(a, b semver.Version) int { return b.Compare(a) })
}

// prepare decides whether m needs this rollout and builds its hop chain.
func (p *planner) prepare(m Machine) (candidate, bool) {
	if reason, ok := p.in.Skip[m.ID]; ok {
		if reason == "" {
			reason = SkipOperator
		}
		p.plan.Skipped = append(p.plan.Skipped, Skipped{MachineID: m.ID, Name: m.Name, Reason: reason})
		return candidate{}, false
	}
	if p.in.Done[m.ID] {
		p.plan.Targeted++
		return candidate{}, false
	}
	obs := m.ObservedTalos
	if obs == "" {
		p.plan.Skipped = append(p.plan.Skipped, Skipped{MachineID: m.ID, Name: m.Name, Reason: SkipNoObservedVersion})
		return candidate{}, false
	}
	cur, err := versions.Parse(obs)
	if err != nil {
		p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("%s reports an unparsable Talos version %q", m.Name, obs), []string{m.ID}, err)
		return candidate{}, false
	}
	if versions.AboveCeiling(cur) {
		err := versions.CheckTalosCeiling(versions.CheckNamePair, obs)
		p.violate(ConstraintAboveCeiling, SeverityBlocking, fmt.Sprintf("%s observes Talos %s: %v", m.Name, obs, err), []string{m.ID}, err)
		return candidate{}, false
	}
	curS := "v" + cur.String()
	schematicDrift := m.DesiredSchematic != "" && m.ObservedSchematic != "" && m.ObservedSchematic != m.DesiredSchematic
	if cur.EQ(p.target) && !schematicDrift {
		return candidate{}, false
	}
	if p.in.InFlight[m.ID] {
		p.plan.Targeted++
		p.plan.Remaining++
		p.plan.InFlight++
		return candidate{m: m, pm: PlannedMachine{ID: m.ID, Name: m.Name, Role: m.Role, From: curS, Action: ActionUpgrade}}, true
	}
	// Machines ahead of the target by more than one minor are never auto-downgraded in hops.
	if cur.Major == p.target.Major && int64(cur.Minor)-int64(p.target.Minor) > 1 {
		p.plan.Skipped = append(p.plan.Skipped, Skipped{MachineID: m.ID, Name: m.Name, Reason: SkipDowngrade})
		return candidate{}, false
	}
	p.plan.Targeted++
	p.plan.Remaining++
	pol := p.machinePolicy(m.ID)
	if !m.isCP() && IsLagging(cur, p.target) && pol.Catchup.Reprovision == ReprovisionPrefer && !m.ReprovisionOptOut {
		pm := PlannedMachine{ID: m.ID, Name: m.Name, Role: m.Role, From: curS, Hops: []Hop{{Talos: p.in.Target.Talos}}, Action: ActionReprovision}
		if err := p.checker.CheckPair(versions.CheckNamePair, p.in.Target.Talos, p.clusterK8s); err != nil {
			p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("%s: reinstall at Talos %s: %v", m.Name, p.in.Target.Talos, err), []string{m.ID}, err)
			return candidate{}, false
		}
		p.violate(ConstraintCatchup, SeverityInfo, fmt.Sprintf("%s observed %s → target %s: reprovision (%s) instead of hopping", m.Name, curS, p.in.Target.Talos, pol.Catchup.ReprovisionMode), []string{m.ID}, nil)
		return candidate{m: m, pm: pm, oneHop: true, preDown: m.unavailable()}, true
	}
	nViol := len(p.plan.Violations)
	hops, ok := p.hopChain(m, cur)
	if !ok {
		// The SDK denies a hop outright: with reprovision on_failure a worker is reinstalled
		// directly at the target instead. The installed pair must still be supported.
		var ce *versions.CheckError
		last := p.plan.Violations[len(p.plan.Violations)-1]
		if len(p.plan.Violations) == nViol+1 && errors.As(last.Err, &ce) && ce.Reason == versions.ReasonSDKUpgradePath &&
			!m.isCP() && !m.ReprovisionOptOut && pol.Catchup.Reprovision == ReprovisionOnFailure &&
			versions.CheckPair(versions.CheckNamePair, p.in.Target.Talos, p.clusterK8s) == nil {
			p.plan.Violations = p.plan.Violations[:nViol]
			p.violate(ConstraintCatchup, SeverityInfo, fmt.Sprintf("%s: the SDK denies the hop path (%v); reprovision at %s instead", m.Name, ce, p.in.Target.Talos), []string{m.ID}, nil)
			pm := PlannedMachine{ID: m.ID, Name: m.Name, Role: m.Role, From: curS, Hops: []Hop{{Talos: p.in.Target.Talos}}, Action: ActionReprovision}
			return candidate{m: m, pm: pm, oneHop: true, preDown: m.unavailable()}, true
		}
		return candidate{}, false
	}
	pm := PlannedMachine{ID: m.ID, Name: m.Name, Role: m.Role, From: curS, Hops: hops, Action: ActionUpgrade}
	if len(hops) > 1 {
		via := make([]string, 0, len(hops)-1)
		for _, h := range hops[:len(hops)-1] {
			via = append(via, h.Talos)
		}
		p.violate(ConstraintCatchup, SeverityInfo, fmt.Sprintf("%s observed %s → target %s: catch-up via %s", m.Name, curS, p.in.Target.Talos, strings.Join(via, ", ")), []string{m.ID}, nil)
	}
	return candidate{m: m, pm: pm, oneHop: len(hops) == 1, preDown: m.unavailable()}, true
}

func (p *planner) machinePolicy(id string) *Policy {
	if mp, ok := p.in.MachinePolicies[id]; ok && mp != nil {
		return mp
	}
	return &p.in.Policy
}

// hopChain builds the legal one-minor hops from cur to the target (S-0014 R2, S-0015 R6). Each
// intermediate hop is the newest known release of the next minor; whether it is allowed is
// still decided by the SDK.
func (p *planner) hopChain(m Machine, cur semver.Version) ([]Hop, bool) {
	var hops []Hop
	from := "v" + cur.String()
	for cur.Major == p.target.Major && int64(p.target.Minor)-int64(cur.Minor) > 1 {
		next := versions.Minor{Major: cur.Major, Minor: cur.Minor + 1}
		rels := p.talosByMinor[next]
		if len(rels) == 0 {
			p.violate(ConstraintNoIntermediateRelease, SeverityBlocking,
				fmt.Sprintf("no known %s release for catch-up of %s (observed %s); run `sigils versions sync` or `sigils versions add-release`", next, m.Name, from),
				[]string{m.ID}, nil)
			return nil, false
		}
		hopV := "v" + rels[0].String()
		k8s, ok := p.hopKubernetes(m, hopV, true)
		if !ok {
			return nil, false
		}
		if err := p.checker.CheckTalosUpgrade(from, hopV, k8s); err != nil {
			p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("%s: catch-up hop %s → %s: %v", m.Name, from, hopV, err), []string{m.ID}, err)
			return nil, false
		}
		h := Hop{Talos: hopV}
		if k8s != p.clusterK8s {
			h.Kubernetes = k8s
		}
		hops = append(hops, h)
		cur, from = rels[0], hopV
	}
	k8s, ok := p.hopKubernetes(m, p.in.Target.Talos, false)
	if !ok {
		return nil, false
	}
	if from != p.in.Target.Talos {
		if err := p.checker.CheckTalosUpgrade(from, p.in.Target.Talos, k8s); err != nil {
			p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("%s: %s → %s: %v", m.Name, from, p.in.Target.Talos, err), []string{m.ID}, err)
			return nil, false
		}
	} else if err := p.checker.CheckPair(versions.CheckNamePair, from, k8s); err != nil {
		p.violate(ConstraintVersionCheck, SeverityBlocking, fmt.Sprintf("%s: %v", m.Name, err), []string{m.ID}, err)
		return nil, false
	}
	return append(hops, Hop{Talos: p.in.Target.Talos}), true
}

// hopKubernetes returns the Kubernetes version rendered while m runs talos. Intermediate worker
// hops that cannot run the cluster's Kubernetes render the newest known older version they
// support (the kubelet may lag the apiserver); control planes must always run the cluster's.
func (p *planner) hopKubernetes(m Machine, talos string, intermediate bool) (string, bool) {
	err := versions.CheckPair(versions.CheckNamePair, talos, p.clusterK8s)
	if err == nil {
		return p.clusterK8s, true
	}
	if !intermediate {
		_ = p.checker.Observe(err)
		p.violate(ConstraintVersionCheck, SeverityBlocking,
			fmt.Sprintf("Talos %s does not support the cluster's Kubernetes %s: %v", talos, p.clusterK8s, err), []string{m.ID}, err)
		return "", false
	}
	if m.isCP() {
		p.violate(ConstraintCPCatchupIncompatible, SeverityBlocking,
			fmt.Sprintf("control plane %s cannot hop through Talos %s: it must run the cluster's Kubernetes %s (%v)", m.Name, talos, p.clusterK8s, err),
			[]string{m.ID}, err)
		return "", false
	}
	ck, _ := versions.Parse(p.clusterK8s)
	for _, k := range p.k8sRels {
		if k.GT(ck) {
			continue
		}
		ks := "v" + k.String()
		if versions.CheckPair(versions.CheckNamePair, talos, ks) == nil {
			return ks, true
		}
	}
	_ = p.checker.Observe(err)
	p.violate(ConstraintVersionCheck, SeverityBlocking,
		fmt.Sprintf("%s: no known Kubernetes release up to %s is supported with catch-up Talos %s", m.Name, p.clusterK8s, talos), []string{m.ID}, err)
	return "", false
}

// checkArtifacts runs the extension/overlay gate for every hop of every candidate (S-0015 R7).
func (p *planner) checkArtifacts(cands []candidate) {
	type key struct{ kind, name, version string }
	missing := map[key][]string{}
	var order []key
	dataMissing := map[string][]string{}
	var fetch []string
	for _, c := range cands {
		if c.m.Requirement.Empty() {
			continue
		}
		for _, h := range c.pm.Hops {
			if h.Talos == "" {
				continue
			}
			miss, noData := CheckArtifacts(c.m.Requirement, h.Talos, p.in.Artifacts[h.Talos])
			if noData {
				if _, ok := dataMissing[h.Talos]; !ok {
					fetch = append(fetch, h.Talos)
				}
				dataMissing[h.Talos] = append(dataMissing[h.Talos], c.m.ID)
			}
			for _, mi := range miss {
				k := key{mi.Kind, mi.Name, mi.Version}
				if _, ok := missing[k]; !ok {
					order = append(order, k)
				}
				missing[k] = append(missing[k], c.m.ID)
			}
		}
	}
	names := map[string]string{}
	for _, c := range cands {
		names[c.m.ID] = c.m.Name
	}
	nameList := func(ids []string) string {
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			out = append(out, names[id])
		}
		slices.Sort(out)
		return strings.Join(slices.Compact(out), ", ")
	}
	for _, k := range order {
		ids := missing[k]
		p.violate(ConstraintMissingExtension, SeverityBlocking,
			fmt.Sprintf("%s: %s %q not published for Talos %s", nameList(ids), k.kind, k.name, k.version), ids, nil)
	}
	slices.Sort(fetch)
	for _, v := range fetch {
		ids := dataMissing[v]
		p.violate(ConstraintExtensionDataMissing, SeverityBlocking,
			fmt.Sprintf("%s: no Image Factory artifact data for Talos %s yet; sync, the mirror, or `sigils versions import-artifacts` must record it", nameList(ids), v), ids, nil)
	}
	p.plan.FetchArtifacts = fetch
}

// selectCanary picks canary machines (one-hop machines first, so a catch-up failure is never
// mistaken for a target-release problem).
func (p *planner) selectCanary(pending []candidate, budget int) (canary, rest []candidate) {
	sel := p.in.Policy.Canary.Selector
	var matched []candidate
	for _, c := range pending {
		if sel.TopologyPath != "" {
			path := c.m.path()
			if path != sel.TopologyPath && !strings.HasPrefix(path, sel.TopologyPath+"/") {
				continue
			}
		}
		match := true
		for k, v := range sel.Labels {
			if c.m.Labels[k] != v {
				match = false
				break
			}
		}
		if match {
			matched = append(matched, c)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool { return matched[i].oneHop && !matched[j].oneHop })
	n := len(matched)
	if sel.Count > 0 {
		n = min(n, sel.Count)
	}
	n = min(n, max(budget, 1))
	if n == 0 {
		p.violate(ConstraintCanary, SeverityWarning, "canary selector matched no machine that needs this rollout; proceeding without a canary", nil, nil)
		return nil, pending
	}
	chosen := map[string]bool{}
	for _, c := range matched[:n] {
		chosen[c.m.ID] = true
		canary = append(canary, c)
	}
	for _, c := range pending {
		if !chosen[c.m.ID] {
			rest = append(rest, c)
		}
	}
	return canary, rest
}

// domainState resolves a machine's topology node per policy level.
type domainState struct {
	levels   []Level
	unplaced string
	parentOf map[string]string // node key -> key at the previous level
	label    map[string]string // node key -> display path
}

// nodeKeys resolves the node key per level for m; ok is false when m is unplaced at some level
// and the policy does not map it to a default domain. Even when ok is false, keys retains any
// matched levels (with "" for missing levels) so unavailable/in-flight machines still consume
// budget at their known ancestor levels (S-0015 R4).
func (d *domainState) nodeKeys(m *Machine) (keys []string, ok bool) {
	ok = true
	keys = make([]string, len(d.levels))
	for i, l := range d.levels {
		key, label := "", ""
		var parts []string
		for _, n := range m.Ancestry {
			parts = append(parts, n.Kind+":"+n.Name)
			if n.Kind == l.Kind {
				key, label = n.ID, strings.Join(parts, "/")
				break
			}
		}
		if key == "" {
			if d.unplaced != UnplacedDefaultDomain {
				ok = false
				continue
			}
			key, label = "default:"+l.Kind, l.Kind+":default"
		}
		keys[i] = key
		d.label[key] = label
		if i > 0 && keys[i-1] != "" {
			d.parentOf[key] = keys[i-1]
		}
	}
	return keys, ok
}

// waveState is the availability picture while one wave is filled.
type waveState struct {
	used        int
	unavailable map[string]int    // node key -> unavailable machines
	active      []map[string]bool // per level: nodes in flight, in this wave, or started and unfinished
}

// fits reports whether adding a machine on keys at cost respects every limit, and which fails.
func (d *domainState) fits(ws *waveState, keys []string, cost, budget int) (ok bool, why string, level int) {
	if ws.used+cost > budget {
		return false, "cluster", -1
	}
	for i, l := range d.levels {
		k := keys[i]
		if k == "" {
			continue
		}
		if l.MaxUnavailablePerNode > 0 && ws.unavailable[k]+cost > l.MaxUnavailablePerNode {
			return false, "node", i
		}
		if ws.active[i][k] {
			continue
		}
		if l.MaxConcurrent > 0 && len(ws.active[i]) >= l.MaxConcurrent {
			return false, "concurrent", i
		}
		if l.MaxConcurrentPerParent > 0 {
			n := 0
			for other := range ws.active[i] {
				if d.parentOf[other] == d.parentOf[k] {
					n++
				}
			}
			if n >= l.MaxConcurrentPerParent {
				return false, "per_parent", i
			}
		}
	}
	return true, "", -1
}

// planWorkers greedily fills worker waves under every max_concurrent* and max_unavailable*
// limit. Pre-existing unavailability and in-flight machines count against each
// budget, per level and cluster-wide (S-0015 R4); a machine that is already down costs no
// extra budget. A level node that has started (done or in-flight work) stays active until its
// machines are finished, so "one site at a time" finishes a site before the next.
func (p *planner) planWorkers(pending []candidate, budget int) []Wave {
	pol := p.in.Policy
	d := &domainState{levels: pol.Workers.Levels, unplaced: pol.Workers.Unplaced, parentOf: map[string]string{}, label: map[string]string{}}
	keysOf := map[string][]string{}
	var placeable, serial []candidate
	for _, c := range pending {
		keys, ok := d.nodeKeys(&c.m)
		if !ok {
			if d.unplaced == UnplacedBlock {
				p.violate(ConstraintUnplaced, SeverityBlocking,
					fmt.Sprintf("machine %s has no ancestor of every listed level kind and unplaced is block", c.m.Name), []string{c.m.ID}, nil)
				continue
			}
			keysOf[c.m.ID] = keys
			serial = append(serial, c)
			continue
		}
		keysOf[c.m.ID] = keys
		placeable = append(placeable, c)
	}
	// Workers currently unavailable: already down, or in flight in this rollout.
	down := map[string][]string{}
	inFlightKeys := make([]map[string]bool, len(d.levels))
	started := make([]map[string]bool, len(d.levels))
	for i := range d.levels {
		inFlightKeys[i], started[i] = map[string]bool{}, map[string]bool{}
	}
	for _, m := range p.in.Machines {
		if m.isCP() {
			continue
		}
		keys, placed := d.nodeKeys(&m)
		if m.unavailable() || p.in.InFlight[m.ID] {
			down[m.ID] = keys
		}
		for i, k := range keys {
			if k == "" {
				continue
			}
			if p.in.InFlight[m.ID] {
				inFlightKeys[i][k] = true
			}
			if placed && (p.in.Done[m.ID] || p.in.InFlight[m.ID]) {
				started[i][k] = true
			}
		}
	}
	hasRemaining := func(level int, key string, rest []candidate) bool {
		for _, c := range rest {
			if keysOf[c.m.ID][level] == key {
				return true
			}
		}
		return false
	}

	var waves []Wave
	rest := placeable
	for len(rest) > 0 {
		ws := &waveState{used: len(down), unavailable: map[string]int{}, active: make([]map[string]bool, len(d.levels))}
		for _, keys := range down {
			for _, k := range keys {
				if k != "" {
					ws.unavailable[k]++
				}
			}
		}
		for i := range d.levels {
			ws.active[i] = map[string]bool{}
			for k := range inFlightKeys[i] {
				ws.active[i][k] = true
			}
			for k := range started[i] {
				if hasRemaining(i, k, rest) {
					ws.active[i][k] = true
				}
			}
		}
		var (
			w      Wave
			left   []candidate
			failed *candidate
			why    string
			level  int
		)
		for _, c := range rest {
			keys := keysOf[c.m.ID]
			cost := 1
			if _, isDown := down[c.m.ID]; isDown {
				cost = 0
			}
			if ok, y, lvl := d.fits(ws, keys, cost, budget); !ok {
				if failed == nil {
					cc := c
					failed, why, level = &cc, y, lvl
				}
				left = append(left, c)
				continue
			}
			ws.used += cost
			pm := c.pm
			for i, k := range keys {
				ws.unavailable[k] += cost
				ws.active[i][k] = true
				started[i][k] = true
			}
			if len(keys) > 0 {
				pm.Domain = d.label[keys[len(keys)-1]]
				if !slices.Contains(w.Domains, pm.Domain) {
					w.Domains = append(w.Domains, pm.Domain)
				}
			}
			w.Machines = append(w.Machines, pm)
		}
		if len(w.Machines) == 0 {
			p.reportStuck(left, *failed, why, level, keysOf, d, ws, budget)
			break
		}
		w.Phase, w.BudgetUsed = PhaseWorkers, ws.used
		waves = append(waves, w)
		// Planned and in-flight machines are assumed upgraded and healthy for the following waves.
		for _, pm := range w.Machines {
			delete(down, pm.ID)
		}
		for id := range p.in.InFlight {
			delete(down, id)
		}
		for i := range inFlightKeys {
			inFlightKeys[i] = map[string]bool{}
		}
		rest = left
	}
	// Unplaced machines under `serial` go alone, after every placed machine, still respecting
	// cluster-wide budget and any known topology level limits (S-0015 R4).
	for _, c := range serial {
		ws := &waveState{used: len(down), unavailable: map[string]int{}, active: make([]map[string]bool, len(d.levels))}
		for _, keys := range down {
			for _, k := range keys {
				if k != "" {
					ws.unavailable[k]++
				}
			}
		}
		for i := range d.levels {
			ws.active[i] = map[string]bool{}
			for k := range inFlightKeys[i] {
				ws.active[i][k] = true
			}
		}
		cost := 1
		if _, isDown := down[c.m.ID]; isDown {
			cost = 0
		}
		if ok, why, lvl := d.fits(ws, keysOf[c.m.ID], cost, budget); !ok {
			p.reportStuck([]candidate{c}, c, why, lvl, keysOf, d, ws, budget)
			continue
		}
		waves = append(waves, Wave{Phase: PhaseWorkers, Machines: []PlannedMachine{c.pm}, BudgetUsed: len(down) + cost})
		delete(down, c.m.ID)
		for id := range p.in.InFlight {
			delete(down, id)
		}
		for i := range inFlightKeys {
			inFlightKeys[i] = map[string]bool{}
		}
	}
	return waves
}

// reportStuck explains why no further worker wave can be formed.
func (p *planner) reportStuck(left []candidate, first candidate, why string, level int, keysOf map[string][]string, d *domainState, ws *waveState, budget int) {
	ids := make([]string, 0, len(left))
	for _, c := range left {
		ids = append(ids, c.m.ID)
	}
	var msg string
	switch why {
	case "cluster":
		msg = fmt.Sprintf("cluster-wide worker budget %d is used up by already unavailable or in-flight workers; %d machines wait", budget, len(left))
	case "node":
		k := keysOf[first.m.ID][level]
		l := d.levels[level]
		msg = fmt.Sprintf("%s %s already has %d unavailable machine(s), so budget %d is used up; cannot proceed",
			l.Kind, d.label[k], ws.unavailable[k], l.MaxUnavailablePerNode)
	default:
		l := d.levels[max(level, 0)]
		msg = fmt.Sprintf("%s concurrency limit reached while other %s nodes are unfinished", l.Kind, l.Kind)
	}
	sev := SeverityBlocking
	if len(p.in.InFlight) > 0 {
		sev, msg = SeverityInfo, msg+" (waiting for machines in flight)"
	}
	p.violate(ConstraintBudget, sev, msg, ids, nil)
}

// ErrNoRolloutNeeded is returned by callers when a plan targets no machine.
var ErrNoRolloutNeeded = errors.New("no machine needs this rollout")
