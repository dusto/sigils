package rollout

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
)

// ControllerPrincipal is the audit principal of controller-driven transitions (S-0009 R3).
const ControllerPrincipal = "system:rollout-controller"

// DispatchRequest is one wave or hop operation. Executors receive only machine IDs and intent;
// no policy, version, or hop logic crosses the boundary (S-0015 R3, S-0008 R3).
type DispatchRequest struct {
	RolloutID     string
	ClusterID     string
	OperationKind string // UPGRADE_TALOS | UPGRADE_KUBERNETES | REPROVISION
	TargetVersion string
	MachineIDs    []string
	// Concurrency is how many of MachineIDs may be disrupted together (the planned wave size).
	Concurrency int
	// WipeLabels are the Talos system partitions a REPROVISION wipes (S-0015 R8).
	WipeLabels []string
}

// Dispatcher sends rollout steps to the configured executor (local or remote).
type Dispatcher interface {
	DispatchRolloutStep(ctx context.Context, req DispatchRequest) (operationID string, err error)
	// ExecutorName labels sigils_rollout_dispatches_total{executor}.
	ExecutorName() string
}

// ArtifactFetcher fetches one release's Image Factory artifact data on demand.
type ArtifactFetcher interface {
	FetchTalosArtifacts(ctx context.Context, version string) error
}

// AuditFunc records an audit event.
type AuditFunc func(ctx context.Context, ev *store.AuditEvent) error

// Controller drives declarative and imperative rollouts toward desired state (S-0015).
type Controller struct {
	store      store.Store
	dispatcher Dispatcher
	fetcher    ArtifactFetcher
	checker    *versions.Checker
	metrics    *Metrics
	audit      AuditFunc
	logger     *slog.Logger
	owner      string
	leaseTTL   time.Duration
	now        func() time.Time

	tickMu  sync.Mutex
	ticking map[string]bool // clusters with a tick in progress on this replica
}

// NewController constructs a Controller; owner identifies this replica for leases.
func NewController(s store.Store, d Dispatcher, checker *versions.Checker, m *Metrics, owner string) *Controller {
	return &Controller{store: s, dispatcher: d, checker: checker, metrics: m, owner: owner,
		logger: slog.Default(), leaseTTL: 2 * time.Minute, now: time.Now, ticking: map[string]bool{}}
}

// SetLogger configures the logger.
func (c *Controller) SetLogger(l *slog.Logger) {
	if l != nil {
		c.logger = l
	}
}

// SetAudit configures audit recording of controller-driven transitions.
func (c *Controller) SetAudit(fn AuditFunc) { c.audit = fn }

// SetArtifactFetcher configures on-demand artifact fetches for extension_data_missing.
func (c *Controller) SetArtifactFetcher(f ArtifactFetcher) { c.fetcher = f }

// SetLeaseTTL configures how long a rollout lease lasts without renewal.
func (c *Controller) SetLeaseTTL(d time.Duration) {
	if d > 0 {
		c.leaseTTL = d
	}
}

// SetClock overrides the clock (tests).
func (c *Controller) SetClock(now func() time.Time) {
	if now != nil {
		c.now = now
	}
}

// Run ticks every interval until ctx is cancelled (used when no local reconcile loop runs).
func (c *Controller) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		started := c.now()
		err := c.Tick(ctx)
		c.metrics.ObserveReconcileTick(err, c.now().Sub(started), c.now())
		if err != nil && ctx.Err() == nil {
			c.logger.Warn("rollout controller tick failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Tick runs one pass over every cluster.
func (c *Controller) Tick(ctx context.Context) error {
	clusters, err := c.store.ListClusters(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, cl := range clusters {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := c.TickCluster(ctx, cl.ID); err != nil {
			errs = append(errs, fmt.Errorf("cluster %s: %w", cl.Name, err))
		}
	}
	return errors.Join(errs...)
}

// tickState carries one cluster tick's working data.
type tickState struct {
	cluster  *store.Cluster
	machines map[string]*store.Machine
	health   map[string]string
	probedAt map[string]*time.Time
	policy   Policy
	r        *store.Rollout
	prog     *Progress
	dirty    bool
	events   []transitionEvent
}

type transitionEvent struct {
	from, to, reason string
	detail           map[string]any
}

// Nudge advances clusterID's rollout now, after an operation it dispatched finished, instead of
// waiting for the next reconcile tick. It is a no-op while this replica is already ticking the
// cluster (for example when a synchronous executor reports from inside a dispatch).
func (c *Controller) Nudge(ctx context.Context, clusterID string) {
	if err := c.Settle(ctx, clusterID, 8); err != nil && ctx.Err() == nil {
		c.logger.Warn("rollout nudge failed", "cluster_id", clusterID, "error", err)
	}
}

// Settle ticks clusterID until a tick changes nothing (everything in flight is waiting on
// executors, soaks, or windows) or maxTicks is reached.
func (c *Controller) Settle(ctx context.Context, clusterID string, maxTicks int) error {
	var last string
	for range max(maxTicks, 1) {
		if err := c.TickCluster(ctx, clusterID); err != nil {
			return err
		}
		r, err := c.store.GetActiveRollout(ctx, clusterID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		sig := fmt.Sprintf("%s/%d", r.ID, r.Revision)
		if sig == last {
			return nil
		}
		last = sig
	}
	return nil
}

// TickCluster advances one cluster: drift detection, rollout creation, and stepping the active
// rollout. It never returns an error for constraint failures; those become rollout states.
func (c *Controller) TickCluster(ctx context.Context, clusterID string) error {
	c.tickMu.Lock()
	if c.ticking[clusterID] {
		c.tickMu.Unlock()
		return nil
	}
	c.ticking[clusterID] = true
	c.tickMu.Unlock()
	defer func() {
		c.tickMu.Lock()
		delete(c.ticking, clusterID)
		c.tickMu.Unlock()
	}()
	return c.tickCluster(ctx, clusterID)
}

func (c *Controller) tickCluster(ctx context.Context, clusterID string) error {
	cl, err := c.store.GetCluster(ctx, clusterID)
	if err != nil {
		return err
	}
	policy, err := EffectivePolicy(ctx, c.store, cl)
	if err != nil {
		return err
	}
	drift, err := c.observeDrift(ctx, cl)
	if err != nil {
		return err
	}
	if err := c.clearStaleSuppressions(ctx, cl.ID, drift); err != nil {
		return err
	}
	active, err := c.store.GetActiveRollout(ctx, cl.ID)
	if errors.Is(err, store.ErrNotFound) {
		active, err = c.maybeCreate(ctx, cl, policy, drift)
		if err != nil || active == nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return c.drive(ctx, cl, active, drift)
}

// Drift is what the controller detects between desired and observed state.
type Drift struct {
	Talos      int // machines whose observed Talos differs from desired
	Schematic  int // machines whose observed schematic differs from the resolved SchematicRule
	Kubernetes bool
	// Plans per kind for the current desired state.
	TalosPlan *PlanResult
	K8sPlan   *PlanResult
	TalosKey  string
	K8sKey    string
	Order     string
	OrderOK   bool
}

// observeDrift computes drift and maintains cluster_status.drift_since (S-0015 R1).
func (c *Controller) observeDrift(ctx context.Context, cl *store.Cluster) (*Drift, error) {
	d := &Drift{}
	tp, err := BuildClusterPlan(ctx, c.store, PlanRequest{Cluster: cl, Kind: KindTalos})
	if err != nil {
		return nil, err
	}
	d.TalosPlan, d.Order = tp, tp.Order
	_, d.OrderOK = ChooseOrder(Pair{Talos: versions.Lowest(observedTalos(tp.Input.Machines)), Kubernetes: tp.Input.ObservedKubernetes},
		Pair{Talos: cl.TalosVersion, Kubernetes: cl.KubernetesVersion})
	for _, m := range tp.Input.Machines {
		obs, _ := versions.Canonical(m.ObservedTalos)
		if obs != "" && obs != cl.TalosVersion {
			d.Talos++
		} else if m.ObservedSchematic != "" && m.DesiredSchematic != "" && m.ObservedSchematic != m.DesiredSchematic {
			d.Schematic++
		}
	}
	d.TalosKey = TargetKey(KindTalos, Pair{Talos: cl.TalosVersion, Kubernetes: cl.KubernetesVersion}, tp.Input.Machines)
	d.K8sKey = TargetKey(KindKubernetes, Pair{Kubernetes: cl.KubernetesVersion}, nil)
	obsK8s := tp.Input.ObservedKubernetes
	d.Kubernetes = obsK8s != "" && obsK8s != cl.KubernetesVersion && hasObservedK8s(ctx, c.store, cl)

	st, err := c.store.GetClusterStatus(ctx, cl.ID)
	if errors.Is(err, store.ErrNotFound) {
		st = &store.ClusterStatus{ClusterID: cl.ID}
	} else if err != nil {
		return nil, err
	}
	changed := false
	now := c.now().UTC()
	set := func(kind string, drifting bool) {
		if st.DriftSince == nil {
			st.DriftSince = map[string]time.Time{}
		}
		_, had := st.DriftSince[kind]
		switch {
		case drifting && !had:
			st.DriftSince[kind] = now
			changed = true
		case !drifting && had:
			delete(st.DriftSince, kind)
			changed = true
		}
	}
	set(KindTalos, d.Talos > 0)
	set("schematic", d.Schematic > 0)
	set(KindKubernetes, d.Kubernetes)
	// A hold ends when it expires or desired state changes.
	if st.Hold != nil && (!st.Hold.Active(now) || (st.Hold.Desired != "" && st.Hold.Desired != cl.TalosVersion+"/"+cl.KubernetesVersion)) {
		st.Hold = nil
		changed = true
	}
	if changed {
		if err := c.store.UpsertClusterStatus(ctx, st); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func observedTalos(ms []Machine) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.ObservedTalos)
	}
	return out
}

func hasObservedK8s(ctx context.Context, s store.Store, cl *store.Cluster) bool {
	ms, err := s.ListMachines(ctx, store.MachineFilter{ClusterID: cl.ID})
	if err != nil {
		return false
	}
	for _, m := range ms {
		if strings.EqualFold(m.Role, "controlplane") && m.ObservedK8sVersion != "" {
			return true
		}
	}
	return false
}

// desiredKind picks the rollout kind for drift: the SDK order decides.
func (d *Drift) desiredKind() (string, bool) {
	talos := d.Talos > 0 || d.Schematic > 0
	switch {
	case talos && d.Kubernetes:
		if d.Order == OrderKubernetesFirst {
			return KindKubernetes, true
		}
		return KindTalos, true
	case talos:
		return KindTalos, true
	case d.Kubernetes:
		return KindKubernetes, true
	}
	return "", false
}

// clearStaleSuppressions removes any rollout suppression whose target no longer matches the
// cluster's current desired target, even when no drift currently exists (S-0015 R5).
func (c *Controller) clearStaleSuppressions(ctx context.Context, clusterID string, d *Drift) error {
	for _, pair := range []struct{ kind, key string }{
		{KindTalos, d.TalosKey},
		{KindKubernetes, d.K8sKey},
	} {
		sp, err := c.store.GetRolloutSuppression(ctx, clusterID, pair.kind)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if sp.TargetKey != pair.key {
			if err := c.store.DeleteRolloutSuppression(ctx, clusterID, pair.kind); err != nil {
				return err
			}
		}
	}
	return nil
}

// maybeCreate creates a declarative rollout for drift when the policy, holds, and suppressions
// allow it.
func (c *Controller) maybeCreate(ctx context.Context, cl *store.Cluster, policy Policy, d *Drift) (*store.Rollout, error) {
	kind, ok := d.desiredKind()
	if !ok {
		return nil, nil
	}
	if st, err := c.store.GetClusterStatus(ctx, cl.ID); err == nil && st.Hold.Active(c.now()) {
		return nil, nil
	}
	key := d.TalosKey
	if kind == KindKubernetes {
		key = d.K8sKey
	}
	if sp, err := c.store.GetRolloutSuppression(ctx, cl.ID, kind); err == nil {
		if sp.TargetKey == key {
			return nil, nil
		}
		// Desired changed since the abort: the suppression no longer applies.
		if err := c.store.DeleteRolloutSuppression(ctx, cl.ID, kind); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	r := &store.Rollout{
		ClusterID: cl.ID, Kind: kind, TargetTalosVersion: cl.TalosVersion, TargetKubernetesVersion: cl.KubernetesVersion,
		TargetKey: key, Trigger: store.RolloutTriggerDeclarative, State: store.RolloutPending,
		StateReason: ReasonCreated, Approved: policy.Trigger != TriggerManual, PolicyJSON: policy.JSON(),
		ProgressJSON: (&Progress{Order: d.Order}).JSON(), CreatedBy: ControllerPrincipal,
	}
	if !r.Approved {
		r.StateReason = ReasonAwaitingApproval
	}
	// The target pair itself must be valid; reaching this means an SDK downgrade or a state import.
	if err := versions.CheckPair(versions.CheckNamePair, cl.TalosVersion, cl.KubernetesVersion); err != nil || !d.OrderOK {
		if err == nil {
			err = errors.New("no SDK-valid Talos/Kubernetes order reaches the desired pair")
		}
		_ = c.checker.Observe(err)
		r.State, r.StateReason = store.RolloutFailed, ReasonDesiredInvalid
		now := c.now().UTC()
		r.FinishedAt = &now
		if cerr := c.store.CreateRollout(ctx, r); cerr != nil && !errors.Is(cerr, store.ErrAlreadyExists) {
			return nil, cerr
		}
		_ = c.store.UpsertRolloutSuppression(ctx, &store.RolloutSuppression{ClusterID: cl.ID, Kind: kind, TargetKey: key, RolloutID: r.ID, Reason: ReasonDesiredInvalid})
		c.metrics.CountTransition(kind, "", store.RolloutFailed, ReasonDesiredInvalid)
		c.metrics.ObserveCompleted(kind, store.RolloutFailed, r.Trigger, 0)
		c.logger.Error("desired version pair is invalid; rollout failed", "cluster", cl.Name, "error", err)
		return nil, nil
	}
	if err := c.store.CreateRollout(ctx, r); err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			c.metrics.CountRejection(store.RolloutTriggerDeclarative, "active_rollout")
			return nil, nil // another replica created it
		}
		return nil, err
	}
	c.metrics.CountTransition(kind, "", store.RolloutPending, r.StateReason)
	c.logger.Info("rollout created", "rollout_id", r.ID, "cluster", cl.Name, "kind", kind, "target_talos", r.TargetTalosVersion, "target_kubernetes", r.TargetKubernetesVersion)
	c.recordAudit(ctx, r, "create", "", store.RolloutPending, r.StateReason, nil)
	return r, nil
}

// drive steps the active rollout under its lease.
func (c *Controller) drive(ctx context.Context, cl *store.Cluster, r *store.Rollout, d *Drift) error {
	now := c.now().UTC()
	prevOwner, prevExpiry := r.Owner, r.LeaseExpiresAt
	ok, err := c.store.ClaimRolloutLease(ctx, r.ID, c.owner, now, now.Add(c.leaseTTL))
	if err != nil {
		return err
	}
	if !ok {
		c.metrics.CountLease("conflict")
		return nil
	}
	switch {
	case prevOwner == c.owner:
		c.metrics.CountLease("renewed")
	case prevOwner != "" && prevExpiry != nil && prevExpiry.Before(now):
		c.metrics.CountLease("stale_takeover")
	default:
		c.metrics.CountLease("acquired")
	}
	fresh, err := c.store.GetRollout(ctx, r.ID)
	if err != nil {
		return err
	}
	ts := &tickState{cluster: cl, r: fresh, prog: ParseProgress(fresh.ProgressJSON), machines: map[string]*store.Machine{},
		health: map[string]string{}, probedAt: map[string]*time.Time{}}
	if ts.policy, err = ParsePolicy([]byte(fresh.PolicyJSON)); err != nil {
		ts.policy = DefaultPolicy()
	}
	ms, err := c.store.ListMachines(ctx, store.MachineFilter{ClusterID: cl.ID})
	if err != nil {
		return err
	}
	for _, m := range ms {
		ts.machines[m.ID] = m
	}
	sts, err := c.store.ListMachineStatuses(ctx, cl.ID)
	if err != nil {
		return err
	}
	for _, s := range sts {
		ts.health[s.MachineID] = s.Health
		ts.probedAt[s.MachineID] = s.ProbedAt
	}

	if err := c.step(ctx, ts, d); err != nil {
		return err
	}
	if !ts.dirty {
		if store.IsTerminalRolloutState(ts.r.State) {
			_ = c.store.ReleaseRolloutLease(ctx, ts.r.ID, c.owner)
		}
		return nil
	}
	ok, err = c.persistProgress(ctx, ts)
	if err != nil || !ok {
		return err
	}
	if store.IsTerminalRolloutState(ts.r.State) {
		_ = c.store.ReleaseRolloutLease(ctx, ts.r.ID, c.owner)
	}
	return nil
}

// persistProgress writes ts.r/ts.prog to the store. Returns (false, nil) on optimistic-lock
// conflict so the caller does not dispatch after a concurrent operator update.
func (c *Controller) persistProgress(ctx context.Context, ts *tickState) (bool, error) {
	ts.r.ProgressJSON = ts.prog.JSON()
	if err := c.store.UpdateRollout(ctx, ts.r); err != nil {
		if errors.Is(err, store.ErrConflict) {
			c.metrics.CountLease("lost")
			ts.dirty = false
			ts.events = nil
			return false, nil
		}
		return false, err
	}
	ts.dirty = false
	for _, ev := range ts.events {
		c.recordAudit(ctx, ts.r, "transition", ev.from, ev.to, ev.reason, ev.detail)
	}
	ts.events = nil
	return true, nil
}

// persistDispatched durably records an operation ID that was already dispatched to an executor.
// If a concurrent operator update raced with the dispatch, it merges the dispatched operation
// state into the latest rollout revision so the operation ID is never discarded.
func (c *Controller) persistDispatched(ctx context.Context, ts *tickState, ids []string) error {
	for attempt := range 3 {
		ts.r.ProgressJSON = ts.prog.JSON()
		err := c.store.UpdateRollout(ctx, ts.r)
		if err == nil {
			ts.dirty = false
			for _, ev := range ts.events {
				c.recordAudit(ctx, ts.r, "transition", ev.from, ev.to, ev.reason, ev.detail)
			}
			ts.events = nil
			return nil
		}
		if !errors.Is(err, store.ErrConflict) || attempt == 2 {
			return err
		}
		c.metrics.CountLease("lost")
		fresh, gerr := c.store.GetRollout(ctx, ts.r.ID)
		if gerr != nil {
			return gerr
		}
		fp := ParseProgress(fresh.ProgressJSON)
		if fp.Wave == nil && ts.prog.Wave != nil {
			fp.Wave = ts.prog.Wave
		}
		for _, id := range ids {
			if src := ts.prog.Machines[id]; src != nil {
				cp := *src
				fp.Machines[id] = &cp
			}
		}
		ts.r, ts.prog = fresh, fp
	}
	return nil
}

// transition moves the rollout to state/reason, with metrics, a structured log line, and an
// audit record (S-0009 R3).
func (c *Controller) transition(ts *tickState, state, reason string, detail map[string]any) {
	r := ts.r
	if r.State == state && r.StateReason == reason {
		return
	}
	from := r.State
	now := c.now().UTC()
	r.State, r.StateReason, r.StateEnteredAt = state, reason, now
	ts.dirty = true
	c.metrics.CountTransition(r.Kind, from, state, reason)
	attrs := []any{"rollout_id", r.ID, "cluster", ts.cluster.Name, "from", from, "to", state, "reason", reason}
	for k, v := range detail {
		attrs = append(attrs, k, v)
	}
	if state == store.RolloutPaused || state == store.RolloutFailed || reason == ReasonSafetyViolation {
		c.logger.Error("rollout transition", attrs...)
	} else {
		c.logger.Info("rollout transition", attrs...)
	}
	ts.events = append(ts.events, transitionEvent{from: from, to: state, reason: reason, detail: detail})
	if store.IsTerminalRolloutState(state) {
		r.FinishedAt = &now
		c.metrics.ObserveCompleted(r.Kind, state, r.Trigger, now.Sub(r.CreatedAt))
	}
}

func (c *Controller) recordAudit(ctx context.Context, r *store.Rollout, action, from, to, reason string, detail map[string]any) {
	if c.audit == nil {
		return
	}
	d := map[string]any{"cluster_id": r.ClusterID, "kind": r.Kind, "from": from, "to": to, "reason": reason,
		"target_talos_version": r.TargetTalosVersion, "target_kubernetes_version": r.TargetKubernetesVersion}
	for k, v := range detail {
		d[k] = v
	}
	_ = c.audit(ctx, &store.AuditEvent{
		Timestamp: c.now().UTC(), Issuer: "sigils", Subject: ControllerPrincipal, AuthMethod: "internal",
		Action: "rollout." + action, ResourceType: "rollout", ResourceID: r.ID, Outcome: "success", Detail: d,
	})
}

// step applies one tick of the rollout state machine.
func (c *Controller) step(ctx context.Context, ts *tickState, d *Drift) error {
	r, prog := ts.r, ts.prog
	now := c.now().UTC()

	// Record finished operations first, whatever the state (an operator pause lets the in-flight
	// wave finish).
	if err := c.collectOperations(ctx, ts); err != nil {
		return err
	}
	// A desired change supersedes the rollout once nothing is in flight.
	if c.superseded(ts, d) {
		if len(c.dispatchedMachines(ts)) > 0 {
			return nil
		}
		c.clearCatchup(ctx, ts)
		c.transition(ts, store.RolloutSuperseded, ReasonSuperseded, nil)
		return nil
	}
	switch r.State {
	case store.RolloutPaused:
		c.safetyCheck(ctx, ts)
		return nil
	case store.RolloutPending:
		if !r.Approved {
			return nil
		}
		c.transition(ts, store.RolloutProgressing, ReasonCreated, nil)
	}
	if store.IsTerminalRolloutState(r.State) {
		return nil
	}
	if c.safetyCheck(ctx, ts) {
		return nil
	}
	if stopped, err := c.driveReprovisions(ctx, ts); err != nil || stopped {
		return err
	}
	if prog.Wave != nil {
		if err := c.advanceWave(ctx, ts); err != nil || prog.Wave != nil || r.State != store.RolloutProgressing {
			return err
		}
		// The wave finished without a soak: plan the next one in the same tick.
	}
	if r.State == store.RolloutSoaking {
		if prog.SoakUntil != nil && now.Before(*prog.SoakUntil) {
			return nil
		}
		prog.SoakUntil = nil
		c.transition(ts, store.RolloutProgressing, ReasonSoak, nil)
	}
	// No new wave or hop chain starts outside a maintenance window (imperative rollouts may
	// override the window).
	if open, next := ts.policy.InWindow(now); !open {
		detail := map[string]any{}
		if !next.IsZero() {
			detail["next_window"] = next.Format(time.RFC3339)
		}
		c.transition(ts, store.RolloutWaitingForWindow, ReasonWindow, detail)
		return nil
	}
	if r.State == store.RolloutWaitingForWindow {
		c.transition(ts, store.RolloutProgressing, ReasonWindow, nil)
	}
	return c.planAndDispatch(ctx, ts)
}

// superseded reports whether desired state moved away from the rollout's target.
func (c *Controller) superseded(ts *tickState, d *Drift) bool {
	if d == nil {
		return false
	}
	r := ts.r
	if r.Trigger == store.RolloutTriggerImperative {
		// An imperative (held) target may differ from desired; only a desired change since
		// it started supersedes it.
		des := ts.prog.Desired
		return des != nil && (des.Talos != ts.cluster.TalosVersion || des.Kubernetes != ts.cluster.KubernetesVersion)
	}
	if r.Kind == KindTalos {
		return r.TargetTalosVersion != ts.cluster.TalosVersion || r.TargetKey != d.TalosKey
	}
	return r.TargetKubernetesVersion != ts.cluster.KubernetesVersion
}

// dispatchedMachines returns machines with an operation currently running.
func (c *Controller) dispatchedMachines(ts *tickState) []string {
	var out []string
	for id, m := range ts.prog.Machines {
		if (m.Status == MachineInProgress || m.Status == MachineReprovisioning) && m.OperationID != "" {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// collectOperations records finished operations into machine progress.
func (c *Controller) collectOperations(ctx context.Context, ts *tickState) error {
	ops := map[string]*store.Operation{}
	for id, m := range ts.prog.Machines {
		if (m.Status != MachineInProgress && m.Status != MachineReprovisioning) || m.OperationID == "" {
			continue
		}
		op, ok := ops[m.OperationID]
		if !ok {
			var err error
			op, err = c.store.GetOperation(ctx, m.OperationID)
			if errors.Is(err, store.ErrNotFound) {
				c.hopFailed(ctx, ts, id, m, "operation disappeared", false)
				continue
			}
			if err != nil {
				return err
			}
			ops[m.OperationID] = op
		}
		state, confirmedFailure := machineOpState(op, id)
		switch state {
		case "SUCCEEDED":
			c.hopSucceeded(ctx, ts, id, m)
		case "FAILED", "CANCELLED":
			msg := op.ErrorMessage
			if msg == "" {
				msg = "operation " + strings.ToLower(state)
			}
			c.hopFailed(ctx, ts, id, m, msg, confirmedFailure)
		}
	}
	return nil
}

// machineOpState returns the operation's per-machine terminal state (or "" while still running)
// and whether a FAILED result is a confirmed failure of this specific machine's hop rather than
// a parent failure caused by a sibling machine (S-0015 R8).
func machineOpState(op *store.Operation, machineID string) (string, bool) {
	if machineID == ClusterStepID {
		if op.Status == "SUCCEEDED" || op.Status == "FAILED" || op.Status == "CANCELLED" {
			return op.Status, op.Status == "FAILED"
		}
		return "", false
	}
	states, hasStates := op.Progress["machine_states"].(map[string]any)
	if hasStates {
		if s, _ := states[machineID].(string); s == "SUCCEEDED" || s == "FAILED" || s == "CANCELLED" {
			return s, s == "FAILED"
		}
	}
	if op.Status == "FAILED" || op.Status == "CANCELLED" {
		// Once the parent operation is terminal, the API releases siblings and rejects further
		// callbacks. Return the terminal status so the rollout never stalls, but only mark a
		// failure confirmed for reprovisioning when it was not caused by a sibling (S-0015 R8).
		confirmed := op.Status == "FAILED" && (!hasStates || len(op.MachineIDs) <= 1)
		return op.Status, confirmed
	}
	return "", false
}

func (c *Controller) hopSucceeded(ctx context.Context, ts *tickState, id string, m *MachineProgress) {
	ts.dirty = true
	now := c.now().UTC()
	m.OperationID, m.LastError, m.NextAttemptAt = "", "", nil
	c.metrics.CountAttempt(ts.r.Kind, StepUpgrade, AttemptSuccess)
	if m.HopIndex < len(m.Hops)-1 {
		c.metrics.CountCatchupHop(ts.r.Kind, "success")
		m.HopIndex++
		m.WaitingSync = true
		c.logger.Info("catch-up hop finished", "rollout_id", ts.r.ID, "cluster", ts.cluster.Name, "machine_id", id,
			"hop_from", m.Hops[m.HopIndex-1].Talos, "hop_to", m.CurrentHop().Talos)
		return
	}
	if m.Action == ActionReprovision {
		mode := m.ReprovisionMode
		if mode == "" {
			mode = ts.policy.Catchup.ReprovisionMode
		}
		c.metrics.CountReprovision(mode, m.ReprovisionTrigger, "success")
	}
	m.Status, m.FinishedAt = MachineSucceeded, &now
	if m.StartedAt != nil {
		c.metrics.ObserveMachineUpgrade(ts.r.Kind, m.Role, len(m.Hops), now.Sub(*m.StartedAt))
	}
	if m.Lagging() {
		c.setCatchup(ctx, ts.cluster.ID, id, "")
	}
}

func (c *Controller) hopFailed(ctx context.Context, ts *tickState, id string, m *MachineProgress, msg string, confirmedFailure bool) {
	ts.dirty = true
	m.OperationID, m.LastError = "", msg
	if m.Lagging() && m.HopIndex < len(m.Hops)-1 {
		c.metrics.CountCatchupHop(ts.r.Kind, "failed")
	}
	pol := ts.policy
	attempts := 0
	if m.HopIndex < len(m.Attempts) {
		attempts = m.Attempts[m.HopIndex]
	}
	if attempts < pol.Failure.MaxAttemptsPerMachine {
		c.metrics.CountAttempt(ts.r.Kind, StepUpgrade, AttemptRetry)
		next := c.now().UTC().Add(pol.Failure.Backoff.D())
		m.NextAttemptAt = &next
		c.logger.Warn("rollout machine step failed; retrying", "rollout_id", ts.r.ID, "machine_id", id, "attempt", attempts, "error", msg)
		return
	}
	c.metrics.CountAttempt(ts.r.Kind, StepUpgrade, AttemptExhausted)
	now := c.now().UTC()
	if m.Action == ActionReprovision {
		mode := m.ReprovisionMode
		if mode == "" {
			mode = pol.Catchup.ReprovisionMode
		}
		c.metrics.CountReprovision(mode, m.ReprovisionTrigger, "failed")
	} else if confirmedFailure && m.Lagging() {
		// Resolve the effective per-machine policy consistently for on_failure reprovisioning (S-0015 R8).
		mpol, perr := c.effectiveMachinePolicy(ctx, ts, id)
		switch {
		case perr != nil:
			if pol.Catchup.Reprovision == ReprovisionOnFailure {
				c.metrics.CountReprovision(pol.Catchup.ReprovisionMode, ReprovisionOnFailure, "refused")
				c.logger.Warn("reprovision refused: policy resolution failed", "rollout_id", ts.r.ID, "machine_id", id, "error", perr)
			}
		case mpol.Catchup.Reprovision == ReprovisionOnFailure:
			refusal, _ := c.reprovisionRefusal(ctx, ts, id)
			if refusal == "" {
				c.startReprovision(ctx, ts, id, m, ReprovisionOnFailure, mpol)
				return
			}
			c.metrics.CountReprovision(mpol.Catchup.ReprovisionMode, ReprovisionOnFailure, "refused")
			c.logger.Warn("reprovision refused", "rollout_id", ts.r.ID, "machine_id", id, "guard", refusal)
		}
	}
	m.Status, m.FailedAt = MachineFailed, &now
	c.logger.Error("rollout machine step failed; retries exhausted", "rollout_id", ts.r.ID, "machine_id", id, "error", msg)
}

// advanceWave handles the wave in flight: retries, next hops, failure rules, and completion.
func (c *Controller) advanceWave(ctx context.Context, ts *tickState) error {
	prog, now := ts.prog, c.now().UTC()
	w := prog.Wave
	var failed []string
	done := true
	for _, id := range w.MachineIDs {
		m := prog.Machines[id]
		if m == nil {
			continue
		}
		switch m.Status {
		case MachineFailed:
			if m.Action != ActionReprovision {
				failed = append(failed, id)
			}
		case MachineSucceeded, MachineSkipped, MachineAwaitingReprovision, MachineReprovisioning:
			// A reprovision proceeds on its own, holding its slot, while later waves continue.
		default:
			done = false
		}
	}
	if len(failed) > 0 {
		if w.Phase == PhaseCanary {
			return c.canaryFailed(ctx, ts, failed)
		}
		if !c.anyDispatched(ts, w) {
			c.transition(ts, store.RolloutPaused, ReasonWaveFailed, map[string]any{"machine_ids": failed})
		}
		return nil
	}
	if done {
		c.metrics.ObserveWave(ts.r.Kind, w.Phase, now.Sub(w.DispatchedAt))
		if w.Phase == PhaseCanary {
			prog.CanaryDone = true
			c.metrics.CountCanary(ts.r.Kind, "passed")
		}
		soak := ts.policy.SoakBetweenWaves.D()
		switch w.Phase {
		case PhaseCanary:
			if ts.policy.Canary != nil {
				soak = ts.policy.Canary.Soak.D()
			}
		case PhaseControlPlane:
			soak = ts.policy.ControlPlane.Soak.D()
		}
		prog.Wave = nil
		prog.WavesCompleted++
		ts.dirty = true
		if soak > 0 {
			until := now.Add(soak)
			prog.SoakUntil = &until
			c.transition(ts, store.RolloutSoaking, ReasonSoak, map[string]any{"soak_until": until.Format(time.RFC3339)})
		}
		return nil
	}
	// Retries whose backoff elapsed, and catch-up machines ready for their next hop.
	// Reprovision machines are driven solely by driveReprovisions, never the ordinary upgrade path.
	var due []string
	for _, id := range w.MachineIDs {
		m := prog.Machines[id]
		if m == nil || m.Action == ActionReprovision || m.OperationID != "" || (m.Status != MachineInProgress && m.Status != MachinePending) {
			continue
		}
		if m.NextAttemptAt != nil && now.Before(*m.NextAttemptAt) {
			continue
		}
		if m.WaitingSync && !c.readyForNextHop(ts, id) {
			continue
		}
		due = append(due, id)
	}
	if len(due) > 0 {
		// Check disruption budgets before dispatching (including operator retries that moved
		// machines to pending, which InFlight excludes) (S-0015 R4).
		prospective := prog.InFlight()
		for _, id := range due {
			prospective[id] = true
		}
		if breach := c.budgetBreach(ctx, ts, prospective); breach != "" {
			ts.prog.BlockedViolations = []Violation{{
				Constraint: breach, Severity: SeverityBlocking,
				Message:    fmt.Sprintf("cannot dispatch retry/next hop: %s budget is currently exhausted", breach),
				MachineIDs: due,
			}}
			ts.dirty = true
			c.transition(ts, store.RolloutBlocked, breach, map[string]any{"violations": 1})
			return nil
		}
		ok, err := c.validateStepBeforeDispatch(ctx, ts, due)
		if err != nil || !ok {
			return err
		}
		return c.dispatchMachines(ctx, ts, due, len(w.MachineIDs))
	}
	return nil
}

// readyForNextHop: the machine is affirmatively healthy on its new version and has applied the
// re-rendered config (observed version changed → out_of_sync → apply → in_sync with matching
// applied hash). Clusters with a manual reconcile policy never apply automatically, so only
// affirmative health is awaited there.
func (c *Controller) readyForNextHop(ts *tickState, id string) bool {
	m := ts.machines[id]
	if m == nil {
		return false
	}
	if ts.health[id] != store.HealthHealthy {
		return false
	}
	prev := ts.prog.Machines[id].Hops[ts.prog.Machines[id].HopIndex-1].Talos
	if obs, _ := versions.Canonical(m.ObservedTalosVersion); obs != prev {
		return false
	}
	if ts.cluster.ReconcilePolicy == "manual" {
		return true
	}
	return m.SyncStatus == "in_sync" && m.AppliedConfigHash != "" && m.AppliedConfigHash == m.DesiredConfigHash
}

func (c *Controller) anyDispatched(ts *tickState, w *ActiveWave) bool {
	for _, id := range w.MachineIDs {
		if m := ts.prog.Machines[id]; m != nil && m.Status == MachineInProgress && m.OperationID != "" {
			return true
		}
	}
	return false
}

// canaryFailed applies the canary failure rule (S-0015 R5): auto-abort only when every failed
// canary is verified back on its previous version and schematic and healthy; otherwise pause.
func (c *Controller) canaryFailed(ctx context.Context, ts *tickState, failed []string) error {
	if c.anyDispatched(ts, ts.prog.Wave) {
		return nil // let the rest of the canary wave finish first
	}
	// The verdict needs a health probe taken after the failure; health recorded before it says
	// nothing about where the node ended up. Without one within the health timeout, the failure
	// cannot be verified safe and the rollout pauses.
	for _, id := range failed {
		pm := ts.prog.Machines[id]
		probed := ts.probedAt[id]
		if pm.FailedAt != nil && (probed == nil || probed.Before(*pm.FailedAt)) {
			if c.now().Sub(*pm.FailedAt) < ts.policy.Health.Timeout.D() {
				return nil
			}
			c.metrics.CountCanary(ts.r.Kind, "unrecovered")
			c.transition(ts, store.RolloutPaused, ReasonCanaryUnrecovered, map[string]any{"machine_ids": failed, "cause": "no health probe after the failure"})
			return nil
		}
	}
	recovered := true
	var unrecovered []string
	for _, id := range failed {
		m, pm := ts.machines[id], ts.prog.Machines[id]
		if m == nil {
			recovered = false
			unrecovered = append(unrecovered, id)
			continue
		}
		obs, err := versions.Canonical(m.ObservedTalosVersion)
		ok := err == nil && obs != "" && obs == pm.From && ts.health[id] == store.HealthHealthy &&
			pm.FromSchematic != "" && m.ObservedSchematicID == pm.FromSchematic
		if !ok {
			recovered = false
			unrecovered = append(unrecovered, id)
		}
	}
	if !recovered {
		c.metrics.CountCanary(ts.r.Kind, "unrecovered")
		c.transition(ts, store.RolloutPaused, ReasonCanaryUnrecovered, map[string]any{"machine_ids": unrecovered})
		return nil
	}
	c.metrics.CountCanary(ts.r.Kind, "aborted")
	c.clearCatchup(ctx, ts)
	c.transition(ts, store.RolloutAborted, ReasonCanaryFailed, map[string]any{"machine_ids": failed})
	return c.suppress(ctx, ts.r, ReasonCanaryFailed)
}

// suppress records the rollout's target as suppressed (S-0015 R5).
func (c *Controller) suppress(ctx context.Context, r *store.Rollout, reason string) error {
	return c.store.UpsertRolloutSuppression(ctx, &store.RolloutSuppression{
		ClusterID: r.ClusterID, Kind: r.Kind, TargetKey: r.TargetKey, RolloutID: r.ID, Reason: reason,
	})
}

// planAndDispatch re-plans from fresh observed state and dispatches the next wave .
func (c *Controller) planAndDispatch(ctx context.Context, ts *tickState) error {
	r, prog := ts.r, ts.prog
	pol := ts.policy
	res, err := BuildClusterPlan(ctx, c.store, PlanRequest{
		Cluster: ts.cluster, Kind: r.Kind, Policy: &pol,
		Target: Pair{Talos: r.TargetTalosVersion, Kubernetes: r.TargetKubernetesVersion},
		Done:   prog.Done(), InFlight: prog.InFlight(), Skip: prog.Skips(), CanaryDone: prog.CanaryDone,
	})
	if err != nil {
		return err
	}
	plan := res.Plan
	if prog.Targeted != plan.Targeted || prog.Order != res.Order || len(prog.Skipped) != len(plan.Skipped) {
		prog.Targeted, prog.Order, prog.Skipped = plan.Targeted, res.Order, plan.Skipped
		ts.dirty = true
	}
	if blocked, reason := plan.Blocked(); blocked {
		viol := plan.BlockingViolations()
		if r.State != store.RolloutBlocked || r.StateReason != reason {
			// Count SDK and artifact rejections once per transition, not on every re-plan.
			for _, v := range viol {
				if v.Err != nil {
					_ = c.checker.Observe(v.Err)
				}
				switch v.Constraint {
				case ConstraintMissingExtension:
					c.metrics.CountExtensionRejection(StagePlan, ReasonMissingExtension)
				case ConstraintExtensionDataMissing:
					c.metrics.CountExtensionRejection(StagePlan, ReasonDataMissing)
				}
			}
		}
		prog.BlockedViolations = viol
		ts.dirty = true
		if reason == ConstraintCPCatchupIncompatible {
			c.transition(ts, store.RolloutPaused, ReasonCPCatchupIncompatible, nil)
			return nil
		}
		c.transition(ts, store.RolloutBlocked, reason, map[string]any{"violations": len(viol)})
		if reason == ConstraintExtensionDataMissing && c.fetcher != nil {
			for _, v := range plan.FetchArtifacts {
				if err := c.fetcher.FetchTalosArtifacts(ctx, v); err != nil {
					c.logger.Warn("on-demand artifact fetch failed", "talos_version", v, "error", err)
				}
			}
		}
		return nil
	}
	if plan.Remaining == 0 {
		prog.BlockedViolations = nil
		c.clearCatchup(ctx, ts)
		outcome := store.RolloutSucceeded
		if len(plan.Skipped) > 0 || len(prog.Skips()) > 0 {
			outcome = store.RolloutSucceededWithSkips
		}
		c.transition(ts, outcome, ReasonCompleted, nil)
		if outcome == store.RolloutSucceededWithSkips {
			// Skipped machines still drift; like an abort, the same target is not retried
			// automatically until desired changes or an operator retries (S-0015 R5).
			return c.suppress(ctx, r, ReasonSkipped)
		}
		return nil
	}
	if len(prog.BlockedViolations) > 0 {
		prog.BlockedViolations = nil
		ts.dirty = true
	}
	if len(plan.Waves) == 0 {
		return nil // waiting for machines in flight
	}
	if r.State == store.RolloutBlocked {
		c.transition(ts, store.RolloutProgressing, ReasonResumed, nil)
	}
	w := plan.Waves[0]
	now := c.now().UTC()
	aw := &ActiveWave{Index: prog.WavesCompleted, Phase: w.Phase, DispatchedAt: now}
	for _, pm := range w.Machines {
		id := pm.ID
		if w.Phase == PhaseCluster {
			id = ClusterStepID
		}
		mp := prog.Machines[id]
		if mp == nil {
			mp = &MachineProgress{Name: pm.Name, Role: pm.Role, From: pm.From, Status: MachinePending}
			if m := ts.machines[pm.ID]; m != nil {
				mp.FromSchematic = m.ObservedSchematicID
			}
			prog.Machines[id] = mp
		}
		mp.Hops, mp.HopIndex, mp.Action, mp.Wave = pm.Hops, 0, pm.Action, aw.Index
		mp.Attempts = make([]int, len(pm.Hops))
		mp.Canary = w.Phase == PhaseCanary
		mp.Status = MachineInProgress
		if pm.Action == ActionReprovision {
			refusal, mpol := c.reprovisionRefusal(ctx, ts, id)
			if refusal != "" {
				c.metrics.CountReprovision(mpol.Catchup.ReprovisionMode, ReprovisionPrefer, "refused")
				mp.Status, mp.LastError, mp.FailedAt = MachineFailed, "reprovision refused: "+refusal, &now
			} else {
				c.startReprovision(ctx, ts, id, mp, ReprovisionPrefer, mpol)
			}
		}
		if w.Phase == PhaseCluster {
			mp.Name, mp.Role, mp.From = ts.cluster.Name, "cluster", pm.From
			aw.MachineIDs = []string{ClusterStepID}
			break
		}
		aw.MachineIDs = append(aw.MachineIDs, id)
	}
	prog.Wave = aw
	ts.dirty = true
	var upgrades []string
	for _, id := range aw.MachineIDs {
		if prog.Machines[id].Action != ActionReprovision {
			upgrades = append(upgrades, id)
		}
	}
	if len(upgrades) > 0 {
		if err := c.dispatchMachines(ctx, ts, upgrades, len(aw.MachineIDs)); err != nil {
			return err
		}
	}
	if _, err := c.driveReprovisions(ctx, ts); err != nil {
		return err
	}
	return nil
}

// validateStepBeforeDispatch re-checks fresh observed version paths (S-0015 R6) and artifact
// inventory (S-0015 R7) immediately before dispatching a retry or continuation hop.
func (c *Controller) validateStepBeforeDispatch(ctx context.Context, ts *tickState, ids []string) (bool, error) {
	allMachines := make([]*store.Machine, 0, len(ts.machines))
	for _, m := range ts.machines {
		allMachines = append(allMachines, m)
	}
	base := baselineOf(ts.cluster, allMachines)
	var viol []Violation
	var fetch []string
	fetchSeen := map[string]bool{}
	addViol := func(constraint, msg string, machineIDs []string, err error) {
		viol = append(viol, Violation{Constraint: constraint, Severity: SeverityBlocking, Message: msg, MachineIDs: machineIDs, Err: err})
	}
	if ts.r.Kind == KindKubernetes {
		seen := map[string]bool{}
		var talosVs []string
		var cps []Machine
		for _, m := range allMachines {
			if strings.EqualFold(m.Role, "controlplane") {
				cps = append(cps, Machine{ID: m.ID, Name: m.Name, Role: m.Role, Health: ts.health[m.ID]})
			}
			if m.ObservedTalosVersion == "" {
				addViol(ConstraintVersionCheck, fmt.Sprintf("%s has no observed Talos version; cannot validate Kubernetes %s → %s", m.Name, base.Kubernetes, ts.r.TargetKubernetesVersion), []string{m.ID}, nil)
				continue
			}
			obsV, err := versions.Parse(m.ObservedTalosVersion)
			if err != nil {
				addViol(ConstraintVersionCheck, fmt.Sprintf("%s reports an unparsable Talos version %q", m.Name, m.ObservedTalosVersion), []string{m.ID}, err)
				continue
			}
			if versions.AboveCeiling(obsV) {
				err := versions.CheckTalosCeiling(versions.CheckNamePair, m.ObservedTalosVersion)
				addViol(ConstraintAboveCeiling, fmt.Sprintf("%s observes Talos %s: %v", m.Name, m.ObservedTalosVersion, err), []string{m.ID}, err)
				continue
			}
			v := "v" + obsV.String()
			if !seen[v] {
				seen[v] = true
				talosVs = append(talosVs, v)
			}
		}
		slices.Sort(talosVs)
		for _, t := range talosVs {
			if err := versions.CheckKubernetesUpgrade(t, base.Kubernetes, ts.r.TargetKubernetesVersion); err != nil {
				addViol(ConstraintVersionCheck, fmt.Sprintf("Kubernetes %s → %s with Talos %s: %v", base.Kubernetes, ts.r.TargetKubernetesVersion, t, err), nil, err)
			}
		}
		if len(cps) > 1 {
			healthy := 0
			for _, cp := range cps {
				if !cp.unavailable() {
					healthy++
				}
			}
			quorum := len(cps)/2 + 1
			unavailable := len(cps) - healthy
			if healthy < quorum+1 {
				addViol(ConstraintEtcdMargin, fmt.Sprintf("%d control-plane nodes with %d healthy: etcd quorum is %d, so the margin is insufficient", len(cps), healthy, quorum), nil, nil)
			} else if maxUnavail := ts.policy.ControlPlane.MaxUnavailable; maxUnavail > 0 && unavailable+1 > maxUnavail {
				addViol(ConstraintEtcdMargin, fmt.Sprintf("%d control-plane nodes with %d unavailable: control_plane.max_unavailable (%d) is used up", len(cps), unavailable, maxUnavail), nil, nil)
			}
		}
	} else {
		eng := talos.NewEngine(c.store, nil)
		for _, id := range ids {
			m := ts.machines[id]
			mp := ts.prog.Machines[id]
			if m == nil || mp == nil {
				continue
			}
			hop := mp.CurrentHop()
			if m.ObservedTalosVersion == "" {
				addViol(ConstraintVersionCheck, fmt.Sprintf("%s has no observed Talos version", m.Name), []string{id}, nil)
				continue
			}
			obsV, err := versions.Parse(m.ObservedTalosVersion)
			if err != nil {
				addViol(ConstraintVersionCheck, fmt.Sprintf("%s reports an unparsable Talos version %q", m.Name, m.ObservedTalosVersion), []string{id}, err)
				continue
			}
			if versions.AboveCeiling(obsV) {
				err := versions.CheckTalosCeiling(versions.CheckNamePair, m.ObservedTalosVersion)
				addViol(ConstraintAboveCeiling, fmt.Sprintf("%s observes Talos %s: %v", m.Name, m.ObservedTalosVersion, err), []string{id}, err)
				continue
			}
			obs := "v" + obsV.String()
			hopK8s := hop.Kubernetes
			if hopK8s == "" {
				hopK8s = base.Kubernetes
			}
			if obs != hop.Talos {
				if err := versions.CheckTalosUpgrade(obs, hop.Talos, hopK8s); err != nil {
					addViol(ConstraintVersionCheck, fmt.Sprintf("%s: %s → %s: %v", m.Name, obs, hop.Talos, err), []string{id}, err)
					continue
				}
			} else if err := versions.CheckPair(versions.CheckNamePair, obs, hopK8s); err != nil {
				addViol(ConstraintVersionCheck, fmt.Sprintf("%s: %v", m.Name, err), []string{id}, err)
				continue
			}
			res, err := eng.ResolveMachineUpgradeTarget(ctx, m.ID, hop.Talos)
			if err != nil {
				return false, err
			}
			req := Requirement{Extensions: res.Extensions, Overlay: res.Overlay}
			if !req.Empty() {
				data, err := LoadArtifactData(ctx, c.store, hop.Talos)
				if err != nil {
					return false, err
				}
				miss, noData := CheckArtifacts(req, hop.Talos, data)
				if noData {
					if !fetchSeen[hop.Talos] {
						fetchSeen[hop.Talos] = true
						fetch = append(fetch, hop.Talos)
					}
					addViol(ConstraintExtensionDataMissing, fmt.Sprintf("%s: no Image Factory artifact data for Talos %s yet", m.Name, hop.Talos), []string{id}, nil)
				}
				for _, mi := range miss {
					addViol(ConstraintMissingExtension, fmt.Sprintf("%s: %s %q not published for Talos %s", m.Name, mi.Kind, mi.Name, mi.Version), []string{id}, nil)
				}
			}
		}
	}
	if len(viol) > 0 {
		reason := viol[0].Constraint
		if ts.r.State != store.RolloutBlocked || ts.r.StateReason != reason {
			for _, v := range viol {
				if v.Err != nil {
					_ = c.checker.Observe(v.Err)
				}
				switch v.Constraint {
				case ConstraintMissingExtension:
					c.metrics.CountExtensionRejection(StagePlan, ReasonMissingExtension)
				case ConstraintExtensionDataMissing:
					c.metrics.CountExtensionRejection(StagePlan, ReasonDataMissing)
				}
			}
		}
		ts.prog.BlockedViolations = viol
		ts.dirty = true
		c.transition(ts, store.RolloutBlocked, reason, map[string]any{"violations": len(viol)})
		if reason == ConstraintExtensionDataMissing && c.fetcher != nil {
			slices.Sort(fetch)
			for _, v := range fetch {
				if err := c.fetcher.FetchTalosArtifacts(ctx, v); err != nil {
					c.logger.Warn("on-demand artifact fetch failed", "talos_version", v, "error", err)
				}
			}
		}
		return false, nil
	}
	if len(ts.prog.BlockedViolations) > 0 {
		ts.prog.BlockedViolations = nil
		ts.dirty = true
	}
	if ts.r.State == store.RolloutBlocked {
		c.transition(ts, store.RolloutProgressing, ReasonResumed, nil)
	}
	return true, nil
}

// dispatchMachines sends each machine's current hop, grouped by target version, as ordinary
// UPGRADE_TALOS / UPGRADE_KUBERNETES operations with explicit machine_ids (S-0015 R3).
func (c *Controller) dispatchMachines(ctx context.Context, ts *tickState, ids []string, concurrency int) error {
	// Persist the planned wave / rollout progress BEFORE dispatching so a concurrent operator
	// update aborts dispatch instead of causing a duplicate dispatch on resume.
	ok, err := c.persistProgress(ctx, ts)
	if err != nil || !ok {
		return err
	}
	groups := map[string][]string{}
	var order []string
	for _, id := range ids {
		m := ts.prog.Machines[id]
		hop := m.CurrentHop()
		target := hop.Talos
		if ts.r.Kind == KindKubernetes {
			target = ts.r.TargetKubernetesVersion
		}
		if _, ok := groups[target]; !ok {
			order = append(order, target)
		}
		groups[target] = append(groups[target], id)
		// Catch-up kubelet contract: a mid-chain worker renders an older supported Kubernetes.
		if ts.r.Kind == KindTalos && m.Lagging() {
			c.setCatchup(ctx, ts.cluster.ID, id, hop.Kubernetes)
		}
	}
	now := c.now().UTC()
	for _, target := range order {
		req := DispatchRequest{RolloutID: ts.r.ID, ClusterID: ts.cluster.ID, TargetVersion: target, Concurrency: concurrency}
		if ts.r.Kind == KindKubernetes {
			req.OperationKind = "UPGRADE_KUBERNETES"
			for _, m := range ts.machines {
				req.MachineIDs = append(req.MachineIDs, m.ID)
			}
			slices.Sort(req.MachineIDs)
		} else {
			req.OperationKind = "UPGRADE_TALOS"
			req.MachineIDs = groups[target]
		}
		opID, err := c.dispatcher.DispatchRolloutStep(ctx, req)
		c.metrics.CountDispatch(c.dispatcher.ExecutorName(), err)
		for _, id := range groups[target] {
			m := ts.prog.Machines[id]
			if m.StartedAt == nil {
				m.StartedAt = &now
			}
			m.WaitingSync, m.NextAttemptAt, m.Status = false, nil, MachineInProgress
			if m.HopIndex < len(m.Attempts) {
				m.Attempts[m.HopIndex]++
			}
			if err != nil {
				c.hopFailed(ctx, ts, id, m, "dispatch: "+err.Error(), false)
				continue
			}
			m.OperationID = opID
			if m.Lagging() && m.HopIndex < len(m.Hops)-1 {
				c.logger.Info("catch-up hop dispatched", "rollout_id", ts.r.ID, "machine_id", id, "hop_to", target)
			}
		}
		ts.dirty = true
		if err == nil {
			if perr := c.persistDispatched(ctx, ts, groups[target]); perr != nil {
				return perr
			}
		}
	}
	return nil
}

func (c *Controller) setCatchup(ctx context.Context, clusterID, machineID, k8s string) {
	if machineID == ClusterStepID {
		return
	}
	st, err := c.store.GetMachineStatus(ctx, machineID)
	if errors.Is(err, store.ErrNotFound) {
		st = &store.MachineStatus{MachineID: machineID, ClusterID: clusterID, Health: store.HealthUnknown}
	} else if err != nil {
		c.logger.Warn("read machine status for catch-up", "machine_id", machineID, "error", err)
		return
	}
	if st.CatchupK8sVersion == k8s {
		return
	}
	st.CatchupK8sVersion = k8s
	if err := c.store.UpsertMachineStatus(ctx, st); err != nil {
		c.logger.Warn("record catch-up Kubernetes version", "machine_id", machineID, "error", err)
	}
}

func (c *Controller) clearCatchup(ctx context.Context, ts *tickState) {
	for id := range ts.prog.Machines {
		c.setCatchup(ctx, ts.cluster.ID, id, "")
	}
}

func isHealthUnavailable(h string) bool {
	return h == store.HealthUnreachable || h == store.HealthDegraded
}

// safetyCheck re-checks, while work is in flight, that in-flight machines plus observed
// unhealthy/unreachable machines stay within the policy's budgets, nested concurrency limits,
// and etcd quorum margin (S-0015 R4). A breach is a bug signal: it is counted, audited, and
// pauses the rollout. It reports whether it paused.
func (c *Controller) safetyCheck(ctx context.Context, ts *tickState) bool {
	breach := c.budgetBreach(ctx, ts, ts.prog.InFlight())
	if breach == "" {
		return false
	}
	c.metrics.CountSafetyViolation(ts.cluster.Name, breach)
	if ts.r.State != store.RolloutPaused {
		c.transition(ts, store.RolloutPaused, ReasonSafetyViolation, map[string]any{"constraint": breach})
	}
	return true
}

// budgetBreach evaluates whether the given in-flight set plus observed unhealthy/unreachable
// machines exceeds any disruption budget, concurrency limit, or etcd quorum margin (S-0015 R4).
func (c *Controller) budgetBreach(ctx context.Context, ts *tickState, inFlight map[string]bool) string {
	if len(inFlight) == 0 {
		return ""
	}
	if ts.r.Kind == KindKubernetes {
		if !inFlight[ClusterStepID] {
			return ""
		}
		totalCP, cpUnavailable := 0, 0
		for id, m := range ts.machines {
			if m == nil || !strings.EqualFold(m.Role, "controlplane") {
				continue
			}
			totalCP++
			if isHealthUnavailable(ts.health[id]) {
				cpUnavailable++
			}
		}
		if totalCP <= 1 {
			return ""
		}
		// An active cluster-wide Kubernetes upgrade disrupts one control plane at a time.
		effectiveUnavailable := cpUnavailable + 1
		if (ts.policy.ControlPlane.MaxUnavailable > 0 && effectiveUnavailable > ts.policy.ControlPlane.MaxUnavailable) ||
			totalCP-effectiveUnavailable < totalCP/2+1 {
			return ConstraintEtcdMargin
		}
		return ""
	}
	var (
		totalCP, cpUnavailable          int
		totalWorkers, workerUnavailable int
		cpFlight, workerFlight          []string
	)
	for id, m := range ts.machines {
		if m == nil {
			continue
		}
		flying := inFlight[id]
		down := flying || isHealthUnavailable(ts.health[id])
		if strings.EqualFold(m.Role, "controlplane") {
			totalCP++
			if flying {
				cpFlight = append(cpFlight, id)
			}
			if down {
				cpUnavailable++
			}
		} else {
			totalWorkers++
			if flying {
				workerFlight = append(workerFlight, id)
			}
			if down {
				workerUnavailable++
			}
		}
	}
	breach := ""
	switch {
	case len(cpFlight) > 0 && len(workerFlight) > 0:
		breach = ConstraintBudget
	case len(cpFlight) > 0 && (cpUnavailable > ts.policy.ControlPlane.MaxUnavailable || (totalCP > 1 && totalCP-cpUnavailable < totalCP/2+1)):
		breach = ConstraintEtcdMargin
	case len(workerFlight) > 0:
		if workerUnavailable > ts.policy.Workers.MaxUnavailable.Resolve(totalWorkers) {
			breach = ConstraintBudget
		}
		if breach == "" && len(ts.policy.Workers.Levels) > 0 {
			d := &domainState{
				levels:   ts.policy.Workers.Levels,
				unplaced: ts.policy.Workers.Unplaced,
				parentOf: map[string]string{},
				label:    map[string]string{},
			}
			ancCache := map[string][]Node{}
			keysOf := map[string][]string{}
			for id, m := range ts.machines {
				if m == nil || strings.EqualFold(m.Role, "controlplane") {
					continue
				}
				pm := Machine{ID: m.ID, Name: m.Name, Role: m.Role}
				if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
					anc, ok := ancCache[*m.TopologyNodeID]
					if !ok {
						if nodes, err := ancestorsOf(ctx, c.store, *m.TopologyNodeID); err == nil {
							for _, n := range nodes {
								anc = append(anc, Node{ID: n.ID, Kind: n.Kind, Name: n.Name})
							}
						}
						ancCache[*m.TopologyNodeID] = anc
					}
					pm.Ancestry = anc
				}
				keys, _ := d.nodeKeys(&pm)
				keysOf[id] = keys
			}
			for i, l := range ts.policy.Workers.Levels {
				if breach != "" {
					break
				}
				perUnavailable := map[string]int{}
				activeNodes := map[string]bool{}
				for id, keys := range keysOf {
					k := keys[i]
					if k == "" {
						continue
					}
					if inFlight[id] {
						activeNodes[k] = true
						perUnavailable[k]++
					} else if isHealthUnavailable(ts.health[id]) {
						perUnavailable[k]++
					}
				}
				if l.MaxUnavailablePerNode > 0 {
					for k := range activeNodes {
						if perUnavailable[k] > l.MaxUnavailablePerNode {
							breach = ConstraintBudget
							break
						}
					}
				}
				if breach == "" && l.MaxConcurrent > 0 && len(activeNodes) > l.MaxConcurrent {
					breach = ConstraintBudget
				}
				if breach == "" && i > 0 && l.MaxConcurrentPerParent > 0 {
					perParent := map[string]int{}
					for k := range activeNodes {
						if p := d.parentOf[k]; p != "" {
							perParent[p]++
							if perParent[p] > l.MaxConcurrentPerParent {
								breach = ConstraintBudget
								break
							}
						}
					}
				}
			}
		}
	}
	return breach
}

// effectiveMachinePolicy resolves the cluster policy overridden with any pool-level catchup
// knobs for machine id. Errors fail closed rather than silently falling back to cluster policy.
func (c *Controller) effectiveMachinePolicy(ctx context.Context, ts *tickState, id string) (Policy, error) {
	m := ts.machines[id]
	if m == nil {
		return Policy{}, fmt.Errorf("machine %s not found", id)
	}
	pol := ts.policy
	if m.PoolID != nil && *m.PoolID != "" {
		pool, err := c.store.GetMachinePool(ctx, *m.PoolID)
		if err != nil {
			return Policy{}, fmt.Errorf("load machine pool %s: %w", *m.PoolID, err)
		}
		if pool.RolloutPolicyID != nil && *pool.RolloutPolicyID != "" {
			p, err := loadPolicy(ctx, c.store, *pool.RolloutPolicyID)
			if err != nil {
				return Policy{}, err
			}
			pol.Catchup = p.Catchup
		}
	}
	return pol, nil
}

// reprovisionRefusal returns why a machine must not be reprovisioned, or "" together with the
// machine's resolved effective policy (S-0015 R8).
func (c *Controller) reprovisionRefusal(ctx context.Context, ts *tickState, id string) (string, Policy) {
	m := ts.machines[id]
	switch {
	case m == nil:
		return "machine_missing", ts.policy
	case strings.EqualFold(m.Role, "controlplane"):
		return "control_plane", ts.policy // needs etcd member removal and re-join: never automatic in v1
	}
	labels, err := inventory.ComputeEffectiveLabels(ctx, c.store, m)
	if err != nil {
		c.logger.Warn("reprovision refused: effective label resolution failed", "machine_id", id, "error", err)
		return "label_resolution_failed", ts.policy
	}
	if strings.EqualFold(labels[ReprovisionOptOutLabel], ReprovisionNever) {
		return "opt_out_label", ts.policy
	}
	pol, err := c.effectiveMachinePolicy(ctx, ts, id)
	if err != nil {
		c.logger.Warn("reprovision refused: policy resolution failed", "machine_id", id, "error", err)
		return "policy_resolution_failed", ts.policy
	}
	if pol.Catchup.Reprovision == ReprovisionNever {
		return "pool_opt_out", pol
	}
	return "", pol
}

// startReprovision switches a machine to a direct reinstall at the target, clearing any
// intermediate catch-up Kubernetes override and waiting for per-machine approval when the
// machine's effective policy requires it. Only that machine is held.
func (c *Controller) startReprovision(ctx context.Context, ts *tickState, id string, m *MachineProgress, trigger string, pol Policy) {
	ts.dirty = true
	c.setCatchup(ctx, ts.cluster.ID, id, "")
	m.Action, m.ReprovisionTrigger, m.ReprovisionMode = ActionReprovision, trigger, pol.Catchup.ReprovisionMode
	m.Hops, m.HopIndex, m.Attempts = []Hop{{Talos: ts.r.TargetTalosVersion}}, 0, []int{0}
	m.OperationID, m.NextAttemptAt, m.WaitingSync = "", nil, false
	if pol.RequireApproval() {
		m.Status = MachineAwaitingReprovision
		c.logger.Info("reprovision awaiting approval", "rollout_id", ts.r.ID, "machine_id", id, "trigger", trigger)
		return
	}
	m.Status, m.ApprovedBy = MachineReprovisioning, ControllerPrincipal
}

// wipeLabels returns the Talos system partitions a reprovision wipes; never user volumes or
// non-system disks (S-0015 R8).
func wipeLabels(mode string) []string {
	if mode == ReprovisionWipeEphemeral {
		return []string{"STATE", "EPHEMERAL"}
	}
	return []string{"STATE"}
}

// driveReprovisions dispatches approved reprovisions and pauses on a failed one. It reports
// whether the rollout paused or blocked on this tick.
func (c *Controller) driveReprovisions(ctx context.Context, ts *tickState) (bool, error) {
	ids := make([]string, 0, len(ts.prog.Machines))
	for id := range ts.prog.Machines {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	eng := talos.NewEngine(c.store, nil)
	for _, id := range ids {
		m := ts.prog.Machines[id]
		if m.Action != ActionReprovision {
			continue
		}
		if m.Status == MachineFailed {
			c.transition(ts, store.RolloutPaused, ReasonWaveFailed, map[string]any{"machine_ids": []string{id}, "cause": "reprovision failed"})
			return true, nil
		}
		if m.Status != MachineReprovisioning || m.OperationID != "" {
			continue
		}
		if m.NextAttemptAt != nil && c.now().Before(*m.NextAttemptAt) {
			continue
		}
		refusal, pol := c.reprovisionRefusal(ctx, ts, id)
		if refusal != "" {
			c.metrics.CountReprovision(pol.Catchup.ReprovisionMode, m.ReprovisionTrigger, "refused")
			now := c.now().UTC()
			m.Status, m.LastError, m.FailedAt = MachineFailed, "reprovision refused: "+refusal, &now
			ts.dirty = true
			continue
		}
		// Recheck approval against the live effective policy in case the pool policy changed
		// to require approval while an automatically authorized reprovision waited for retry (S-0015 R8).
		if pol.RequireApproval() && (m.ApprovedBy == "" || m.ApprovedBy == ControllerPrincipal) {
			m.Status = MachineAwaitingReprovision
			m.ApprovedBy = ""
			m.NextAttemptAt = nil
			m.ReprovisionMode = pol.Catchup.ReprovisionMode
			ts.dirty = true
			c.logger.Info("reprovision now requires approval", "rollout_id", ts.r.ID, "machine_id", id)
			continue
		}
		// Validate live artifact inventory before dispatching a destructive reinstall (S-0015 R7).
		if mach := ts.machines[id]; mach != nil {
			res, err := eng.ResolveMachineUpgradeTarget(ctx, mach.ID, ts.r.TargetTalosVersion)
			if err != nil {
				return false, err
			}
			req := Requirement{Extensions: res.Extensions, Overlay: res.Overlay}
			if !req.Empty() {
				data, err := LoadArtifactData(ctx, c.store, ts.r.TargetTalosVersion)
				if err != nil {
					return false, err
				}
				miss, noData := CheckArtifacts(req, ts.r.TargetTalosVersion, data)
				var viol []Violation
				if noData {
					viol = append(viol, Violation{
						Constraint: ConstraintExtensionDataMissing, Severity: SeverityBlocking,
						Message:    fmt.Sprintf("%s: no Image Factory artifact data for Talos %s yet", mach.Name, ts.r.TargetTalosVersion),
						MachineIDs: []string{id},
					})
				}
				for _, mi := range miss {
					viol = append(viol, Violation{
						Constraint: ConstraintMissingExtension, Severity: SeverityBlocking,
						Message:    fmt.Sprintf("%s: %s %q not published for Talos %s", mach.Name, mi.Kind, mi.Name, mi.Version),
						MachineIDs: []string{id},
					})
				}
				if len(viol) > 0 {
					reason := viol[0].Constraint
					if ts.r.State != store.RolloutBlocked || ts.r.StateReason != reason {
						switch reason {
						case ConstraintMissingExtension:
							c.metrics.CountExtensionRejection(StagePlan, ReasonMissingExtension)
						case ConstraintExtensionDataMissing:
							c.metrics.CountExtensionRejection(StagePlan, ReasonDataMissing)
						}
					}
					ts.prog.BlockedViolations = viol
					ts.dirty = true
					c.transition(ts, store.RolloutBlocked, reason, map[string]any{"violations": len(viol)})
					if reason == ConstraintExtensionDataMissing && c.fetcher != nil {
						if err := c.fetcher.FetchTalosArtifacts(ctx, ts.r.TargetTalosVersion); err != nil {
							c.logger.Warn("on-demand artifact fetch failed", "talos_version", ts.r.TargetTalosVersion, "error", err)
						}
					}
					return true, nil
				}
			}
		}
		if len(ts.prog.BlockedViolations) > 0 {
			ts.prog.BlockedViolations = nil
			ts.dirty = true
		}
		if ts.r.State == store.RolloutBlocked {
			c.transition(ts, store.RolloutProgressing, ReasonResumed, nil)
		}
		ok, perr := c.persistProgress(ctx, ts)
		if perr != nil || !ok {
			return false, perr
		}
		mode := pol.Catchup.ReprovisionMode
		m.ReprovisionMode = mode
		labels := wipeLabels(mode)
		now := c.now().UTC()
		if m.StartedAt == nil {
			m.StartedAt = &now
		}
		opID, err := c.dispatcher.DispatchRolloutStep(ctx, DispatchRequest{
			RolloutID: ts.r.ID, ClusterID: ts.cluster.ID, OperationKind: "REPROVISION",
			TargetVersion: ts.r.TargetTalosVersion, MachineIDs: []string{id}, Concurrency: 1, WipeLabels: labels,
		})
		c.metrics.CountDispatch(c.dispatcher.ExecutorName(), err)
		m.Attempts[0]++
		m.NextAttemptAt = nil
		ts.dirty = true
		if err != nil {
			c.hopFailed(ctx, ts, id, m, "dispatch: "+err.Error(), false)
			continue
		}
		m.OperationID = opID
		// Every reprovision is audited with its approver, mode, and wiped partitions (S-0009 R3).
		ts.events = append(ts.events, transitionEvent{from: ts.r.State, to: ts.r.State, reason: "reprovision", detail: map[string]any{
			"machine_id": id, "mode": mode, "trigger": m.ReprovisionTrigger,
			"wiped_partitions": labels, "approved_by": m.ApprovedBy,
		}})
		if perr := c.persistDispatched(ctx, ts, []string{id}); perr != nil {
			c.logger.Warn("persist dispatched reprovision failed", "rollout_id", ts.r.ID, "machine_id", id, "error", perr)
		}
		c.logger.Warn("reprovision dispatched", "rollout_id", ts.r.ID, "machine_id", id, "mode", mode,
			"wipe", strings.Join(labels, ","), "approved_by", m.ApprovedBy)
	}
	return false, nil
}
