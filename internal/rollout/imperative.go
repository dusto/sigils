package rollout

import (
	"context"
	"errors"
	"fmt"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Imperative-start errors.
var (
	// ErrTargetNotDesired: an imperative target differs from desired and no hold was requested;
	// without a hold the reconciler would immediately roll the change back (§6).
	ErrTargetNotDesired = errors.New("target differs from the cluster's desired version")
	// ErrActiveRollout: the cluster already has a non-terminal rollout (S-0015 R2).
	ErrActiveRollout = errors.New("cluster already has an active rollout")
)

// ImperativeRequest starts an operator-driven rollout (sigils upgrade talos|kubernetes).
type ImperativeRequest struct {
	Cluster      *store.Cluster
	Kind         string
	Target       string
	Policy       Policy
	IgnoreWindow bool
	Hold         bool
	HoldReason   string
	Principal    string
}

// StartImperative creates an imperative rollout sharing the declarative path's table, lock,
// planner, and gates (S-0015 R2, R3), then ticks the cluster so the first wave is dispatched
// before returning. Policy flags may relax the window; quorum, version, and extension checks
// are never bypassed.
func (c *Controller) StartImperative(ctx context.Context, req ImperativeRequest) (*store.Rollout, error) {
	cl := req.Cluster
	target, err := versions.Canonical(req.Target)
	if err != nil {
		return nil, &versions.CheckError{Check: versions.CheckNamePair, Reason: versions.ReasonInvalidVersion, Message: "invalid target version", Err: err}
	}
	desired := Pair{Talos: cl.TalosVersion, Kubernetes: cl.KubernetesVersion}
	pair := desired
	if req.Kind == KindKubernetes {
		pair.Kubernetes = target
	} else {
		pair.Talos = target
	}
	if pair != desired && !req.Hold {
		c.metrics.CountRejection(store.RolloutTriggerImperative, "hold")
		return nil, fmt.Errorf("%w (%s %s, desired %s); update desired through the API or pass hold",
			ErrTargetNotDesired, req.Kind, target, map[bool]string{true: desired.Kubernetes, false: desired.Talos}[req.Kind == KindKubernetes])
	}
	pol := req.Policy
	if req.IgnoreWindow || pol.Trigger == TriggerManual {
		pol.Trigger = TriggerAuto // explicit operator intent replaces approval; windows only if not ignored
	}
	if active, err := c.store.GetActiveRollout(ctx, cl.ID); err == nil {
		// A declarative rollout still waiting for approval yields to the operator.
		if active.Trigger == store.RolloutTriggerDeclarative && active.State == store.RolloutPending && !active.Approved {
			active.State, active.StateReason = store.RolloutSuperseded, ReasonSuperseded
			active.StateEnteredAt = c.now().UTC()
			now := c.now().UTC()
			active.FinishedAt = &now
			if err := c.store.UpdateRollout(ctx, active); err != nil {
				return nil, err
			}
			c.metrics.CountTransition(active.Kind, store.RolloutPending, store.RolloutSuperseded, ReasonSuperseded)
		} else {
			c.metrics.CountRejection(store.RolloutTriggerImperative, "active_rollout")
			return nil, fmt.Errorf("%w: rollout %s is %s", ErrActiveRollout, active.ID, active.State)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	res, err := BuildClusterPlan(ctx, c.store, PlanRequest{Cluster: cl, Kind: req.Kind, Target: pair, Policy: &pol})
	if err != nil {
		return nil, err
	}
	if blocked, reason := res.Plan.Blocked(); blocked && (reason == ConstraintVersionCheck || reason == ConstraintMissingExtension) {
		for _, v := range res.Plan.BlockingViolations() {
			if v.Err != nil {
				_ = c.checker.Observe(v.Err)
				return nil, v.Err
			}
		}
		c.metrics.CountRejection(store.RolloutTriggerImperative, reason)
		return nil, &versions.CheckError{Check: versions.CheckNameTalosUpgrade, Reason: versions.ReasonUpgradeOtherFirst, Message: res.Plan.BlockingViolations()[0].Message}
	}
	if req.Hold {
		st, err := c.store.GetClusterStatus(ctx, cl.ID)
		if errors.Is(err, store.ErrNotFound) {
			st = &store.ClusterStatus{ClusterID: cl.ID}
		} else if err != nil {
			return nil, err
		}
		reason := req.HoldReason
		if reason == "" {
			reason = "imperative " + req.Kind + " upgrade to " + target
		}
		st.Hold = &store.RolloutHold{Reason: reason, By: req.Principal, Desired: cl.TalosVersion + "/" + cl.KubernetesVersion, CreatedAt: c.now().UTC()}
		if err := c.store.UpsertClusterStatus(ctx, st); err != nil {
			return nil, err
		}
	}
	prog := &Progress{Order: res.Order, Desired: &desired}
	r := &store.Rollout{
		ClusterID: cl.ID, Kind: req.Kind, TargetTalosVersion: pair.Talos, TargetKubernetesVersion: pair.Kubernetes,
		TargetKey: TargetKey(req.Kind, pair, res.Input.Machines), Trigger: store.RolloutTriggerImperative,
		State: store.RolloutPending, StateReason: ReasonCreated, Approved: true, PolicyJSON: pol.JSON(),
		ProgressJSON: prog.JSON(), CreatedBy: req.Principal,
	}
	if err := c.store.CreateRollout(ctx, r); err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			c.metrics.CountRejection(store.RolloutTriggerImperative, "active_rollout")
			return nil, ErrActiveRollout
		}
		return nil, err
	}
	c.metrics.CountTransition(r.Kind, "", store.RolloutPending, ReasonCreated)
	c.logger.Info("imperative rollout created", "rollout_id", r.ID, "cluster", cl.Name, "kind", r.Kind, "target", target, "hold", req.Hold)
	if err := c.Settle(ctx, cl.ID, 8); err != nil {
		c.logger.Warn("first tick of imperative rollout failed", "rollout_id", r.ID, "error", err)
	}
	return c.store.GetRollout(ctx, r.ID)
}
