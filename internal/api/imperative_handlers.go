package api

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
)

// SetRolloutController configures the controller imperative upgrades start rollouts on (the
// same controller the reconcile loop ticks). A handler without one builds an API-local one.
func (h *OperationsHandler) SetRolloutController(c *rollout.Controller) {
	h.ctrlMu.Lock()
	defer h.ctrlMu.Unlock()
	h.rolloutCtrl = c
}

func (h *OperationsHandler) controller() *rollout.Controller {
	h.ctrlMu.Lock()
	defer h.ctrlMu.Unlock()
	if h.rolloutCtrl == nil {
		h.rolloutCtrl = rollout.NewController(h.store, h, h.versions.Checker(), nil, "api")
	}
	return h.rolloutCtrl
}

func imperativeErr(err error) error {
	switch {
	case errors.Is(err, rollout.ErrActiveRollout):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, rollout.ErrTargetNotDesired):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	}
	return toConnectErr(err)
}

// imperativePolicy resolves the policy of an imperative upgrade: the legacy failure-domain
// mapping, an existing or inline policy, or the cluster's effective policy, with overrides (§6).
func (h *OperationsHandler) imperativePolicy(ctx context.Context, c *store.Cluster, domainKind string, maxConc int32, policyID, inline, maxUnavailable string) (*rollout.Policy, error) {
	legacy := domainKind != "" || maxConc != 0
	custom := policyID != "" || strings.TrimSpace(inline) != ""
	var p rollout.Policy
	switch {
	case legacy && custom:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("failure_domain_kind / max_concurrency_per_domain cannot be combined with rollout_policy_id or rollout_policy"))
	case policyID != "" && strings.TrimSpace(inline) != "":
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("set rollout_policy_id or rollout_policy, not both"))
	case legacy:
		p = rollout.LegacyPolicy(domainKind, maxConc)
	case policyID != "":
		rp, err := h.store.GetRolloutPolicy(ctx, policyID)
		if err != nil {
			return nil, toConnectErr(err)
		}
		if p, err = parsePolicySpec(rp.SpecJSON); err != nil {
			return nil, err
		}
	case strings.TrimSpace(inline) != "":
		var err error
		if p, err = parsePolicySpec(inline); err != nil {
			return nil, err
		}
	default:
		var err error
		if p, err = rollout.EffectivePolicy(ctx, h.store, c); err != nil {
			return nil, toConnectErr(err)
		}
	}
	if strings.TrimSpace(maxUnavailable) != "" {
		var v rollout.IntOrPercent
		if err := v.UnmarshalJSON([]byte(`"` + strings.TrimSpace(maxUnavailable) + `"`)); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		p.Workers.MaxUnavailable = v
		if err := p.Validate(); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	return &p, nil
}

// firstOperation returns the operation of the rollout's first dispatched wave, if any.
func (h *OperationsHandler) firstOperation(ctx context.Context, r *store.Rollout) *sigilsv1.Operation {
	prog := rollout.ParseProgress(r.ProgressJSON)
	for _, m := range prog.Machines {
		if m.OperationID == "" {
			continue
		}
		if op, err := h.store.GetOperation(ctx, m.OperationID); err == nil {
			return protoOperation(op)
		}
	}
	return nil
}

// UpgradeTalos handles the UpgradeTalos ConnectRPC method. It creates an imperative rollout
// sharing the declarative path's lock, planner, and gates (S-0015 R2, R3); dry runs plan an
// operation without touching nodes.
func (h *OperationsHandler) UpgradeTalos(ctx context.Context, req *connect.Request[sigilsv1.UpgradeTalosRequest]) (*connect.Response[sigilsv1.UpgradeTalosResponse], error) {
	m := req.Msg
	if m.GetDryRun() {
		return h.dryRunUpgradeTalos(ctx, req)
	}
	c, err := h.store.GetCluster(ctx, m.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if m.GetTargetTalosVersion() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_talos_version is required"))
	}
	// Fast reject; the planner's per-machine hop check is authoritative (S-0014 R2, S-0015 R6).
	target, err := h.versions.CheckTalosUpgrade(ctx, c, m.GetTargetTalosVersion())
	if err != nil {
		return nil, toConnectErr(err)
	}
	pol, err := h.imperativePolicy(ctx, c, m.GetFailureDomainKind(), m.GetMaxConcurrencyPerDomain(), m.GetRolloutPolicyId(), m.GetRolloutPolicy(), m.GetMaxUnavailable())
	if err != nil {
		return nil, err
	}
	r, err := h.controller().StartImperative(ctx, rollout.ImperativeRequest{
		Cluster: c, Kind: rollout.KindTalos, Target: target, Policy: *pol, IgnoreWindow: m.GetIgnoreWindow(),
		Hold: m.GetHold(), HoldReason: m.GetHoldReason(), Principal: principalName(ctx),
	})
	if err != nil {
		return nil, imperativeErr(err)
	}
	sup, _ := h.store.GetRolloutSuppression(ctx, r.ClusterID, r.Kind)
	return connect.NewResponse(&sigilsv1.UpgradeTalosResponse{Operation: h.firstOperation(ctx, r), Rollout: protoRollout(r, sup)}), nil
}

// UpgradeKubernetes handles the UpgradeKubernetes ConnectRPC method as a cluster-wide imperative
// Kubernetes rollout (S-0015 R2).
func (h *OperationsHandler) UpgradeKubernetes(ctx context.Context, req *connect.Request[sigilsv1.UpgradeKubernetesRequest]) (*connect.Response[sigilsv1.UpgradeKubernetesResponse], error) {
	m := req.Msg
	if m.GetDryRun() {
		return h.dryRunUpgradeKubernetes(ctx, req)
	}
	c, err := h.store.GetCluster(ctx, m.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if m.GetTargetK8SVersion() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_k8s_version is required"))
	}
	target, err := h.versions.CheckKubernetesUpgrade(ctx, c, m.GetTargetK8SVersion())
	if err != nil {
		return nil, toConnectErr(err)
	}
	pol, err := rollout.EffectivePolicy(ctx, h.store, c)
	if err != nil {
		return nil, toConnectErr(err)
	}
	r, err := h.controller().StartImperative(ctx, rollout.ImperativeRequest{
		Cluster: c, Kind: rollout.KindKubernetes, Target: target, Policy: pol, IgnoreWindow: m.GetIgnoreWindow(),
		Hold: m.GetHold(), HoldReason: m.GetHoldReason(), Principal: principalName(ctx),
	})
	if err != nil {
		return nil, imperativeErr(err)
	}
	sup, _ := h.store.GetRolloutSuppression(ctx, r.ClusterID, r.Kind)
	return connect.NewResponse(&sigilsv1.UpgradeKubernetesResponse{Operation: h.firstOperation(ctx, r), Rollout: protoRollout(r, sup)}), nil
}
