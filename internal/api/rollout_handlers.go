package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// RolloutHandler implements sigilsv1connect.RolloutServiceHandler (S-0015).
type RolloutHandler struct {
	store         store.Store
	checker       *versions.Checker
	metrics       *rollout.Metrics
	drain         <-chan struct{}
	watchInterval time.Duration
}

// NewRolloutHandler constructs a RolloutHandler.
func NewRolloutHandler(s store.Store, checker *versions.Checker, m *rollout.Metrics) *RolloutHandler {
	return &RolloutHandler{store: s, checker: checker, metrics: m}
}

func protoRolloutPolicy(p *store.RolloutPolicy) *sigilsv1.RolloutPolicy {
	if p == nil {
		return nil
	}
	return &sigilsv1.RolloutPolicy{
		Id: p.ID, Name: p.Name, Description: p.Description, SpecJson: p.SpecJSON,
		CreatedAt: timestamppb.New(p.CreatedAt), UpdatedAt: timestamppb.New(p.UpdatedAt),
	}
}

func parsePolicySpec(spec string) (rollout.Policy, error) {
	p, err := rollout.ParsePolicy([]byte(spec))
	if err != nil {
		return p, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return p, nil
}

// CreateRolloutPolicy handles the CreateRolloutPolicy ConnectRPC method.
func (h *RolloutHandler) CreateRolloutPolicy(ctx context.Context, req *connect.Request[sigilsv1.CreateRolloutPolicyRequest]) (*connect.Response[sigilsv1.CreateRolloutPolicyResponse], error) {
	name := strings.TrimSpace(req.Msg.GetName())
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("name is required"))
	}
	p, err := parsePolicySpec(req.Msg.GetSpec())
	if err != nil {
		return nil, err
	}
	rp := &store.RolloutPolicy{Name: name, Description: req.Msg.GetDescription(), SpecJSON: p.JSON()}
	if err := h.store.CreateRolloutPolicy(ctx, rp); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreateRolloutPolicyResponse{Policy: protoRolloutPolicy(rp)}), nil
}

func (h *RolloutHandler) lookupPolicy(ctx context.Context, s store.Store, id, name string) (*store.RolloutPolicy, error) {
	switch {
	case id != "":
		return s.GetRolloutPolicy(ctx, id)
	case name != "":
		return s.GetRolloutPolicyByName(ctx, name)
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("id or name is required"))
	}
}

// GetRolloutPolicy handles the GetRolloutPolicy ConnectRPC method.
func (h *RolloutHandler) GetRolloutPolicy(ctx context.Context, req *connect.Request[sigilsv1.GetRolloutPolicyRequest]) (*connect.Response[sigilsv1.GetRolloutPolicyResponse], error) {
	p, err := h.lookupPolicy(ctx, h.store, req.Msg.GetId(), req.Msg.GetName())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetRolloutPolicyResponse{Policy: protoRolloutPolicy(p)}), nil
}

// ListRolloutPolicies handles the ListRolloutPolicies ConnectRPC method.
func (h *RolloutHandler) ListRolloutPolicies(ctx context.Context, _ *connect.Request[sigilsv1.ListRolloutPoliciesRequest]) (*connect.Response[sigilsv1.ListRolloutPoliciesResponse], error) {
	ps, err := h.store.ListRolloutPolicies(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListRolloutPoliciesResponse{}
	for _, p := range ps {
		resp.Policies = append(resp.Policies, protoRolloutPolicy(p))
	}
	return connect.NewResponse(resp), nil
}

// UpdateRolloutPolicy handles the UpdateRolloutPolicy ConnectRPC method.
func (h *RolloutHandler) UpdateRolloutPolicy(ctx context.Context, req *connect.Request[sigilsv1.UpdateRolloutPolicyRequest]) (*connect.Response[sigilsv1.UpdateRolloutPolicyResponse], error) {
	var out *store.RolloutPolicy
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		p, err := tx.GetRolloutPolicy(ctx, req.Msg.GetId())
		if err != nil {
			return err
		}
		if n := strings.TrimSpace(req.Msg.GetName()); n != "" {
			p.Name = n
		}
		if req.Msg.Description != nil {
			p.Description = req.Msg.GetDescription()
		}
		if strings.TrimSpace(req.Msg.GetSpec()) != "" {
			pol, err := parsePolicySpec(req.Msg.GetSpec())
			if err != nil {
				return err
			}
			p.SpecJSON = pol.JSON()
		}
		if err := tx.UpdateRolloutPolicy(ctx, p); err != nil {
			return err
		}
		out = p
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdateRolloutPolicyResponse{Policy: protoRolloutPolicy(out)}), nil
}

// DeleteRolloutPolicy handles the DeleteRolloutPolicy ConnectRPC method. A policy attached to a
// cluster or pool cannot be deleted.
func (h *RolloutHandler) DeleteRolloutPolicy(ctx context.Context, req *connect.Request[sigilsv1.DeleteRolloutPolicyRequest]) (*connect.Response[sigilsv1.DeleteRolloutPolicyResponse], error) {
	id := req.Msg.GetId()
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if _, err := tx.GetRolloutPolicy(ctx, id); err != nil {
			return err
		}
		clusters, err := tx.ListClusters(ctx)
		if err != nil {
			return err
		}
		for _, c := range clusters {
			if c.RolloutPolicyID != nil && *c.RolloutPolicyID == id {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("rollout policy is attached to cluster %q", c.Name))
			}
		}
		pools, err := tx.ListMachinePools(ctx)
		if err != nil {
			return err
		}
		for _, p := range pools {
			if p.RolloutPolicyID != nil && *p.RolloutPolicyID == id {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("rollout policy is attached to machine pool %q", p.Name))
			}
		}
		return tx.DeleteRolloutPolicy(ctx, id)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeleteRolloutPolicyResponse{}), nil
}

// resolvePlanPolicy returns the policy a PlanRollout request asks for (nil: effective policy).
func (h *RolloutHandler) resolvePlanPolicy(ctx context.Context, msg *sigilsv1.PlanRolloutRequest) (*rollout.Policy, error) {
	legacy := msg.GetFailureDomainKind() != "" || msg.GetMaxConcurrencyPerDomain() != 0
	custom := msg.GetRolloutPolicyId() != "" || strings.TrimSpace(msg.GetPolicySpec()) != ""
	switch {
	case legacy && custom:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("failure_domain_kind / max_concurrency_per_domain cannot be combined with rollout_policy_id or policy_spec"))
	case msg.GetRolloutPolicyId() != "" && strings.TrimSpace(msg.GetPolicySpec()) != "":
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("set rollout_policy_id or policy_spec, not both"))
	case legacy:
		p := rollout.LegacyPolicy(msg.GetFailureDomainKind(), msg.GetMaxConcurrencyPerDomain())
		return &p, nil
	case msg.GetRolloutPolicyId() != "":
		rp, err := h.store.GetRolloutPolicy(ctx, msg.GetRolloutPolicyId())
		if err != nil {
			return nil, toConnectErr(err)
		}
		p, err := parsePolicySpec(rp.SpecJSON)
		return &p, err
	case strings.TrimSpace(msg.GetPolicySpec()) != "":
		p, err := parsePolicySpec(msg.GetPolicySpec())
		return &p, err
	}
	return nil, nil
}

// PlanRollout handles the PlanRollout ConnectRPC method: a read-only dry run of the same planner
// the controller and imperative upgrades use (S-0015 R3).
func (h *RolloutHandler) PlanRollout(ctx context.Context, req *connect.Request[sigilsv1.PlanRolloutRequest]) (*connect.Response[sigilsv1.PlanRolloutResponse], error) {
	c, err := h.store.GetCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	kind := req.Msg.GetKind()
	if kind != "" && kind != rollout.KindTalos && kind != rollout.KindKubernetes {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("kind must be talos or kubernetes, got %q", kind))
	}
	policy, err := h.resolvePlanPolicy(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	res, err := rollout.BuildClusterPlan(ctx, h.store, rollout.PlanRequest{
		Cluster: c, Kind: kind, Policy: policy, Checker: h.checker,
		Target: rollout.Pair{Talos: req.Msg.GetTargetTalosVersion(), Kubernetes: req.Msg.GetTargetKubernetesVersion()},
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	h.metrics.ObservePlan(time.Since(started))
	return connect.NewResponse(&sigilsv1.PlanRolloutResponse{Plan: protoRolloutPlan(res), PolicyJson: res.Policy.JSON()}), nil
}

func protoRolloutPlan(res *rollout.PlanResult) *sigilsv1.RolloutPlan {
	p := res.Plan
	out := &sigilsv1.RolloutPlan{
		Kind: p.Kind, TargetTalosVersion: p.Target.Talos, TargetKubernetesVersion: p.Target.Kubernetes,
		FetchArtifacts: p.FetchArtifacts, Targeted: clampInt32(p.Targeted), Remaining: clampInt32(p.Remaining), Order: res.Order,
	}
	out.Blocked, out.BlockedReason = p.Blocked()
	for _, w := range p.Waves {
		pw := &sigilsv1.RolloutWave{Index: clampInt32(w.Index), Phase: w.Phase, Domains: w.Domains, BudgetUsed: clampInt32(w.BudgetUsed)}
		for _, m := range w.Machines {
			pm := &sigilsv1.PlannedMachine{MachineId: m.ID, Name: m.Name, Role: m.Role, FromVersion: m.From, Action: m.Action, Domain: m.Domain}
			for _, hop := range m.Hops {
				pm.Hops = append(pm.Hops, &sigilsv1.RolloutHop{TalosVersion: hop.Talos, KubernetesVersion: hop.Kubernetes})
			}
			pw.Machines = append(pw.Machines, pm)
		}
		out.Waves = append(out.Waves, pw)
	}
	for _, s := range p.Skipped {
		out.Skipped = append(out.Skipped, &sigilsv1.SkippedMachine{MachineId: s.MachineID, Name: s.Name, Reason: s.Reason})
	}
	for _, v := range p.Violations {
		out.Violations = append(out.Violations, &sigilsv1.RolloutViolation{Constraint: v.Constraint, Severity: v.Severity, Message: v.Message, MachineIds: v.MachineIDs})
	}
	return out
}

func clampInt32(n int) int32 { return int32(min(max(n, 0), 1<<31-1)) } //nolint:gosec // clamped

// validatePolicyRef rejects an attachment to a policy that does not exist.
func validatePolicyRef(ctx context.Context, tx store.Store, id string) error {
	if id == "" {
		return nil
	}
	if _, err := tx.GetRolloutPolicy(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("rollout policy %s does not exist", id))
		}
		return err
	}
	return nil
}
