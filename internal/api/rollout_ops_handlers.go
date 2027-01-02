package api

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
)

// SetDrain configures the channel closed on graceful shutdown; WatchRollout streams end on it
// (S-0013 R1).
func (h *RolloutHandler) SetDrain(done <-chan struct{}) { h.drain = done }

func protoRollout(r *store.Rollout, sup *store.RolloutSuppression) *sigilsv1.Rollout {
	prog := rollout.ParseProgress(r.ProgressJSON)
	out := &sigilsv1.Rollout{
		Id: r.ID, ClusterId: r.ClusterID, Kind: r.Kind, TargetTalosVersion: r.TargetTalosVersion,
		TargetKubernetesVersion: r.TargetKubernetesVersion, Trigger: r.Trigger, State: r.State, StateReason: r.StateReason,
		StateEnteredAt: timestamppb.New(r.StateEnteredAt), Approved: r.Approved, WavesCompleted: clampInt32(prog.WavesCompleted),
		ProgressRatio: prog.Ratio(), Order: prog.Order, PolicyJson: r.PolicyJSON, Owner: r.Owner, CreatedBy: r.CreatedBy,
		CreatedAt: timestamppb.New(r.CreatedAt), UpdatedAt: timestamppb.New(r.UpdatedAt), FinishedAt: optionalTimestamp(r.FinishedAt),
		SoakUntil: optionalTimestamp(prog.SoakUntil), Revision: r.Revision,
	}
	if prog.Wave != nil {
		out.CurrentWavePhase = prog.Wave.Phase
	}
	for id, m := range prog.Machines {
		pm := &sigilsv1.RolloutMachine{
			MachineId: id, Name: m.Name, Role: m.Role, Status: m.Status, FromVersion: m.From, HopIndex: clampInt32(m.HopIndex),
			OperationId: m.OperationID, LastError: m.LastError, Canary: m.Canary, WaitingSync: m.WaitingSync, SkipReason: m.SkipReason,
			StartedAt: optionalTimestamp(m.StartedAt), FinishedAt: optionalTimestamp(m.FinishedAt), Wave: clampInt32(m.Wave), Action: m.Action,
		}
		for _, hop := range m.Hops {
			pm.Hops = append(pm.Hops, &sigilsv1.RolloutHop{TalosVersion: hop.Talos, KubernetesVersion: hop.Kubernetes})
		}
		for _, a := range m.Attempts {
			pm.Attempts = append(pm.Attempts, clampInt32(a))
		}
		out.Machines = append(out.Machines, pm)
	}
	sortRolloutMachines(out.Machines)
	for _, s := range prog.Skipped {
		out.Skipped = append(out.Skipped, &sigilsv1.SkippedMachine{MachineId: s.MachineID, Name: s.Name, Reason: s.Reason})
	}
	for _, v := range prog.BlockedViolations {
		out.BlockedViolations = append(out.BlockedViolations, &sigilsv1.RolloutViolation{Constraint: v.Constraint, Severity: v.Severity, Message: v.Message, MachineIds: v.MachineIDs})
	}
	if sup != nil && sup.RolloutID == r.ID {
		out.SuppressedTarget = &sigilsv1.SuppressedTarget{Kind: sup.Kind, TargetKey: sup.TargetKey, RolloutId: sup.RolloutID, Reason: sup.Reason, CreatedAt: timestamppb.New(sup.CreatedAt)}
	}
	return out
}

func sortRolloutMachines(ms []*sigilsv1.RolloutMachine) {
	for i := 1; i < len(ms); i++ {
		for j := i; j > 0 && (ms[j].GetWave() < ms[j-1].GetWave() || (ms[j].GetWave() == ms[j-1].GetWave() && ms[j].GetName() < ms[j-1].GetName())); j-- {
			ms[j], ms[j-1] = ms[j-1], ms[j]
		}
	}
}

func (h *RolloutHandler) loadRollout(ctx context.Context, id string) (*sigilsv1.Rollout, error) {
	r, err := h.store.GetRollout(ctx, id)
	if err != nil {
		return nil, err
	}
	sup, _ := h.store.GetRolloutSuppression(ctx, r.ClusterID, r.Kind)
	return protoRollout(r, sup), nil
}

// GetRollout handles the GetRollout ConnectRPC method.
func (h *RolloutHandler) GetRollout(ctx context.Context, req *connect.Request[sigilsv1.GetRolloutRequest]) (*connect.Response[sigilsv1.GetRolloutResponse], error) {
	r, err := h.loadRollout(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetRolloutResponse{Rollout: r}), nil
}

// ListRollouts handles the ListRollouts ConnectRPC method.
func (h *RolloutHandler) ListRollouts(ctx context.Context, req *connect.Request[sigilsv1.ListRolloutsRequest]) (*connect.Response[sigilsv1.ListRolloutsResponse], error) {
	rs, err := h.store.ListRollouts(ctx, store.RolloutFilter{ClusterID: req.Msg.GetClusterId(), ActiveOnly: req.Msg.GetActiveOnly(), Limit: int(req.Msg.GetLimit())})
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListRolloutsResponse{}
	for _, r := range rs {
		sup, _ := h.store.GetRolloutSuppression(ctx, r.ClusterID, r.Kind)
		resp.Rollouts = append(resp.Rollouts, protoRollout(r, sup))
	}
	return connect.NewResponse(resp), nil
}

// WatchRollout handles the WatchRollout ConnectRPC method: it sends the rollout whenever it
// changes and ends when it reaches a terminal state or the server drains (S-0013 R1).
func (h *RolloutHandler) WatchRollout(ctx context.Context, req *connect.Request[sigilsv1.WatchRolloutRequest], stream *connect.ServerStream[sigilsv1.WatchRolloutResponse]) error {
	interval := h.watchInterval
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var last int64 = -1
	for {
		r, err := h.store.GetRollout(ctx, req.Msg.GetId())
		if err != nil {
			return toConnectErr(err)
		}
		if r.Revision != last {
			last = r.Revision
			sup, _ := h.store.GetRolloutSuppression(ctx, r.ClusterID, r.Kind)
			if err := stream.Send(&sigilsv1.WatchRolloutResponse{Rollout: protoRollout(r, sup)}); err != nil {
				return err
			}
		}
		if store.IsTerminalRolloutState(r.State) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-h.drain:
			return nil
		case <-t.C:
		}
	}
}

// operatorAction applies an operator action with optimistic concurrency against the
// controller's own writes.
func (h *RolloutHandler) operatorAction(ctx context.Context, id, action, machineID, reason string) (*sigilsv1.Rollout, error) {
	for range 5 {
		r, err := h.store.GetRollout(ctx, id)
		if err != nil {
			return nil, toConnectErr(err)
		}
		res, err := rollout.ApplyOperatorAction(r, action, machineID, reason, time.Now().UTC())
		if err != nil {
			if errors.Is(err, rollout.ErrActionNotAllowed) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, err)
			}
			return nil, toConnectErr(err)
		}
		if err := h.store.UpdateRollout(ctx, r); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue
			}
			return nil, toConnectErr(err)
		}
		if res.From != res.To {
			h.metrics.CountTransition(r.Kind, res.From, res.To, res.Reason)
		}
		if store.IsTerminalRolloutState(r.State) {
			h.metrics.ObserveCompleted(r.Kind, r.State, r.Trigger, time.Since(r.CreatedAt))
		}
		if res.Suppress {
			if err := h.store.UpsertRolloutSuppression(ctx, &store.RolloutSuppression{
				ClusterID: r.ClusterID, Kind: r.Kind, TargetKey: r.TargetKey, RolloutID: r.ID, Reason: rollout.ReasonOperator,
			}); err != nil {
				return nil, toConnectErr(err)
			}
		}
		out, err := h.loadRollout(ctx, id)
		return out, toConnectErr(err)
	}
	return nil, connect.NewError(connect.CodeAborted, errors.New("rollout kept changing; retry"))
}

// ApproveRollout handles the ApproveRollout ConnectRPC method (manual trigger).
func (h *RolloutHandler) ApproveRollout(ctx context.Context, req *connect.Request[sigilsv1.ApproveRolloutRequest]) (*connect.Response[sigilsv1.ApproveRolloutResponse], error) {
	r, err := h.operatorAction(ctx, req.Msg.GetId(), rollout.ActionApprove, "", "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.ApproveRolloutResponse{Rollout: r}), nil
}

// PauseRollout handles the PauseRollout ConnectRPC method. A wave in flight finishes.
func (h *RolloutHandler) PauseRollout(ctx context.Context, req *connect.Request[sigilsv1.PauseRolloutRequest]) (*connect.Response[sigilsv1.PauseRolloutResponse], error) {
	r, err := h.operatorAction(ctx, req.Msg.GetId(), rollout.ActionPause, "", req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.PauseRolloutResponse{Rollout: r}), nil
}

// ResumeRollout handles the ResumeRollout ConnectRPC method.
func (h *RolloutHandler) ResumeRollout(ctx context.Context, req *connect.Request[sigilsv1.ResumeRolloutRequest]) (*connect.Response[sigilsv1.ResumeRolloutResponse], error) {
	r, err := h.operatorAction(ctx, req.Msg.GetId(), rollout.ActionResume, "", "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.ResumeRolloutResponse{Rollout: r}), nil
}

// AbortRollout handles the AbortRollout ConnectRPC method; the target is suppressed until
// desired changes or RetryRollout (S-0015 R5).
func (h *RolloutHandler) AbortRollout(ctx context.Context, req *connect.Request[sigilsv1.AbortRolloutRequest]) (*connect.Response[sigilsv1.AbortRolloutResponse], error) {
	r, err := h.operatorAction(ctx, req.Msg.GetId(), rollout.ActionAbort, "", req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.AbortRolloutResponse{Rollout: r}), nil
}

// RetryRollout handles the RetryRollout ConnectRPC method: it clears a suppressed target.
func (h *RolloutHandler) RetryRollout(ctx context.Context, req *connect.Request[sigilsv1.RetryRolloutRequest]) (*connect.Response[sigilsv1.RetryRolloutResponse], error) {
	kind := req.Msg.GetKind()
	if kind == "" {
		kind = rollout.KindTalos
	}
	if _, err := h.store.GetRolloutSuppression(ctx, req.Msg.GetClusterId(), kind); err != nil {
		return nil, toConnectErr(err)
	}
	if err := h.store.DeleteRolloutSuppression(ctx, req.Msg.GetClusterId(), kind); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.RetryRolloutResponse{}), nil
}

// RetryRolloutMachine handles the RetryRolloutMachine ConnectRPC method.
func (h *RolloutHandler) RetryRolloutMachine(ctx context.Context, req *connect.Request[sigilsv1.RetryRolloutMachineRequest]) (*connect.Response[sigilsv1.RetryRolloutMachineResponse], error) {
	r, err := h.operatorAction(ctx, req.Msg.GetId(), rollout.ActionRetryMachine, req.Msg.GetMachineId(), "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.RetryRolloutMachineResponse{Rollout: r}), nil
}

// SkipRolloutMachine handles the SkipRolloutMachine ConnectRPC method.
func (h *RolloutHandler) SkipRolloutMachine(ctx context.Context, req *connect.Request[sigilsv1.SkipRolloutMachineRequest]) (*connect.Response[sigilsv1.SkipRolloutMachineResponse], error) {
	r, err := h.operatorAction(ctx, req.Msg.GetId(), rollout.ActionSkipMachine, req.Msg.GetMachineId(), req.Msg.GetReason())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.SkipRolloutMachineResponse{Rollout: r}), nil
}

// ApproveRolloutMachine handles the ApproveRolloutMachine ConnectRPC method: it releases one
// machine waiting in awaiting_reprovision (S-0015 R8). The approver is recorded and audited.
func (h *RolloutHandler) ApproveRolloutMachine(ctx context.Context, req *connect.Request[sigilsv1.ApproveRolloutMachineRequest]) (*connect.Response[sigilsv1.ApproveRolloutMachineResponse], error) {
	for range 5 {
		r, err := h.store.GetRollout(ctx, req.Msg.GetId())
		if err != nil {
			return nil, toConnectErr(err)
		}
		if err := rollout.ApproveReprovision(r, req.Msg.GetMachineId(), principalName(ctx), time.Now().UTC()); err != nil {
			if errors.Is(err, rollout.ErrActionNotAllowed) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, err)
			}
			return nil, toConnectErr(err)
		}
		if err := h.store.UpdateRollout(ctx, r); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue
			}
			return nil, toConnectErr(err)
		}
		out, err := h.loadRollout(ctx, r.ID)
		if err != nil {
			return nil, toConnectErr(err)
		}
		return connect.NewResponse(&sigilsv1.ApproveRolloutMachineResponse{Rollout: out}), nil
	}
	return nil, connect.NewError(connect.CodeAborted, errors.New("rollout kept changing; retry"))
}
