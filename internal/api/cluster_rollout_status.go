package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

func protoHold(h *store.RolloutHold) *sigilsv1.ClusterRolloutHold {
	if h == nil {
		return nil
	}
	return &sigilsv1.ClusterRolloutHold{Reason: h.Reason, By: h.By, Until: optionalTimestamp(h.Until), CreatedAt: timestamppb.New(h.CreatedAt)}
}

// clusterRolloutStatus builds the Sigils-owned observed rollout status of a cluster (S-0015 R1).
func clusterRolloutStatus(ctx context.Context, s store.Store, c *store.Cluster) *sigilsv1.ClusterRolloutStatus {
	out := &sigilsv1.ClusterRolloutStatus{ObservedTalosVersions: map[string]int32{}, DriftSince: map[string]*timestamppb.Timestamp{}}
	ms, err := s.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return out
	}
	var cpK8s []string
	for _, m := range ms {
		if m.ObservedTalosVersion != "" {
			out.ObservedTalosVersions[m.ObservedTalosVersion]++
		}
		if strings.EqualFold(m.Role, "controlplane") && m.ObservedK8sVersion != "" {
			cpK8s = append(cpK8s, m.ObservedK8sVersion)
		}
	}
	out.ObservedKubernetesVersion = versions.Lowest(cpK8s)
	if st, err := s.GetClusterStatus(ctx, c.ID); err == nil {
		for k, t := range st.DriftSince {
			out.DriftSince[k] = timestamppb.New(t)
		}
		out.VersionDrift = len(st.DriftSince) > 0
		if st.Hold.Active(time.Now()) {
			out.Hold = protoHold(st.Hold)
		}
	}
	for _, kind := range []string{"talos", "kubernetes"} {
		if sp, err := s.GetRolloutSuppression(ctx, c.ID, kind); err == nil && out.VersionDrift {
			out.DriftReason = "target_suppressed:" + sp.RolloutID
		}
	}
	if r, err := s.GetActiveRollout(ctx, c.ID); err == nil {
		out.ActiveRolloutId = r.ID
	}
	return out
}

// SetClusterRolloutHold handles the SetClusterRolloutHold ConnectRPC method: an operator hold
// suppresses declarative rollouts until cleared, it expires, or desired state changes (§6).
func (h *RolloutHandler) SetClusterRolloutHold(ctx context.Context, req *connect.Request[sigilsv1.SetClusterRolloutHoldRequest]) (*connect.Response[sigilsv1.SetClusterRolloutHoldResponse], error) {
	var out *store.RolloutHold
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		c, err := tx.GetCluster(ctx, req.Msg.GetClusterId())
		if err != nil {
			return err
		}
		st, err := tx.GetClusterStatus(ctx, c.ID)
		if errors.Is(err, store.ErrNotFound) {
			st = &store.ClusterStatus{ClusterID: c.ID}
		} else if err != nil {
			return err
		}
		if !req.Msg.GetHold() {
			st.Hold = nil
			return tx.UpsertClusterStatus(ctx, st)
		}
		reason := strings.TrimSpace(req.Msg.GetReason())
		if reason == "" {
			return connect.NewError(connect.CodeInvalidArgument, errors.New("a hold needs a reason"))
		}
		hold := &store.RolloutHold{Reason: reason, By: principalName(ctx), Desired: c.TalosVersion + "/" + c.KubernetesVersion, CreatedAt: time.Now().UTC()}
		if req.Msg.GetUntil() != nil {
			u := req.Msg.GetUntil().AsTime().UTC()
			if !u.After(time.Now()) {
				return connect.NewError(connect.CodeInvalidArgument, errors.New("until must be in the future"))
			}
			hold.Until = &u
		}
		st.Hold = hold
		out = hold
		return tx.UpsertClusterStatus(ctx, st)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.SetClusterRolloutHoldResponse{Hold: protoHold(out)}), nil
}
