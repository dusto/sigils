package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
)

// ExecutorName labels rollout dispatch metrics: "local" or "plugin".
func (h *OperationsHandler) ExecutorName() string {
	if h.snapshotExecutor().isRemote() {
		return "plugin"
	}
	return "local"
}

// DispatchRolloutStep implements rollout.Dispatcher: it creates an ordinary UPGRADE_TALOS or
// UPGRADE_KUBERNETES operation for exactly the wave's machines and the current hop's target and
// dispatches it to the configured executor. The executor receives only IDs, the resolved
// per-machine installer targets, and intent; never policy, hop, or version logic, and never
// secrets (S-0008 R3, S-0015 R3).
func (h *OperationsHandler) DispatchRolloutStep(ctx context.Context, req rollout.DispatchRequest) (string, error) {
	c, err := h.store.GetCluster(ctx, req.ClusterID)
	if err != nil {
		return "", err
	}
	if len(req.MachineIDs) == 0 {
		return "", errors.New("rollout step has no machines")
	}
	machines := make([]*store.Machine, 0, len(req.MachineIDs))
	for _, id := range req.MachineIDs {
		m, err := h.store.GetMachine(ctx, id)
		if err != nil {
			return "", err
		}
		if m.ClusterID == nil || *m.ClusterID != c.ID {
			return "", fmt.Errorf("%w: machine %s is not assigned to cluster %q", store.ErrInvalidArgument, m.Name, c.Name)
		}
		machines = append(machines, m)
	}
	// Control planes first, each group by name (a planned wave never mixes roles).
	slices.SortStableFunc(machines, func(a, b *store.Machine) int {
		ac, bc := strings.EqualFold(a.Role, "controlplane"), strings.EqualFold(b.Role, "controlplane")
		switch {
		case ac && !bc:
			return -1
		case bc && !ac:
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	ids := make([]string, 0, len(machines))
	gens := map[string]any{}
	for _, m := range machines {
		ids = append(ids, m.ID)
		gens[m.ID] = m.OperationGeneration
	}
	progress := initOpProgress(ids, false)
	progress["machine_generations"] = gens
	progress["rollout_id"] = req.RolloutID
	op := &store.Operation{
		Kind: req.OperationKind, ClusterID: c.ID, MachineIDs: ids, TargetVersion: req.TargetVersion,
		Status: "PENDING", Progress: progress, Payload: map[string]any{"rollout_id": req.RolloutID},
		CreatedBy: rollout.ControllerPrincipal,
	}
	execReq := &pluginv1.StartOperationRequest{Kind: req.OperationKind, ClusterId: c.ID, MachineIds: ids, TargetVersion: req.TargetVersion}
	switch req.OperationKind {
	case "UPGRADE_TALOS":
		targets := map[string]any{}
		for _, m := range machines {
			res, err := h.engine.ResolveMachineUpgradeTarget(ctx, m.ID, req.TargetVersion)
			if err != nil {
				return "", err
			}
			targets[m.ID] = map[string]any{
				"installer_image": res.InstallerImage, "schematic_id": res.SchematicID, "target_version": req.TargetVersion,
				"role": m.Role, "name": m.Name, "failure_domain": "rollout-wave", "failure_domain_id": "rollout-wave",
			}
		}
		progress["upgrade_targets"] = targets
		progress["upgrade_waves"] = []map[string]any{{"domain_id": "rollout-wave", "domain": "rollout-wave", "machine_ids": ids}}
		// The planner already bounded the wave; the executor runs its workers together.
		execReq.MaxConcurrencyPerDomain = int32(min(max(req.Concurrency, 1), len(ids))) //nolint:gosec // bounded by the wave size
	case "REPROVISION":
		if len(machines) != 1 || strings.EqualFold(machines[0].Role, "controlplane") {
			return "", fmt.Errorf("%w: a reprovision takes exactly one worker", store.ErrInvalidArgument)
		}
		res, err := h.engine.ResolveMachineUpgradeTarget(ctx, machines[0].ID, req.TargetVersion)
		if err != nil {
			return "", err
		}
		progress["upgrade_targets"] = map[string]any{machines[0].ID: map[string]any{
			"installer_image": res.InstallerImage, "schematic_id": res.SchematicID, "target_version": req.TargetVersion,
			"role": machines[0].Role, "name": machines[0].Name,
		}}
		progress["wipe_system_labels"] = req.WipeLabels
		execReq.WipeSystemLabels = req.WipeLabels
	case "UPGRADE_KUBERNETES":
	default:
		return "", fmt.Errorf("%w: unsupported rollout operation %q", store.ErrInvalidArgument, req.OperationKind)
	}
	dispatched, err := h.dispatch(ctx, op, execReq)
	if err != nil {
		return "", err
	}
	return dispatched.ID, nil
}
