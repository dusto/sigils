package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// StateHandler implements sigilsv1connect.StateServiceHandler.
type StateHandler struct {
	mgr *state.Manager
	km  sigilscrypto.KeyManager
}

// NewStateHandler constructs or executes NewStateHandler.
func NewStateHandler(mgr *state.Manager, km sigilscrypto.KeyManager) *StateHandler {
	return &StateHandler{mgr: mgr, km: km}
}

// GetEncryptionPublicKey handles the GetEncryptionPublicKey ConnectRPC method.
func (h *StateHandler) GetEncryptionPublicKey(_ context.Context, _ *connect.Request[sigilsv1.GetEncryptionPublicKeyRequest]) (*connect.Response[sigilsv1.GetEncryptionPublicKeyResponse], error) {
	pub, err := h.km.PublicKey()
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetEncryptionPublicKeyResponse{
		KeyId:     h.km.KeyID(),
		PublicKey: pub,
		Algorithm: sigilscrypto.AlgMLKEM1024,
	}), nil
}

// ExportState handles the ExportState ConnectRPC method.
func (h *StateHandler) ExportState(ctx context.Context, req *connect.Request[sigilsv1.ExportStateRequest]) (*connect.Response[sigilsv1.ExportStateResponse], error) {
	opts := state.ExportOptions{
		TargetPublicKey: req.Msg.GetTargetPublicKey(),
		TargetKeyID:     req.Msg.GetTargetKeyId(),
	}
	if req.Msg.GetSign() {
		kp, err := sigilscrypto.GenerateMLDSA87Key()
		if err != nil {
			return nil, toConnectErr(err)
		}
		opts.SigningKey = kp
	}
	exp, err := h.mgr.Export(ctx, opts)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.ExportStateResponse{
		Snapshot:         exp.SnapshotBytes,
		Checksum:         exp.Checksum,
		Signature:        exp.Signature,
		SigningPublicKey: exp.SigningPublicKey,
		KeyId:            exp.KeyID,
	}), nil
}

// ImportState handles the ImportState ConnectRPC method.
func (h *StateHandler) ImportState(ctx context.Context, req *connect.Request[sigilsv1.ImportStateRequest]) (*connect.Response[sigilsv1.ImportStateResponse], error) {
	res, err := h.mgr.Import(ctx, req.Msg.GetSnapshot(), req.Msg.GetChecksum(), req.Msg.GetSignature(), req.Msg.GetSigningPublicKey(), req.Msg.GetDryRun())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.ImportStateResponse{
		Applied:               res.Applied,
		ClustersImported:      int32(res.ClustersImported),
		MachinesImported:      int32(res.MachinesImported),
		TopologyNodesImported: int32(res.TopologyNodesImported),
		PatchesImported:       int32(res.PatchesImported),
		Conflicts:             res.Conflicts,
	}), nil
}

// RotateMasterKey handles the RotateMasterKey ConnectRPC method.
func (h *StateHandler) RotateMasterKey(ctx context.Context, _ *connect.Request[sigilsv1.RotateMasterKeyRequest]) (*connect.Response[sigilsv1.RotateMasterKeyResponse], error) {
	newKeyID, count, err := h.mgr.RotateMasterKey(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.RotateMasterKeyResponse{
		NewKeyId:          newKeyID,
		ClustersRewrapped: int32(count),
	}), nil
}

type brokerEvent struct {
	ev         *sigilsv1.OperationEvent
	opTerminal bool
}

// OperationBroker fans out OperationEvent updates to active WatchOperation streams.
type OperationBroker struct {
	mu   sync.RWMutex
	subs map[string]map[chan brokerEvent]struct{}
}

// NewOperationBroker constructs or executes NewOperationBroker.
func NewOperationBroker() *OperationBroker {
	return &OperationBroker{subs: make(map[string]map[chan brokerEvent]struct{})}
}

// Subscribe handles the Subscribe ConnectRPC method.
func (b *OperationBroker) Subscribe(opID string) (<-chan brokerEvent, func()) {
	ch := make(chan brokerEvent, 32)
	b.mu.Lock()
	if b.subs[opID] == nil {
		b.subs[opID] = make(map[chan brokerEvent]struct{})
	}
	b.subs[opID][ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if m, ok := b.subs[opID]; ok {
			delete(m, ch)
			if len(m) == 0 {
				delete(b.subs, opID)
			}
		}
		b.mu.Unlock()
	}
}

// Publish fans out an operation event; opTerminal indicates whether the parent operation itself has reached a terminal state.
func (b *OperationBroker) Publish(ev *sigilsv1.OperationEvent, opTerminal bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	msg := brokerEvent{ev: ev, opTerminal: opTerminal}
	for ch := range b.subs[ev.GetOperationId()] {
		select {
		case ch <- msg:
		default:
		}
	}
}

// OpAccessFunc authorizes access to an operation (scoping executor-worker progress
// callbacks and GetOperation calls to the assigned executor identity and authorized
// clusters). Callers pass the active store (e.g. transaction store inside WithTx) so
// policy lookups reuse the held connection instead of stalling a saturated pool.
type OpAccessFunc func(ctx context.Context, s store.Store, op *store.Operation, action string) error

// OperationsHandler implements sigilsv1connect.OperationsServiceHandler.
type OperationsHandler struct {
	store            store.Store
	engine           *talos.Engine
	executor         plugin.Executor
	executorIssuer   string
	executorSubject  string
	broker           *OperationBroker
	callbackEndpoint string
	opAccess         OpAccessFunc
}

// NewOperationsHandler constructs or executes NewOperationsHandler.
func NewOperationsHandler(s store.Store, engine *talos.Engine, exec plugin.Executor, broker *OperationBroker, callbackEndpoint string) *OperationsHandler {
	if broker == nil {
		broker = NewOperationBroker()
	}
	return &OperationsHandler{
		store:            s,
		engine:           engine,
		executor:         exec,
		broker:           broker,
		callbackEndpoint: callbackEndpoint,
	}
}

// SetOpAccess installs an operation-level authorization hook for progress callbacks and reads.
func (h *OperationsHandler) SetOpAccess(fn OpAccessFunc) {
	h.opAccess = fn
}

// SetExecutorIdentity records the principal identity (issuer and subject) bound to
// operations dispatched to the configured executor so callbacks verify ownership.
func (h *OperationsHandler) SetExecutorIdentity(issuer, subject string) {
	h.executorIssuer = issuer
	h.executorSubject = subject
}

// SetExecutor handles the SetExecutor ConnectRPC method.
func (h *OperationsHandler) SetExecutor(exec plugin.Executor) {
	h.executor = exec
}

// Broker handles the Broker ConnectRPC method.
func (h *OperationsHandler) Broker() *OperationBroker {
	return h.broker
}

func initOpProgress(machineIDs []string, dryRun bool) map[string]any {
	states := make(map[string]any, len(machineIDs))
	for _, id := range machineIDs {
		states[id] = "PENDING"
	}
	return map[string]any{
		"dry_run":        dryRun,
		"machine_states": states,
	}
}

func (h *OperationsHandler) dispatch(ctx context.Context, op *store.Operation, execReq *pluginv1.StartOperationRequest) (*store.Operation, error) {
	if op.Progress == nil {
		op.Progress = initOpProgress(op.MachineIDs, execReq.GetDryRun())
	} else {
		if _, ok := op.Progress["dry_run"]; !ok {
			op.Progress["dry_run"] = execReq.GetDryRun()
		}
		if _, ok := op.Progress["machine_states"]; !ok {
			states := make(map[string]any, len(op.MachineIDs))
			for _, id := range op.MachineIDs {
				states[id] = "PENDING"
			}
			op.Progress["machine_states"] = states
		}
	}
	if h.executorSubject != "" || h.executorIssuer != "" {
		op.Progress["assigned_executor"] = map[string]any{
			"issuer":  h.executorIssuer,
			"subject": h.executorSubject,
		}
	}
	if err := h.store.CreateOperation(ctx, op); err != nil {
		return nil, toConnectErr(err)
	}
	if h.executor != nil {
		// Pass ONLY IDs and operational intent — NEVER secrets.Bundle or CA keys (S-0008 R3).
		execReq.OperationId = op.ID
		execReq.CallbackEndpoint = h.callbackEndpoint
		resp, err := h.executor.StartOperation(ctx, execReq)
		if err != nil {
			_ = h.store.WithTx(ctx, func(tx store.Store) error {
				cur, gErr := tx.GetOperationForUpdate(ctx, op.ID)
				if gErr != nil {
					return gErr
				}
				if !isTerminalStatus(cur.Status) {
					cur.Status = "FAILED"
					cur.ErrorMessage = err.Error()
					return tx.UpdateOperation(ctx, cur)
				}
				return nil
			})
			return nil, toConnectErr(err)
		}
		// Atomically attach external execution IDs and transition PENDING -> RUNNING without
		// overwriting terminal status or progress reported concurrently by a fast executor.
		updated, err := h.store.AttachOperationExecution(ctx, op.ID, resp.GetExternalExecutionId(), resp.GetExternalRunId())
		if err != nil {
			return nil, toConnectErr(err)
		}
		op = updated
	}
	return op, nil
}

// ApplyMachineConfig handles the ApplyMachineConfig ConnectRPC method.
func (h *OperationsHandler) ApplyMachineConfig(ctx context.Context, req *connect.Request[sigilsv1.ApplyMachineConfigRequest]) (*connect.Response[sigilsv1.ApplyMachineConfigResponse], error) {
	m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("machine is not assigned to a cluster"))
	}
	res, err := h.engine.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	if !req.Msg.GetDryRun() {
		m.DesiredConfigHash = res.DesiredConfigHash
		m.SyncStatus = "applying"
		_ = h.store.UpdateMachine(ctx, m)
	}

	mode := req.Msg.GetApplyMode()
	if mode == "" {
		mode = "AUTO"
	}
	op := &store.Operation{
		Kind:              "APPLY_CONFIG",
		ClusterID:         *m.ClusterID,
		MachineIDs:        []string{m.ID},
		DesiredConfigHash: res.DesiredConfigHash,
		ApplyMode:         mode,
		Status:            "PENDING",
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:                    "APPLY_CONFIG",
		ClusterId:               *m.ClusterID,
		MachineIds:              []string{m.ID},
		DesiredConfigHash:       res.DesiredConfigHash,
		ApplyMode:               mode,
		TryTimeoutSeconds:       req.Msg.GetTryTimeoutSeconds(),
		InsecureMaintenanceMode: req.Msg.GetInsecureMaintenanceMode(),
		DryRun:                  req.Msg.GetDryRun(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.ApplyMachineConfigResponse{Operation: protoOperation(op)}), nil
}

// BootstrapCluster handles the BootstrapCluster ConnectRPC method.
func (h *OperationsHandler) BootstrapCluster(ctx context.Context, req *connect.Request[sigilsv1.BootstrapClusterRequest]) (*connect.Response[sigilsv1.BootstrapClusterResponse], error) {
	if _, err := h.store.GetCluster(ctx, req.Msg.GetClusterId()); err != nil {
		return nil, toConnectErr(err)
	}
	machineIDs := []string{}
	if req.Msg.GetMachineId() != "" {
		machineIDs = append(machineIDs, req.Msg.GetMachineId())
	} else {
		ms, _ := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: req.Msg.GetClusterId()})
		for _, m := range ms {
			if m.Role == "controlplane" {
				machineIDs = append(machineIDs, m.ID)
				break
			}
		}
	}
	op := &store.Operation{
		Kind:       "BOOTSTRAP_CLUSTER",
		ClusterID:  req.Msg.GetClusterId(),
		MachineIDs: machineIDs,
		Status:     "PENDING",
	}
	op, err := h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:       "BOOTSTRAP_CLUSTER",
		ClusterId:  req.Msg.GetClusterId(),
		MachineIds: machineIDs,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.BootstrapClusterResponse{Operation: protoOperation(op)}), nil
}

// ReconcileCluster handles the ReconcileCluster ConnectRPC method.
func (h *OperationsHandler) ReconcileCluster(ctx context.Context, req *connect.Request[sigilsv1.ReconcileClusterRequest]) (*connect.Response[sigilsv1.ReconcileClusterResponse], error) {
	ms, err := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: req.Msg.GetClusterId()})
	if err != nil {
		return nil, toConnectErr(err)
	}
	ids := make([]string, 0, len(ms))
	for _, m := range ms {
		ids = append(ids, m.ID)
	}
	op := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  req.Msg.GetClusterId(),
		MachineIDs: ids,
		ApplyMode:  req.Msg.GetApplyMode(),
		Status:     "PENDING",
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:       "APPLY_CONFIG",
		ClusterId:  req.Msg.GetClusterId(),
		MachineIds: ids,
		ApplyMode:  req.Msg.GetApplyMode(),
		DryRun:     req.Msg.GetDryRun(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.ReconcileClusterResponse{Operation: protoOperation(op)}), nil
}

// DecommissionMachine handles the DecommissionMachine ConnectRPC method.
func (h *OperationsHandler) DecommissionMachine(ctx context.Context, req *connect.Request[sigilsv1.DecommissionMachineRequest]) (*connect.Response[sigilsv1.DecommissionMachineResponse], error) {
	m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if !req.Msg.GetForce() && (m.ClusterLocked || (m.ManagedBy != "" && m.ManagedBy != "sigils")) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, store.ErrOwnershipLocked)
	}
	clusterID := derefStr(m.ClusterID)
	op := &store.Operation{
		Kind:       "DECOMMISSION_MACHINE",
		ClusterID:  clusterID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:       "DECOMMISSION_MACHINE",
		ClusterId:  clusterID,
		MachineIds: []string{m.ID},
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.DecommissionMachineResponse{Operation: protoOperation(op)}), nil
}

// MoveMachine handles the MoveMachine ConnectRPC method.
func (h *OperationsHandler) MoveMachine(ctx context.Context, req *connect.Request[sigilsv1.MoveMachineRequest]) (*connect.Response[sigilsv1.MoveMachineResponse], error) {
	m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if !req.Msg.GetForce() && (m.ClusterLocked || (m.ManagedBy != "" && m.ManagedBy != "sigils")) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, store.ErrOwnershipLocked)
	}
	sourceClusterID := derefStr(m.ClusterID)
	sourceRole := m.Role
	targetClusterID := req.Msg.GetTargetClusterId()
	targetRole := req.Msg.GetTargetRole()
	if targetClusterID != "" {
		if _, err := h.store.GetCluster(ctx, targetClusterID); err != nil {
			return nil, toConnectErr(err)
		}
	}

	// Preserve source identity and role in the operation so executors reset the source node
	// with source cluster credentials BEFORE transitioning membership to the destination cluster.
	moveMeta := map[string]any{
		"source_cluster_id": sourceClusterID,
		"source_role":       sourceRole,
		"target_cluster_id": targetClusterID,
		"target_role":       targetRole,
		"force":             req.Msg.GetForce(),
	}
	if len(req.Msg.GetUpdatedManualLabels()) > 0 {
		labels := make(map[string]any, len(req.Msg.GetUpdatedManualLabels()))
		for k, v := range req.Msg.GetUpdatedManualLabels() {
			labels[k] = v
		}
		moveMeta["updated_manual_labels"] = labels
	}

	// When no live executor is attached (metadata-only mode), apply the membership transition directly.
	if h.executor == nil {
		if len(req.Msg.GetUpdatedManualLabels()) > 0 {
			if err := h.store.WithTx(ctx, func(tx store.Store) error {
				cur, err := tx.GetMachine(ctx, m.ID)
				if err != nil {
					return err
				}
				if cur.ManualLabels == nil {
					cur.ManualLabels = map[string]string{}
				}
				maps.Copy(cur.ManualLabels, req.Msg.GetUpdatedManualLabels())
				if err := tx.UpdateMachine(ctx, cur); err != nil {
					return err
				}
				return inventory.ReconcileMachineMembership(ctx, tx, cur, req.Msg.GetForce())
			}); err != nil {
				return nil, toConnectErr(err)
			}
		} else if targetClusterID != "" {
			if err := h.store.WithTx(ctx, func(tx store.Store) error {
				cur, err := tx.GetMachine(ctx, m.ID)
				if err != nil {
					return err
				}
				cur.ClusterID = &targetClusterID
				if targetRole != "" {
					cur.Role = targetRole
				}
				return tx.UpdateMachine(ctx, cur)
			}); err != nil {
				return nil, toConnectErr(err)
			}
		}
	}

	progress := initOpProgress([]string{m.ID}, false)
	progress["move"] = moveMeta

	op := &store.Operation{
		Kind:       "MOVE_MACHINE",
		ClusterID:  targetClusterID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
		Progress:   progress,
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:                    "MOVE_MACHINE",
		ClusterId:               targetClusterID,
		MachineIds:              []string{m.ID},
		InsecureMaintenanceMode: true,
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.MoveMachineResponse{Operation: protoOperation(op)}), nil
}

// UpgradeTalos handles the UpgradeTalos ConnectRPC method.
func (h *OperationsHandler) UpgradeTalos(ctx context.Context, req *connect.Request[sigilsv1.UpgradeTalosRequest]) (*connect.Response[sigilsv1.UpgradeTalosResponse], error) {
	c, err := h.store.GetCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetTargetTalosVersion() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_talos_version is required"))
	}
	ms, err := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return nil, toConnectErr(err)
	}
	// Order control-plane nodes first, then workers, and pre-resolve each machine's
	// hardware-matched installer image for the requested target_talos_version WITHOUT
	// opening secrets.Bundle or returning machine YAML (S-0006 R1, S-0008 R3).
	var cpMachines, workerMachines []*store.Machine
	for _, m := range ms {
		if m.Role == "controlplane" {
			cpMachines = append(cpMachines, m)
		} else {
			workerMachines = append(workerMachines, m)
		}
	}
	ordered := make([]*store.Machine, 0, len(ms))
	ordered = append(ordered, cpMachines...)
	ordered = append(ordered, workerMachines...)
	ids := make([]string, 0, len(ordered))
	upgradeTargets := make(map[string]any, len(ordered))
	for _, m := range ordered {
		ids = append(ids, m.ID)
		resolved, rErr := h.engine.ResolveMachineUpgradeTarget(ctx, m.ID, req.Msg.GetTargetTalosVersion())
		if rErr != nil {
			return nil, toConnectErr(rErr)
		}
		upgradeTargets[m.ID] = map[string]any{
			"installer_image": resolved.InstallerImage,
			"schematic_id":    resolved.SchematicID,
			"target_version":  req.Msg.GetTargetTalosVersion(),
		}
	}
	progress := initOpProgress(ids, req.Msg.GetDryRun())
	progress["upgrade_targets"] = upgradeTargets
	progress["previous_version"] = c.TalosVersion
	op := &store.Operation{
		Kind:              "UPGRADE_TALOS",
		ClusterID:         c.ID,
		MachineIDs:        ids,
		TargetVersion:     req.Msg.GetTargetTalosVersion(),
		FailureDomainKind: req.Msg.GetFailureDomainKind(),
		Status:            "PENDING",
		Progress:          progress,
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:                    "UPGRADE_TALOS",
		ClusterId:               c.ID,
		MachineIds:              ids,
		TargetVersion:           req.Msg.GetTargetTalosVersion(),
		FailureDomainKind:       req.Msg.GetFailureDomainKind(),
		MaxConcurrencyPerDomain: req.Msg.GetMaxConcurrencyPerDomain(),
		DryRun:                  req.Msg.GetDryRun(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.UpgradeTalosResponse{Operation: protoOperation(op)}), nil
}

// UpgradeKubernetes handles the UpgradeKubernetes ConnectRPC method.
func (h *OperationsHandler) UpgradeKubernetes(ctx context.Context, req *connect.Request[sigilsv1.UpgradeKubernetesRequest]) (*connect.Response[sigilsv1.UpgradeKubernetesResponse], error) {
	c, err := h.store.GetCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetTargetK8SVersion() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_k8s_version is required"))
	}
	ms, err := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return nil, toConnectErr(err)
	}
	ids := make([]string, 0, len(ms))
	for _, m := range ms {
		ids = append(ids, m.ID)
	}
	progress := initOpProgress(ids, req.Msg.GetDryRun())
	progress["previous_version"] = c.KubernetesVersion
	op := &store.Operation{
		Kind:          "UPGRADE_KUBERNETES",
		ClusterID:     c.ID,
		MachineIDs:    ids,
		TargetVersion: req.Msg.GetTargetK8SVersion(),
		Status:        "PENDING",
		Progress:      progress,
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:          "UPGRADE_KUBERNETES",
		ClusterId:     c.ID,
		MachineIds:    ids,
		TargetVersion: req.Msg.GetTargetK8SVersion(),
		DryRun:        req.Msg.GetDryRun(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.UpgradeKubernetesResponse{Operation: protoOperation(op)}), nil
}

// ReportOperationProgress handles the ReportOperationProgress ConnectRPC method.
func (h *OperationsHandler) ReportOperationProgress(ctx context.Context, req *connect.Request[sigilsv1.ReportOperationProgressRequest]) (*connect.Response[sigilsv1.ReportOperationProgressResponse], error) {
	var (
		op             *store.Operation
		idempotentNoop bool
	)
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		var err error
		op, err = tx.GetOperationForUpdate(ctx, req.Msg.GetOperationId())
		if err != nil {
			return err
		}
		if h.opAccess != nil {
			if err := h.opAccess(ctx, tx, op, "report:"+req.Msg.GetStep()); err != nil {
				return err
			}
		}
		if op.Progress == nil {
			op.Progress = initOpProgress(op.MachineIDs, false)
		}
		dryRun, _ := op.Progress["dry_run"].(bool)

		machineID := req.Msg.GetMachineId()
		reportedStatus := req.Msg.GetStatus()

		// Validate machine membership strictly on every machine-specific report, including
		// when op.MachineIDs is empty (e.g. reconciling an empty cluster).
		if machineID != "" && !containsString(op.MachineIDs, machineID) {
			return fmt.Errorf("%w: machine %q does not belong to operation %q", store.ErrInvalidArgument, machineID, op.ID)
		}

		// Terminal operations are immutable: retried callbacks matching the terminal status
		// are idempotent no-ops (preventing delayed retries from mutating machine or cluster
		// state), while conflicting status transitions are rejected.
		wasTerminal := isTerminalStatus(op.Status)
		if wasTerminal {
			if reportedStatus != "" && reportedStatus != op.Status {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("operation %s is already terminal (%s)", op.ID, op.Status))
			}
			idempotentNoop = true
			return nil
		}

		if req.Msg.GetErrorMessage() != "" {
			op.ErrorMessage = req.Msg.GetErrorMessage()
		}

		if machineID != "" {
			op.Progress[machineID] = map[string]any{
				"status":  reportedStatus,
				"step":    req.Msg.GetStep(),
				"message": req.Msg.GetMessage(),
			}
			states := machineStatesMap(op)
			if reportedStatus != "" {
				states[machineID] = reportedStatus
			}
			op.Progress["machine_states"] = states

			// Compute aggregate parent operation status from all tracked machines instead of
			// letting a single machine's completion mark a multi-machine operation SUCCEEDED.
			op.Status = computeAggregateOpStatus(op.MachineIDs, states, op.Status)

			// Never persist applied state or observed versions on dry runs.
			if !dryRun {
				if m, err := tx.GetMachine(ctx, machineID); err == nil {
					if req.Msg.GetAppliedConfigHash() != "" {
						m.AppliedConfigHash = req.Msg.GetAppliedConfigHash()
					}
					if req.Msg.GetObservedTalosVersion() != "" {
						m.ObservedTalosVersion = req.Msg.GetObservedTalosVersion()
					}
					if req.Msg.GetObservedK8SVersion() != "" {
						m.ObservedK8sVersion = req.Msg.GetObservedK8SVersion()
					}
					if req.Msg.GetObservedSchematicId() != "" {
						m.ObservedSchematicID = req.Msg.GetObservedSchematicId()
					}
					switch reportedStatus {
					case "SUCCEEDED":
						m.SyncStatus = "in_sync"
					case "FAILED":
						m.SyncStatus = "apply_failed"
					case "RUNNING":
						m.SyncStatus = "applying"
					}
					if err := tx.UpdateMachine(ctx, m); err != nil {
						return err
					}
				}
			}
		} else if reportedStatus != "" {
			// Operation-level status transition: never overwrite a failed/cancelled machine
			// with SUCCEEDED, and for multi-machine ops that track per-machine states, do not
			// promote to SUCCEEDED while any machine is still incomplete unless it is a
			// cluster-level operation (e.g. UPGRADE_KUBERNETES) with no per-machine reports.
			states := machineStatesMap(op)
			if reportedStatus == "SUCCEEDED" && hasIncompleteTrackedMachines(op, states) {
				op.Status = computeAggregateOpStatus(op.MachineIDs, states, op.Status)
			} else {
				op.Status = reportedStatus
			}
		}

		// Atomically advance only the target version column conditioned on previous_version
		// so concurrent or delayed upgrades never overwrite a newer cluster version or any
		// unrelated cluster fields.
		versionApplied, _ := op.Progress["version_applied"].(bool)
		if !dryRun && !wasTerminal && !versionApplied && op.Status == "SUCCEEDED" && op.ClusterID != "" && op.TargetVersion != "" {
			prevVersion, _ := op.Progress["previous_version"].(string)
			if prevVersion != "" && prevVersion != op.TargetVersion {
				switch op.Kind {
				case "UPGRADE_TALOS":
					swapped, uErr := tx.CompareAndSwapClusterTalosVersion(ctx, op.ClusterID, prevVersion, op.TargetVersion)
					if uErr != nil {
						return uErr
					}
					op.Progress["version_applied"] = swapped
				case "UPGRADE_KUBERNETES":
					swapped, uErr := tx.CompareAndSwapClusterKubernetesVersion(ctx, op.ClusterID, prevVersion, op.TargetVersion)
					if uErr != nil {
						return uErr
					}
					op.Progress["version_applied"] = swapped
				}
			}
		}
		return tx.UpdateOperation(ctx, op)
	}); err != nil {
		return nil, toConnectErr(err)
	}

	if !idempotentNoop {
		h.broker.Publish(&sigilsv1.OperationEvent{
			OperationId:          op.ID,
			MachineId:            req.Msg.GetMachineId(),
			Status:               req.Msg.GetStatus(),
			Step:                 req.Msg.GetStep(),
			Message:              req.Msg.GetMessage(),
			AppliedConfigHash:    req.Msg.GetAppliedConfigHash(),
			ObservedTalosVersion: req.Msg.GetObservedTalosVersion(),
			ObservedK8SVersion:   req.Msg.GetObservedK8SVersion(),
			ObservedSchematicId:  req.Msg.GetObservedSchematicId(),
			Timestamp:            timestamppb.New(time.Now().UTC()),
		}, isTerminalStatus(op.Status))
	}

	return connect.NewResponse(&sigilsv1.ReportOperationProgressResponse{Operation: protoOperation(op)}), nil
}

func containsString(list []string, target string) bool {
	return slices.Contains(list, target)
}

func machineStatesMap(op *store.Operation) map[string]any {
	if raw, ok := op.Progress["machine_states"].(map[string]any); ok {
		return raw
	}
	out := make(map[string]any, len(op.MachineIDs))
	for _, id := range op.MachineIDs {
		out[id] = "PENDING"
	}
	return out
}

func computeAggregateOpStatus(machineIDs []string, states map[string]any, fallback string) string {
	if len(machineIDs) == 0 {
		return fallback
	}
	allSucceeded := true
	hasCancelled := false
	for _, id := range machineIDs {
		st, _ := states[id].(string)
		switch st {
		case "FAILED":
			return "FAILED"
		case "CANCELLED":
			hasCancelled = true
			allSucceeded = false
		case "SUCCEEDED":
			// continue checking remaining machines
		default:
			allSucceeded = false
		}
	}
	if hasCancelled {
		return "CANCELLED"
	}
	if allSucceeded {
		return "SUCCEEDED"
	}
	return "RUNNING"
}

func hasIncompleteTrackedMachines(op *store.Operation, states map[string]any) bool {
	if len(op.MachineIDs) == 0 || op.Kind == "UPGRADE_KUBERNETES" {
		return false
	}
	dryRun, _ := op.Progress["dry_run"].(bool)
	if dryRun {
		return false
	}
	for _, id := range op.MachineIDs {
		st, _ := states[id].(string)
		if st != "SUCCEEDED" {
			return true
		}
	}
	return false
}

// GetOperation handles the GetOperation ConnectRPC method.
func (h *OperationsHandler) GetOperation(ctx context.Context, req *connect.Request[sigilsv1.GetOperationRequest]) (*connect.Response[sigilsv1.GetOperationResponse], error) {
	op, err := h.store.GetOperation(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if h.opAccess != nil {
		if err := h.opAccess(ctx, h.store, op, "get"); err != nil {
			return nil, toConnectErr(err)
		}
	}
	return connect.NewResponse(&sigilsv1.GetOperationResponse{Operation: protoOperation(op)}), nil
}

// ListOperations handles the ListOperations ConnectRPC method.
func (h *OperationsHandler) ListOperations(ctx context.Context, req *connect.Request[sigilsv1.ListOperationsRequest]) (*connect.Response[sigilsv1.ListOperationsResponse], error) {
	ops, err := h.store.ListOperations(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListOperationsResponse{}
	for _, op := range ops {
		resp.Operations = append(resp.Operations, protoOperation(op))
	}
	return connect.NewResponse(resp), nil
}

// WatchOperation handles the WatchOperation ConnectRPC method.
func (h *OperationsHandler) WatchOperation(ctx context.Context, req *connect.Request[sigilsv1.WatchOperationRequest], stream *connect.ServerStream[sigilsv1.WatchOperationResponse]) error {
	op, err := h.store.GetOperation(ctx, req.Msg.GetId())
	if err != nil {
		return toConnectErr(err)
	}
	ch, unsub := h.broker.Subscribe(op.ID)
	defer unsub()

	// Send initial snapshot event.
	if err := stream.Send(&sigilsv1.WatchOperationResponse{
		Event: &sigilsv1.OperationEvent{
			OperationId: op.ID,
			Status:      op.Status,
			Step:        "snapshot",
			Message:     fmt.Sprintf("operation %s status=%s", op.Kind, op.Status),
			Timestamp:   timestamppb.New(op.UpdatedAt),
		},
	}); err != nil {
		return err
	}
	if isTerminalStatus(op.Status) {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg := <-ch:
			if err := stream.Send(&sigilsv1.WatchOperationResponse{Event: msg.ev}); err != nil {
				return err
			}
			if msg.opTerminal {
				return nil
			}
		}
	}
}

func isTerminalStatus(status string) bool {
	return status == "SUCCEEDED" || status == "FAILED" || status == "CANCELLED"
}
