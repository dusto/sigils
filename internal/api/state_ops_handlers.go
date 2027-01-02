package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions/catalog"
)

// StateHandler implements sigilsv1connect.StateServiceHandler.
type StateHandler struct {
	mgr      *state.Manager
	km       sigilscrypto.KeyManager
	versions *catalog.Catalog
}

// SetVersionCatalog lets ImportState republish the resolved default after a snapshot
// brings in manual releases or a pinned default (S-0014 R4).
func (h *StateHandler) SetVersionCatalog(c *catalog.Catalog) {
	if c != nil {
		h.versions = c
	}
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
	if res.Applied && h.versions != nil {
		if _, err := h.versions.Refresh(ctx, catalog.CauseAPI); err != nil {
			return nil, toConnectErr(err)
		}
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

const maxOperationSubscriberQueue = 128

type brokerEvent struct {
	ev         *sigilsv1.OperationEvent
	opTerminal bool
}

type operationSubscriber struct {
	mu       sync.Mutex
	queue    []brokerEvent
	overflow bool
	terminal *brokerEvent
	notifyCh chan struct{}
	closed   bool
}

func (s *operationSubscriber) enqueue(msg brokerEvent) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if msg.opTerminal {
		// Terminal events are NEVER dropped, even under heavy burst overflow.
		cp := msg
		s.terminal = &cp
	}
	if len(s.queue) < maxOperationSubscriberQueue {
		s.queue = append(s.queue, msg)
	} else {
		// Record overflow so WatchOperation re-syncs authoritative state from Store.
		s.overflow = true
	}
	s.mu.Unlock()
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *operationSubscriber) drain() (events []brokerEvent, overflow bool, terminal *brokerEvent) {
	s.mu.Lock()
	events = s.queue
	s.queue = nil
	overflow = s.overflow
	s.overflow = false
	terminal = s.terminal
	s.mu.Unlock()
	return events, overflow, terminal
}

// OperationBroker fans out OperationEvent updates to active WatchOperation streams
// with lossless terminal delivery, overflow recovery signaling, and clean shutdown broadcast (S-0013 R1).
type OperationBroker struct {
	mu        sync.RWMutex
	subs      map[string]map[*operationSubscriber]struct{}
	closeOnce sync.Once
	doneCh    chan struct{}
}

// NewOperationBroker constructs or executes NewOperationBroker.
func NewOperationBroker() *OperationBroker {
	return &OperationBroker{
		subs:   make(map[string]map[*operationSubscriber]struct{}),
		doneCh: make(chan struct{}),
	}
}

// Close signals all active WatchOperation streams to terminate cleanly during graceful shutdown.
func (b *OperationBroker) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		close(b.doneCh)
	})
}

// Done returns a channel closed when the broker is shutting down.
func (b *OperationBroker) Done() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.doneCh
}

// Subscribe registers a lossless-terminal subscriber for opID.
func (b *OperationBroker) Subscribe(opID string) (*operationSubscriber, func()) {
	sub := &operationSubscriber{
		notifyCh: make(chan struct{}, 1),
	}
	b.mu.Lock()
	if b.subs[opID] == nil {
		b.subs[opID] = make(map[*operationSubscriber]struct{})
	}
	b.subs[opID][sub] = struct{}{}
	b.mu.Unlock()
	return sub, func() {
		b.mu.Lock()
		if m, ok := b.subs[opID]; ok {
			delete(m, sub)
			if len(m) == 0 {
				delete(b.subs, opID)
			}
		}
		b.mu.Unlock()
		sub.mu.Lock()
		sub.closed = true
		sub.mu.Unlock()
	}
}

// Publish fans out an operation event; opTerminal indicates whether the parent operation itself has reached a terminal state.
func (b *OperationBroker) Publish(ev *sigilsv1.OperationEvent, opTerminal bool) {
	b.mu.RLock()
	subs := make([]*operationSubscriber, 0, len(b.subs[ev.GetOperationId()]))
	for sub := range b.subs[ev.GetOperationId()] {
		subs = append(subs, sub)
	}
	b.mu.RUnlock()

	msg := brokerEvent{ev: ev, opTerminal: opTerminal}
	for _, sub := range subs {
		sub.enqueue(msg)
	}
}

// OpAccessFunc authorizes access to an operation (scoping executor-worker progress
// callbacks and GetOperation calls to the assigned executor identity and authorized
// clusters). Callers pass the active store (e.g. transaction store inside WithTx) so
// policy lookups reuse the held connection instead of stalling a saturated pool.
type OpAccessFunc func(ctx context.Context, s store.Store, op *store.Operation, action string) error

const defaultLocalOpLeaseTimeout = 10 * time.Minute

// OperationsHandler implements sigilsv1connect.OperationsServiceHandler.
type OperationsHandler struct {
	store               store.Store
	engine              *talos.Engine
	execMu              sync.RWMutex
	executor            plugin.Executor
	remoteExecutor      bool
	executorIssuer      string
	executorSubject     string
	broker              *OperationBroker
	callbackEndpoint    string
	opAccess            OpAccessFunc
	localOpLeaseTimeout time.Duration
	versions            *catalog.Catalog
	ctrlMu              sync.Mutex
	rolloutCtrl         *rollout.Controller
}

// NewOperationsHandler constructs or executes NewOperationsHandler.
func NewOperationsHandler(s store.Store, engine *talos.Engine, exec plugin.Executor, broker *OperationBroker, callbackEndpoint string) *OperationsHandler {
	if broker == nil {
		broker = NewOperationBroker()
	}
	return &OperationsHandler{
		store:               s,
		engine:              engine,
		executor:            exec,
		broker:              broker,
		callbackEndpoint:    callbackEndpoint,
		localOpLeaseTimeout: defaultLocalOpLeaseTimeout,
		versions:            catalog.New(s, nil, nil),
	}
}

// SetVersionCatalog sets the catalog used to validate upgrade targets (S-0014).
func (h *OperationsHandler) SetVersionCatalog(c *catalog.Catalog) {
	if c != nil {
		h.versions = c
	}
}

// SetLocalOpLeaseTimeout configures the lease expiration threshold before an UNKNOWN local
// or unattached PENDING operation is considered orphaned during status polling.
func (h *OperationsHandler) SetLocalOpLeaseTimeout(d time.Duration) {
	if d > 0 {
		h.localOpLeaseTimeout = d
	}
}

// SetOpAccess installs an operation-level authorization hook for progress callbacks and reads.
func (h *OperationsHandler) SetOpAccess(fn OpAccessFunc) {
	h.opAccess = fn
}

// ConfigureExecutor atomically updates the executor instance, remote flag, and callback identity (S-0013 R3).
func (h *OperationsHandler) ConfigureExecutor(exec plugin.Executor, remote bool, issuer, subject string) {
	h.execMu.Lock()
	h.executor = exec
	h.remoteExecutor = remote
	h.executorIssuer = issuer
	h.executorSubject = subject
	h.execMu.Unlock()
}

// SetExecutorIdentity records the principal identity (issuer and subject) bound to
// operations dispatched to the configured executor so callbacks verify ownership.
func (h *OperationsHandler) SetExecutorIdentity(issuer, subject string) {
	h.execMu.Lock()
	h.executorIssuer = issuer
	h.executorSubject = subject
	h.execMu.Unlock()
}

// SetExecutor handles the SetExecutor ConnectRPC method.
func (h *OperationsHandler) SetExecutor(exec plugin.Executor) {
	h.execMu.Lock()
	h.executor = exec
	h.execMu.Unlock()
}

// SetRemoteExecutor marks whether the attached executor is an external/remote executor
// (which cannot retrieve control-plane configs containing issuing CA private keys per S-0008 R3).
func (h *OperationsHandler) SetRemoteExecutor(remote bool) {
	h.execMu.Lock()
	h.remoteExecutor = remote
	h.execMu.Unlock()
}

type executorSnapshot struct {
	exec    plugin.Executor
	remote  bool
	issuer  string
	subject string
}

func (s executorSnapshot) isRemote() bool {
	if s.remote {
		return true
	}
	return s.exec != nil && s.issuer != "" && s.issuer != "sigils:internal"
}

func (h *OperationsHandler) snapshotExecutor() executorSnapshot {
	h.execMu.RLock()
	snap := executorSnapshot{
		exec:    h.executor,
		remote:  h.remoteExecutor,
		issuer:  h.executorIssuer,
		subject: h.executorSubject,
	}
	h.execMu.RUnlock()
	return snap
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

func (h *OperationsHandler) prepareOperation(op *store.Operation, execReq *pluginv1.StartOperationRequest, snap executorSnapshot) {
	if op.ID == "" {
		op.ID = uuid.NewString()
	}
	if op.Progress == nil {
		op.Progress = map[string]any{}
	}
	if execReq != nil {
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
	if snap.subject != "" || snap.issuer != "" {
		op.Progress["assigned_executor"] = map[string]any{
			"issuer":  snap.issuer,
			"subject": snap.subject,
		}
	}
}

func (h *OperationsHandler) dispatch(ctx context.Context, op *store.Operation, execReq *pluginv1.StartOperationRequest) (*store.Operation, error) {
	return h.dispatchWithSnapshot(ctx, op, execReq, h.snapshotExecutor())
}

func (h *OperationsHandler) dispatchWithSnapshot(ctx context.Context, op *store.Operation, execReq *pluginv1.StartOperationRequest, snap executorSnapshot) (*store.Operation, error) {
	h.prepareOperation(op, execReq, snap)
	if err := h.store.CreateOperation(ctx, op); err != nil {
		return nil, toConnectErr(err)
	}
	return h.dispatchPersisted(ctx, op, execReq, snap)
}

func (h *OperationsHandler) dispatchPersisted(ctx context.Context, op *store.Operation, execReq *pluginv1.StartOperationRequest, snap executorSnapshot) (*store.Operation, error) {
	if snap.exec != nil {
		// Pass ONLY IDs and operational intent — NEVER secrets.Bundle or CA keys (S-0008 R3).
		execReq.OperationId = op.ID
		execReq.CallbackEndpoint = h.callbackEndpoint
		resp, err := snap.exec.StartOperation(ctx, execReq)
		if err != nil {
			_ = h.store.WithTx(ctx, func(tx store.Store) error {
				cur, gErr := tx.GetOperationForUpdate(ctx, op.ID)
				if gErr != nil {
					return gErr
				}
				if !isTerminalStatus(cur.Status) {
					cur.Status = "FAILED"
					cur.ErrorMessage = err.Error()
					if _, relErr := releaseOwnedMachinesOnTerminalOp(ctx, tx, cur, "FAILED"); relErr != nil {
						return relErr
					}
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

	mode := req.Msg.GetApplyMode()
	if mode == "" {
		mode = "AUTO"
	}
	op := &store.Operation{
		ID:                uuid.NewString(),
		Kind:              "APPLY_CONFIG",
		ClusterID:         *m.ClusterID,
		MachineIDs:        []string{m.ID},
		DesiredConfigHash: res.DesiredConfigHash,
		ApplyMode:         mode,
		Status:            "PENDING",
	}
	execReq := &pluginv1.StartOperationRequest{
		Kind:                    "APPLY_CONFIG",
		ClusterId:               *m.ClusterID,
		MachineIds:              []string{m.ID},
		DesiredConfigHash:       res.DesiredConfigHash,
		ApplyMode:               mode,
		TryTimeoutSeconds:       req.Msg.GetTryTimeoutSeconds(),
		InsecureMaintenanceMode: req.Msg.GetInsecureMaintenanceMode(),
		DryRun:                  req.Msg.GetDryRun(),
	}
	execSnap := h.snapshotExecutor()
	if !req.Msg.GetDryRun() {
		h.prepareOperation(op, execReq, execSnap)
		// Atomically claim machine ownership and persist the Operation in one transaction so
		// only this operation can release the claim and concurrent applies are rejected.
		if err := h.store.WithTx(ctx, func(tx store.Store) error {
			fresh, gErr := tx.GetMachine(ctx, m.ID)
			if gErr != nil {
				return gErr
			}
			if fresh.SyncStatus == "applying" {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q is already applying", fresh.Name))
			}
			// Unconditionally record fresh.SyncStatus on every attempt so a retried
			// serializable transaction (e.g. PostgreSQL 40001) never retains a stale
			// status captured during an aborted earlier attempt.
			setPreviousSyncStatus(op, fresh.ID, fresh.SyncStatus)
			fresh.DesiredConfigHash = res.DesiredConfigHash
			fresh.SyncStatus = "applying"
			fresh.ApplyingOwner = store.ApplyOwnerOperation(op.ID)
			fresh.OperationGeneration++
			setMachineOperationGeneration(op, fresh.ID, fresh.OperationGeneration)
			if uErr := tx.UpdateMachine(ctx, fresh); uErr != nil {
				return uErr
			}
			return tx.CreateOperation(ctx, op)
		}); err != nil {
			return nil, toConnectErr(err)
		}
		op, err = h.dispatchPersisted(ctx, op, execReq, execSnap)
	} else {
		op, err = h.dispatchWithSnapshot(ctx, op, execReq, execSnap)
	}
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
	machineGens := map[string]any{}
	if req.Msg.GetMachineId() != "" {
		machineIDs = append(machineIDs, req.Msg.GetMachineId())
		if m, gErr := h.store.GetMachine(ctx, req.Msg.GetMachineId()); gErr == nil {
			machineGens[m.ID] = m.OperationGeneration
		}
	} else {
		ms, _ := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: req.Msg.GetClusterId()})
		for _, m := range ms {
			if m.Role == "controlplane" {
				machineIDs = append(machineIDs, m.ID)
				machineGens[m.ID] = m.OperationGeneration
				break
			}
		}
	}
	progress := initOpProgress(machineIDs, false)
	if len(machineGens) > 0 {
		progress["machine_generations"] = machineGens
	}
	op := &store.Operation{
		Kind:       "BOOTSTRAP_CLUSTER",
		ClusterID:  req.Msg.GetClusterId(),
		MachineIDs: machineIDs,
		Status:     "PENDING",
		Progress:   progress,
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
	machineGens := make(map[string]any, len(ms))
	for _, m := range ms {
		ids = append(ids, m.ID)
		machineGens[m.ID] = m.OperationGeneration
	}
	progress := initOpProgress(ids, req.Msg.GetDryRun())
	progress["machine_generations"] = machineGens
	op := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  req.Msg.GetClusterId(),
		MachineIDs: ids,
		ApplyMode:  req.Msg.GetApplyMode(),
		Status:     "PENDING",
		Progress:   progress,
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
		ID:         uuid.NewString(),
		Kind:       "DECOMMISSION_MACHINE",
		ClusterID:  clusterID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
	}
	execReq := &pluginv1.StartOperationRequest{
		Kind:       "DECOMMISSION_MACHINE",
		ClusterId:  clusterID,
		MachineIds: []string{m.ID},
	}
	execSnap := h.snapshotExecutor()
	h.prepareOperation(op, execReq, execSnap)
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		fresh, gErr := tx.GetMachine(ctx, m.ID)
		if gErr != nil {
			return gErr
		}
		if !req.Msg.GetForce() && (fresh.ClusterLocked || (fresh.ManagedBy != "" && fresh.ManagedBy != "sigils")) {
			return connect.NewError(connect.CodeFailedPrecondition, store.ErrOwnershipLocked)
		}
		if fresh.SyncStatus == "applying" {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q is already applying", fresh.Name))
		}
		if execSnap.exec != nil {
			// Validate live decommission prerequisites BEFORE claiming machine ownership so the
			// executor never silently skips an unaddressable/unassigned machine and leaves it locked.
			if fresh.ClusterID == nil || strings.TrimSpace(*fresh.ClusterID) == "" {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q is not assigned to a cluster", fresh.Name))
			}
			if strings.TrimSpace(fresh.ManagementAddress) == "" {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q has no management_address", fresh.Name))
			}
			op.ClusterID = *fresh.ClusterID
			execReq.ClusterId = *fresh.ClusterID
			if op.Progress == nil {
				op.Progress = initOpProgress(op.MachineIDs, false)
			}
			op.Progress["force"] = req.Msg.GetForce()
			op.Progress["management_address"] = strings.TrimSpace(fresh.ManagementAddress)
			setPreviousSyncStatus(op, fresh.ID, fresh.SyncStatus)
			fresh.SyncStatus = "applying"
			fresh.ApplyingOwner = store.ApplyOwnerOperation(op.ID)
		} else {
			if op.Progress == nil {
				op.Progress = initOpProgress(op.MachineIDs, false)
			}
			op.Progress["force"] = req.Msg.GetForce()
		}
		fresh.OperationGeneration++
		setMachineOperationGeneration(op, fresh.ID, fresh.OperationGeneration)
		if uErr := tx.UpdateMachine(ctx, fresh); uErr != nil {
			return uErr
		}
		return tx.CreateOperation(ctx, op)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	op, err = h.dispatchPersisted(ctx, op, execReq, execSnap)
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
	targetClusterID := strings.TrimSpace(req.Msg.GetTargetClusterId())
	targetRole := strings.TrimSpace(req.Msg.GetTargetRole())
	updatedManualLabels := req.Msg.GetUpdatedManualLabels()

	// Validate destination BEFORE dispatching any destructive EtcdLeave/Reset operation.
	if targetClusterID == "" && len(updatedManualLabels) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("move requires target_cluster_id or updated_manual_labels"))
	}
	if targetRole != "" && targetRole != "controlplane" && targetRole != "worker" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid target_role %q (expected controlplane or worker)", targetRole))
	}
	if targetClusterID != "" {
		if _, err := h.store.GetCluster(ctx, targetClusterID); err != nil {
			return nil, toConnectErr(err)
		}
	}
	if len(updatedManualLabels) > 0 {
		candidate := *m
		candidate.ManualLabels = make(map[string]string, len(m.ManualLabels)+len(updatedManualLabels))
		maps.Copy(candidate.ManualLabels, m.ManualLabels)
		maps.Copy(candidate.ManualLabels, updatedManualLabels)
		matchedClusterID, matchedRole, err := inventory.EvaluateMachineMembership(ctx, h.store, &candidate)
		if err != nil {
			return nil, toConnectErr(err)
		}
		if matchedClusterID == "" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("updated_manual_labels do not match any destination cluster"))
		}
		if targetClusterID != "" && matchedClusterID != targetClusterID {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("updated_manual_labels resolve to cluster %q, which conflicts with target_cluster_id %q", matchedClusterID, targetClusterID))
		}
		if targetRole != "" && matchedRole != targetRole {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("updated_manual_labels resolve to role %q, which conflicts with target_role %q", matchedRole, targetRole))
		}
		targetClusterID = matchedClusterID
		targetRole = matchedRole
	}
	if targetClusterID == sourceClusterID && (targetRole == "" || targetRole == sourceRole) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("machine is already assigned to the destination cluster and role"))
	}
	effectiveTargetRole := targetRole
	if effectiveTargetRole == "" {
		effectiveTargetRole = sourceRole
	}
	// Capture the active executor and identity once so the control-plane guard, metadata-only
	// transition check, persisted assigned_executor, and StartOperation dispatch stay consistent.
	execSnap := h.snapshotExecutor()
	// External executors (e.g. Temporal workers running as executor-worker) are denied
	// control-plane RenderMachineConfig because control-plane YAML embeds issuing CA private keys
	// (S-0008 R3). Reject BEFORE dispatching a destructive reset so the node is never stranded.
	if execSnap.isRemote() && effectiveTargetRole == "controlplane" {
		return nil, connect.NewError(
			connect.CodeFailedPrecondition,
			errors.New("moving a machine to a controlplane destination is not supported via an external executor (S-0008 R3); use the trusted core/local provisioning path"),
		)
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

	progress := initOpProgress([]string{m.ID}, false)
	progress["move"] = moveMeta

	op := &store.Operation{
		ID:         uuid.NewString(),
		Kind:       "MOVE_MACHINE",
		ClusterID:  targetClusterID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
		Progress:   progress,
	}
	execReq := &pluginv1.StartOperationRequest{
		Kind:                    "MOVE_MACHINE",
		ClusterId:               targetClusterID,
		MachineIds:              []string{m.ID},
		InsecureMaintenanceMode: true,
	}
	h.prepareOperation(op, execReq, execSnap)

	// Atomically verify ownership (rejecting concurrent applies/moves), claim the machine
	// when a live executor is attached (or apply metadata-only membership changes directly),
	// and persist the operation in one transaction.
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		cur, gErr := tx.GetMachine(ctx, m.ID)
		if gErr != nil {
			return gErr
		}
		if !req.Msg.GetForce() && (cur.ClusterLocked || (cur.ManagedBy != "" && cur.ManagedBy != "sigils")) {
			return connect.NewError(connect.CodeFailedPrecondition, store.ErrOwnershipLocked)
		}
		if cur.SyncStatus == "applying" {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q is already applying", cur.Name))
		}
		if pinnedAddr := strings.TrimSpace(cur.ManagementAddress); pinnedAddr != "" {
			moveMeta["management_address"] = pinnedAddr
			op.Progress["move"] = moveMeta
		}
		cur.OperationGeneration++
		setMachineOperationGeneration(op, cur.ID, cur.OperationGeneration)
		if execSnap.exec == nil {
			if len(req.Msg.GetUpdatedManualLabels()) > 0 {
				if cur.ManualLabels == nil {
					cur.ManualLabels = map[string]string{}
				}
				maps.Copy(cur.ManualLabels, req.Msg.GetUpdatedManualLabels())
				if err := tx.UpdateMachine(ctx, cur); err != nil {
					return err
				}
				if err := inventory.ReconcileMachineMembership(ctx, tx, cur, req.Msg.GetForce()); err != nil {
					return err
				}
				reconciled, rErr := tx.GetMachine(ctx, cur.ID)
				if rErr != nil {
					return rErr
				}
				resolvedCluster := derefStr(reconciled.ClusterID)
				if targetClusterID != "" && resolvedCluster != targetClusterID {
					return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("updated_manual_labels resolved to cluster %q, expected destination cluster %q", resolvedCluster, targetClusterID))
				}
				if targetRole != "" && reconciled.Role != targetRole {
					return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("updated_manual_labels resolved to role %q, expected destination role %q", reconciled.Role, targetRole))
				}
				setMachineOperationGeneration(op, reconciled.ID, reconciled.OperationGeneration)
			} else if targetClusterID != "" {
				cur.ClusterID = &targetClusterID
				if targetRole != "" {
					cur.Role = targetRole
				}
				if err := tx.UpdateMachine(ctx, cur); err != nil {
					return err
				}
			}
		} else {
			setPreviousSyncStatus(op, cur.ID, cur.SyncStatus)
			cur.SyncStatus = "applying"
			cur.ApplyingOwner = store.ApplyOwnerOperation(op.ID)
			if uErr := tx.UpdateMachine(ctx, cur); uErr != nil {
				return uErr
			}
		}
		return tx.CreateOperation(ctx, op)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	op, err = h.dispatchPersisted(ctx, op, execReq, execSnap)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.MoveMachineResponse{Operation: protoOperation(op)}), nil
}

// dryRunUpgradeTalos plans an UPGRADE_TALOS dry-run operation (no node is touched).
func (h *OperationsHandler) dryRunUpgradeTalos(ctx context.Context, req *connect.Request[sigilsv1.UpgradeTalosRequest]) (*connect.Response[sigilsv1.UpgradeTalosResponse], error) {
	c, err := h.store.GetCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetTargetTalosVersion() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_talos_version is required"))
	}
	// Reject unsupported or minor-skipping targets before planning any wave (S-0014 R1, R2, R3).
	targetVersion, err := h.versions.CheckTalosUpgrade(ctx, c, req.Msg.GetTargetTalosVersion())
	if err != nil {
		return nil, toConnectErr(err)
	}
	ms, err := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return nil, toConnectErr(err)
	}
	// Order control-plane nodes first, then workers grouped deterministically by failure_domain_kind,
	// and pre-resolve each machine's hardware-matched installer image for the requested target_talos_version
	// WITHOUT opening secrets.Bundle or returning machine YAML (S-0006 R1, S-0008 R3).
	var cpMachines, workerMachines []*store.Machine
	for _, m := range ms {
		if m.Role == "controlplane" {
			cpMachines = append(cpMachines, m)
		} else {
			workerMachines = append(workerMachines, m)
		}
	}
	sort.Slice(cpMachines, func(i, j int) bool { return cpMachines[i].Name < cpMachines[j].Name })

	domainKind := strings.TrimSpace(req.Msg.GetFailureDomainKind())
	type resolvedDomain struct {
		id    string
		label string
	}
	resolveDomain := func(m *store.Machine) resolvedDomain {
		if domainKind != "" && m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
			if anc, aErr := inventory.Ancestors(ctx, h.store, *m.TopologyNodeID); aErr == nil {
				parts := make([]string, 0, len(anc))
				for _, n := range anc {
					parts = append(parts, n.Kind+":"+n.Name)
					if n.Kind == domainKind {
						// Key by topology node ID so identically named nodes under different
						// sites/ancestors NEVER merge into the same failure-domain wave.
						return resolvedDomain{
							id:    n.ID,
							label: strings.Join(parts, "/"),
						}
					}
				}
			}
		}
		return resolvedDomain{id: "default", label: "default"}
	}

	workerDomains := make(map[string]resolvedDomain, len(workerMachines))
	waveGroups := make(map[string][]*store.Machine)
	waveLabels := make(map[string]string)
	for _, w := range workerMachines {
		dom := resolveDomain(w)
		workerDomains[w.ID] = dom
		waveGroups[dom.id] = append(waveGroups[dom.id], w)
		waveLabels[dom.id] = dom.label
	}
	domainIDs := make([]string, 0, len(waveGroups))
	for id := range waveGroups {
		domainIDs = append(domainIDs, id)
	}
	sort.Slice(domainIDs, func(i, j int) bool {
		li, lj := waveLabels[domainIDs[i]], waveLabels[domainIDs[j]]
		if li != lj {
			return li < lj
		}
		return domainIDs[i] < domainIDs[j]
	})

	orderedWorkers := make([]*store.Machine, 0, len(workerMachines))
	upgradeWaves := make([]map[string]any, 0, len(domainIDs))
	for _, domID := range domainIDs {
		group := waveGroups[domID]
		sort.Slice(group, func(i, j int) bool { return group[i].Name < group[j].Name })
		waveIDs := make([]string, 0, len(group))
		for _, w := range group {
			orderedWorkers = append(orderedWorkers, w)
			waveIDs = append(waveIDs, w.ID)
		}
		upgradeWaves = append(upgradeWaves, map[string]any{
			"domain_id":   domID,
			"domain":      waveLabels[domID],
			"machine_ids": waveIDs,
		})
	}

	ordered := make([]*store.Machine, 0, len(ms))
	ordered = append(ordered, cpMachines...)
	ordered = append(ordered, orderedWorkers...)
	ids := make([]string, 0, len(ordered))
	machineGens := make(map[string]any, len(ordered))
	upgradeTargets := make(map[string]any, len(ordered))
	for _, m := range ordered {
		ids = append(ids, m.ID)
		machineGens[m.ID] = m.OperationGeneration
		resolved, rErr := h.engine.ResolveMachineUpgradeTarget(ctx, m.ID, targetVersion)
		if rErr != nil {
			return nil, toConnectErr(rErr)
		}
		dom, ok := workerDomains[m.ID]
		if !ok {
			dom = resolveDomain(m)
		}
		upgradeTargets[m.ID] = map[string]any{
			"installer_image":   resolved.InstallerImage,
			"schematic_id":      resolved.SchematicID,
			"target_version":    targetVersion,
			"role":              m.Role,
			"name":              m.Name,
			"failure_domain":    dom.label,
			"failure_domain_id": dom.id,
		}
	}
	progress := initOpProgress(ids, req.Msg.GetDryRun())
	progress["machine_generations"] = machineGens
	progress["upgrade_targets"] = upgradeTargets
	progress["upgrade_waves"] = upgradeWaves
	progress["previous_version"] = c.TalosVersion
	op := &store.Operation{
		Kind:              "UPGRADE_TALOS",
		ClusterID:         c.ID,
		MachineIDs:        ids,
		TargetVersion:     targetVersion,
		FailureDomainKind: req.Msg.GetFailureDomainKind(),
		Status:            "PENDING",
		Progress:          progress,
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:                    "UPGRADE_TALOS",
		ClusterId:               c.ID,
		MachineIds:              ids,
		TargetVersion:           targetVersion,
		FailureDomainKind:       req.Msg.GetFailureDomainKind(),
		MaxConcurrencyPerDomain: req.Msg.GetMaxConcurrencyPerDomain(),
		DryRun:                  req.Msg.GetDryRun(),
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.UpgradeTalosResponse{Operation: protoOperation(op)}), nil
}

// dryRunUpgradeKubernetes plans an UPGRADE_KUBERNETES dry-run operation.
func (h *OperationsHandler) dryRunUpgradeKubernetes(ctx context.Context, req *connect.Request[sigilsv1.UpgradeKubernetesRequest]) (*connect.Response[sigilsv1.UpgradeKubernetesResponse], error) {
	c, err := h.store.GetCluster(ctx, req.Msg.GetClusterId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetTargetK8SVersion() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("target_k8s_version is required"))
	}
	// Reject minor skips, cross-minor downgrades, and targets the cluster's Talos cannot run
	// before dispatching (S-0014 R1, R2).
	targetVersion, err := h.versions.CheckKubernetesUpgrade(ctx, c, req.Msg.GetTargetK8SVersion())
	if err != nil {
		return nil, toConnectErr(err)
	}
	ms, err := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return nil, toConnectErr(err)
	}
	ids := make([]string, 0, len(ms))
	machineGens := make(map[string]any, len(ms))
	for _, m := range ms {
		ids = append(ids, m.ID)
		machineGens[m.ID] = m.OperationGeneration
	}
	progress := initOpProgress(ids, req.Msg.GetDryRun())
	progress["machine_generations"] = machineGens
	progress["previous_version"] = c.KubernetesVersion
	op := &store.Operation{
		Kind:          "UPGRADE_KUBERNETES",
		ClusterID:     c.ID,
		MachineIDs:    ids,
		TargetVersion: targetVersion,
		Status:        "PENDING",
		Progress:      progress,
	}
	op, err = h.dispatch(ctx, op, &pluginv1.StartOperationRequest{
		Kind:          "UPGRADE_KUBERNETES",
		ClusterId:     c.ID,
		MachineIds:    ids,
		TargetVersion: targetVersion,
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

		if machineID != "" {
			states := machineStatesMap(op)
			prevMachineState, _ := states[machineID].(string)
			if isTerminalStatus(prevMachineState) {
				if reportedStatus != "" && reportedStatus != prevMachineState {
					return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %s in operation %s is already terminal (%s)", machineID, op.ID, prevMachineState))
				}
				idempotentNoop = true
				return nil
			}

			// Never persist applied state or observed versions on dry runs.
			if !dryRun {
				m, mErr := tx.GetMachine(ctx, machineID)
				if mErr != nil && !errors.Is(mErr, store.ErrNotFound) {
					return mErr
				}
				appliedHash := req.Msg.GetAppliedConfigHash()
				hasObservation := req.Msg.GetObservedTalosVersion() != "" || req.Msg.GetObservedK8SVersion() != "" || req.Msg.GetObservedSchematicId() != ""
				// Every report that would mutate machine state (claims, completions, applied
				// hashes, and observation-only updates) is subject to the freshness guards.
				mutating := reportedStatus == "RUNNING" || reportedStatus == "SUCCEEDED" || appliedHash != "" ||
					(reportedStatus != "FAILED" && reportedStatus != "CANCELLED" && hasObservation)
				// A deleted machine can never be claimed or completed: skipping the freshness and
				// membership guards would let, e.g., an uncommitted move report SUCCEEDED.
				if mErr != nil && mutating {
					return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %s no longer exists; operation %s cannot claim or complete it", machineID, op.ID))
				}
				if mErr == nil {
					opOwner := store.ApplyOwnerOperation(op.ID)
					otherOwnerActive := m.SyncStatus == "applying" && m.ApplyingOwner != "" && m.ApplyingOwner != opOwner
					expectedGen := machineOperationGeneration(op, machineID)
					staleGen := m.OperationGeneration != expectedGen
					clusterMismatch, expectedCluster := machineClusterMismatch(op, m)
					pinnedAddr := pinnedOperationManagementAddress(op, machineID)
					endpointMismatch := pinnedAddr != "" && strings.TrimSpace(m.ManagementAddress) != pinnedAddr

					// Require exclusive machine ownership, matching cluster membership, matching
					// pinned management endpoint, and a matching per-machine operation generation
					// before any destructive or mutating step (including MOVE_MACHINE
					// maintenance_ready, DECOMMISSION_MACHINE, UPGRADE_TALOS, and APPLY_CONFIG).
					if otherOwnerActive && mutating {
						return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %s is actively owned by %s", machineID, m.ApplyingOwner))
					}
					if clusterMismatch && mutating {
						return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("stale progress report for machine %s: current cluster %q does not match operation %s cluster %q", machineID, derefStr(m.ClusterID), op.ID, expectedCluster))
					}
					if staleGen && mutating {
						return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("stale progress report for machine %s: operation %s generation %d does not match current machine generation %d", machineID, op.ID, expectedGen, m.OperationGeneration))
					}
					if endpointMismatch && mutating {
						return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("stale progress report for machine %s: management_address %q does not match operation %s pinned endpoint %q", machineID, m.ManagementAddress, op.ID, pinnedAddr))
					}
					// A move may only complete (or record an applied hash) after destination
					// membership has been committed; source-cluster membership is accepted only
					// for pre-commit progress such as reset and maintenance_ready.
					if op.Kind == "MOVE_MACHINE" && (reportedStatus == "SUCCEEDED" || appliedHash != "") && !moveMembershipCommitted(op) {
						return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("move operation %s cannot complete machine %s before destination membership is committed", op.ID, machineID))
					}
					// Destructive operations (MOVE_MACHINE, DECOMMISSION_MACHINE) claim the machine at
					// dispatch; claims and completions must still hold that ownership (never re-acquire
					// a released machine) and must still satisfy the S-0005 R3 ownership restrictions
					// under the force flag recorded at dispatch.
					if isDestructiveOpKind(op.Kind) && (reportedStatus == "RUNNING" || reportedStatus == "SUCCEEDED") {
						if m.SyncStatus != "applying" || m.ApplyingOwner != opOwner {
							return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %s is not owned by operation %s (sync_status=%q, applying_owner=%q)", machineID, op.ID, m.SyncStatus, m.ApplyingOwner))
						}
						if !destructiveOpForced(op) && (m.ClusterLocked || (m.ManagedBy != "" && m.ManagedBy != "sigils")) {
							return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %s (locked=%v, managed_by=%q) cannot be claimed or completed by operation %s without force=true (S-0005 R3): %w", machineID, m.ClusterLocked, m.ManagedBy, op.ID, store.ErrOwnershipLocked))
						}
					}

					// For remote executors executing MOVE_MACHINE, commit destination cluster membership
					// inside Sigils core ONLY after ownership/cluster/generation checks pass and the
					// worker proves the node entered Maintenance Mode.
					if op.Kind == "MOVE_MACHINE" && req.Msg.GetStep() == "maintenance_ready" && reportedStatus == "RUNNING" {
						if err := commitMoveMembership(ctx, tx, op, machineID, h.opAccess); err != nil {
							return err
						}
						// Re-read machine after commitMoveMembership updated cluster/labels and generation.
						m, mErr = tx.GetMachine(ctx, machineID)
						if mErr != nil {
							return mErr
						}
						setMachineOperationGeneration(op, machineID, m.OperationGeneration)
					}

					// Never mutate machine state from a stale callback (owned by another op,
					// reassigned to another cluster, moved to another endpoint, or superseded by a
					// newer machine operation generation); operation-level progress and termination
					// are still recorded below.
					stale := otherOwnerActive || staleGen || clusterMismatch || endpointMismatch
					if !stale {
						// Advance the per-machine generation on claim AND on terminal completion/release
						// so operations dispatched before or during an active ownership window (including
						// across A -> B -> A reverts and terminal failures such as failed moves) are
						// invalidated immediately.
						shouldAdvanceGen := false
						switch reportedStatus {
						case "RUNNING":
							shouldAdvanceGen = m.ApplyingOwner != opOwner
						case "SUCCEEDED", "FAILED":
							shouldAdvanceGen = true
						case "CANCELLED":
							shouldAdvanceGen = m.ApplyingOwner == opOwner || m.SyncStatus == "applying"
						default:
							shouldAdvanceGen = appliedHash != "" && m.ApplyingOwner != opOwner
						}
						if shouldAdvanceGen {
							m.OperationGeneration++
							setMachineOperationGeneration(op, machineID, m.OperationGeneration)
						}
						if appliedHash != "" {
							m.AppliedConfigHash = appliedHash
						}
						obsChanged := false
						if req.Msg.GetObservedTalosVersion() != "" && m.ObservedTalosVersion != req.Msg.GetObservedTalosVersion() {
							m.ObservedTalosVersion = req.Msg.GetObservedTalosVersion()
							obsChanged = true
						}
						if req.Msg.GetObservedK8SVersion() != "" && m.ObservedK8sVersion != req.Msg.GetObservedK8SVersion() {
							m.ObservedK8sVersion = req.Msg.GetObservedK8SVersion()
							obsChanged = true
						}
						if req.Msg.GetObservedSchematicId() != "" && m.ObservedSchematicID != req.Msg.GetObservedSchematicId() {
							m.ObservedSchematicID = req.Msg.GetObservedSchematicId()
							obsChanged = true
						}
						switch reportedStatus {
						case "SUCCEEDED":
							m.ApplyingOwner = ""
							if obsChanged {
								// Persist updated observations inside this transaction before rendering so
								// currentDesiredConfigHash evaluates against the newly observed versions.
								if err := tx.UpdateMachine(ctx, m); err != nil {
									return err
								}
							}
							// Only record the applied hash as desired when it still matches the
							// configuration rendered from CURRENT inputs inside this transaction; a
							// delayed success for an obsolete render (e.g. after a concurrent label
							// edit + controller sweep established a newer desired hash) must never
							// restore the obsolete hash or report in_sync.
							switch {
							case appliedHash != "":
								currentHash, verified := h.currentDesiredConfigHash(ctx, tx, machineID)
								switch {
								case verified && currentHash == appliedHash:
									m.DesiredConfigHash = appliedHash
									m.SyncStatus = "in_sync"
								case verified:
									m.DesiredConfigHash = currentHash
									m.SyncStatus = "out_of_sync"
								default:
									m.SyncStatus = "out_of_sync"
								}
							case op.Kind == "UPGRADE_TALOS" || op.Kind == "UPGRADE_KUBERNETES":
								// Upgrade completions do not apply a rendered config; re-evaluate
								// against the newly observed versions so catch-up hops wait for
								// reconciliation to render and apply the intermediate config.
								currentHash, verified := h.currentDesiredConfigHash(ctx, tx, machineID)
								switch {
								case verified && m.AppliedConfigHash != "" && currentHash == m.AppliedConfigHash:
									m.DesiredConfigHash = currentHash
									m.SyncStatus = "in_sync"
								case verified:
									m.DesiredConfigHash = currentHash
									m.SyncStatus = "out_of_sync"
								default:
									m.SyncStatus = "out_of_sync"
								}
							default:
								m.SyncStatus = "in_sync"
							}
						case "FAILED":
							m.SyncStatus = "apply_failed"
							m.ApplyingOwner = ""
						case "CANCELLED":
							if m.SyncStatus == "applying" {
								m.SyncStatus = cancelReleaseSyncStatus(op, m)
							}
							m.ApplyingOwner = ""
						case "RUNNING":
							if m.SyncStatus != "applying" {
								recordPreviousSyncStatus(op, machineID, m.SyncStatus)
							}
							m.SyncStatus = "applying"
							m.ApplyingOwner = opOwner
							// Pin the endpoint observed at claim time so a later completion for a
							// replacement endpoint (same rendered hash, different node) is rejected.
							pinMachineEndpoint(op, machineID, m.ManagementAddress)
						}
						if err := tx.UpdateMachine(ctx, m); err != nil {
							return err
						}
					}
				}
			}

			if req.Msg.GetErrorMessage() != "" {
				op.ErrorMessage = req.Msg.GetErrorMessage()
			}
			op.Progress[machineID] = map[string]any{
				"status":  reportedStatus,
				"step":    req.Msg.GetStep(),
				"message": req.Msg.GetMessage(),
			}
			if reportedStatus != "" {
				states[machineID] = reportedStatus
			}
			op.Progress["machine_states"] = states

			// Compute aggregate parent operation status from all tracked machines instead of
			// letting a single machine's completion mark a multi-machine operation SUCCEEDED.
			if deferred, _ := op.Progress["operation_success_reported"].(bool); deferred && op.Kind == "UPGRADE_KUBERNETES" {
				op.Status = clusterLevelAggregateStatus(op, states)
			} else {
				op.Status = computeAggregateOpStatus(op.MachineIDs, states, op.Status)
			}
		} else {
			if req.Msg.GetErrorMessage() != "" {
				op.ErrorMessage = req.Msg.GetErrorMessage()
			}
			if reportedStatus != "" {
				// Operation-level status transition: never overwrite a failed/cancelled machine
				// with SUCCEEDED, and for multi-machine ops that track per-machine states, do not
				// promote to SUCCEEDED while any machine is still incomplete unless it is a
				// cluster-level operation (e.g. UPGRADE_KUBERNETES) with no per-machine reports.
				states := machineStatesMap(op)
				switch {
				case reportedStatus == "SUCCEEDED" && op.Kind == "UPGRADE_KUBERNETES":
					// Remember the executor's cluster-level success so the operation completes
					// once every started machine finishes, rather than stranding its ownership.
					op.Progress["operation_success_reported"] = true
					op.Status = clusterLevelAggregateStatus(op, states)
				case reportedStatus == "SUCCEEDED" && hasIncompleteTrackedMachines(op, states):
					op.Status = computeAggregateOpStatus(op.MachineIDs, states, op.Status)
				default:
					op.Status = reportedStatus
				}
			}
		}

		// Whenever the parent operation transitions to terminal FAILED or CANCELLED (whether
		// via a single machine's report in a parallel multi-machine op or via an op-level
		// report), release every remaining machine still durably owned by this operation so
		// sibling machines are never stranded with a stale applying_owner.
		if op.Status == "FAILED" || op.Status == "CANCELLED" {
			if _, relErr := releaseOwnedMachinesOnTerminalOp(ctx, tx, op, op.Status); relErr != nil {
				return relErr
			}
		}

		if _, err := recordUpgradeObservation(ctx, tx, op, dryRun, wasTerminal); err != nil {
			return err
		}
		return tx.UpdateOperation(ctx, op)
	}); err != nil {
		return nil, toConnectErr(err)
	}

	if !idempotentNoop {
		now := timestamppb.New(time.Now().UTC())
		opTerminal := isTerminalStatus(op.Status)
		// The reported status describes the caller's step; the operation can end differently
		// (e.g. finalization rejected the upgraded pair). Watchers then get the step event
		// followed by a terminal event that carries the operation's own status.
		stepIsOutcome := !opTerminal || req.Msg.GetStatus() == op.Status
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
			Timestamp:            now,
		}, opTerminal && stepIsOutcome)
		if !stepIsOutcome {
			h.broker.Publish(&sigilsv1.OperationEvent{
				OperationId: op.ID,
				Status:      op.Status,
				Step:        "complete",
				Message:     op.ErrorMessage,
				Timestamp:   now,
			}, true)
		}
	}

	if !idempotentNoop && isTerminalStatus(op.Status) {
		h.nudgeRollout(ctx, op)
	}
	return connect.NewResponse(&sigilsv1.ReportOperationProgressResponse{Operation: protoOperation(op)}), nil
}

// nudgeRollout advances the rollout that dispatched op as soon as op finishes, so the next wave
// or hop does not wait for the next reconcile tick.
func (h *OperationsHandler) nudgeRollout(ctx context.Context, op *store.Operation) {
	if op == nil || op.Progress == nil {
		return
	}
	if id, _ := op.Progress["rollout_id"].(string); id == "" {
		return
	}
	nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	h.controller().Nudge(nctx, op.ClusterID)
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
	if len(op.MachineIDs) == 0 {
		return false
	}
	dryRun, _ := op.Progress["dry_run"].(bool)
	if dryRun {
		return false
	}
	for _, id := range op.MachineIDs {
		st, _ := states[id].(string)
		if op.Kind == "UPGRADE_KUBERNETES" {
			// Cluster-level operation: machines that never reported are exempt, but a machine
			// that started (e.g. per-machine RUNNING) must finish before the operation succeeds,
			// otherwise it would be stranded as applying with a terminal owner.
			if st != "" && st != "PENDING" && !isTerminalStatus(st) {
				return true
			}
			continue
		}
		if st != "SUCCEEDED" {
			return true
		}
	}
	return false
}

// clusterLevelAggregateStatus computes the status of a cluster-level operation (UPGRADE_KUBERNETES)
// whose executor already reported operation-level SUCCEEDED while machines were still in flight.
func clusterLevelAggregateStatus(op *store.Operation, states map[string]any) string {
	for _, id := range op.MachineIDs {
		switch st, _ := states[id].(string); st {
		case "FAILED":
			return "FAILED"
		case "CANCELLED":
			return "CANCELLED"
		}
	}
	if hasIncompleteTrackedMachines(op, states) {
		return "RUNNING"
	}
	return "SUCCEEDED"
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
	op = h.reconcileExecutorStatus(ctx, op)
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
		op = h.reconcileExecutorStatus(ctx, op)
		resp.Operations = append(resp.Operations, protoOperation(op))
	}
	return connect.NewResponse(resp), nil
}

// normalizeExecutorStatus maps executor-reported status strings (including Temporal
// WorkflowExecutionStatus enum names) onto Sigils operation statuses.
func normalizeExecutorStatus(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "SUCCEEDED", "COMPLETED", "WORKFLOW_EXECUTION_STATUS_COMPLETED":
		return "SUCCEEDED"
	case "FAILED", "TIMED_OUT", "TERMINATED",
		"WORKFLOW_EXECUTION_STATUS_FAILED",
		"WORKFLOW_EXECUTION_STATUS_TIMED_OUT",
		"WORKFLOW_EXECUTION_STATUS_TERMINATED":
		return "FAILED"
	case "CANCELLED", "CANCELED", "WORKFLOW_EXECUTION_STATUS_CANCELED":
		return "CANCELLED"
	case "RUNNING", "WORKFLOW_EXECUTION_STATUS_RUNNING":
		return "RUNNING"
	default:
		return ""
	}
}

// recordUpgradeObservation records the observed outcome of a finished upgrade inside the active
// transaction (shared by callback and executor-polling paths). Finished upgrades never write the
// cluster's desired talos_version / kubernetes_version (S-0015 R1): Talos upgrades record each
// machine's observed version from its own report, and a succeeded UPGRADE_KUBERNETES records
// observed_k8s_version on every machine it covered. It reports whether it recorded anything.
func recordUpgradeObservation(ctx context.Context, tx store.Store, op *store.Operation, dryRun, wasTerminal bool) (bool, error) {
	if op == nil || dryRun || wasTerminal || op.Status != "SUCCEEDED" || op.Kind != "UPGRADE_KUBERNETES" || op.TargetVersion == "" {
		return false, nil
	}
	if op.Progress == nil {
		op.Progress = map[string]any{}
	}
	if recorded, _ := op.Progress["observed_recorded"].(bool); recorded {
		return false, nil
	}
	for _, id := range op.MachineIDs {
		m, err := tx.GetMachine(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if m.ClusterID == nil || *m.ClusterID != op.ClusterID || m.ObservedK8sVersion == op.TargetVersion {
			continue
		}
		m.ObservedK8sVersion = op.TargetVersion
		if err := tx.UpdateMachine(ctx, m); err != nil {
			return false, err
		}
	}
	op.Progress["observed_recorded"] = true
	return true, nil
}

// reconcileExecutorStatus polls the configured executor for non-terminal operations so
// failed, timed-out, or terminated remote workflows (e.g. Temporal), expired orphaned
// local operations, and interrupted unattached PENDING operations never stay stuck forever.
func (h *OperationsHandler) reconcileExecutorStatus(ctx context.Context, op *store.Operation) *store.Operation {
	if op == nil || isTerminalStatus(op.Status) {
		return op
	}
	exec := h.snapshotExecutor().exec
	isUnattachedOrLocal := op.ExternalExecutionID == "" || strings.HasPrefix(op.ExternalExecutionID, "local-")
	if exec == nil && op.ExternalExecutionID != "" {
		return op
	}

	var (
		st                *pluginv1.OperationStatus
		term              string
		lostReason        string
		requireLeaseCheck bool
	)
	if exec != nil {
		pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var err error
		st, err = exec.GetOperationStatus(pollCtx, &pluginv1.GetOperationStatusRequest{
			OperationId:         op.ID,
			ExternalExecutionId: op.ExternalExecutionID,
		})
		if err == nil && st != nil {
			term = normalizeExecutorStatus(st.GetStatus())
			if term == "" && strings.EqualFold(strings.TrimSpace(st.GetStatus()), "UNKNOWN") && isUnattachedOrLocal {
				// Respect lease expiration so another server's live local operation (with a fresh
				// heartbeat) is never falsely failed when queried by a sibling server.
				if h.localOpLeaseTimeout > 0 && time.Since(op.UpdatedAt) < h.localOpLeaseTimeout {
					return op
				}
				term = "FAILED"
				requireLeaseCheck = true
				if op.ExternalExecutionID == "" {
					lostReason = "operation dispatch interrupted before execution attachment"
				} else {
					lostReason = "local executor lost in-flight execution (process restarted)"
				}
			}
		} else if op.ExternalExecutionID == "" && isConfirmedMissingExecutionErr(err) {
			// Only fail an unattached operation when the executor affirmatively confirms the
			// execution does not exist (NotFound); transient timeouts/unavailable errors MUST
			// leave live remote operations running so completion callbacks remain valid.
			if h.localOpLeaseTimeout > 0 && time.Since(op.UpdatedAt) < h.localOpLeaseTimeout {
				return op
			}
			term = "FAILED"
			requireLeaseCheck = true
			lostReason = "operation dispatch interrupted before execution attachment"
		}
	} else if op.ExternalExecutionID == "" {
		if h.localOpLeaseTimeout > 0 && time.Since(op.UpdatedAt) < h.localOpLeaseTimeout {
			return op
		}
		term = "FAILED"
		requireLeaseCheck = true
		lostReason = "operation dispatch interrupted before execution attachment"
	}

	if !isTerminalStatus(term) {
		return op
	}

	var updated *store.Operation
	var transitioned bool
	var committedAuditEv *store.AuditEvent
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		updated = nil
		transitioned = false
		committedAuditEv = nil
		cur, gErr := tx.GetOperationForUpdate(ctx, op.ID)
		if gErr != nil {
			return gErr
		}
		if isTerminalStatus(cur.Status) {
			updated = cur
			return nil
		}
		if requireLeaseCheck {
			if cur.ExternalExecutionID != "" && !strings.HasPrefix(cur.ExternalExecutionID, "local-") {
				updated = cur
				return nil
			}
			if h.localOpLeaseTimeout > 0 && time.Since(cur.UpdatedAt) < h.localOpLeaseTimeout {
				updated = cur
				return nil
			}
		}
		// Never blindly promote SUCCEEDED if tracked machines never reported completion.
		if term == "SUCCEEDED" && hasIncompleteTrackedMachines(cur, machineStatesMap(cur)) {
			if cur.Kind == "UPGRADE_KUBERNETES" {
				// Complete once the started machines report, as for an op-level callback.
				if cur.Progress == nil {
					cur.Progress = map[string]any{}
				}
				if deferred, _ := cur.Progress["operation_success_reported"].(bool); !deferred {
					cur.Progress["operation_success_reported"] = true
					if uErr := tx.UpdateOperation(ctx, cur); uErr != nil {
						return uErr
					}
				}
			}
			updated = cur
			return nil
		}
		prevStatus := cur.Status
		cur.Status = term
		detail := ""
		if st != nil {
			detail = strings.TrimSpace(st.GetErrorDetail())
		}
		switch {
		case detail != "":
			cur.ErrorMessage = detail
		case lostReason != "" && cur.ErrorMessage == "":
			cur.ErrorMessage = lostReason
		case term == "FAILED" && cur.ErrorMessage == "":
			if st != nil {
				cur.ErrorMessage = "executor reported terminal failure (" + st.GetStatus() + ")"
			} else {
				cur.ErrorMessage = "executor reported terminal failure"
			}
		case term == "CANCELLED" && cur.ErrorMessage == "":
			if st != nil {
				cur.ErrorMessage = "executor reported cancellation (" + st.GetStatus() + ")"
			} else {
				cur.ErrorMessage = "executor reported cancellation"
			}
		}
		dryRun, _ := cur.Progress["dry_run"].(bool)
		// Dry-run operations never own machine sync_status, and only the operation durably
		// recorded in Machine.ApplyingOwner may release a machine's "applying" claim on
		// FAILED or CANCELLED completion.
		var releasedMachines []string
		if term == "FAILED" || term == "CANCELLED" {
			var relErr error
			releasedMachines, relErr = releaseOwnedMachinesOnTerminalOp(ctx, tx, cur, term)
			if relErr != nil {
				return relErr
			}
		}
		// Record the same observed outcome as ReportOperationProgress so polling-driven
		// completion never leaves observed versions stale.
		observedRecorded, err := recordUpgradeObservation(ctx, tx, cur, dryRun, false)
		if err != nil {
			return err
		}
		if err := tx.UpdateOperation(ctx, cur); err != nil {
			return err
		}
		auditIssuer, auditSubject, auditMethod := "sigils:internal", "executor-reconcile", "internal"
		if p, ok := auth.PrincipalFromContext(ctx); ok {
			auditIssuer = p.Issuer
			auditSubject = p.Subject
			auditMethod = p.AuthMethod
		}
		auditDetail := map[string]any{
			"operation_kind":  cur.Kind,
			"cluster_id":      cur.ClusterID,
			"previous_status": prevStatus,
			"status":          cur.Status,
			"machine_ids":     cur.MachineIDs,
		}
		if len(releasedMachines) > 0 {
			auditDetail["released_machine_ids"] = releasedMachines
		}
		if observedRecorded {
			auditDetail["observed_version_recorded"] = true
			auditDetail["target_version"] = cur.TargetVersion
		}
		if cur.ErrorMessage != "" {
			auditDetail["error_message"] = cur.ErrorMessage
		}
		// Persist an immutable audit event atomically in the same transaction as the
		// reconciliation mutation so read-triggered state transitions never go unaudited (S-0009 R3).
		auditEv := &store.AuditEvent{
			Issuer:       auditIssuer,
			Subject:      auditSubject,
			AuthMethod:   auditMethod,
			Action:       "/sigils.v1.OperationsService/ReconcileExecutorStatus",
			ResourceType: "operation",
			ResourceID:   cur.ID,
			Outcome:      "success",
			Detail:       auditDetail,
		}
		if err := auth.PersistAuditEvent(ctx, tx, auditEv); err != nil {
			return err
		}
		updated = cur
		transitioned = true
		committedAuditEv = auditEv
		return nil
	}); err != nil || updated == nil {
		return op
	}

	if transitioned {
		if committedAuditEv != nil {
			auth.LogAuditEvent(nil, committedAuditEv)
		}
		h.broker.Publish(&sigilsv1.OperationEvent{
			OperationId: updated.ID,
			Status:      updated.Status,
			Step:        "executor_reconcile",
			Message:     updated.ErrorMessage,
			Timestamp:   timestamppb.New(time.Now().UTC()),
		}, true)
		h.nudgeRollout(ctx, updated)
	}
	return updated
}

// WatchOperation handles the WatchOperation ConnectRPC method.
func (h *OperationsHandler) WatchOperation(ctx context.Context, req *connect.Request[sigilsv1.WatchOperationRequest], stream *connect.ServerStream[sigilsv1.WatchOperationResponse]) error {
	opID := req.Msg.GetId()
	// Subscribe BEFORE reading operation state from Store so a terminal transition
	// completing between GetOperation and Subscribe can never be missed.
	sub, unsub := h.broker.Subscribe(opID)
	defer unsub()

	op, err := h.store.GetOperation(ctx, opID)
	if err != nil {
		return toConnectErr(err)
	}
	if h.opAccess != nil {
		if err := h.opAccess(ctx, h.store, op, "get"); err != nil {
			return toConnectErr(err)
		}
	}
	op = h.reconcileExecutorStatus(ctx, op)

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

	var pollCh <-chan time.Time
	if h.snapshotExecutor().exec != nil && op.ExternalExecutionID != "" {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		pollCh = ticker.C
	}

	for {
		events, overflow, terminal := sub.drain()
		sentTerminal := false
		for _, msg := range events {
			if err := stream.Send(&sigilsv1.WatchOperationResponse{Event: msg.ev}); err != nil {
				return err
			}
			if msg.opTerminal {
				// Callbacks publish after their transactions commit, so events can queue out of
				// commit order. Only one transition makes the operation terminal and terminal
				// operations are immutable: anything queued after it is stale, so end here.
				sentTerminal = true
				break
			}
		}
		if overflow {
			// Subscriber buffer overflowed: re-read authoritative state from Store so
			// missed intermediate updates never leave the watcher stalled.
			cur, gErr := h.store.GetOperation(ctx, opID)
			if gErr != nil {
				return toConnectErr(gErr)
			}
			cur = h.reconcileExecutorStatus(ctx, cur)
			if !sentTerminal {
				if err := stream.Send(&sigilsv1.WatchOperationResponse{
					Event: &sigilsv1.OperationEvent{
						OperationId: cur.ID,
						Status:      cur.Status,
						Step:        "resync",
						Message:     fmt.Sprintf("operation %s status=%s", cur.Kind, cur.Status),
						Timestamp:   timestamppb.New(cur.UpdatedAt),
					},
				}); err != nil {
					return err
				}
				if isTerminalStatus(cur.Status) {
					return nil
				}
			}
		}
		if sentTerminal {
			return nil
		}
		if terminal != nil {
			if err := stream.Send(&sigilsv1.WatchOperationResponse{Event: terminal.ev}); err != nil {
				return err
			}
			return nil
		}

		select {
		case <-ctx.Done():
			return nil
		case <-h.broker.Done():
			return connect.NewError(connect.CodeUnavailable, errors.New("server shutting down"))
		case <-sub.notifyCh:
		case <-pollCh:
			if cur, gErr := h.store.GetOperation(ctx, opID); gErr == nil {
				cur = h.reconcileExecutorStatus(ctx, cur)
				if isTerminalStatus(cur.Status) {
					if err := stream.Send(&sigilsv1.WatchOperationResponse{
						Event: &sigilsv1.OperationEvent{
							OperationId: cur.ID,
							Status:      cur.Status,
							Step:        "executor_reconcile",
							Message:     cur.ErrorMessage,
							Timestamp:   timestamppb.New(cur.UpdatedAt),
						},
					}); err != nil {
						return err
					}
					return nil
				}
			}
		}
	}
}

// machineOperationGeneration returns the machine generation recorded on op, defaulting to 0
// for legacy pre-migration operations that predate machines.operation_generation (migration 0003).
func machineOperationGeneration(op *store.Operation, machineID string) int64 {
	if op == nil || op.Progress == nil || machineID == "" {
		return 0
	}
	gens, ok := op.Progress["machine_generations"].(map[string]any)
	if !ok || gens == nil {
		return 0
	}
	raw, exists := gens[machineID]
	if !exists {
		return 0
	}
	switch v := raw.(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	default:
		return 0
	}
}

// currentDesiredConfigHash renders the machine's configuration from current inputs through tx
// (the caller's transaction) and returns its hash. verified is false when no engine is wired
// or rendering fails, in which case callers must not treat an applied hash as desired.
func (h *OperationsHandler) currentDesiredConfigHash(ctx context.Context, tx store.Store, machineID string) (string, bool) {
	if h.engine == nil {
		return "", false
	}
	res, err := h.engine.WithStore(tx).RenderMachineConfig(ctx, machineID)
	if err != nil || res == nil {
		return "", false
	}
	return res.DesiredConfigHash, true
}

// pinnedOperationManagementAddress returns the management endpoint pinned for machineID: the
// address recorded at dispatch time for destructive operations (DECOMMISSION_MACHINE and
// MOVE_MACHINE), otherwise the address recorded when the operation first claimed the machine
// (RUNNING), or "" if none was pinned.
func pinnedOperationManagementAddress(op *store.Operation, machineID string) string {
	if op == nil || op.Progress == nil {
		return ""
	}
	switch op.Kind {
	case "DECOMMISSION_MACHINE":
		if v, _ := op.Progress["management_address"].(string); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	case "MOVE_MACHINE":
		mv, _ := op.Progress["move"].(map[string]any)
		if v, _ := mv["management_address"].(string); strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	eps, _ := op.Progress["machine_endpoints"].(map[string]any)
	v, _ := eps[machineID].(string)
	return strings.TrimSpace(v)
}

// pinMachineEndpoint records addr as machineID's pinned endpoint unless one is already pinned.
func pinMachineEndpoint(op *store.Operation, machineID, addr string) {
	addr = strings.TrimSpace(addr)
	if op == nil || machineID == "" || addr == "" || pinnedOperationManagementAddress(op, machineID) != "" {
		return
	}
	if op.Progress == nil {
		op.Progress = map[string]any{}
	}
	eps, ok := op.Progress["machine_endpoints"].(map[string]any)
	if !ok || eps == nil {
		eps = map[string]any{}
		op.Progress["machine_endpoints"] = eps
	}
	eps[machineID] = addr
}

func isDestructiveOpKind(kind string) bool {
	return kind == "MOVE_MACHINE" || kind == "DECOMMISSION_MACHINE"
}

// destructiveOpForced returns the force flag recorded at dispatch for MOVE_MACHINE or
// DECOMMISSION_MACHINE.
func destructiveOpForced(op *store.Operation) bool {
	if op == nil || op.Progress == nil {
		return false
	}
	if op.Kind == "MOVE_MACHINE" {
		mv, _ := op.Progress["move"].(map[string]any)
		f, _ := mv["force"].(bool)
		return f
	}
	f, _ := op.Progress["force"].(bool)
	return f
}

func moveMembershipCommitted(op *store.Operation) bool {
	if op == nil || op.Progress == nil {
		return false
	}
	mv, _ := op.Progress["move"].(map[string]any)
	committed, _ := mv["membership_committed"].(bool)
	return committed
}

func machineClusterMismatch(op *store.Operation, m *store.Machine) (bool, string) {
	if op == nil || m == nil {
		return false, ""
	}
	curCluster := derefStr(m.ClusterID)
	if op.Kind == "MOVE_MACHINE" {
		moveMeta, _ := op.Progress["move"].(map[string]any)
		if committed, _ := moveMeta["membership_committed"].(bool); committed {
			if op.ClusterID != "" && curCluster != op.ClusterID {
				return true, op.ClusterID
			}
			return false, ""
		}
		srcCluster, _ := moveMeta["source_cluster_id"].(string)
		if srcCluster != "" && curCluster != srcCluster && curCluster != op.ClusterID {
			return true, srcCluster
		}
		return false, ""
	}
	if op.ClusterID != "" && curCluster != op.ClusterID {
		return true, op.ClusterID
	}
	return false, ""
}

func setMachineOperationGeneration(op *store.Operation, machineID string, gen int64) {
	if op == nil || machineID == "" {
		return
	}
	if op.Progress == nil {
		op.Progress = map[string]any{}
	}
	gens, ok := op.Progress["machine_generations"].(map[string]any)
	if !ok || gens == nil {
		gens = map[string]any{}
		op.Progress["machine_generations"] = gens
	}
	gens[machineID] = gen
}

func setPreviousSyncStatus(op *store.Operation, machineID, prevStatus string) {
	if op == nil || machineID == "" || prevStatus == "applying" {
		return
	}
	if prevStatus == "" {
		prevStatus = "pending_bootstrap"
	}
	if op.Progress == nil {
		op.Progress = map[string]any{}
	}
	prevMap, ok := op.Progress["previous_sync_status"].(map[string]any)
	if !ok || prevMap == nil {
		prevMap = map[string]any{}
		op.Progress["previous_sync_status"] = prevMap
	}
	prevMap[machineID] = prevStatus
}

func recordPreviousSyncStatus(op *store.Operation, machineID, prevStatus string) {
	if op == nil || machineID == "" || prevStatus == "applying" {
		return
	}
	if op.Progress != nil {
		if prevMap, ok := op.Progress["previous_sync_status"].(map[string]any); ok {
			if _, exists := prevMap[machineID]; exists {
				return
			}
		}
	}
	setPreviousSyncStatus(op, machineID, prevStatus)
}

func previousSyncStatus(op *store.Operation, machineID string) string {
	if op == nil || op.Progress == nil || machineID == "" {
		return ""
	}
	if prevMap, ok := op.Progress["previous_sync_status"].(map[string]any); ok {
		if s, ok := prevMap[machineID].(string); ok && s != "" && s != "applying" {
			return s
		}
	}
	return ""
}

func cancelReleaseSyncStatus(op *store.Operation, m *store.Machine) string {
	if prev := previousSyncStatus(op, m.ID); prev != "" {
		return prev
	}
	if m.AppliedConfigHash != "" && m.DesiredConfigHash != "" && m.AppliedConfigHash == m.DesiredConfigHash {
		return "in_sync"
	}
	return "out_of_sync"
}

func releaseOwnedMachinesOnTerminalOp(ctx context.Context, tx store.Store, op *store.Operation, terminalStatus string) ([]string, error) {
	if op == nil || (terminalStatus != "FAILED" && terminalStatus != "CANCELLED") {
		return nil, nil
	}
	dryRun, _ := op.Progress["dry_run"].(bool)
	if dryRun {
		return nil, nil
	}
	opOwner := store.ApplyOwnerOperation(op.ID)
	var released []string
	for _, mID := range op.MachineIDs {
		m, mErr := tx.GetMachine(ctx, mID)
		if mErr != nil {
			if errors.Is(mErr, store.ErrNotFound) {
				continue
			}
			return nil, mErr
		}
		if m.SyncStatus != "applying" || m.ApplyingOwner != opOwner {
			continue
		}
		if terminalStatus == "FAILED" {
			m.SyncStatus = "apply_failed"
		} else {
			m.SyncStatus = cancelReleaseSyncStatus(op, m)
		}
		m.ApplyingOwner = ""
		m.OperationGeneration++
		if uErr := tx.UpdateMachine(ctx, m); uErr != nil {
			return nil, uErr
		}
		released = append(released, m.ID)
	}
	return released, nil
}

func isConfirmedMissingExecutionErr(err error) bool {
	if err == nil {
		return false
	}
	return connect.CodeOf(err) == connect.CodeNotFound || errors.Is(err, store.ErrNotFound)
}

func isTerminalStatus(status string) bool {
	return status == "SUCCEEDED" || status == "FAILED" || status == "CANCELLED"
}

func commitMoveMembership(ctx context.Context, tx store.Store, op *store.Operation, machineID string, opAccess OpAccessFunc) error {
	moveMeta, _ := op.Progress["move"].(map[string]any)
	if moveMeta == nil {
		return nil
	}
	if committed, _ := moveMeta["membership_committed"].(bool); committed {
		return nil
	}
	cur, err := tx.GetMachine(ctx, machineID)
	if err != nil {
		return err
	}
	forceMove, _ := moveMeta["force"].(bool)
	// Re-enforce S-0005 R3 ownership restrictions inside the membership commit transaction so
	// concurrent cluster_locked / managed_by changes cannot be bypassed by unforced moves.
	if !forceMove && (cur.ClusterLocked || (cur.ManagedBy != "" && cur.ManagedBy != "sigils")) {
		return connect.NewError(connect.CodeFailedPrecondition, store.ErrOwnershipLocked)
	}
	if expectedAddr, _ := moveMeta["management_address"].(string); strings.TrimSpace(expectedAddr) != "" {
		if strings.TrimSpace(cur.ManagementAddress) != strings.TrimSpace(expectedAddr) {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q management_address changed during move (%q -> %q)", cur.Name, expectedAddr, cur.ManagementAddress))
		}
	}
	expectedTargetCluster, _ := moveMeta["target_cluster_id"].(string)
	expectedTargetCluster = strings.TrimSpace(expectedTargetCluster)
	if expectedTargetCluster == "" {
		expectedTargetCluster = strings.TrimSpace(op.ClusterID)
	}
	expectedTargetRole, _ := moveMeta["target_role"].(string)
	expectedTargetRole = strings.TrimSpace(expectedTargetRole)

	if rawLabels, ok := moveMeta["updated_manual_labels"].(map[string]any); ok && len(rawLabels) > 0 {
		prevGen := cur.OperationGeneration
		if cur.ManualLabels == nil {
			cur.ManualLabels = map[string]string{}
		}
		for k, val := range rawLabels {
			if s, ok := val.(string); ok {
				cur.ManualLabels[k] = s
			}
		}
		if err := tx.UpdateMachine(ctx, cur); err != nil {
			return err
		}
		if err := inventory.ReconcileMachineMembership(ctx, tx, cur, forceMove); err != nil {
			return err
		}
		updated, gErr := tx.GetMachine(ctx, machineID)
		if gErr != nil {
			return gErr
		}
		resolvedCluster := derefStr(updated.ClusterID)
		if resolvedCluster == "" {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("updated_manual_labels for machine %q no longer match any destination cluster", updated.Name))
		}
		if expectedTargetCluster != "" && resolvedCluster != expectedTargetCluster {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("updated_manual_labels for machine %q resolved to cluster %q, expected destination cluster %q", updated.Name, resolvedCluster, expectedTargetCluster))
		}
		if expectedTargetRole != "" && updated.Role != expectedTargetRole {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("updated_manual_labels for machine %q resolved to role %q, expected destination role %q", updated.Name, updated.Role, expectedTargetRole))
		}
		if updated.OperationGeneration == prevGen {
			updated.OperationGeneration++
			if err := tx.UpdateMachine(ctx, updated); err != nil {
				return err
			}
		}
		if opAccess != nil {
			if err := opAccess(ctx, tx, &store.Operation{ID: op.ID, Kind: op.Kind, ClusterID: resolvedCluster, Progress: op.Progress}, "report:maintenance_ready"); err != nil {
				return err
			}
		}
	} else if expectedTargetCluster != "" {
		if opAccess != nil {
			if err := opAccess(ctx, tx, &store.Operation{ID: op.ID, Kind: op.Kind, ClusterID: expectedTargetCluster, Progress: op.Progress}, "report:maintenance_ready"); err != nil {
				return err
			}
		}
		cur.ClusterID = &expectedTargetCluster
		if expectedTargetRole != "" {
			cur.Role = expectedTargetRole
		}
		cur.OperationGeneration++
		if err := tx.UpdateMachine(ctx, cur); err != nil {
			return err
		}
	}
	moveMeta["membership_committed"] = true
	op.Progress["move"] = moveMeta
	return nil
}
