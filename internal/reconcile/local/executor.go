package local

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// ProgressReporter receives step progress updates from the local executor (mirroring ReportOperationProgress).
type ProgressReporter func(ctx context.Context, ev *ProgressUpdate) error

// ProgressUpdate describes one machine step transition during an operation.
type ProgressUpdate struct {
	OperationID          string
	MachineID            string
	Status               string
	Step                 string
	Message              string
	AppliedConfigHash    string
	ObservedTalosVersion string
	ObservedK8sVersion   string
	ObservedSchematicID  string
	ErrorMessage         string
}

// Executor is the in-process built-in ExecutorPluginService implementation (S-0008 R2, R3).
type Executor struct {
	store      store.Store
	km         sigilscrypto.KeyManager
	signer     sigilscrypto.CertSigner
	engine     *talos.Engine
	nodeClient NodeClient
	reporter   ProgressReporter

	mu                sync.RWMutex
	statuses          map[string]*pluginv1.OperationStatus
	cancels           map[string]context.CancelFunc
	syncMode          bool          // run synchronously when true (handy in deterministic tests)
	heartbeatInterval time.Duration // lease heartbeat interval for active operations
	staleOpTimeout    time.Duration // lease expiry threshold before recovering orphaned local/unattached ops
}

// NewExecutor constructs NewExecutor.
func NewExecutor(s store.Store, km sigilscrypto.KeyManager, signer sigilscrypto.CertSigner, engine *talos.Engine, nodeClient NodeClient, reporter ProgressReporter) *Executor {
	if signer == nil {
		signer = sigilscrypto.NewDefaultCertSigner()
	}
	if nodeClient == nil {
		nodeClient = NewTalosNodeClient()
	}
	return &Executor{
		store:             s,
		km:                km,
		signer:            signer,
		engine:            engine,
		nodeClient:        nodeClient,
		reporter:          reporter,
		statuses:          make(map[string]*pluginv1.OperationStatus),
		cancels:           make(map[string]context.CancelFunc),
		heartbeatInterval: 30 * time.Second,
		staleOpTimeout:    defaultStaleApplyingTimeout,
	}
}

// SetSyncMode forces operations to finish before StartOperation returns (useful for deterministic testing).
func (e *Executor) SetSyncMode(syncMode bool) { e.syncMode = syncMode }

// SetStaleOpTimeout configures the lease expiration threshold for RecoverOrphanedOperations
// and adjusts the active-operation heartbeat interval so live runs stay within the lease.
func (e *Executor) SetStaleOpTimeout(d time.Duration) {
	if d > 0 {
		e.staleOpTimeout = d
		if hb := max(d/2, 10*time.Millisecond); hb < e.heartbeatInterval {
			e.heartbeatInterval = hb
		}
	}
}

func isLocalOrUnattachedOp(op *store.Operation) bool {
	return op != nil && (op.ExternalExecutionID == "" || strings.HasPrefix(op.ExternalExecutionID, "local-"))
}

// RecoverOrphanedOperations marks expired persisted PENDING/RUNNING "local-*" or unattached
// operations not tracked in memory as FAILED and releases non-dry-run "applying" machines.
// Lease expiration (staleOpTimeout) is ALWAYS enforced so a second server starting up never
// fails another server's live operation while its heartbeat is fresh.
func (e *Executor) RecoverOrphanedOperations(ctx context.Context) error {
	ops, err := e.store.ListOperations(ctx, "")
	if err != nil {
		return err
	}
	for _, op := range ops {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if (op.Status != "PENDING" && op.Status != "RUNNING") || !isLocalOrUnattachedOp(op) {
			continue
		}
		e.mu.RLock()
		_, active := e.statuses[op.ID]
		e.mu.RUnlock()
		if active {
			continue
		}
		if err := failOrphanedOperation(ctx, e.store, op.ID, e.staleOpTimeout); err != nil {
			return err
		}
	}
	return nil
}

func failOrphanedOperation(ctx context.Context, s store.Store, opID string, minAge time.Duration) error {
	return s.WithTx(ctx, func(tx store.Store) error {
		cur, gErr := tx.GetOperationForUpdate(ctx, opID)
		if gErr != nil {
			return gErr
		}
		if (cur.Status != "PENDING" && cur.Status != "RUNNING") || !isLocalOrUnattachedOp(cur) {
			return nil
		}
		if minAge > 0 && time.Since(cur.UpdatedAt) < minAge {
			return nil
		}
		cur.Status = "FAILED"
		if cur.ErrorMessage == "" {
			if cur.ExternalExecutionID == "" {
				cur.ErrorMessage = "operation dispatch interrupted before execution attachment"
			} else {
				cur.ErrorMessage = "local executor lost in-flight execution (process restarted)"
			}
		}
		// Dry-run operations never own machine sync_status, and only the operation durably
		// recorded in Machine.ApplyingOwner may release a machine's "applying" claim.
		dryRun, _ := cur.Progress["dry_run"].(bool)
		if !dryRun {
			opOwner := store.ApplyOwnerOperation(cur.ID)
			for _, mID := range cur.MachineIDs {
				m, mErr := tx.GetMachine(ctx, mID)
				if mErr != nil {
					if errors.Is(mErr, store.ErrNotFound) {
						continue
					}
					return mErr
				}
				if m.SyncStatus != "applying" || m.ApplyingOwner != opOwner {
					continue
				}
				m.SyncStatus = "apply_failed"
				m.ApplyingOwner = ""
				m.OperationGeneration++
				if uErr := tx.UpdateMachine(ctx, m); uErr != nil {
					return uErr
				}
			}
		}
		return tx.UpdateOperation(ctx, cur)
	})
}

// StartOperation implements Executor.StartOperation.
func (e *Executor) StartOperation(ctx context.Context, req *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error) {
	opID := req.GetOperationId()
	opCtx, cancel := context.WithCancel(context.Background())

	e.mu.Lock()
	e.statuses[opID] = &pluginv1.OperationStatus{
		OperationId: opID,
		Status:      "RUNNING",
	}
	e.cancels[opID] = cancel
	e.mu.Unlock()

	run := func() {
		defer cancel()
		hbCtx, stopHB := context.WithCancel(context.Background())
		hbDone := make(chan struct{})
		go func() {
			defer close(hbDone)
			if e.heartbeatInterval <= 0 {
				return
			}
			ticker := time.NewTicker(e.heartbeatInterval)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-ticker.C:
					_ = e.store.WithTx(hbCtx, func(tx store.Store) error {
						cur, gErr := tx.GetOperationForUpdate(hbCtx, opID)
						if gErr != nil {
							return gErr
						}
						if cur.Status != "PENDING" && cur.Status != "RUNNING" {
							return nil
						}
						return tx.UpdateOperation(hbCtx, cur)
					})
				}
			}
		}()

		err := e.execute(opCtx, req)
		stopHB()
		<-hbDone

		finalStatus := "SUCCEEDED"
		errMsg := ""
		if err != nil {
			if opCtx.Err() == context.Canceled {
				finalStatus = "CANCELLED"
			} else {
				finalStatus = "FAILED"
			}
			errMsg = err.Error()
		}
		e.mu.Lock()
		if st, ok := e.statuses[opID]; ok {
			st.Status = finalStatus
			st.ErrorDetail = errMsg
		}
		delete(e.cancels, opID)
		e.mu.Unlock()

		_ = e.report(context.Background(), &ProgressUpdate{
			OperationID:  opID,
			Status:       finalStatus,
			Step:         "complete",
			Message:      fmt.Sprintf("operation %s %s", req.GetKind(), finalStatus),
			ErrorMessage: errMsg,
		})
	}

	if e.syncMode {
		run()
	} else {
		go run()
	}

	return &pluginv1.StartOperationResponse{
		ExternalExecutionId: "local-" + opID,
		ExternalRunId:       "run-1",
		AcceptedAt:          timestamppb.New(time.Now().UTC()),
	}, nil
}

// GetOperationStatus implements Executor.GetOperationStatus.
func (e *Executor) GetOperationStatus(_ context.Context, req *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if st, ok := e.statuses[req.GetOperationId()]; ok {
		return proto.CloneOf(st), nil
	}
	return &pluginv1.OperationStatus{OperationId: req.GetOperationId(), Status: "UNKNOWN"}, nil
}

// CancelOperation implements Executor.CancelOperation.
func (e *Executor) CancelOperation(_ context.Context, req *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel, ok := e.cancels[req.GetOperationId()]; ok {
		cancel()
	}
	st := e.statuses[req.GetOperationId()]
	if st == nil {
		st = &pluginv1.OperationStatus{OperationId: req.GetOperationId()}
		e.statuses[req.GetOperationId()] = st
	}
	st.Status = "CANCELLED"
	return proto.CloneOf(st), nil
}

func (e *Executor) execute(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	switch req.GetKind() {
	case "APPLY_CONFIG":
		return e.runApplyConfig(ctx, req)
	case "BOOTSTRAP_CLUSTER":
		return e.runBootstrapCluster(ctx, req)
	case "DECOMMISSION_MACHINE":
		return e.runDecommission(ctx, req)
	case "MOVE_MACHINE":
		return e.runMoveMachine(ctx, req)
	case "UPGRADE_TALOS":
		return e.runUpgradeTalos(ctx, req)
	case "UPGRADE_KUBERNETES":
		return e.runUpgradeKubernetes(ctx, req)
	default:
		return fmt.Errorf("unsupported operation kind %q", req.GetKind())
	}
}

func (e *Executor) mintEphemeralTalosConfig(ctx context.Context, clusterID, endpoint string) ([]byte, error) {
	cluster, err := e.store.GetCluster(ctx, clusterID)
	if err != nil {
		return nil, err
	}
	bundle, err := talos.OpenSecretsBundle(ctx, e.km, cluster)
	if err != nil {
		return nil, err
	}
	// Strictly 5-minute ephemeral cert minted in memory only (S-0002 R4, S-0008 R3).
	res, err := talos.MintTalosConfig(ctx, e.signer, bundle, cluster.Name, []string{stripPort(endpoint)}, "sigils-local-executor", []string{"os:admin"}, sigilscrypto.DefaultWorkerCertTTL, sigilscrypto.DefaultWorkerCertTTL)
	if err != nil {
		return nil, err
	}
	return res.YAML, nil
}

func (e *Executor) runApplyConfig(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	for _, mID := range req.GetMachineIds() {
		m, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return err
		}
		if strings.TrimSpace(m.ManagementAddress) == "" {
			return fmt.Errorf("machine %q has no management_address", m.Name)
		}

		// Acquire exclusive ownership via RUNNING BEFORE rendering so a concurrent label edit
		// and controller drift sweep cannot occur between rendering and the RUNNING claim and
		// cause an obsolete render to overwrite a newer desired_config_hash as in_sync.
		if err := e.report(ctx, &ProgressUpdate{
			OperationID: req.GetOperationId(),
			MachineID:   m.ID,
			Status:      "RUNNING",
			Step:        "apply_config",
			Message:     fmt.Sprintf("applying config to %s (%s)", m.Name, m.ManagementAddress),
		}); err != nil {
			return err
		}

		reportFail := func(cause error) error {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "apply_config",
				ErrorMessage: cause.Error(),
			})
			return cause
		}

		// Re-read machine after acquiring ownership so rendering and cert minting use the
		// freshest persisted labels, cluster membership, and management address.
		m, err = e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportFail(err)
		}
		if strings.TrimSpace(m.ManagementAddress) == "" {
			return reportFail(fmt.Errorf("machine %q has no management_address", m.Name))
		}
		res, err := e.engine.RenderMachineConfig(ctx, m.ID)
		if err != nil {
			return reportFail(err)
		}

		var tcYAML []byte
		if !req.GetInsecureMaintenanceMode() && m.ClusterID != nil {
			tcYAML, err = e.mintEphemeralTalosConfig(ctx, *m.ClusterID, m.ManagementAddress)
			if err != nil {
				return reportFail(err)
			}
		}

		outcome, err := e.nodeClient.ApplyConfiguration(ctx, m.ManagementAddress, res.YAML, ApplyOptions{
			InsecureMaintenanceMode: req.GetInsecureMaintenanceMode(),
			DryRun:                  req.GetDryRun(),
			Mode:                    req.GetApplyMode(),
			TryTimeout:              time.Duration(req.GetTryTimeoutSeconds()) * time.Second,
			TalosConfigYAML:         tcYAML,
		})
		if err != nil {
			return reportFail(err)
		}

		if !req.GetDryRun() {
			// Re-verify rendered inputs did not change while ApplyConfiguration was in flight
			// so an obsolete config cannot falsely overwrite a newer desired state as in_sync.
			if latestRes, latestErr := e.engine.RenderMachineConfig(ctx, m.ID); latestErr == nil && latestRes.DesiredConfigHash != res.DesiredConfigHash {
				return reportFail(fmt.Errorf("machine %q configuration changed during apply (applied %s, current desired %s)", m.Name, res.DesiredConfigHash, latestRes.DesiredConfigHash))
			}
			var clusterVer, k8sVer string
			if m.ClusterID != nil {
				if c, err := e.store.GetCluster(ctx, *m.ClusterID); err == nil {
					clusterVer = c.TalosVersion
					k8sVer = c.KubernetesVersion
				}
			}
			if err := e.report(ctx, &ProgressUpdate{
				OperationID:          req.GetOperationId(),
				MachineID:            m.ID,
				Status:               "SUCCEEDED",
				Step:                 "apply_config",
				Message:              outcome.Message,
				AppliedConfigHash:    res.DesiredConfigHash,
				ObservedTalosVersion: clusterVer,
				ObservedK8sVersion:   k8sVer,
				ObservedSchematicID:  res.SchematicID,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Executor) runBootstrapCluster(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	if len(req.GetMachineIds()) == 0 {
		return fmt.Errorf("no controlplane machine specified for BootstrapCluster")
	}
	m, err := e.store.GetMachine(ctx, req.GetMachineIds()[0])
	if err != nil {
		return err
	}
	tcYAML, err := e.mintEphemeralTalosConfig(ctx, req.GetClusterId(), m.ManagementAddress)
	if err != nil {
		return err
	}
	if err := e.nodeClient.Bootstrap(ctx, m.ManagementAddress, tcYAML); err != nil {
		return err
	}
	if err := e.report(ctx, &ProgressUpdate{
		OperationID: req.GetOperationId(),
		MachineID:   m.ID,
		Status:      "SUCCEEDED",
		Step:        "bootstrap_etcd",
		Message:     "bootstrapped etcd on " + m.Name,
	}); err != nil {
		return err
	}
	return nil
}

func (e *Executor) runDecommission(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	for _, mID := range req.GetMachineIds() {
		m, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return err
		}
		clusterID := strings.TrimSpace(req.GetClusterId())
		if clusterID == "" && m.ClusterID != nil {
			clusterID = strings.TrimSpace(*m.ClusterID)
		}
		if clusterID == "" {
			err := fmt.Errorf("cannot decommission machine %q: machine is not assigned to a cluster", m.Name)
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "decommission",
				Message:      err.Error(),
				ErrorMessage: err.Error(),
			})
			return err
		}
		if strings.TrimSpace(m.ManagementAddress) == "" {
			err := fmt.Errorf("cannot decommission machine %q: management_address is empty", m.Name)
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "decommission",
				Message:      err.Error(),
				ErrorMessage: err.Error(),
			})
			return err
		}
		if err := e.report(ctx, &ProgressUpdate{
			OperationID: req.GetOperationId(),
			MachineID:   m.ID,
			Status:      "RUNNING",
			Step:        "decommission",
			Message:     "decommissioning and resetting " + m.Name,
		}); err != nil {
			return err
		}
		tcYAML, err := e.mintEphemeralTalosConfig(ctx, clusterID, m.ManagementAddress)
		if err != nil {
			return err
		}
		if m.Role == "controlplane" {
			_ = e.nodeClient.EtcdLeave(ctx, m.ManagementAddress, tcYAML) // idempotent retry-safe
		}
		if err := e.nodeClient.Reset(ctx, m.ManagementAddress, tcYAML, true); err != nil {
			return err
		}
		if err := e.report(ctx, &ProgressUpdate{
			OperationID: req.GetOperationId(),
			MachineID:   m.ID,
			Status:      "SUCCEEDED",
			Step:        "reset",
			Message:     "decommissioned and reset " + m.Name,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Executor) runMoveMachine(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	op, _ := e.store.GetOperation(ctx, req.GetOperationId())
	var moveMeta map[string]any
	if op != nil && op.Progress != nil {
		moveMeta, _ = op.Progress["move"].(map[string]any)
	}

	for _, mID := range req.GetMachineIds() {
		m, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return err
		}
		if m.ManagementAddress == "" {
			return fmt.Errorf("machine %q has no management_address", m.Name)
		}

		// Determine source cluster and role from preserved operation metadata (falling back to current machine state).
		sourceClusterID := ""
		if m.ClusterID != nil {
			sourceClusterID = *m.ClusterID
		}
		sourceRole := m.Role
		targetClusterID := req.GetClusterId()
		targetRole := ""
		forceMove := false
		var updatedLabels map[string]string

		if moveMeta != nil {
			if v, ok := moveMeta["source_cluster_id"].(string); ok {
				sourceClusterID = v
			}
			if v, ok := moveMeta["source_role"].(string); ok && v != "" {
				sourceRole = v
			}
			if v, ok := moveMeta["target_cluster_id"].(string); ok && v != "" {
				targetClusterID = v
			}
			if v, ok := moveMeta["target_role"].(string); ok {
				targetRole = v
			}
			forceMove, _ = moveMeta["force"].(bool)
			if rawLabels, ok := moveMeta["updated_manual_labels"].(map[string]any); ok {
				updatedLabels = make(map[string]string, len(rawLabels))
				for k, val := range rawLabels {
					if s, ok := val.(string); ok {
						updatedLabels[k] = s
					}
				}
			}
		}

		// Defense in depth: never execute destructive EtcdLeave/Reset without a destination.
		if targetClusterID == "" && len(updatedLabels) == 0 {
			err := fmt.Errorf("move operation for %s has no destination cluster or updated_manual_labels", m.Name)
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "validate_destination",
				ErrorMessage: err.Error(),
			})
			return err
		}

		// 1. Acquire machine ownership before any destructive reset or membership change, then
		// reset source node into Maintenance Mode using SOURCE cluster credentials (S-0007 R2).
		if sourceClusterID == "" {
			if err := e.report(ctx, &ProgressUpdate{
				OperationID: req.GetOperationId(),
				MachineID:   m.ID,
				Status:      "RUNNING",
				Step:        "prepare_move",
				Message:     "preparing move for " + m.Name,
			}); err != nil {
				return err
			}
		} else {
			if err := e.report(ctx, &ProgressUpdate{
				OperationID: req.GetOperationId(),
				MachineID:   m.ID,
				Status:      "RUNNING",
				Step:        "reset_source",
				Message:     fmt.Sprintf("resetting %s from source cluster %s", m.Name, sourceClusterID),
			}); err != nil {
				return err
			}
			tcYAML, err := e.mintEphemeralTalosConfig(ctx, sourceClusterID, m.ManagementAddress)
			if err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    m.ID,
					Status:       "FAILED",
					Step:         "reset_source",
					ErrorMessage: err.Error(),
				})
				return fmt.Errorf("mint source cluster credentials for move: %w", err)
			}
			if sourceRole == "controlplane" {
				if err := e.nodeClient.EtcdLeave(ctx, m.ManagementAddress, tcYAML); err != nil {
					_ = e.report(ctx, &ProgressUpdate{
						OperationID:  req.GetOperationId(),
						MachineID:    m.ID,
						Status:       "FAILED",
						Step:         "etcd_leave",
						ErrorMessage: err.Error(),
					})
					return fmt.Errorf("source etcd leave failed for %s: %w", m.Name, err)
				}
			}
			if err := e.nodeClient.Reset(ctx, m.ManagementAddress, tcYAML, true); err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    m.ID,
					Status:       "FAILED",
					Step:         "reset_source",
					ErrorMessage: err.Error(),
				})
				return fmt.Errorf("source reset failed for %s: %w", m.Name, err)
			}
			// 2. Verify node rebooted into Talos Maintenance Mode via an unauthenticated
			// maintenance API check (configured apid requires mTLS and rejects it) before
			// committing destination cluster membership.
			if err := e.nodeClient.WaitMaintenanceReady(ctx, m.ManagementAddress, 5*time.Minute); err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    m.ID,
					Status:       "FAILED",
					Step:         "wait_maintenance",
					ErrorMessage: err.Error(),
				})
				return fmt.Errorf("node %s did not enter maintenance mode after reset: %w", m.Name, err)
			}
		}

		// 3. Transition machine membership to destination cluster ONLY after source reset & maintenance readiness succeed.
		if len(updatedLabels) > 0 || targetClusterID != "" {
			if err := e.store.WithTx(ctx, func(tx store.Store) error {
				cur, err := tx.GetMachine(ctx, m.ID)
				if err != nil {
					return err
				}
				if len(updatedLabels) > 0 {
					if cur.ManualLabels == nil {
						cur.ManualLabels = map[string]string{}
					}
					maps.Copy(cur.ManualLabels, updatedLabels)
					if err := tx.UpdateMachine(ctx, cur); err != nil {
						return err
					}
					return inventory.ReconcileMachineMembership(ctx, tx, cur, forceMove)
				}
				cur.ClusterID = &targetClusterID
				if targetRole != "" {
					cur.Role = targetRole
				}
				return tx.UpdateMachine(ctx, cur)
			}); err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    m.ID,
					Status:       "FAILED",
					Step:         "update_membership",
					ErrorMessage: err.Error(),
				})
				return fmt.Errorf("update destination cluster membership for %s: %w", m.Name, err)
			}
		}

		// 4. Push destination cluster's Stage-2 config outbound in maintenance mode.
		res, err := e.engine.RenderMachineConfig(ctx, m.ID)
		if err != nil {
			return err
		}
		if _, err := e.nodeClient.ApplyConfiguration(ctx, m.ManagementAddress, res.YAML, ApplyOptions{
			InsecureMaintenanceMode: true,
			Mode:                    "AUTO",
		}); err != nil {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "apply_destination",
				ErrorMessage: err.Error(),
			})
			return err
		}
		if err := e.report(ctx, &ProgressUpdate{
			OperationID:       req.GetOperationId(),
			MachineID:         m.ID,
			Status:            "SUCCEEDED",
			Step:              "move_machine",
			Message:           "moved " + m.Name + " in place via Talos Reset + ApplyConfiguration",
			AppliedConfigHash: res.DesiredConfigHash,
		}); err != nil {
			return err
		}
	}
	return nil
}

// runUpgradeTalos upgrades control-plane nodes strictly one-by-one and workers one failure-domain wave at a time.
// cluster.TalosVersion is updated atomically via CompareAndSwap ONLY after every node completes and verifies,
// so failed, cancelled, or overlapping rollouts never publish an unverified version or roll back another
// rollout's recorded version.
func (e *Executor) runUpgradeTalos(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	cluster, err := e.store.GetCluster(ctx, req.GetClusterId())
	if err != nil {
		return err
	}
	prevTalosVersion := cluster.TalosVersion
	targetVersion := req.GetTargetVersion()

	machines, err := e.store.ListMachines(ctx, store.MachineFilter{ClusterID: cluster.ID})
	if err != nil {
		return err
	}
	var cps, workers []*store.Machine
	for _, m := range machines {
		if m.Role == "controlplane" {
			cps = append(cps, m)
		} else {
			workers = append(workers, m)
		}
	}

	// Collect all control-plane endpoints for cluster-wide etcd voting-member verification.
	cpAddrs := make([]string, 0, len(cps))
	for _, cp := range cps {
		if strings.TrimSpace(cp.ManagementAddress) != "" {
			cpAddrs = append(cpAddrs, cp.ManagementAddress)
		}
	}

	// Control plane strictly one by one with target-version + affirmative Talos readiness + etcd quorum margin verification.
	for i, cp := range cps {
		remainingCP := len(cps) - 1 - i
		if err := e.upgradeSingleNode(ctx, req, cluster, cp, cpAddrs, remainingCP); err != nil {
			return err
		}
	}

	// Workers partitioned by failure_domain_kind (one failure domain at a time).
	waves := partitionByFailureDomain(ctx, e.store, workers, req.GetFailureDomainKind())
	for _, wave := range waves {
		for _, w := range wave.Machines {
			if err := e.upgradeSingleNode(ctx, req, cluster, w, nil, 0); err != nil {
				return err
			}
		}
	}

	// Atomically record targetVersion ONLY after every node has upgraded and passed verification.
	if !req.GetDryRun() && targetVersion != "" && prevTalosVersion != targetVersion {
		if _, err := e.store.CompareAndSwapClusterTalosVersion(ctx, cluster.ID, prevTalosVersion, targetVersion); err != nil {
			return err
		}
	}
	return nil
}

func (e *Executor) upgradeSingleNode(ctx context.Context, req *pluginv1.StartOperationRequest, cluster *store.Cluster, m *store.Machine, cpAddrs []string, remainingCP int) error {
	target, err := e.engine.ResolveMachineUpgradeTarget(ctx, m.ID, req.GetTargetVersion())
	if err != nil {
		return err
	}
	if err := e.report(ctx, &ProgressUpdate{
		OperationID: req.GetOperationId(),
		MachineID:   m.ID,
		Status:      "RUNNING",
		Step:        "upgrade_talos",
		Message:     fmt.Sprintf("upgrading %s to %s (%s)", m.Name, req.GetTargetVersion(), target.InstallerImage),
	}); err != nil {
		return err
	}
	if req.GetDryRun() {
		return nil
	}
	tcYAML, err := e.mintEphemeralTalosConfig(ctx, cluster.ID, m.ManagementAddress)
	if err != nil {
		return err
	}
	// Verify etcd quorum margin BEFORE disrupting ANY control-plane node (including the first one).
	if m.Role == "controlplane" {
		if err := e.nodeClient.VerifyEtcdQuorumForDisruption(ctx, m.ManagementAddress, tcYAML, cpAddrs); err != nil {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "precheck_etcd_quorum",
				ErrorMessage: err.Error(),
			})
			return err
		}
	}
	if err := e.nodeClient.Upgrade(ctx, m.ManagementAddress, tcYAML, target.InstallerImage); err != nil {
		_ = e.report(ctx, &ProgressUpdate{
			OperationID:  req.GetOperationId(),
			MachineID:    m.ID,
			Status:       "FAILED",
			Step:         "upgrade_talos",
			ErrorMessage: err.Error(),
		})
		return err
	}
	// Mint fresh 5m cert for post-reboot verification and wait for target version, Talos health, and etcd quorum (CP).
	verifyTC, err := e.mintEphemeralTalosConfig(ctx, cluster.ID, m.ManagementAddress)
	if err != nil {
		return err
	}
	obsVer, err := e.nodeClient.VerifyNodeUpgrade(ctx, m.ManagementAddress, verifyTC, req.GetTargetVersion(), m.Role == "controlplane", cpAddrs, remainingCP)
	if err != nil {
		_ = e.report(ctx, &ProgressUpdate{
			OperationID:  req.GetOperationId(),
			MachineID:    m.ID,
			Status:       "FAILED",
			Step:         "verify_upgrade",
			ErrorMessage: err.Error(),
		})
		return err
	}
	if normalizeVersion(obsVer) != normalizeVersion(req.GetTargetVersion()) {
		err := fmt.Errorf("node %s reported version %q instead of target %q after upgrade", m.Name, obsVer, req.GetTargetVersion())
		_ = e.report(ctx, &ProgressUpdate{
			OperationID:  req.GetOperationId(),
			MachineID:    m.ID,
			Status:       "FAILED",
			Step:         "verify_upgrade",
			ErrorMessage: err.Error(),
		})
		return err
	}
	if err := e.report(ctx, &ProgressUpdate{
		OperationID:          req.GetOperationId(),
		MachineID:            m.ID,
		Status:               "SUCCEEDED",
		Step:                 "upgrade_talos",
		Message:              fmt.Sprintf("upgraded and verified %s healthy", obsVer),
		ObservedTalosVersion: obsVer,
		ObservedSchematicID:  target.SchematicID,
	}); err != nil {
		return err
	}
	return nil
}

func (e *Executor) runUpgradeKubernetes(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	cluster, err := e.store.GetCluster(ctx, req.GetClusterId())
	if err != nil {
		return err
	}
	machines, err := e.store.ListMachines(ctx, store.MachineFilter{ClusterID: cluster.ID})
	if err != nil {
		return err
	}
	var cpAddr string
	for _, m := range machines {
		if m.Role == "controlplane" && strings.TrimSpace(m.ManagementAddress) != "" {
			cpAddr = m.ManagementAddress
			break
		}
	}
	if cpAddr == "" {
		return fmt.Errorf("cluster %q has no control-plane machine with management_address for upgrade-k8s", cluster.Name)
	}

	if err := e.report(ctx, &ProgressUpdate{
		OperationID: req.GetOperationId(),
		Status:      "RUNNING",
		Step:        "upgrade_k8s",
		Message:     fmt.Sprintf("executing upgrade-k8s on %s (%s) -> %s", cluster.Name, cpAddr, req.GetTargetVersion()),
	}); err != nil {
		return err
	}

	prevK8sVersion := cluster.KubernetesVersion
	tcYAML, err := e.mintEphemeralTalosConfig(ctx, cluster.ID, cpAddr)
	if err != nil {
		return err
	}
	if err := e.nodeClient.UpgradeKubernetes(ctx, cpAddr, tcYAML, req.GetTargetVersion(), req.GetDryRun()); err != nil {
		return err
	}
	if !req.GetDryRun() && req.GetTargetVersion() != "" && prevK8sVersion != req.GetTargetVersion() {
		if _, err := e.store.CompareAndSwapClusterKubernetesVersion(ctx, cluster.ID, prevK8sVersion, req.GetTargetVersion()); err != nil {
			return err
		}
	}
	return nil
}

func (e *Executor) report(ctx context.Context, ev *ProgressUpdate) error {
	if e.reporter != nil {
		return e.reporter(ctx, ev)
	}
	return nil
}
