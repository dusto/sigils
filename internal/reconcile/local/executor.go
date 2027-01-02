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
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
	"github.com/dusto/sigils/internal/versions/catalog"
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
	metrics    *rollout.Metrics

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

// SetMetrics configures the rollout metrics recorded for machine upgrades (nil disables them).
func (e *Executor) SetMetrics(m *rollout.Metrics) { e.metrics = m }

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

func isTerminalOpStatus(status string) bool {
	return status == "SUCCEEDED" || status == "FAILED" || status == "CANCELLED"
}

func operationMachineGenerationLookup(op *store.Operation, machineID string) (int64, bool) {
	if op == nil || op.Progress == nil || machineID == "" {
		return 0, false
	}
	gens, ok := op.Progress["machine_generations"].(map[string]any)
	if !ok || gens == nil {
		return 0, false
	}
	raw, exists := gens[machineID]
	if !exists {
		return 0, false
	}
	switch v := raw.(type) {
	case int64:
		return v, true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	default:
		return 0, true
	}
}

func operationMachineGeneration(op *store.Operation, machineID string) int64 {
	gen, _ := operationMachineGenerationLookup(op, machineID)
	return gen
}

func setOperationMachineGeneration(op *store.Operation, machineID string, gen int64) {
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

func (e *Executor) validateMachineOwnershipAndCluster(ctx context.Context, opID, expectedClusterID string, dryRun bool, m *store.Machine) error {
	if m == nil {
		return errors.New("machine not found")
	}
	if expectedClusterID = strings.TrimSpace(expectedClusterID); expectedClusterID != "" {
		curClusterID := ""
		if m.ClusterID != nil {
			curClusterID = strings.TrimSpace(*m.ClusterID)
		}
		if curClusterID != expectedClusterID {
			return fmt.Errorf("machine %q cluster %q does not match operation %s cluster %q", m.Name, curClusterID, opID, expectedClusterID)
		}
	}
	if dryRun {
		return nil
	}
	opOwner := store.ApplyOwnerOperation(opID)
	if m.ApplyingOwner != "" && m.ApplyingOwner != opOwner {
		return fmt.Errorf("machine %q is actively owned by %s", m.Name, m.ApplyingOwner)
	}
	op, opErr := e.store.GetOperation(ctx, opID)
	if opErr != nil {
		if errors.Is(opErr, store.ErrNotFound) {
			return nil
		}
		return opErr
	}
	if isTerminalOpStatus(op.Status) {
		return fmt.Errorf("operation %s is already terminal (%s)", op.ID, op.Status)
	}
	if e.reporter != nil {
		if m.SyncStatus != "applying" || m.ApplyingOwner != opOwner {
			return fmt.Errorf("machine %q is no longer owned by operation %s (sync_status=%q owner=%q)", m.Name, op.ID, m.SyncStatus, m.ApplyingOwner)
		}
		expectedGen := operationMachineGeneration(op, m.ID)
		if m.OperationGeneration != expectedGen {
			return fmt.Errorf("machine %q generation %d does not match operation %s generation %d", m.Name, m.OperationGeneration, op.ID, expectedGen)
		}
	} else if expectedGen, hasGen := operationMachineGenerationLookup(op, m.ID); hasGen && m.OperationGeneration != expectedGen {
		return fmt.Errorf("machine %q generation %d does not match operation %s generation %d", m.Name, m.OperationGeneration, op.ID, expectedGen)
	}
	return nil
}

func (e *Executor) runApplyConfig(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	for _, mID := range req.GetMachineIds() {
		initialMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return err
		}
		if strings.TrimSpace(initialMachine.ManagementAddress) == "" {
			return fmt.Errorf("machine %q has no management_address", initialMachine.Name)
		}

		// Acquire exclusive ownership via RUNNING BEFORE rendering so a concurrent label edit
		// and controller drift sweep cannot occur between rendering and the RUNNING claim and
		// cause an obsolete render to overwrite a newer desired_config_hash as in_sync.
		if err := e.report(ctx, &ProgressUpdate{
			OperationID: req.GetOperationId(),
			MachineID:   mID,
			Status:      "RUNNING",
			Step:        "apply_config",
			Message:     fmt.Sprintf("applying config to %s (%s)", initialMachine.Name, initialMachine.ManagementAddress),
		}); err != nil {
			return err
		}

		reportFail := func(cause error) error {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "apply_config",
				ErrorMessage: cause.Error(),
			})
			return cause
		}

		// Re-read machine after acquiring ownership and revalidate ownership, generation, and
		// cluster membership BEFORE rendering or minting credentials so concurrent deletion or
		// reassignment cannot panic or render/push another cluster's configuration.
		m, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportFail(err)
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), req.GetClusterId(), req.GetDryRun(), m); err != nil {
			return reportFail(err)
		}
		appliedAddr := strings.TrimSpace(m.ManagementAddress)
		if appliedAddr == "" {
			return reportFail(fmt.Errorf("machine %q has no management_address", m.Name))
		}
		res, err := e.engine.RenderMachineConfig(ctx, mID)
		if err != nil {
			return reportFail(err)
		}
		if reqClusterID := strings.TrimSpace(req.GetClusterId()); reqClusterID != "" && res.ClusterID != "" && res.ClusterID != reqClusterID {
			return reportFail(fmt.Errorf("rendered configuration for machine %q belongs to cluster %q, expected %q", m.Name, res.ClusterID, reqClusterID))
		}

		var tcYAML []byte
		if !req.GetInsecureMaintenanceMode() && m.ClusterID != nil {
			tcYAML, err = e.mintEphemeralTalosConfig(ctx, *m.ClusterID, appliedAddr)
			if err != nil {
				return reportFail(err)
			}
		}

		// Revalidate ownership, generation, cluster membership, and management endpoint right
		// before pushing configuration over the wire.
		preApplyMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportFail(err)
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), req.GetClusterId(), req.GetDryRun(), preApplyMachine); err != nil {
			return reportFail(err)
		}
		if strings.TrimSpace(preApplyMachine.ManagementAddress) != appliedAddr {
			return reportFail(fmt.Errorf("machine %q management_address changed before apply (%q -> %q)", preApplyMachine.Name, appliedAddr, preApplyMachine.ManagementAddress))
		}

		outcome, err := e.nodeClient.ApplyConfiguration(ctx, appliedAddr, res.YAML, ApplyOptions{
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
			// Post-apply verification: verify machine ownership, generation, cluster membership,
			// management endpoint, and rendered configuration all remain valid and unchanged
			// before reporting SUCCEEDED.
			latestMachine, latestMachineErr := e.store.GetMachine(ctx, mID)
			if latestMachineErr != nil {
				return reportFail(fmt.Errorf("verify post-apply machine %q: %w", mID, latestMachineErr))
			}
			if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), req.GetClusterId(), false, latestMachine); err != nil {
				return reportFail(err)
			}
			if strings.TrimSpace(latestMachine.ManagementAddress) != appliedAddr {
				return reportFail(fmt.Errorf("machine %q management_address changed during apply (applied to %q, current %q)", latestMachine.Name, appliedAddr, latestMachine.ManagementAddress))
			}
			latestRes, latestErr := e.engine.RenderMachineConfig(ctx, mID)
			if latestErr != nil {
				return reportFail(fmt.Errorf("verify post-apply configuration for machine %q: %w", latestMachine.Name, latestErr))
			}
			if latestRes.DesiredConfigHash != res.DesiredConfigHash {
				return reportFail(fmt.Errorf("machine %q configuration changed during apply (applied %s, current desired %s)", latestMachine.Name, res.DesiredConfigHash, latestRes.DesiredConfigHash))
			}
			var clusterVer, k8sVer string
			if latestMachine.ClusterID != nil {
				if c, err := e.store.GetCluster(ctx, *latestMachine.ClusterID); err == nil {
					clusterVer = c.TalosVersion
					k8sVer = c.KubernetesVersion
				}
			}
			if err := e.report(ctx, &ProgressUpdate{
				OperationID:          req.GetOperationId(),
				MachineID:            mID,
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

func checkOwnershipUnrestricted(m *store.Machine, force bool) error {
	if force || m == nil {
		return nil
	}
	if m.ClusterLocked || (m.ManagedBy != "" && m.ManagedBy != "sigils") {
		return fmt.Errorf("%w: machine %q (locked=%v, managed_by=%q) requires force=true", store.ErrOwnershipLocked, m.Name, m.ClusterLocked, m.ManagedBy)
	}
	return nil
}

func (e *Executor) runDecommission(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	// Fail closed: the pinned management_address and force flag recorded at dispatch time are
	// required so a destructive Reset can never fall back to a replacement node's current address.
	failAll := func(cause error) error {
		for _, mID := range req.GetMachineIds() {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "decommission",
				Message:      cause.Error(),
				ErrorMessage: cause.Error(),
			})
		}
		return cause
	}
	op, opErr := e.store.GetOperation(ctx, req.GetOperationId())
	if opErr != nil {
		return failAll(fmt.Errorf("cannot decommission: load operation %s metadata: %w", req.GetOperationId(), opErr))
	}
	if op == nil || op.Progress == nil {
		return failAll(fmt.Errorf("cannot decommission: operation %s has no recorded metadata", req.GetOperationId()))
	}
	forceDecommission, _ := op.Progress["force"].(bool)
	pinnedOpAddr := ""
	if v, ok := op.Progress["management_address"].(string); ok {
		pinnedOpAddr = strings.TrimSpace(v)
	}

	for _, mID := range req.GetMachineIds() {
		initialMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return err
		}
		clusterID := strings.TrimSpace(req.GetClusterId())
		if clusterID == "" && initialMachine.ClusterID != nil {
			clusterID = strings.TrimSpace(*initialMachine.ClusterID)
		}
		if clusterID == "" {
			err := fmt.Errorf("cannot decommission machine %q: machine is not assigned to a cluster", initialMachine.Name)
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "decommission",
				Message:      err.Error(),
				ErrorMessage: err.Error(),
			})
			return err
		}
		expectedAddr := pinnedOpAddr
		if expectedAddr == "" {
			err := fmt.Errorf("cannot decommission machine %q: operation %s has no pinned management_address", initialMachine.Name, req.GetOperationId())
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "decommission",
				Message:      err.Error(),
				ErrorMessage: err.Error(),
			})
			return err
		}
		if err := e.report(ctx, &ProgressUpdate{
			OperationID: req.GetOperationId(),
			MachineID:   mID,
			Status:      "RUNNING",
			Step:        "decommission",
			Message:     "decommissioning and resetting " + initialMachine.Name,
		}); err != nil {
			return err
		}

		reportFail := func(cause error) error {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "decommission",
				Message:      cause.Error(),
				ErrorMessage: cause.Error(),
			})
			return cause
		}

		// Re-read machine after RUNNING and validate ownership, generation, cluster membership,
		// S-0005 R3 restrictions, and endpoint identity BEFORE minting credentials or resetting.
		cur, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportFail(err)
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), clusterID, req.GetDryRun(), cur); err != nil {
			return reportFail(err)
		}
		if err := checkOwnershipUnrestricted(cur, forceDecommission); err != nil {
			return reportFail(err)
		}
		if strings.TrimSpace(cur.ManagementAddress) != expectedAddr {
			return reportFail(fmt.Errorf("machine %q management_address changed before decommission (%q -> %q)", cur.Name, expectedAddr, cur.ManagementAddress))
		}

		tcYAML, err := e.mintEphemeralTalosConfig(ctx, clusterID, expectedAddr)
		if err != nil {
			return reportFail(err)
		}

		// Revalidate right before destructive EtcdLeave/Reset in case state changed while minting creds.
		preResetMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportFail(err)
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), clusterID, req.GetDryRun(), preResetMachine); err != nil {
			return reportFail(err)
		}
		if err := checkOwnershipUnrestricted(preResetMachine, forceDecommission); err != nil {
			return reportFail(err)
		}
		if strings.TrimSpace(preResetMachine.ManagementAddress) != expectedAddr {
			return reportFail(fmt.Errorf("machine %q management_address changed before reset (%q -> %q)", preResetMachine.Name, expectedAddr, preResetMachine.ManagementAddress))
		}

		if preResetMachine.Role == "controlplane" {
			_ = e.nodeClient.EtcdLeave(ctx, expectedAddr, tcYAML) // idempotent retry-safe
		}
		if err := e.nodeClient.Reset(ctx, expectedAddr, tcYAML, true); err != nil {
			return reportFail(err)
		}

		// Post-reset verification: ensure endpoint identity and ownership still match before SUCCEEDED
		// so a machine moved to a new management_address during reset is never falsely marked in_sync.
		latestMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportFail(fmt.Errorf("verify post-decommission machine %q: %w", mID, err))
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), clusterID, req.GetDryRun(), latestMachine); err != nil {
			return reportFail(err)
		}
		if strings.TrimSpace(latestMachine.ManagementAddress) != expectedAddr {
			return reportFail(fmt.Errorf("machine %q management_address changed during decommission (reset %q, current %q)", latestMachine.Name, expectedAddr, latestMachine.ManagementAddress))
		}
		if err := e.report(ctx, &ProgressUpdate{
			OperationID: req.GetOperationId(),
			MachineID:   mID,
			Status:      "SUCCEEDED",
			Step:        "reset",
			Message:     "decommissioned and reset " + latestMachine.Name,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Executor) runMoveMachine(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	// Fail closed BEFORE any reset: the move metadata recorded at dispatch (source identity,
	// destination, requested labels, force flag, pinned endpoint) is required, otherwise a
	// transient lookup failure could reset the node and silently drop requested labels.
	failAll := func(cause error) error {
		for _, mID := range req.GetMachineIds() {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "validate_move",
				Message:      cause.Error(),
				ErrorMessage: cause.Error(),
			})
		}
		return cause
	}
	op, opErr := e.store.GetOperation(ctx, req.GetOperationId())
	if opErr != nil {
		return failAll(fmt.Errorf("cannot move: load operation %s metadata: %w", req.GetOperationId(), opErr))
	}
	if op == nil || op.Progress == nil {
		return failAll(fmt.Errorf("cannot move: operation %s has no recorded metadata", req.GetOperationId()))
	}
	moveMeta, _ := op.Progress["move"].(map[string]any)
	if moveMeta == nil {
		return failAll(fmt.Errorf("cannot move: operation %s has no recorded move metadata", req.GetOperationId()))
	}

	for _, mID := range req.GetMachineIds() {
		initialMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return err
		}

		// Determine source cluster and role from preserved operation metadata (falling back to current machine state).
		sourceClusterID := ""
		if initialMachine.ClusterID != nil {
			sourceClusterID = *initialMachine.ClusterID
		}
		sourceRole := initialMachine.Role
		targetClusterID := strings.TrimSpace(req.GetClusterId())
		targetRole := ""
		forceMove := false
		pinnedAddr := strings.TrimSpace(initialMachine.ManagementAddress)
		var updatedLabels map[string]string

		if moveMeta != nil {
			if v, ok := moveMeta["source_cluster_id"].(string); ok {
				sourceClusterID = v
			}
			if v, ok := moveMeta["source_role"].(string); ok && v != "" {
				sourceRole = v
			}
			if v, ok := moveMeta["target_cluster_id"].(string); ok && strings.TrimSpace(v) != "" {
				targetClusterID = strings.TrimSpace(v)
			}
			if v, ok := moveMeta["target_role"].(string); ok {
				targetRole = strings.TrimSpace(v)
			}
			if v, ok := moveMeta["management_address"].(string); ok && strings.TrimSpace(v) != "" {
				pinnedAddr = strings.TrimSpace(v)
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
		if pinnedAddr == "" {
			return fmt.Errorf("machine %q has no management_address", initialMachine.Name)
		}

		// Defense in depth: never execute destructive EtcdLeave/Reset without a destination.
		if targetClusterID == "" && len(updatedLabels) == 0 {
			err := fmt.Errorf("move operation for %s has no destination cluster or updated_manual_labels", initialMachine.Name)
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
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
				MachineID:   mID,
				Status:      "RUNNING",
				Step:        "prepare_move",
				Message:     "preparing move for " + initialMachine.Name,
			}); err != nil {
				return err
			}
			srcMachine, err := e.store.GetMachine(ctx, mID)
			if err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    mID,
					Status:       "FAILED",
					Step:         "prepare_move",
					ErrorMessage: err.Error(),
				})
				return err
			}
			if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), "", false, srcMachine); err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    mID,
					Status:       "FAILED",
					Step:         "prepare_move",
					ErrorMessage: err.Error(),
				})
				return err
			}
			if err := checkOwnershipUnrestricted(srcMachine, forceMove); err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    mID,
					Status:       "FAILED",
					Step:         "prepare_move",
					ErrorMessage: err.Error(),
				})
				return err
			}
			if strings.TrimSpace(srcMachine.ManagementAddress) != pinnedAddr {
				err := fmt.Errorf("machine %q management_address changed before move (%q -> %q)", srcMachine.Name, pinnedAddr, srcMachine.ManagementAddress)
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    mID,
					Status:       "FAILED",
					Step:         "prepare_move",
					ErrorMessage: err.Error(),
				})
				return err
			}
		} else {
			if err := e.report(ctx, &ProgressUpdate{
				OperationID: req.GetOperationId(),
				MachineID:   mID,
				Status:      "RUNNING",
				Step:        "reset_source",
				Message:     fmt.Sprintf("resetting %s from source cluster %s", initialMachine.Name, sourceClusterID),
			}); err != nil {
				return err
			}
			reportResetFail := func(step string, cause error) error {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    mID,
					Status:       "FAILED",
					Step:         step,
					ErrorMessage: cause.Error(),
				})
				return cause
			}
			srcMachine, err := e.store.GetMachine(ctx, mID)
			if err != nil {
				return reportResetFail("reset_source", err)
			}
			if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), sourceClusterID, false, srcMachine); err != nil {
				return reportResetFail("reset_source", err)
			}
			if err := checkOwnershipUnrestricted(srcMachine, forceMove); err != nil {
				return reportResetFail("reset_source", err)
			}
			if strings.TrimSpace(srcMachine.ManagementAddress) != pinnedAddr {
				return reportResetFail("reset_source", fmt.Errorf("machine %q management_address changed before reset (%q -> %q)", srcMachine.Name, pinnedAddr, srcMachine.ManagementAddress))
			}
			tcYAML, err := e.mintEphemeralTalosConfig(ctx, sourceClusterID, pinnedAddr)
			if err != nil {
				return reportResetFail("reset_source", fmt.Errorf("mint source cluster credentials for move: %w", err))
			}
			// Revalidate right before destructive EtcdLeave/Reset in case lock/endpoint changed while minting creds.
			preResetMachine, err := e.store.GetMachine(ctx, mID)
			if err != nil {
				return reportResetFail("reset_source", err)
			}
			if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), sourceClusterID, false, preResetMachine); err != nil {
				return reportResetFail("reset_source", err)
			}
			if err := checkOwnershipUnrestricted(preResetMachine, forceMove); err != nil {
				return reportResetFail("reset_source", err)
			}
			if strings.TrimSpace(preResetMachine.ManagementAddress) != pinnedAddr {
				return reportResetFail("reset_source", fmt.Errorf("machine %q management_address changed before reset (%q -> %q)", preResetMachine.Name, pinnedAddr, preResetMachine.ManagementAddress))
			}
			if sourceRole == "controlplane" {
				if err := e.nodeClient.EtcdLeave(ctx, pinnedAddr, tcYAML); err != nil {
					return reportResetFail("etcd_leave", fmt.Errorf("source etcd leave failed for %s: %w", preResetMachine.Name, err))
				}
			}
			if err := e.nodeClient.Reset(ctx, pinnedAddr, tcYAML, true); err != nil {
				return reportResetFail("reset_source", fmt.Errorf("source reset failed for %s: %w", preResetMachine.Name, err))
			}
			// 2. Verify node rebooted into Talos Maintenance Mode via an unauthenticated
			// maintenance API check (configured apid requires mTLS and rejects it) before
			// committing destination cluster membership.
			if err := e.nodeClient.WaitMaintenanceReady(ctx, pinnedAddr, 5*time.Minute); err != nil {
				return reportResetFail("wait_maintenance", fmt.Errorf("node %s did not enter maintenance mode after reset: %w", preResetMachine.Name, err))
			}
		}

		// 3. Transition machine membership to destination cluster ONLY after source reset & maintenance readiness succeed,
		// verifying S-0005 R3 ownership restrictions, pinned endpoint identity, and resolved destination cluster/role,
		// and synchronizing the operation's expected generation and membership_committed flag in the same transaction.
		committedClusterID := targetClusterID
		if len(updatedLabels) > 0 || targetClusterID != "" {
			if err := e.store.WithTx(ctx, func(tx store.Store) error {
				cur, err := tx.GetMachine(ctx, mID)
				if err != nil {
					return err
				}
				txOp, opErr := tx.GetOperationForUpdate(ctx, req.GetOperationId())
				if opErr != nil && !errors.Is(opErr, store.ErrNotFound) {
					return opErr
				}
				opOwner := store.ApplyOwnerOperation(req.GetOperationId())
				if cur.ApplyingOwner != "" && cur.ApplyingOwner != opOwner {
					return fmt.Errorf("machine %q is actively owned by %s", cur.Name, cur.ApplyingOwner)
				}
				if err := checkOwnershipUnrestricted(cur, forceMove); err != nil {
					return err
				}
				if strings.TrimSpace(cur.ManagementAddress) != pinnedAddr {
					return fmt.Errorf("machine %q management_address changed during move (%q -> %q)", cur.Name, pinnedAddr, cur.ManagementAddress)
				}
				if txOp != nil {
					if isTerminalOpStatus(txOp.Status) {
						return fmt.Errorf("operation %s is already terminal (%s)", txOp.ID, txOp.Status)
					}
					if e.reporter != nil {
						if cur.SyncStatus != "applying" || cur.ApplyingOwner != opOwner {
							return fmt.Errorf("machine %q is no longer owned by operation %s (sync_status=%q owner=%q)", cur.Name, txOp.ID, cur.SyncStatus, cur.ApplyingOwner)
						}
						expectedGen := operationMachineGeneration(txOp, mID)
						if cur.OperationGeneration != expectedGen {
							return fmt.Errorf("machine %q generation %d does not match operation %s generation %d", cur.Name, cur.OperationGeneration, txOp.ID, expectedGen)
						}
					} else if expectedGen, hasGen := operationMachineGenerationLookup(txOp, mID); hasGen && cur.OperationGeneration != expectedGen {
						return fmt.Errorf("machine %q generation %d does not match operation %s generation %d", cur.Name, cur.OperationGeneration, txOp.ID, expectedGen)
					}
				}
				var txMoveMeta map[string]any
				if txOp != nil {
					if txOp.Progress == nil {
						txOp.Progress = map[string]any{}
					}
					txMoveMeta, _ = txOp.Progress["move"].(map[string]any)
					if committed, _ := txMoveMeta["membership_committed"].(bool); committed {
						if cur.ClusterID != nil {
							committedClusterID = *cur.ClusterID
						}
						return nil
					}
				}

				expectedCluster := targetClusterID
				if expectedCluster == "" && txOp != nil {
					expectedCluster = strings.TrimSpace(txOp.ClusterID)
				}

				prevGen := cur.OperationGeneration
				if len(updatedLabels) > 0 {
					if cur.ManualLabels == nil {
						cur.ManualLabels = map[string]string{}
					}
					maps.Copy(cur.ManualLabels, updatedLabels)
					if err := tx.UpdateMachine(ctx, cur); err != nil {
						return err
					}
					if err := inventory.ReconcileMachineMembership(ctx, tx, cur, forceMove); err != nil {
						return err
					}
					cur, err = tx.GetMachine(ctx, mID)
					if err != nil {
						return err
					}
					resolvedCluster := ""
					if cur.ClusterID != nil {
						resolvedCluster = strings.TrimSpace(*cur.ClusterID)
					}
					if resolvedCluster == "" {
						return fmt.Errorf("updated_manual_labels for machine %q no longer match any destination cluster", cur.Name)
					}
					if expectedCluster != "" && resolvedCluster != expectedCluster {
						return fmt.Errorf("updated_manual_labels for machine %q resolved to cluster %q, expected destination cluster %q", cur.Name, resolvedCluster, expectedCluster)
					}
					if targetRole != "" && cur.Role != targetRole {
						return fmt.Errorf("updated_manual_labels for machine %q resolved to role %q, expected destination role %q", cur.Name, cur.Role, targetRole)
					}
					if cur.OperationGeneration == prevGen {
						cur.OperationGeneration++
						if err := tx.UpdateMachine(ctx, cur); err != nil {
							return err
						}
					}
				} else {
					cur.ClusterID = &targetClusterID
					if targetRole != "" {
						cur.Role = targetRole
					}
					cur.OperationGeneration++
					if err := tx.UpdateMachine(ctx, cur); err != nil {
						return err
					}
				}
				if cur.ClusterID != nil {
					committedClusterID = *cur.ClusterID
				}
				if txOp != nil {
					setOperationMachineGeneration(txOp, mID, cur.OperationGeneration)
					if txMoveMeta == nil {
						txMoveMeta = map[string]any{}
					}
					txMoveMeta["membership_committed"] = true
					txOp.Progress["move"] = txMoveMeta
					if txOp.ClusterID == "" && committedClusterID != "" {
						txOp.ClusterID = committedClusterID
					}
					if err := tx.UpdateOperation(ctx, txOp); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				_ = e.report(ctx, &ProgressUpdate{
					OperationID:  req.GetOperationId(),
					MachineID:    mID,
					Status:       "FAILED",
					Step:         "update_membership",
					ErrorMessage: err.Error(),
				})
				return fmt.Errorf("update destination cluster membership for %s: %w", initialMachine.Name, err)
			}
		}

		// 4. Push destination cluster's Stage-2 config outbound to the SAME verified endpoint in maintenance mode.
		reportDestFail := func(cause error) error {
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    mID,
				Status:       "FAILED",
				Step:         "apply_destination",
				ErrorMessage: cause.Error(),
			})
			return cause
		}
		destMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportDestFail(err)
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), committedClusterID, false, destMachine); err != nil {
			return reportDestFail(err)
		}
		if strings.TrimSpace(destMachine.ManagementAddress) != pinnedAddr {
			return reportDestFail(fmt.Errorf("machine %q management_address changed during move (verified %q, current %q)", destMachine.Name, pinnedAddr, destMachine.ManagementAddress))
		}
		res, err := e.engine.RenderMachineConfig(ctx, mID)
		if err != nil {
			return reportDestFail(err)
		}
		if committedClusterID != "" && res.ClusterID != "" && res.ClusterID != committedClusterID {
			return reportDestFail(fmt.Errorf("rendered destination configuration for machine %q belongs to cluster %q, expected %q", destMachine.Name, res.ClusterID, committedClusterID))
		}
		if targetRole != "" && res.Role != "" && res.Role != targetRole {
			return reportDestFail(fmt.Errorf("rendered destination configuration for machine %q has role %q, expected %q", destMachine.Name, res.Role, targetRole))
		}
		preApplyMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportDestFail(err)
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), committedClusterID, false, preApplyMachine); err != nil {
			return reportDestFail(err)
		}
		if strings.TrimSpace(preApplyMachine.ManagementAddress) != pinnedAddr {
			return reportDestFail(fmt.Errorf("machine %q management_address changed before destination apply (verified %q, current %q)", preApplyMachine.Name, pinnedAddr, preApplyMachine.ManagementAddress))
		}
		if _, err := e.nodeClient.ApplyConfiguration(ctx, pinnedAddr, res.YAML, ApplyOptions{
			InsecureMaintenanceMode: true,
			Mode:                    "AUTO",
		}); err != nil {
			return reportDestFail(err)
		}
		latestMachine, err := e.store.GetMachine(ctx, mID)
		if err != nil {
			return reportDestFail(fmt.Errorf("verify post-move machine %q: %w", mID, err))
		}
		if err := e.validateMachineOwnershipAndCluster(ctx, req.GetOperationId(), committedClusterID, false, latestMachine); err != nil {
			return reportDestFail(err)
		}
		if strings.TrimSpace(latestMachine.ManagementAddress) != pinnedAddr {
			return reportDestFail(fmt.Errorf("machine %q management_address changed during move apply (applied to %q, current %q)", latestMachine.Name, pinnedAddr, latestMachine.ManagementAddress))
		}
		latestRes, latestErr := e.engine.RenderMachineConfig(ctx, mID)
		if latestErr != nil {
			return reportDestFail(fmt.Errorf("verify post-move configuration for machine %q: %w", latestMachine.Name, latestErr))
		}
		if latestRes.DesiredConfigHash != res.DesiredConfigHash {
			return reportDestFail(fmt.Errorf("machine %q configuration changed during move apply (applied %s, current desired %s)", latestMachine.Name, res.DesiredConfigHash, latestRes.DesiredConfigHash))
		}
		if err := e.report(ctx, &ProgressUpdate{
			OperationID:       req.GetOperationId(),
			MachineID:         mID,
			Status:            "SUCCEEDED",
			Step:              "move_machine",
			Message:           "moved " + latestMachine.Name + " in place via Talos Reset + ApplyConfiguration",
			AppliedConfigHash: res.DesiredConfigHash,
		}); err != nil {
			return err
		}
	}
	return nil
}

// runUpgradeTalos upgrades exactly the machines in req.machine_ids (every cluster machine when the
// list is empty, for older callers): control-plane nodes strictly one by one first, then workers one
// failure-domain wave at a time with up to max_concurrency_per_domain workers of a wave in parallel.
// Wave planning beyond that lives in Sigils core; the executor only follows the machine set and
// targets it is given (S-0015 R3). cluster.TalosVersion is updated atomically via CompareAndSwap ONLY
// after every node completes and verifies, so failed, cancelled, or overlapping rollouts never
// publish an unverified version or roll back another rollout's recorded version.
func (e *Executor) runUpgradeTalos(ctx context.Context, req *pluginv1.StartOperationRequest) error {
	cluster, err := e.store.GetCluster(ctx, req.GetClusterId())
	if err != nil {
		return err
	}
	prevTalosVersion := cluster.TalosVersion
	targetVersion := req.GetTargetVersion()

	clusterMachines, err := e.store.ListMachines(ctx, store.MachineFilter{ClusterID: cluster.ID})
	if err != nil {
		return err
	}
	targets, err := selectOperationMachines(clusterMachines, req.GetMachineIds(), cluster.Name)
	if err != nil {
		return err
	}

	// Every control-plane endpoint of the cluster (not only the targeted ones) takes part in
	// cluster-wide etcd voting-member verification.
	cpAddrs := make([]string, 0, len(clusterMachines))
	for _, m := range clusterMachines {
		if m.Role == "controlplane" && strings.TrimSpace(m.ManagementAddress) != "" {
			cpAddrs = append(cpAddrs, m.ManagementAddress)
		}
	}

	var cps, workers []*store.Machine
	for _, m := range targets {
		if m.Role == "controlplane" {
			cps = append(cps, m)
		} else {
			workers = append(workers, m)
		}
	}

	// Control plane strictly one by one with target-version + affirmative Talos readiness + etcd quorum margin verification.
	for i, cp := range cps {
		remainingCP := len(cps) - 1 - i
		if err := e.upgradeSingleNode(ctx, req, cluster, cp, cpAddrs, remainingCP); err != nil {
			return err
		}
	}

	// Workers partitioned by failure_domain_kind (one failure domain at a time), with up to
	// max_concurrency_per_domain workers of the current domain in flight.
	limit := max(int(req.GetMaxConcurrencyPerDomain()), 1)
	for _, wave := range partitionByFailureDomain(ctx, e.store, workers, req.GetFailureDomainKind()) {
		if err := e.upgradeWave(ctx, req, cluster, wave.Machines, limit); err != nil {
			return err
		}
	}

	// Atomically record targetVersion ONLY after every node has upgraded and passed verification.
	if !req.GetDryRun() && targetVersion != "" && prevTalosVersion != targetVersion {
		// Shared with API finalization: re-checks the pair against the current Kubernetes version
		// and writes only if neither version moved (S-0014 R1).
		if err := e.advanceClusterVersion(ctx, req, catalog.ComponentTalos, prevTalosVersion); err != nil {
			return err
		}
	}
	return nil
}

// selectOperationMachines returns the machines named by ids in request order, or every cluster
// machine when ids is empty. Machines missing from the cluster fail the operation.
func selectOperationMachines(clusterMachines []*store.Machine, ids []string, clusterName string) ([]*store.Machine, error) {
	if len(ids) == 0 {
		return clusterMachines, nil
	}
	byID := make(map[string]*store.Machine, len(clusterMachines))
	for _, m := range clusterMachines {
		byID[m.ID] = m
	}
	out := make([]*store.Machine, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		m, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("%w: machine %s is not assigned to cluster %q", store.ErrInvalidArgument, id, clusterName)
		}
		out = append(out, m)
	}
	return out, nil
}

// upgradeWave upgrades the workers of one failure domain with at most limit in flight. After the
// first failure no further worker starts; workers already running finish and the first error is
// returned.
func (e *Executor) upgradeWave(ctx context.Context, req *pluginv1.StartOperationRequest, cluster *store.Cluster, machines []*store.Machine, limit int) error {
	if limit <= 1 || len(machines) <= 1 {
		for _, w := range machines {
			if err := e.upgradeSingleNode(ctx, req, cluster, w, nil, 0); err != nil {
				return err
			}
		}
		return nil
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	sem := make(chan struct{}, limit)
	for _, w := range machines {
		sem <- struct{}{}
		mu.Lock()
		failed := firstErr != nil
		mu.Unlock()
		if failed || ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func(w *store.Machine) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := e.upgradeSingleNode(ctx, req, cluster, w, nil, 0); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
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
	started := time.Now()
	tcYAML, err := e.mintEphemeralTalosConfig(ctx, cluster.ID, m.ManagementAddress)
	if err != nil {
		return err
	}
	// Verify etcd quorum margin BEFORE disrupting ANY control-plane node (including the first one).
	if m.Role == "controlplane" {
		if err := e.nodeClient.VerifyEtcdQuorumForDisruption(ctx, m.ManagementAddress, tcYAML, cpAddrs); err != nil {
			e.metrics.CountAttempt(rollout.KindTalos, rollout.StepPrecheckEtcdQuorum, rollout.AttemptExhausted)
			_ = e.report(ctx, &ProgressUpdate{
				OperationID:  req.GetOperationId(),
				MachineID:    m.ID,
				Status:       "FAILED",
				Step:         "precheck_etcd_quorum",
				ErrorMessage: err.Error(),
			})
			return err
		}
		e.metrics.CountAttempt(rollout.KindTalos, rollout.StepPrecheckEtcdQuorum, rollout.AttemptSuccess)
	}
	if err := e.nodeClient.Upgrade(ctx, m.ManagementAddress, tcYAML, target.InstallerImage); err != nil {
		e.metrics.CountAttempt(rollout.KindTalos, rollout.StepUpgrade, rollout.AttemptExhausted)
		_ = e.report(ctx, &ProgressUpdate{
			OperationID:  req.GetOperationId(),
			MachineID:    m.ID,
			Status:       "FAILED",
			Step:         "upgrade_talos",
			ErrorMessage: err.Error(),
		})
		return err
	}
	e.metrics.CountAttempt(rollout.KindTalos, rollout.StepUpgrade, rollout.AttemptSuccess)
	// Mint fresh 5m cert for post-reboot verification and wait for target version, Talos health, and etcd quorum (CP).
	verifyTC, err := e.mintEphemeralTalosConfig(ctx, cluster.ID, m.ManagementAddress)
	if err != nil {
		return err
	}
	obsVer, err := e.nodeClient.VerifyNodeUpgrade(ctx, m.ManagementAddress, verifyTC, req.GetTargetVersion(), m.Role == "controlplane", cpAddrs, remainingCP)
	if err == nil && normalizeVersion(obsVer) != normalizeVersion(req.GetTargetVersion()) {
		err = fmt.Errorf("node %s reported version %q instead of target %q after upgrade", m.Name, obsVer, req.GetTargetVersion())
	}
	if err != nil {
		e.metrics.CountAttempt(rollout.KindTalos, rollout.StepVerify, rollout.AttemptExhausted)
		_ = e.report(ctx, &ProgressUpdate{
			OperationID:  req.GetOperationId(),
			MachineID:    m.ID,
			Status:       "FAILED",
			Step:         "verify_upgrade",
			ErrorMessage: err.Error(),
		})
		return err
	}
	e.metrics.CountAttempt(rollout.KindTalos, rollout.StepVerify, rollout.AttemptSuccess)
	e.metrics.ObserveMachineUpgrade(rollout.KindTalos, m.Role, 1, time.Since(started))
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
		if err := e.advanceClusterVersion(ctx, req, catalog.ComponentKubernetes, prevK8sVersion); err != nil {
			return err
		}
	}
	return nil
}

// advanceClusterVersion records a finished upgrade through the checked, two-column write shared
// with API finalization. An SDK rejection is recorded on the operation as version_rejected, as API
// finalization does, and returned so the operation fails (S-0014 R1).
func (e *Executor) advanceClusterVersion(ctx context.Context, req *pluginv1.StartOperationRequest, component, previous string) error {
	_, err := catalog.AdvanceClusterVersion(ctx, e.store, req.GetClusterId(), component, previous, req.GetTargetVersion())
	ce, ok := errors.AsType[*versions.CheckError](err)
	if !ok {
		return err
	}
	if recErr := e.store.WithTx(ctx, func(tx store.Store) error {
		op, gErr := tx.GetOperationForUpdate(ctx, req.GetOperationId())
		if gErr != nil {
			return gErr
		}
		if op.Progress == nil {
			op.Progress = map[string]any{}
		}
		if _, done := op.Progress["version_rejected"]; done {
			return nil
		}
		op.Progress["version_applied"] = false
		op.Progress["version_rejected"] = ce.Error()
		return tx.UpdateOperation(ctx, op)
	}); recErr != nil && !errors.Is(recErr, store.ErrNotFound) {
		return errors.Join(err, fmt.Errorf("record version rejection: %w", recErr))
	}
	return err
}

func (e *Executor) report(ctx context.Context, ev *ProgressUpdate) error {
	if e.reporter != nil {
		return e.reporter(ctx, ev)
	}
	return nil
}
