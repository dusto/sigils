package local

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

const defaultStaleApplyingTimeout = 10 * time.Minute

// FailureDomainWave groups worker machines belonging to a single TopologyNode failure domain.
type FailureDomainWave struct {
	DomainID   string
	DomainName string
	Machines   []*store.Machine
}

// partitionByFailureDomain groups machines by ancestor TopologyNode identity (n.ID) of
// failureDomainKind (sorted deterministically by full path label then node ID), so
// identically named domains under different sites/parents never enter the same wave.
func partitionByFailureDomain(ctx context.Context, s store.Store, machines []*store.Machine, failureDomainKind string) []FailureDomainWave {
	groups := make(map[string][]*store.Machine)
	labels := make(map[string]string)
	for _, m := range machines {
		domainID := "default"
		domainLabel := "default"
		if failureDomainKind != "" && m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
			if anc, err := inventory.Ancestors(ctx, s, *m.TopologyNodeID); err == nil {
				var pathParts []string
				for _, n := range anc {
					pathParts = append(pathParts, n.Kind+":"+n.Name)
					if n.Kind == failureDomainKind {
						domainID = n.ID
						domainLabel = strings.Join(pathParts, "/")
						break
					}
				}
			}
		}
		groups[domainID] = append(groups[domainID], m)
		if _, ok := labels[domainID]; !ok {
			labels[domainID] = domainLabel
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		li, lj := labels[keys[i]], labels[keys[j]]
		if li != lj {
			return li < lj
		}
		return keys[i] < keys[j]
	})

	waves := make([]FailureDomainWave, 0, len(keys))
	for _, k := range keys {
		ms := groups[k]
		sort.Slice(ms, func(i, j int) bool { return ms[i].Name < ms[j].Name })
		waves = append(waves, FailureDomainWave{DomainID: k, DomainName: labels[k], Machines: ms})
	}
	return waves
}

// ReconcileController enforces cluster/machine reconcile_policy and sync_status state machine (S-0008 R2).
type ReconcileController struct {
	store                store.Store
	engine               *talos.Engine
	nodeClient           NodeClient
	executor             *Executor
	logger               *slog.Logger
	staleApplyingTimeout time.Duration

	mu       sync.Mutex
	inFlight map[string]struct{}

	// afterSweep runs after every machine sweep (the rollout controller, S-0015).
	afterSweep func(ctx context.Context) error
	metrics    *rollout.Metrics
}

// SetAfterSweep registers a function run after every reconcile sweep, so rollouts share the
// loop, its hot-reloadable interval, and its disabled switch (S-0013 R3).
func (c *ReconcileController) SetAfterSweep(fn func(ctx context.Context) error) { c.afterSweep = fn }

// SetMetrics configures reconcile loop metrics.
func (c *ReconcileController) SetMetrics(m *rollout.Metrics) { c.metrics = m }

// NewReconcileController constructs NewReconcileController.
func NewReconcileController(s store.Store, engine *talos.Engine, nodeClient NodeClient, exec *Executor) *ReconcileController {
	if nodeClient == nil {
		if exec != nil && exec.nodeClient != nil {
			nodeClient = exec.nodeClient
		} else {
			nodeClient = NewTalosNodeClient()
		}
	}
	return &ReconcileController{
		store:                s,
		engine:               engine,
		nodeClient:           nodeClient,
		executor:             exec,
		logger:               slog.Default(),
		staleApplyingTimeout: defaultStaleApplyingTimeout,
		inFlight:             make(map[string]struct{}),
	}
}

// SetLogger configures the controller's structured logger.
func (c *ReconcileController) SetLogger(l *slog.Logger) {
	if l != nil {
		c.logger = l
	}
}

// SetStaleApplyingTimeout configures how long an orphaned "applying" machine waits before
// periodic sweeps recover it (startup recovery via Run recovers orphaned rows immediately).
func (c *ReconcileController) SetStaleApplyingTimeout(d time.Duration) {
	if d > 0 {
		c.staleApplyingTimeout = d
	}
}

func (c *ReconcileController) markInFlight(machineID string) {
	c.mu.Lock()
	c.inFlight[machineID] = struct{}{}
	c.mu.Unlock()
}

func (c *ReconcileController) clearInFlight(machineID string) {
	c.mu.Lock()
	delete(c.inFlight, machineID)
	c.mu.Unlock()
}

func (c *ReconcileController) isInFlight(machineID string) bool {
	c.mu.Lock()
	_, ok := c.inFlight[machineID]
	c.mu.Unlock()
	return ok
}

// RecoverStaleApplying transitions orphaned machines stuck in "applying" (e.g. after a
// controller or local-executor crash) back to a reconcilable state once their lease age
// exceeds staleApplyingTimeout. Claim age is ALWAYS enforced (including on controller startup)
// so starting a second controller during a live apply never steals an active claim or causes
// duplicate configuration pushes.
func (c *ReconcileController) RecoverStaleApplying(ctx context.Context) error {
	ops, err := c.store.ListOperations(ctx, "")
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	activeOpIDs := make(map[string]struct{})
	activeOpMachines := make(map[string]struct{})
	for _, op := range ops {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if op.Status != "PENDING" && op.Status != "RUNNING" {
			continue
		}
		dryRun, _ := op.Progress["dry_run"].(bool)
		// If a persisted in-process "local-*" operation OR an interrupted unattached operation
		// (empty ExternalExecutionID) is UNKNOWN to our local executor and its lease has expired,
		// mark it FAILED and release ONLY machines durably owned by that operation.
		if isLocalOrUnattachedOp(op) {
			isUnknown := c.executor == nil
			if c.executor != nil {
				st, gErr := c.executor.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{
					OperationId:         op.ID,
					ExternalExecutionId: op.ExternalExecutionID,
				})
				isUnknown = gErr == nil && strings.EqualFold(strings.TrimSpace(st.GetStatus()), "UNKNOWN")
			}
			if isUnknown && (c.staleApplyingTimeout <= 0 || now.Sub(op.UpdatedAt) >= c.staleApplyingTimeout) {
				if fErr := failOrphanedOperation(ctx, c.store, op.ID, c.staleApplyingTimeout); fErr != nil {
					c.logger.Warn("failed to recover orphaned operation", "operation_id", op.ID, "error", fErr)
					if !dryRun {
						activeOpIDs[op.ID] = struct{}{}
						for _, mid := range op.MachineIDs {
							activeOpMachines[mid] = struct{}{}
						}
					}
				} else {
					c.logger.Warn("recovered orphaned operation after lease expiry", "operation_id", op.ID)
				}
				continue
			}
		}
		if !dryRun {
			activeOpIDs[op.ID] = struct{}{}
			for _, mid := range op.MachineIDs {
				activeOpMachines[mid] = struct{}{}
			}
		}
	}

	applying, err := c.store.ListMachines(ctx, store.MachineFilter{SyncStatus: "applying"})
	if err != nil || len(applying) == 0 {
		return err
	}
	for _, m := range applying {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.isInFlight(m.ID) {
			continue
		}
		if ownerOpID, isOpOwner := strings.CutPrefix(m.ApplyingOwner, "op:"); isOpOwner {
			if _, active := activeOpIDs[ownerOpID]; active {
				continue
			}
		} else if m.ApplyingOwner == "" {
			if _, active := activeOpMachines[m.ID]; active {
				continue
			}
		}
		if c.staleApplyingTimeout > 0 && now.Sub(m.UpdatedAt) < c.staleApplyingTimeout {
			continue
		}
		clusterID := ""
		if m.ClusterID != nil {
			clusterID = *m.ClusterID
		}
		if clusterID == "" {
			continue
		}
		recoverStatus := "out_of_sync"
		if strings.HasPrefix(m.ApplyingOwner, "op:") {
			// A machine owned by a now-terminal or missing operation recovers to apply_failed
			// rather than bootstrap_applied so it never triggers an unsolicited Stage-2 AUTO apply.
			recoverStatus = "apply_failed"
		} else if m.AppliedConfigHash == "" {
			if cluster, cErr := c.store.GetCluster(ctx, clusterID); cErr == nil {
				pol := cluster.ReconcilePolicy
				if pol == "" || pol == "auto_post_bootstrap" {
					recoverStatus = "bootstrap_applied"
				}
			}
		}
		expectedOwner := m.ApplyingOwner
		var recovered bool
		uErr := c.store.WithTx(ctx, func(tx store.Store) error {
			recovered = false
			fresh, gErr := tx.GetMachine(ctx, m.ID)
			if gErr != nil {
				return gErr
			}
			if fresh.ClusterID == nil || *fresh.ClusterID != clusterID || fresh.SyncStatus != "applying" || fresh.ApplyingOwner != expectedOwner {
				return nil
			}
			// Re-verify lease expiry inside the transaction so a concurrent controller's
			// fresh claim or lease heartbeat is never stolen.
			if c.staleApplyingTimeout > 0 && time.Since(fresh.UpdatedAt) < c.staleApplyingTimeout {
				return nil
			}
			fresh.SyncStatus = recoverStatus
			fresh.ApplyingOwner = ""
			fresh.OperationGeneration++
			if err := tx.UpdateMachine(ctx, fresh); err != nil {
				return err
			}
			recovered = true
			return nil
		})
		if uErr != nil {
			c.logger.Warn("failed to recover stale applying machine", "machine_id", m.ID, "machine_name", m.Name, "error", uErr)
		} else if recovered {
			c.logger.Warn("recovered orphaned applying machine", "machine_id", m.ID, "machine_name", m.Name, "new_status", recoverStatus)
		}
	}
	return nil
}

// ReconcileAllOnce evaluates every cluster-assigned machine once according to its cluster's
// reconcile_policy, then steps rollouts.
func (c *ReconcileController) ReconcileAllOnce(ctx context.Context) error {
	started := time.Now()
	err := c.reconcileMachines(ctx)
	if c.afterSweep != nil && ctx.Err() == nil {
		if rErr := c.afterSweep(ctx); rErr != nil && ctx.Err() == nil {
			c.logger.Warn("rollout controller tick failed", "error", rErr)
			err = errors.Join(err, rErr)
		}
	}
	c.metrics.ObserveReconcileTick(err, time.Since(started), time.Now())
	return err
}

func (c *ReconcileController) reconcileMachines(ctx context.Context) error {
	if err := c.RecoverStaleApplying(ctx); err != nil && ctx.Err() == nil {
		c.logger.Warn("stale applying recovery check failed", "error", err)
	}
	machines, err := c.store.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return err
	}
	for _, m := range machines {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if m.ClusterID == nil || *m.ClusterID == "" {
			continue
		}
		if m.SyncStatus == "applying" {
			continue
		}
		if _, err := c.ReconcileMachineOnce(ctx, m.ID); err != nil {
			c.logger.Warn("automatic reconciliation failed for machine", "machine_id", m.ID, "machine_name", m.Name, "error", err)
		}
	}
	return nil
}

// ReconcileSettings controls dynamic scheduling of the automatic reconciliation loop (S-0013 R3).
type ReconcileSettings struct {
	Interval time.Duration
	Disabled bool
}

// Run executes the automatic reconciliation loop on interval until ctx is cancelled.
func (c *ReconcileController) Run(ctx context.Context, interval time.Duration) error {
	return c.RunDynamic(ctx, ReconcileSettings{Interval: interval, Disabled: false}, nil)
}

// RunDynamic executes the automatic reconciliation loop while honoring live interval/disabled updates
// delivered on updates until ctx is cancelled (S-0008 R2, S-0013 R3).
func (c *ReconcileController) RunDynamic(ctx context.Context, initial ReconcileSettings, updates <-chan ReconcileSettings) error {
	cur := initial
	if cur.Interval <= 0 {
		cur.Interval = 30 * time.Second
	}

	var (
		ticker *time.Ticker
		tickCh <-chan time.Time
	)
	stopTicker := func() {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
			tickCh = nil
		}
	}
	startTicker := func(interval time.Duration) {
		stopTicker()
		ticker = time.NewTicker(interval)
		tickCh = ticker.C
	}
	defer stopTicker()

	if !cur.Disabled {
		c.logger.Info("starting automatic reconciliation controller", "interval", cur.Interval.String())
		if err := c.ReconcileAllOnce(ctx); err != nil && ctx.Err() == nil {
			c.logger.Warn("initial reconciliation sweep failed", "error", err)
		}
		startTicker(cur.Interval)
	} else {
		c.logger.Info("automatic reconciliation controller paused (disabled by configuration)")
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tickCh:
			if err := c.ReconcileAllOnce(ctx); err != nil && ctx.Err() == nil {
				c.logger.Warn("periodic reconciliation sweep failed", "error", err)
			}
		case next, ok := <-updates:
			if !ok {
				updates = nil
				continue
			}
			if next.Interval <= 0 {
				next.Interval = 30 * time.Second
			}
			if next == cur {
				continue
			}
			wasDisabled := cur.Disabled
			cur = next
			if cur.Disabled {
				stopTicker()
				c.logger.Info("automatic reconciliation controller paused by config reload")
				continue
			}
			startTicker(cur.Interval)
			c.logger.Info("reconfigured automatic reconciliation controller", "interval", cur.Interval.String(), "resumed", wasDisabled)
			if wasDisabled {
				if err := c.ReconcileAllOnce(ctx); err != nil && ctx.Err() == nil {
					c.logger.Warn("resumed reconciliation sweep failed", "error", err)
				}
			}
		}
	}
}

// updateSyncFields performs a conditional, field-specific update inside WithTx so the
// reconciler ONLY mutates DesiredConfigHash, AppliedConfigHash, and SyncStatus on the
// latest persisted machine row and NEVER overwrites concurrent inventory/enrichment updates.
// If expectedMgmtAddr is non-empty, the update also requires the persisted management_address
// to still match expectedMgmtAddr (preventing DryRun/Apply address drift).
func (c *ReconcileController) updateSyncFields(
	ctx context.Context,
	machineID string,
	expectedClusterID string,
	expectedMgmtAddr string,
	allowedCurrentStatuses []string,
	desiredHash string,
	appliedHash *string,
	newStatus string,
) (curStatus string, managementAddr string, updated bool, err error) {
	err = c.store.WithTx(ctx, func(tx store.Store) error {
		// Reset closure outputs on every attempt so a retried serializable transaction
		// (e.g. PostgreSQL 40001) never leaks updated=true from an aborted earlier attempt.
		curStatus = ""
		managementAddr = ""
		updated = false

		fresh, gErr := tx.GetMachine(ctx, machineID)
		if gErr != nil {
			return gErr
		}
		curStatus = fresh.SyncStatus
		managementAddr = strings.TrimSpace(fresh.ManagementAddress)
		if fresh.ClusterID == nil || *fresh.ClusterID != expectedClusterID {
			return nil
		}
		if fresh.SyncStatus == "applying" || fresh.ApplyingOwner != "" {
			return nil
		}
		if expectedMgmtAddr != "" && managementAddr != expectedMgmtAddr {
			return nil
		}
		if len(allowedCurrentStatuses) > 0 && !slices.Contains(allowedCurrentStatuses, fresh.SyncStatus) {
			return nil
		}
		changed := false
		if desiredHash != "" && fresh.DesiredConfigHash != desiredHash {
			fresh.DesiredConfigHash = desiredHash
			changed = true
		}
		if appliedHash != nil && fresh.AppliedConfigHash != *appliedHash {
			fresh.AppliedConfigHash = *appliedHash
			changed = true
		}
		if newStatus != "" && fresh.SyncStatus != newStatus {
			fresh.SyncStatus = newStatus
			changed = true
		}
		if !changed {
			updated = true
			return nil
		}
		if uErr := tx.UpdateMachine(ctx, fresh); uErr != nil {
			return uErr
		}
		curStatus = fresh.SyncStatus
		updated = true
		return nil
	})
	if err != nil {
		updated = false
	}
	return curStatus, managementAddr, updated, err
}

// ReconcileMachineOnce evaluates a single machine's desired_config_hash vs applied_config_hash
// and applies changes according to its cluster's reconcile_policy:
//   - pending_bootstrap is always preserved (never clobbered to out_of_sync before bootstrap occurs)
//   - manual: marks out_of_sync, does not apply
//   - auto_post_bootstrap: auto-applies Stage-2 ONLY when sync_status is bootstrap_applied and
//     enriched (restoring bootstrap_applied on transient Stage-2 failures so retries continue
//     without treating unrelated apply_failed states as eligible); Day-2 stays manual
//   - auto_no_reboot: runs DryRun first; auto-applies only if RebootRequired == false and
//     management_address did not change concurrently
//   - auto: applies automatically
func (c *ReconcileController) ReconcileMachineOnce(ctx context.Context, machineID string) (string, error) {
	m, err := c.store.GetMachine(ctx, machineID)
	if err != nil {
		return "", err
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return m.SyncStatus, nil
	}
	clusterID := *m.ClusterID
	initialStatus := m.SyncStatus
	initialAppliedHash := m.AppliedConfigHash
	provState := m.ProvisioningState
	mgmtAddr := strings.TrimSpace(m.ManagementAddress)

	if initialStatus == "applying" || m.ApplyingOwner != "" {
		return initialStatus, nil
	}

	cluster, err := c.store.GetCluster(ctx, clusterID)
	if err != nil {
		return "", err
	}
	res, err := c.engine.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		return "", err
	}

	// Already in sync: conditionally record desired hash + in_sync without clobbering
	// concurrent inventory updates OR a concurrently acquired active "applying" claim.
	if initialAppliedHash == res.DesiredConfigHash && res.DesiredConfigHash != "" {
		var curStatus string
		err := c.store.WithTx(ctx, func(tx store.Store) error {
			curStatus = ""
			fresh, gErr := tx.GetMachine(ctx, m.ID)
			if gErr != nil {
				return gErr
			}
			curStatus = fresh.SyncStatus
			if fresh.ClusterID == nil || *fresh.ClusterID != clusterID {
				return nil
			}
			if fresh.SyncStatus == "applying" || fresh.ApplyingOwner != "" {
				return nil
			}
			if fresh.AppliedConfigHash != res.DesiredConfigHash {
				return nil
			}
			if fresh.DesiredConfigHash == res.DesiredConfigHash && fresh.SyncStatus == "in_sync" {
				curStatus = "in_sync"
				return nil
			}
			fresh.DesiredConfigHash = res.DesiredConfigHash
			fresh.SyncStatus = "in_sync"
			curStatus = "in_sync"
			return tx.UpdateMachine(ctx, fresh)
		})
		return curStatus, err
	}

	// Never overwrite pending_bootstrap to out_of_sync before bootstrap has occurred;
	// only refresh DesiredConfigHash conditionally.
	if initialStatus == "" || initialStatus == "pending_bootstrap" {
		curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{"", "pending_bootstrap"}, res.DesiredConfigHash, nil, "")
		return curStatus, uErr
	}

	policy := cluster.ReconcilePolicy
	if policy == "" {
		policy = "auto_post_bootstrap"
	}

	hasAddr := mgmtAddr != ""
	shouldApply := false
	switch policy {
	case "manual":
		curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
		return curStatus, uErr

	case "auto_post_bootstrap":
		// Stage-2 post-bootstrap provisioning ONLY applies to machines explicitly in
		// bootstrap_applied. Unrelated apply_failed machines (e.g. failed UpgradeTalos on an
		// unbootstrapped machine) are NEVER auto-applied.
		switch initialStatus {
		case "bootstrap_applied":
			if provState == "enriched" && hasAddr {
				shouldApply = true
			} else {
				// Preserve bootstrap_applied while waiting for enrichment or management_address.
				curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "")
				return curStatus, uErr
			}
		case "apply_failed":
			// Preserve apply_failed without triggering an unsolicited AUTO apply.
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "")
			return curStatus, uErr
		default:
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}

	case "auto_no_reboot":
		if !hasAddr {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}
		tcYAML, err := c.executor.mintEphemeralTalosConfig(ctx, cluster.ID, mgmtAddr)
		if err != nil {
			return "", err
		}
		outcome, err := c.nodeClient.ApplyConfiguration(ctx, mgmtAddr, res.YAML, ApplyOptions{
			DryRun:          true,
			Mode:            "NO_REBOOT",
			TalosConfigYAML: tcYAML,
		})
		if err != nil {
			if ctx.Err() != nil {
				return initialStatus, ctx.Err()
			}
			curStatus, _, _, _ := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "apply_failed")
			return curStatus, err
		}
		if outcome.RebootRequired {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}
		shouldApply = true

	case "auto":
		if !hasAddr {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, "", []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}
		shouldApply = true
	}

	if !shouldApply {
		return initialStatus, nil
	}

	// Claim "applying" with a unique durable ApplyingOwner token only if the machine is still
	// in initialStatus AND its management_address still matches the mgmtAddr we evaluated/dry-ran.
	claimOwner := store.ApplyOwnerReconcile(uuid.NewString())
	var claimed bool
	var curStatus string
	uErr := c.store.WithTx(ctx, func(tx store.Store) error {
		curStatus = ""
		claimed = false
		fresh, gErr := tx.GetMachine(ctx, m.ID)
		if gErr != nil {
			return gErr
		}
		curStatus = fresh.SyncStatus
		if fresh.ClusterID == nil || *fresh.ClusterID != clusterID {
			return nil
		}
		if strings.TrimSpace(fresh.ManagementAddress) != mgmtAddr {
			return nil
		}
		if fresh.SyncStatus != initialStatus || fresh.ApplyingOwner != "" {
			return nil
		}
		fresh.DesiredConfigHash = res.DesiredConfigHash
		fresh.SyncStatus = "applying"
		fresh.ApplyingOwner = claimOwner
		fresh.OperationGeneration++
		if err := tx.UpdateMachine(ctx, fresh); err != nil {
			return err
		}
		curStatus = fresh.SyncStatus
		claimed = true
		return nil
	})
	if uErr != nil {
		return curStatus, uErr
	}
	if !claimed {
		return curStatus, nil
	}

	c.markInFlight(m.ID)
	defer c.clearInFlight(m.ID)

	// Periodically refresh UpdatedAt while this controller actively holds its durable
	// ApplyingOwner claim so another controller never treats a slow live apply as stale.
	leaseCtx, stopLease := context.WithCancel(context.Background())
	leaseDone := make(chan struct{})
	go func() {
		defer close(leaseDone)
		if c.staleApplyingTimeout <= 0 {
			return
		}
		hbInterval := max(c.staleApplyingTimeout/2, 10*time.Millisecond)
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
				_ = c.store.WithTx(leaseCtx, func(tx store.Store) error {
					fresh, gErr := tx.GetMachine(leaseCtx, m.ID)
					if gErr != nil {
						return gErr
					}
					if fresh.ClusterID == nil || *fresh.ClusterID != clusterID || fresh.SyncStatus != "applying" || fresh.ApplyingOwner != claimOwner {
						return nil
					}
					return tx.UpdateMachine(leaseCtx, fresh)
				})
			}
		}
	}()
	haltLease := func() {
		stopLease()
		<-leaseDone
	}

	// Helper to transition out of "applying" using a detached bounded context ONLY if this
	// controller still holds claimOwner, so cancellation never leaves a machine stuck and
	// a stale controller can never clobber a newer claim.
	releaseApplying := func(nextStatus string, appliedHash *string) (string, error) {
		haltLease()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var outStatus string
		err := c.store.WithTx(cleanupCtx, func(tx store.Store) error {
			outStatus = ""
			fresh, gErr := tx.GetMachine(cleanupCtx, m.ID)
			if gErr != nil {
				return gErr
			}
			outStatus = fresh.SyncStatus
			if fresh.ClusterID == nil || *fresh.ClusterID != clusterID || fresh.SyncStatus != "applying" || fresh.ApplyingOwner != claimOwner {
				return nil
			}
			fresh.DesiredConfigHash = res.DesiredConfigHash
			if appliedHash != nil {
				fresh.AppliedConfigHash = *appliedHash
			}
			fresh.SyncStatus = nextStatus
			fresh.ApplyingOwner = ""
			fresh.OperationGeneration++
			if err := tx.UpdateMachine(cleanupCtx, fresh); err != nil {
				return err
			}
			outStatus = fresh.SyncStatus
			return nil
		})
		return outStatus, err
	}

	failTargetStatus := func() string {
		if ctx.Err() != nil {
			return initialStatus
		}
		if policy == "auto_post_bootstrap" && initialStatus == "bootstrap_applied" {
			// Restore bootstrap_applied on transient Stage-2 failures so subsequent sweeps
			// retry automatically while keeping apply_failed strictly non-auto-applied.
			return "bootstrap_applied"
		}
		return "apply_failed"
	}

	tcYAML, err := c.executor.mintEphemeralTalosConfig(ctx, cluster.ID, mgmtAddr)
	if err != nil {
		failStatus, _ := releaseApplying(failTargetStatus(), nil)
		return failStatus, err
	}
	mode := "AUTO"
	if policy == "auto_no_reboot" {
		mode = "NO_REBOOT"
	}
	if _, err := c.nodeClient.ApplyConfiguration(ctx, mgmtAddr, res.YAML, ApplyOptions{
		Mode:            mode,
		TalosConfigYAML: tcYAML,
	}); err != nil {
		failStatus, _ := releaseApplying(failTargetStatus(), nil)
		return failStatus, fmt.Errorf("reconcile apply %s: %w", m.Name, err)
	}

	// Finalize successful apply atomically: only mark in_sync + AppliedConfigHash if we still
	// hold claimOwner AND management_address still matches the endpoint we applied to.
	haltLease()
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var finalStatus string
	uErr = c.store.WithTx(cleanupCtx, func(tx store.Store) error {
		finalStatus = ""
		fresh, gErr := tx.GetMachine(cleanupCtx, m.ID)
		if gErr != nil {
			return gErr
		}
		finalStatus = fresh.SyncStatus
		if fresh.ClusterID == nil || *fresh.ClusterID != clusterID || fresh.SyncStatus != "applying" || fresh.ApplyingOwner != claimOwner {
			return nil
		}
		fresh.DesiredConfigHash = res.DesiredConfigHash
		fresh.ApplyingOwner = ""
		fresh.OperationGeneration++
		if strings.TrimSpace(fresh.ManagementAddress) == mgmtAddr {
			fresh.AppliedConfigHash = res.DesiredConfigHash
			fresh.SyncStatus = "in_sync"
			// The applied config sets the node's Kubernetes version; seed Talos only before
			// anything was observed (S-0015 R1).
			if res.KubernetesVersion != "" {
				fresh.ObservedK8sVersion = res.KubernetesVersion
			}
			if strings.TrimSpace(fresh.ObservedTalosVersion) == "" && res.TalosVersion != "" {
				fresh.ObservedTalosVersion = res.TalosVersion
			}
		} else {
			if policy == "auto_post_bootstrap" && initialStatus == "bootstrap_applied" {
				fresh.SyncStatus = "bootstrap_applied"
			} else {
				fresh.SyncStatus = "out_of_sync"
			}
		}
		if err := tx.UpdateMachine(cleanupCtx, fresh); err != nil {
			return err
		}
		finalStatus = fresh.SyncStatus
		return nil
	})
	return finalStatus, uErr
}
