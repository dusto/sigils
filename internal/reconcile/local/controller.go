package local

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// FailureDomainWave groups worker machines belonging to a single TopologyNode failure domain.
type FailureDomainWave struct {
	DomainName string
	Machines   []*store.Machine
}

// partitionByFailureDomain groups machines by ancestor TopologyNode of failureDomainKind (sorted deterministically).
func partitionByFailureDomain(ctx context.Context, s store.Store, machines []*store.Machine, failureDomainKind string) []FailureDomainWave {
	groups := make(map[string][]*store.Machine)
	for _, m := range machines {
		domain := "default"
		if failureDomainKind != "" && m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
			if anc, err := inventory.Ancestors(ctx, s, *m.TopologyNodeID); err == nil {
				for _, n := range anc {
					if n.Kind == failureDomainKind {
						domain = n.Name
						break
					}
				}
			}
		}
		groups[domain] = append(groups[domain], m)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	waves := make([]FailureDomainWave, 0, len(keys))
	for _, k := range keys {
		ms := groups[k]
		sort.Slice(ms, func(i, j int) bool { return ms[i].Name < ms[j].Name })
		waves = append(waves, FailureDomainWave{DomainName: k, Machines: ms})
	}
	return waves
}

// ReconcileController enforces cluster/machine reconcile_policy and sync_status state machine (S-0008 R2).
type ReconcileController struct {
	store      store.Store
	engine     *talos.Engine
	nodeClient NodeClient
	executor   *Executor
	logger     *slog.Logger
}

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
		store:      s,
		engine:     engine,
		nodeClient: nodeClient,
		executor:   exec,
		logger:     slog.Default(),
	}
}

// SetLogger configures the controller's structured logger.
func (c *ReconcileController) SetLogger(l *slog.Logger) {
	if l != nil {
		c.logger = l
	}
}

// ReconcileAllOnce evaluates every cluster-assigned machine once according to its cluster's reconcile_policy.
func (c *ReconcileController) ReconcileAllOnce(ctx context.Context) error {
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

// Run executes the automatic reconciliation loop on interval until ctx is cancelled.
func (c *ReconcileController) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	c.logger.Info("starting automatic reconciliation controller", "interval", interval.String())
	if err := c.ReconcileAllOnce(ctx); err != nil && ctx.Err() == nil {
		c.logger.Warn("initial reconciliation sweep failed", "error", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := c.ReconcileAllOnce(ctx); err != nil && ctx.Err() == nil {
				c.logger.Warn("periodic reconciliation sweep failed", "error", err)
			}
		}
	}
}

// updateSyncFields performs a conditional, field-specific update inside WithTx so the
// reconciler ONLY mutates DesiredConfigHash, AppliedConfigHash, and SyncStatus on the
// latest persisted machine row and NEVER overwrites concurrent inventory/enrichment updates.
func (c *ReconcileController) updateSyncFields(
	ctx context.Context,
	machineID string,
	expectedClusterID string,
	allowedCurrentStatuses []string,
	desiredHash string,
	appliedHash *string,
	newStatus string,
) (curStatus string, managementAddr string, updated bool, err error) {
	err = c.store.WithTx(ctx, func(tx store.Store) error {
		fresh, gErr := tx.GetMachine(ctx, machineID)
		if gErr != nil {
			return gErr
		}
		curStatus = fresh.SyncStatus
		managementAddr = strings.TrimSpace(fresh.ManagementAddress)
		if fresh.ClusterID == nil || *fresh.ClusterID != expectedClusterID {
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
	return curStatus, managementAddr, updated, err
}

// ReconcileMachineOnce evaluates a single machine's desired_config_hash vs applied_config_hash
// and applies changes according to its cluster's reconcile_policy:
//   - pending_bootstrap is always preserved (never clobbered to out_of_sync before bootstrap occurs)
//   - manual: marks out_of_sync, does not apply
//   - auto_post_bootstrap: auto-applies Stage-2 when sync_status is bootstrap_applied (or retries
//     transient apply_failed while AppliedConfigHash is empty) and enriched; Day-2 stays manual
//   - auto_no_reboot: runs DryRun first; auto-applies only if RebootRequired == false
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

	if initialStatus == "applying" {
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

	// Already in sync: conditionally record desired hash + in_sync without clobbering concurrent changes.
	if initialAppliedHash == res.DesiredConfigHash && res.DesiredConfigHash != "" {
		var curStatus string
		err := c.store.WithTx(ctx, func(tx store.Store) error {
			fresh, gErr := tx.GetMachine(ctx, m.ID)
			if gErr != nil {
				return gErr
			}
			curStatus = fresh.SyncStatus
			if fresh.ClusterID == nil || *fresh.ClusterID != clusterID {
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
		curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{"", "pending_bootstrap"}, res.DesiredConfigHash, nil, "")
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
		curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
		return curStatus, uErr

	case "auto_post_bootstrap":
		// Stage-2 post-bootstrap provisioning covers bootstrap_applied AND automatic retries
		// after transient apply_failed when no Stage-2 config has ever been applied yet.
		inPostBootstrap := initialStatus == "bootstrap_applied" || (initialStatus == "apply_failed" && initialAppliedHash == "")
		if inPostBootstrap {
			if provState == "enriched" && hasAddr {
				shouldApply = true
			} else {
				// Preserve bootstrap_applied / apply_failed while waiting for enrichment or management_address.
				curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "")
				return curStatus, uErr
			}
		} else {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}

	case "auto_no_reboot":
		if !hasAddr {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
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
			curStatus, _, _, _ := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "apply_failed")
			return curStatus, err
		}
		if outcome.RebootRequired {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}
		shouldApply = true

	case "auto":
		if !hasAddr {
			curStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "out_of_sync")
			return curStatus, uErr
		}
		shouldApply = true
	}

	if !shouldApply {
		return initialStatus, nil
	}

	curStatus, freshAddr, claimed, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{initialStatus}, res.DesiredConfigHash, nil, "applying")
	if uErr != nil {
		return curStatus, uErr
	}
	if !claimed {
		return curStatus, nil
	}
	if freshAddr != "" {
		mgmtAddr = freshAddr
	}

	tcYAML, err := c.executor.mintEphemeralTalosConfig(ctx, cluster.ID, mgmtAddr)
	if err != nil {
		failStatus, _, _, _ := c.updateSyncFields(ctx, m.ID, clusterID, []string{"applying"}, res.DesiredConfigHash, nil, "apply_failed")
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
		failStatus, _, _, _ := c.updateSyncFields(ctx, m.ID, clusterID, []string{"applying"}, res.DesiredConfigHash, nil, "apply_failed")
		return failStatus, fmt.Errorf("reconcile apply %s: %w", m.Name, err)
	}
	appliedHash := res.DesiredConfigHash
	finalStatus, _, _, uErr := c.updateSyncFields(ctx, m.ID, clusterID, []string{"applying"}, res.DesiredConfigHash, &appliedHash, "in_sync")
	return finalStatus, uErr
}
