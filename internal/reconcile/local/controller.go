package local

import (
	"context"
	"fmt"
	"log/slog"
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

// ReconcileMachineOnce evaluates a single machine's desired_config_hash vs applied_config_hash
// and applies changes according to its cluster's reconcile_policy:
// - manual: marks out_of_sync, does not apply
// - auto_post_bootstrap: auto-applies Stage-2 when sync_status == "bootstrap_applied" and enriched; Day-2 stays manual
// - auto_no_reboot: runs DryRun first; auto-applies only if RebootRequired == false
// - auto: applies automatically
func (c *ReconcileController) ReconcileMachineOnce(ctx context.Context, machineID string) (string, error) {
	m, err := c.store.GetMachine(ctx, machineID)
	if err != nil {
		return "", err
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return m.SyncStatus, nil
	}
	cluster, err := c.store.GetCluster(ctx, *m.ClusterID)
	if err != nil {
		return "", err
	}
	res, err := c.engine.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		return "", err
	}
	m.DesiredConfigHash = res.DesiredConfigHash
	if m.AppliedConfigHash == res.DesiredConfigHash && res.DesiredConfigHash != "" {
		m.SyncStatus = "in_sync"
		_ = c.store.UpdateMachine(ctx, m)
		return m.SyncStatus, nil
	}

	policy := cluster.ReconcilePolicy
	if policy == "" {
		policy = "auto_post_bootstrap"
	}

	hasAddr := strings.TrimSpace(m.ManagementAddress) != ""
	shouldApply := false
	switch policy {
	case "manual":
		m.SyncStatus = "out_of_sync"
		_ = c.store.UpdateMachine(ctx, m)
		return m.SyncStatus, nil

	case "auto_post_bootstrap":
		if m.SyncStatus == "bootstrap_applied" {
			if m.ProvisioningState == "enriched" && hasAddr {
				shouldApply = true
			} else {
				// Preserve bootstrap_applied while waiting for enrichment or management_address.
				_ = c.store.UpdateMachine(ctx, m)
				return m.SyncStatus, nil
			}
		} else {
			m.SyncStatus = "out_of_sync"
			_ = c.store.UpdateMachine(ctx, m)
			return m.SyncStatus, nil
		}

	case "auto_no_reboot":
		if !hasAddr {
			m.SyncStatus = "out_of_sync"
			_ = c.store.UpdateMachine(ctx, m)
			return m.SyncStatus, nil
		}
		tcYAML, err := c.executor.mintEphemeralTalosConfig(ctx, cluster.ID, m.ManagementAddress)
		if err != nil {
			return "", err
		}
		outcome, err := c.nodeClient.ApplyConfiguration(ctx, m.ManagementAddress, res.YAML, ApplyOptions{
			DryRun:          true,
			Mode:            "NO_REBOOT",
			TalosConfigYAML: tcYAML,
		})
		if err != nil {
			m.SyncStatus = "apply_failed"
			_ = c.store.UpdateMachine(ctx, m)
			return m.SyncStatus, err
		}
		if outcome.RebootRequired {
			m.SyncStatus = "out_of_sync"
			_ = c.store.UpdateMachine(ctx, m)
			return m.SyncStatus, nil
		}
		shouldApply = true

	case "auto":
		if !hasAddr {
			m.SyncStatus = "out_of_sync"
			_ = c.store.UpdateMachine(ctx, m)
			return m.SyncStatus, nil
		}
		shouldApply = true
	}

	if !shouldApply {
		return m.SyncStatus, nil
	}

	m.SyncStatus = "applying"
	_ = c.store.UpdateMachine(ctx, m)

	tcYAML, err := c.executor.mintEphemeralTalosConfig(ctx, cluster.ID, m.ManagementAddress)
	if err != nil {
		m.SyncStatus = "apply_failed"
		_ = c.store.UpdateMachine(ctx, m)
		return m.SyncStatus, err
	}
	mode := "AUTO"
	if policy == "auto_no_reboot" {
		mode = "NO_REBOOT"
	}
	if _, err := c.nodeClient.ApplyConfiguration(ctx, m.ManagementAddress, res.YAML, ApplyOptions{
		Mode:            mode,
		TalosConfigYAML: tcYAML,
	}); err != nil {
		m.SyncStatus = "apply_failed"
		_ = c.store.UpdateMachine(ctx, m)
		return m.SyncStatus, fmt.Errorf("reconcile apply %s: %w", m.Name, err)
	}
	m.AppliedConfigHash = res.DesiredConfigHash
	m.SyncStatus = "in_sync"
	_ = c.store.UpdateMachine(ctx, m)
	return m.SyncStatus, nil
}
