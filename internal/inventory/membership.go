package inventory

import (
	"context"
	"fmt"

	"github.com/dusto/sigils/internal/store"
)

// SelectorMatch describes a single machine's matched role in a preview.
type SelectorMatch struct {
	MachineID   string
	MachineName string
	Role        string
}

// SelectorConflict describes a machine violating the single-cluster/single-role invariant.
type SelectorConflict struct {
	MachineID   string
	MachineName string
	Reason      string
}

// SelectorPreview summarizes candidate selector evaluation without mutating state.
type SelectorPreview struct {
	Matches   []SelectorMatch
	Conflicts []SelectorConflict
}

// ReconcileMachineMembership evaluates m against all clusters inside the active transaction,
// enforcing S-0005 R1 (at most one cluster & role), R2 (reject overlap), and R3 (cluster_locked / managed_by guard).
func ReconcileMachineMembership(ctx context.Context, tx store.Store, m *store.Machine, force bool) error {
	clusters, err := tx.ListClusters(ctx)
	if err != nil {
		return err
	}
	return reconcileMachineAgainstClusters(ctx, tx, m, clusters, force)
}

// ReconcileClusterSelectors re-evaluates all machines inside the active transaction after updating a cluster's selectors.
func ReconcileClusterSelectors(ctx context.Context, tx store.Store, force bool) error {
	clusters, err := tx.ListClusters(ctx)
	if err != nil {
		return err
	}
	machines, err := tx.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return err
	}
	for _, m := range machines {
		if err := reconcileMachineAgainstClusters(ctx, tx, m, clusters, force); err != nil {
			return err
		}
	}
	return nil
}

// EvaluateMachineMembership evaluates m against all clusters in s without mutating stored state,
// returning the single matched cluster ID and role (or empty strings if unmatched), or
// store.ErrSelectorConflict if m matches multiple clusters or both roles on one cluster (S-0005 R1, R2).
func EvaluateMachineMembership(ctx context.Context, s store.Store, m *store.Machine) (clusterID, role string, err error) {
	clusters, err := s.ListClusters(ctx)
	if err != nil {
		return "", "", err
	}
	return evaluateMachineAgainstClusters(ctx, s, m, clusters)
}

func evaluateMachineAgainstClusters(ctx context.Context, s store.Store, m *store.Machine, clusters []*store.Cluster) (clusterID, role string, err error) {
	effective, err := ComputeEffectiveLabels(ctx, s, m)
	if err != nil {
		return "", "", err
	}

	var matchedClusterID string
	var matchedRole string
	matchCount := 0

	for _, c := range clusters {
		cp := MatchesSelector(effective, c.ControlPlaneSelector)
		wk := MatchesSelector(effective, c.WorkerSelector)
		if cp && wk {
			return "", "", fmt.Errorf("%w: machine %q matches both controlplane and worker selectors on cluster %q", store.ErrSelectorConflict, m.Name, c.Name)
		}
		if cp {
			matchCount++
			matchedClusterID = c.ID
			matchedRole = "controlplane"
		} else if wk {
			matchCount++
			matchedClusterID = c.ID
			matchedRole = "worker"
		}
	}
	if matchCount > 1 {
		return "", "", fmt.Errorf("%w: machine %q matches %d clusters", store.ErrSelectorConflict, m.Name, matchCount)
	}
	return matchedClusterID, matchedRole, nil
}

// ValidateImportMembership verifies that combined source + target clusters and machines
// obey S-0005 R1, R2, and R3 before committing a state import transaction.
func ValidateImportMembership(ctx context.Context, tx store.Store, importedMachineIDs map[string]struct{}) error {
	clusters, err := tx.ListClusters(ctx)
	if err != nil {
		return err
	}
	machines, err := tx.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return err
	}
	for _, m := range machines {
		matchedClusterID, matchedRole, err := evaluateMachineAgainstClusters(ctx, tx, m, clusters)
		if err != nil {
			return err
		}
		curClusterID := ""
		if m.ClusterID != nil {
			curClusterID = *m.ClusterID
		}
		// If a machine already has a cluster assignment and selectors match a different cluster,
		// reject the import rather than silently reassigning or leaving conflicting state.
		if curClusterID != "" && matchedClusterID != "" && curClusterID != matchedClusterID {
			return fmt.Errorf("%w: machine %q is assigned to cluster %q but also matches cluster %q",
				store.ErrSelectorConflict, m.Name, curClusterID, matchedClusterID)
		}
		// If an unassigned machine now matches a cluster selector, verify ownership guards before assigning.
		if curClusterID == "" && matchedClusterID != "" {
			if m.ClusterLocked {
				return fmt.Errorf("%w: locked machine %q would be assigned to cluster %q by imported selectors",
					store.ErrOwnershipLocked, m.Name, matchedClusterID)
			}
			// Reject if an existing target machine would be claimed unexpectedly when externally managed.
			if _, isImported := importedMachineIDs[m.ID]; !isImported && m.ManagedBy != "" && m.ManagedBy != "sigils" {
				return fmt.Errorf("%w: externally managed machine %q (managed_by=%q) would be assigned to cluster %q by imported selectors",
					store.ErrOwnershipLocked, m.Name, m.ManagedBy, matchedClusterID)
			}
			id := matchedClusterID
			m.ClusterID = &id
			m.Role = matchedRole
			if err := tx.UpdateMachine(ctx, m); err != nil {
				return err
			}
		}
	}
	return nil
}

func reconcileMachineAgainstClusters(ctx context.Context, tx store.Store, m *store.Machine, clusters []*store.Cluster, force bool) error {
	matchedClusterID, matchedRole, err := evaluateMachineAgainstClusters(ctx, tx, m, clusters)
	if err != nil {
		return err
	}

	curClusterID := ""
	if m.ClusterID != nil {
		curClusterID = *m.ClusterID
	}

	// Ownership guard (S-0005 R3): moving or unassigning a locked or externally managed machine requires force=true.
	if curClusterID != matchedClusterID {
		if !force && (m.ClusterLocked || (curClusterID != "" && m.ManagedBy != "" && m.ManagedBy != "sigils")) {
			return fmt.Errorf("%w: machine %q (locked=%v, managed_by=%q) cannot be reassigned without force=true",
				store.ErrOwnershipLocked, m.Name, m.ClusterLocked, m.ManagedBy)
		}
	}

	if curClusterID == matchedClusterID && m.Role == matchedRole {
		return nil
	}

	if matchedClusterID == "" {
		m.ClusterID = nil
		m.Role = ""
	} else {
		id := matchedClusterID
		m.ClusterID = &id
		m.Role = matchedRole
	}
	if curClusterID != "" {
		m.OperationGeneration++
	}
	return tx.UpdateMachine(ctx, m)
}

// PreviewSelectorMatches evaluates candidate selectors for clusterID without mutating stored state.
func PreviewSelectorMatches(ctx context.Context, s store.Store, clusterID string, cpSelector, workerSelector map[string]string) (*SelectorPreview, error) {
	clusters, err := s.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	machines, err := s.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return nil, err
	}

	preview := &SelectorPreview{}
	for _, m := range machines {
		effective, err := ComputeEffectiveLabels(ctx, s, m)
		if err != nil {
			return nil, err
		}
		cp := MatchesSelector(effective, cpSelector)
		wk := MatchesSelector(effective, workerSelector)
		if cp && wk {
			preview.Conflicts = append(preview.Conflicts, SelectorConflict{
				MachineID:   m.ID,
				MachineName: m.Name,
				Reason:      "matches both controlplane_selector and worker_selector",
			})
			continue
		}
		if !cp && !wk {
			continue
		}
		role := "worker"
		if cp {
			role = "controlplane"
		}
		// Check conflicts with other existing clusters.
		conflictFound := false
		for _, other := range clusters {
			if other.ID == clusterID {
				continue
			}
			if MatchesSelector(effective, other.ControlPlaneSelector) || MatchesSelector(effective, other.WorkerSelector) {
				preview.Conflicts = append(preview.Conflicts, SelectorConflict{
					MachineID:   m.ID,
					MachineName: m.Name,
					Reason:      fmt.Sprintf("also matches cluster %q", other.Name),
				})
				conflictFound = true
			}
		}
		if !conflictFound {
			preview.Matches = append(preview.Matches, SelectorMatch{
				MachineID:   m.ID,
				MachineName: m.Name,
				Role:        role,
			})
		}
	}
	return preview, nil
}
