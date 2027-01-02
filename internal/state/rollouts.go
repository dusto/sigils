package state

import (
	"context"
	"errors"
	"fmt"

	"github.com/dusto/sigils/internal/store"
)

// exportRolloutPolicy returns the operator-owned rollout configuration: policies and active
// holds. Rollout history, machine health, drift, and suppressed targets are Sigils-owned
// observed state that the target rebuilds (S-0015 R1).
func exportRolloutPolicy(ctx context.Context, s store.Store) ([]store.RolloutPolicy, map[string]store.RolloutHold, error) {
	pols, err := s.ListRolloutPolicies(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list rollout policies: %w", err)
	}
	out := make([]store.RolloutPolicy, 0, len(pols))
	for _, p := range pols {
		out = append(out, *p)
	}
	statuses, err := s.ListClusterStatuses(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("list cluster statuses: %w", err)
	}
	var holds map[string]store.RolloutHold
	for _, st := range statuses {
		if st.Hold == nil {
			continue
		}
		if holds == nil {
			holds = map[string]store.RolloutHold{}
		}
		holds[st.ClusterID] = *st.Hold
	}
	return out, holds, nil
}

// exportManualArtifacts returns the artifact lists recorded for manual releases (air-gapped
// installs import them by hand); synced artifact data is rebuilt by the target.
func exportManualArtifacts(ctx context.Context, s store.Store, manual []store.Release) (map[string][]store.ReleaseArtifact, error) {
	var out map[string][]store.ReleaseArtifact
	for _, r := range manual {
		if r.Kind != store.ReleaseKindTalos || r.ArtifactsSyncedAt == nil {
			continue
		}
		arts, err := s.ListTalosReleaseArtifacts(ctx, r.Version)
		if err != nil {
			return nil, fmt.Errorf("list artifacts of %s: %w", r.Version, err)
		}
		if out == nil {
			out = map[string][]store.ReleaseArtifact{}
		}
		out[r.Version] = append([]store.ReleaseArtifact{}, arts...)
	}
	return out, nil
}

func rolloutPolicyConflicts(ctx context.Context, tx store.Store, pols []store.RolloutPolicy) []string {
	var out []string
	for _, p := range pols {
		if _, err := tx.GetRolloutPolicyByName(ctx, p.Name); err == nil {
			out = append(out, fmt.Sprintf("rollout policy %q already exists", p.Name))
		}
	}
	return out
}

func importRolloutPolicy(ctx context.Context, tx store.Store, pols []store.RolloutPolicy, holds map[string]store.RolloutHold, artifacts map[string][]store.ReleaseArtifact) error {
	for i := range pols {
		p := pols[i]
		if err := tx.CreateRolloutPolicy(ctx, &p); err != nil {
			return fmt.Errorf("import rollout policy %q: %w", p.Name, err)
		}
	}
	for clusterID, h := range holds {
		st, err := tx.GetClusterStatus(ctx, clusterID)
		switch {
		case errors.Is(err, store.ErrNotFound):
			st = &store.ClusterStatus{ClusterID: clusterID}
		case err != nil:
			return fmt.Errorf("import rollout hold for cluster %s: %w", clusterID, err)
		}
		hold := h
		st.Hold = &hold
		if err := tx.UpsertClusterStatus(ctx, st); err != nil {
			return fmt.Errorf("import rollout hold for cluster %s: %w", clusterID, err)
		}
	}
	for version, arts := range artifacts {
		if err := tx.ReplaceTalosReleaseArtifacts(ctx, version, arts); err != nil {
			return fmt.Errorf("import artifacts of %s: %w", version, err)
		}
	}
	return nil
}
