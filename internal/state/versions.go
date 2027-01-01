package state

import (
	"context"
	"errors"
	"fmt"

	"github.com/dusto/sigils/internal/store"
)

// exportVersionPolicy returns the operator-owned parts of the version inventory: manually added
// releases and a pinned default. Seeded and synced data is rebuilt on the target (S-0014).
func exportVersionPolicy(ctx context.Context, s store.Store) ([]store.Release, *store.VersionDefaults, error) {
	var manual []store.Release
	for _, kind := range []string{store.ReleaseKindTalos, store.ReleaseKindKubernetes} {
		rels, err := s.ListReleases(ctx, kind)
		if err != nil {
			return nil, nil, fmt.Errorf("list %s releases: %w", kind, err)
		}
		for _, r := range rels {
			if r.Source == store.ReleaseSourceManual {
				manual = append(manual, *r)
			}
		}
	}
	d, err := s.GetVersionDefaults(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return manual, nil, nil
	case err != nil:
		return nil, nil, fmt.Errorf("get version defaults: %w", err)
	case d.Mode != store.VersionDefaultModePinned:
		return manual, nil, nil
	}
	return manual, d, nil
}

// versionDefaultsConflicts reports a conflict when the snapshot pins a default and the target
// already pins a different pair; a target in "latest" mode adopts the snapshot's pin.
func versionDefaultsConflicts(ctx context.Context, tx store.Store, snap *store.VersionDefaults) []string {
	if snap == nil || snap.Mode != store.VersionDefaultModePinned {
		return nil
	}
	cur, err := tx.GetVersionDefaults(ctx)
	if err != nil || cur.Mode != store.VersionDefaultModePinned {
		return nil
	}
	if cur.TalosVersion == snap.TalosVersion && cur.KubernetesVersion == snap.KubernetesVersion {
		return nil
	}
	return []string{fmt.Sprintf("version default already pinned to Talos %s / Kubernetes %s (snapshot pins %s / %s)",
		cur.TalosVersion, cur.KubernetesVersion, snap.TalosVersion, snap.KubernetesVersion)}
}

func importVersionPolicy(ctx context.Context, tx store.Store, manual []store.Release, defaults *store.VersionDefaults) error {
	for i := range manual {
		r := manual[i]
		r.Source = store.ReleaseSourceManual
		if _, err := tx.InsertRelease(ctx, &r); err != nil {
			return fmt.Errorf("import %s release %s: %w", r.Kind, r.Version, err)
		}
	}
	if defaults == nil || defaults.Mode != store.VersionDefaultModePinned {
		return nil
	}
	d := *defaults
	if err := tx.SetVersionDefaults(ctx, &d); err != nil {
		return fmt.Errorf("import version defaults: %w", err)
	}
	return nil
}
