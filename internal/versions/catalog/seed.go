// Package catalog manages the persisted Talos/Kubernetes release inventory, the global default
// version policy, and upstream release sync. It never decides support: every compatibility
// question is answered by internal/versions from the compiled Talos SDK (S-0014 R1).
package catalog

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/siderolabs/talos/pkg/machinery/constants"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// SeedPrincipal is recorded as updated_by when startup seeding initializes the defaults.
const SeedPrincipal = "system:seed"

// SeedResult summarizes one startup seed pass.
type SeedResult struct {
	TalosAdded          int
	KubernetesAdded     int
	DefaultsInitialized bool
}

// NewRelease builds a canonical inventory row for version, deriving the stored minor.
func NewRelease(kind, version, source string) (*store.Release, error) {
	v, err := versions.Parse(version)
	if err != nil {
		return nil, err
	}
	return &store.Release{
		Kind:    kind,
		Version: "v" + v.String(),
		Minor:   versions.MinorOf(v).Label(),
		Source:  source,
	}, nil
}

// Seed idempotently records the SDK's own Talos version and default Kubernetes version,
// backfills every existing cluster's versions, and initializes the global default to
// "latest" when none exists. It runs on every server start.
func Seed(ctx context.Context, s store.Store, logger *slog.Logger) (SeedResult, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	var res SeedResult
	add := func(kind, version string) error {
		r, err := NewRelease(kind, version, store.ReleaseSourceSeed)
		if err != nil {
			return err
		}
		inserted, err := s.InsertRelease(ctx, r)
		if err != nil {
			return fmt.Errorf("seed %s release %s: %w", kind, r.Version, err)
		}
		if inserted {
			if kind == store.ReleaseKindTalos {
				res.TalosAdded++
			} else {
				res.KubernetesAdded++
			}
		}
		return nil
	}

	if err := add(store.ReleaseKindTalos, versions.SDKVersion()); err != nil {
		return res, fmt.Errorf("seed SDK Talos version: %w", err)
	}
	if err := add(store.ReleaseKindKubernetes, constants.DefaultKubernetesVersion); err != nil {
		return res, fmt.Errorf("seed SDK default Kubernetes version: %w", err)
	}

	clusters, err := s.ListClusters(ctx)
	if err != nil {
		return res, fmt.Errorf("list clusters for version backfill: %w", err)
	}
	for _, c := range clusters {
		for _, kv := range []struct{ kind, version string }{
			{store.ReleaseKindTalos, c.TalosVersion},
			{store.ReleaseKindKubernetes, c.KubernetesVersion},
		} {
			if kv.version == "" {
				continue
			}
			if err := add(kv.kind, kv.version); err != nil {
				// A malformed legacy value must not block startup; the cluster keeps working and
				// the value is rejected only if someone tries to reuse it.
				logger.Warn("skipping unparsable cluster version during inventory backfill",
					"cluster", c.Name, "kind", kv.kind, "version", kv.version, "error", err)
			}
		}
	}

	res.DefaultsInitialized, err = s.InitVersionDefaults(ctx, &store.VersionDefaults{
		Mode:      store.VersionDefaultModeLatest,
		UpdatedBy: SeedPrincipal,
	})
	if err != nil {
		return res, fmt.Errorf("initialize version defaults: %w", err)
	}
	return res, nil
}
