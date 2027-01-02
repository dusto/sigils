package catalog

import (
	"context"
	"fmt"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Upgrade components recorded by AdvanceClusterVersion.
const (
	ComponentTalos      = "talos"
	ComponentKubernetes = "kubernetes"
)

const advanceAttempts = 3

// AdvanceClusterVersion records a finished upgrade of one component from previous to target.
// It is the only way upgrade completion writes cluster versions (API finalization and the
// local executor both use it). The resulting pair is checked against the SDK using the
// cluster's current version of the other component, and the write is conditioned on both
// columns so a concurrent change to the other component cannot slip in between the check and
// the write (S-0014 R1).
//
// It returns applied=false with a nil error when the component no longer equals previous
// (already advanced, or changed by someone else), and a *versions.CheckError when the
// resulting pair is unsupported.
func AdvanceClusterVersion(ctx context.Context, s store.Store, clusterID, component, previous, target string) (bool, error) {
	if component != ComponentTalos && component != ComponentKubernetes {
		return false, fmt.Errorf("%w: unknown upgrade component %q", store.ErrInvalidArgument, component)
	}
	for range advanceAttempts {
		c, err := s.GetCluster(ctx, clusterID)
		if err != nil {
			return false, fmt.Errorf("advance %s version: %w", component, err)
		}
		cur := store.ClusterVersions{Talos: c.TalosVersion, Kubernetes: c.KubernetesVersion}
		next := cur
		if component == ComponentTalos {
			if cur.Talos != previous {
				return false, nil
			}
			next.Talos = target
		} else {
			if cur.Kubernetes != previous {
				return false, nil
			}
			next.Kubernetes = target
		}
		if err := versions.CheckPair(versions.CheckNamePair, next.Talos, next.Kubernetes); err != nil {
			return false, fmt.Errorf("cluster %q: %s upgrade to %s finished, but the resulting pair is unsupported: %w",
				c.Name, component, target, err)
		}
		swapped, err := s.CompareAndSwapClusterVersions(ctx, clusterID, cur, next)
		if err != nil {
			return false, fmt.Errorf("advance %s version: %w", component, err)
		}
		if swapped {
			return true, nil
		}
		// A column moved after the read: re-read and re-check.
	}
	return false, fmt.Errorf("advance %s version for cluster %s: versions kept changing concurrently", component, clusterID)
}
