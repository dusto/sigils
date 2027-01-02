package api

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// machineArtifactGap names a machine whose resolved schematic requires an artifact the target
// release does not publish.
type machineArtifactGap struct {
	machine string
	missing rollout.MissingArtifact
}

// missingArtifactsError is the fail-fast extension-gate edit rejection: recorded artifact data proves a
// required extension or overlay is absent for the target release (S-0015 R7).
func missingArtifactsError(gaps []machineArtifactGap) error {
	byArtifact := map[rollout.MissingArtifact][]string{}
	var keys []rollout.MissingArtifact
	for _, g := range gaps {
		if _, ok := byArtifact[g.missing]; !ok {
			keys = append(keys, g.missing)
		}
		byArtifact[g.missing] = append(byArtifact[g.missing], g.machine)
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		ms := byArtifact[k]
		slices.Sort(ms)
		parts = append(parts, fmt.Sprintf("%s: %s %q not published for Talos %s", strings.Join(ms, ", "), k.Kind, k.Name, k.Version))
	}
	return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%s: %s", rollout.ReasonMissingExtension, strings.Join(parts, "; ")))
}

// clusterArtifactGaps checks every cluster machine whose resolved SchematicRule requires
// artifacts against the recorded data of talosVersion. onlyRuleID limits the check to machines
// resolved by that rule. Releases without artifact data are accepted here: absence cannot be
// proven, and rollouts block on them later.
func clusterArtifactGaps(ctx context.Context, tx store.Store, c *store.Cluster, talosVersion, onlyRuleID string) ([]machineArtifactGap, error) {
	if talosVersion == "" {
		return nil, nil
	}
	machines, err := tx.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return nil, err
	}
	var (
		data   rollout.ArtifactData
		loaded bool
		gaps   []machineArtifactGap
	)
	eng := talos.NewEngine(tx, nil)
	for _, m := range machines {
		res, err := eng.ResolveMachineUpgradeTarget(ctx, m.ID, talosVersion)
		if err != nil {
			return nil, err
		}
		if onlyRuleID != "" && res.MatchedRuleID != onlyRuleID {
			continue
		}
		req := rollout.Requirement{Extensions: res.Extensions, Overlay: res.Overlay}
		if req.Empty() {
			continue
		}
		if !loaded {
			if data, err = rollout.LoadArtifactData(ctx, tx, talosVersion); err != nil {
				return nil, err
			}
			loaded = true
		}
		missing, _ := rollout.CheckArtifacts(req, talosVersion, data)
		for _, mi := range missing {
			gaps = append(gaps, machineArtifactGap{machine: m.Name, missing: mi})
		}
	}
	return gaps, nil
}

// observedBaseline is what the cluster's machines observably run (S-0015 R6).
func observedBaseline(c *store.Cluster, machines []*store.Machine) rollout.Baseline {
	var obsTalos, cpK8s []string
	for _, m := range machines {
		obsTalos = append(obsTalos, m.ObservedTalosVersion)
		if strings.EqualFold(m.Role, "controlplane") {
			cpK8s = append(cpK8s, m.ObservedK8sVersion)
		}
	}
	return rollout.ObservedBaseline(rollout.Pair{Talos: c.TalosVersion, Kubernetes: c.KubernetesVersion}, obsTalos, cpK8s)
}

// countArtifactRejections records edit-stage artifact-gate rejections.
func countArtifactRejections(m *rollout.Metrics, gaps []machineArtifactGap) {
	seen := map[rollout.MissingArtifact]bool{}
	for _, g := range gaps {
		if !seen[g.missing] {
			seen[g.missing] = true
			m.CountExtensionRejection(rollout.StageEdit, g.missing.Reason())
		}
	}
}
