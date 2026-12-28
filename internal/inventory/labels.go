package inventory

import (
	"context"
	"maps"
	"sort"

	"github.com/dusto/sigils/internal/store"
)

// ComputeEffectiveLabels resolves a machine's effective labels in fixed lowest-to-highest precedence (S-0004 R4):
// (1) primary TopologyNode ancestors (root -> leaf)
// (2) secondary machine_topology_links (priority ASC)
// (3) MachinePool labels
// (4) Machine.AutoLabels
// (5) Machine.ManualLabels
func ComputeEffectiveLabels(ctx context.Context, s store.Store, m *store.Machine) (map[string]string, error) {
	effective := make(map[string]string)

	// 1. Primary topology ancestors (root -> leaf).
	if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
		ancestors, err := Ancestors(ctx, s, *m.TopologyNodeID)
		if err != nil {
			return nil, err
		}
		for _, node := range ancestors {
			maps.Copy(effective, node.Labels)
		}
	}

	// 2. Secondary topology links (priority ASC).
	if len(m.SecondaryLinks) > 0 {
		links := append([]store.MachineTopologyLink(nil), m.SecondaryLinks...)
		sort.Slice(links, func(i, j int) bool {
			if links[i].Priority != links[j].Priority {
				return links[i].Priority < links[j].Priority
			}
			return links[i].TopologyNodeID < links[j].TopologyNodeID
		})
		for _, link := range links {
			ancestors, err := Ancestors(ctx, s, link.TopologyNodeID)
			if err != nil {
				return nil, err
			}
			for _, node := range ancestors {
				maps.Copy(effective, node.Labels)
			}
		}
	}

	// 3. MachinePool labels.
	if m.PoolID != nil && *m.PoolID != "" {
		pool, err := s.GetMachinePool(ctx, *m.PoolID)
		if err != nil {
			return nil, err
		}
		maps.Copy(effective, pool.Labels)
	}

	// 4. Machine.AutoLabels.
	maps.Copy(effective, m.AutoLabels)

	// 5. Machine.ManualLabels (highest precedence).
	maps.Copy(effective, m.ManualLabels)

	return effective, nil
}

// MatchesSelector returns true if selector is non-empty and every key-value pair matches labels.
func MatchesSelector(labels, selector map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, want := range selector {
		if got, ok := labels[k]; !ok || got != want {
			return false
		}
	}
	return true
}
