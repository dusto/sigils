package talos

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
)

// ResolvedSchematic describes the selected Image Factory schematic and installer image.
type ResolvedSchematic struct {
	SchematicID    string
	InstallerImage string
	MatchedRule    string
	// MatchedRuleID, Extensions, and Overlay come from the winning SchematicRule; a pool or
	// cluster-default schematic declares no required artifacts (S-0015 R7).
	MatchedRuleID string
	Extensions    []string
	Overlay       string
}

// ResolveSchematic selects the highest-precedence SchematicRule for a machine (S-0006 R1).
// Scope precedence (highest wins): machine > machine_pool > label_selector > topology_node > cluster.
// Within the same scope, priority ASC then name ASC wins.
func ResolveSchematic(
	cluster *store.Cluster,
	machine *store.Machine,
	pool *store.MachinePool,
	effectiveLabels map[string]string,
	ancestorIDs map[string]struct{},
	rules []*store.SchematicRule,
) ResolvedSchematic {
	type candidate struct {
		scopeRank int
		priority  int
		name      string
		schematic string
		rule      *store.SchematicRule
	}

	var matched []candidate
	for _, r := range rules {
		switch r.ScopeKind {
		case "machine":
			if machine != nil && r.MachineID != nil && *r.MachineID == machine.ID {
				matched = append(matched, candidate{scopeRank: 5, priority: r.Priority, name: r.Name, schematic: r.SchematicID, rule: r})
			}
		case "machine_pool":
			if machine != nil && machine.PoolID != nil && r.PoolID != nil && *r.PoolID == *machine.PoolID {
				matched = append(matched, candidate{scopeRank: 4, priority: r.Priority, name: r.Name, schematic: r.SchematicID, rule: r})
			} else if pool != nil && r.PoolID != nil && *r.PoolID == pool.ID {
				matched = append(matched, candidate{scopeRank: 4, priority: r.Priority, name: r.Name, schematic: r.SchematicID, rule: r})
			}
		case "label_selector":
			if r.ClusterID != nil && *r.ClusterID != "" && *r.ClusterID != cluster.ID {
				continue
			}
			if inventory.MatchesSelector(effectiveLabels, r.Selector) {
				matched = append(matched, candidate{scopeRank: 3, priority: r.Priority, name: r.Name, schematic: r.SchematicID, rule: r})
			}
		case "topology_node":
			if r.TopologyNodeID != nil {
				if _, ok := ancestorIDs[*r.TopologyNodeID]; ok {
					matched = append(matched, candidate{scopeRank: 2, priority: r.Priority, name: r.Name, schematic: r.SchematicID, rule: r})
				}
			}
		case "cluster":
			if r.ClusterID != nil && *r.ClusterID == cluster.ID {
				matched = append(matched, candidate{scopeRank: 1, priority: r.Priority, name: r.Name, schematic: r.SchematicID, rule: r})
			}
		}
	}

	schematicID := cluster.DefaultSchematicID
	matchedRule := ""
	var winner *store.SchematicRule
	if pool != nil && pool.SchematicID != "" {
		schematicID = pool.SchematicID
		matchedRule = "pool:" + pool.Name
	}

	if len(matched) > 0 {
		sort.Slice(matched, func(i, j int) bool {
			if matched[i].scopeRank != matched[j].scopeRank {
				return matched[i].scopeRank > matched[j].scopeRank
			}
			if matched[i].priority != matched[j].priority {
				return matched[i].priority < matched[j].priority
			}
			return matched[i].name < matched[j].name
		})
		schematicID = matched[0].schematic
		matchedRule = matched[0].name
		winner = matched[0].rule
	}

	out := ResolvedSchematic{
		SchematicID:    schematicID,
		InstallerImage: BuildInstallerImage(cluster.InstallerRegistry, schematicID, cluster.TalosVersion),
		MatchedRule:    matchedRule,
	}
	if winner != nil {
		out.MatchedRuleID = winner.ID
		out.Extensions = slices.Clone(winner.Extensions)
		out.Overlay = winner.Overlay
	}
	return out
}

// BuildInstallerImage constructs the Talos installer OCI reference from registry, schematic ID, and version.
func BuildInstallerImage(registry, schematicID, talosVersion string) string {
	reg := strings.TrimRight(registry, "/")
	if reg == "" {
		reg = "factory.talos.dev"
	}
	ver := talosVersion
	if ver == "" {
		ver = "v1.14.9"
	}
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	if schematicID == "" {
		return fmt.Sprintf("ghcr.io/siderolabs/installer:%s", ver)
	}
	return fmt.Sprintf("%s/installer/%s:%s", reg, schematicID, ver)
}
