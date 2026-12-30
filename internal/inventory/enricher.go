package inventory

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/dusto/sigils/internal/store"
)

// EnrichRequest is passed to each enricher in the configured chain.
type EnrichRequest struct {
	MachineID            string
	Name                 string
	FQDN                 string
	ProviderType         string
	Identifiers          []store.MachineIdentifier
	ExistingFacts        map[string]any
	ExistingTopologyPath []store.TopologySegment
}

// EnrichResponse is returned by an enricher (sync payload or async handoff).
type EnrichResponse struct {
	DiscoveredIdentifiers []store.MachineIdentifier
	FactsPatch            map[string]any
	TopologyPath          []store.TopologySegment
	SecondaryTopologyIDs  []string
	SuggestedAutoLabels   map[string]string
	ManagementAddress     string
	AsyncOperationID      string
}

// Enricher represents an in-process or external enricher plugin.
type Enricher interface {
	Name() string
	Enrich(ctx context.Context, req *EnrichRequest) (*EnrichResponse, error)
}

// EnrichResult summarizes the transactional enrichment outcome.
type EnrichResult struct {
	Machine          *store.Machine
	AsyncOperationID string
}

// EnricherRouter orchestrates an ordered chain of enrichers and CEL LabelRules (S-0004 R1, R3; S-0008 R1; S-0013 R3).
type EnricherRouter struct {
	store     store.Store
	cel       *CELEngine
	mu        sync.RWMutex
	enrichers []Enricher
}

// NewEnricherRouter constructs an EnricherRouter backed by s, celEngine, and ordered enrichers.
func NewEnricherRouter(s store.Store, celEngine *CELEngine, enrichers ...Enricher) *EnricherRouter {
	return &EnricherRouter{
		store:     s,
		cel:       celEngine,
		enrichers: append([]Enricher(nil), enrichers...),
	}
}

// Register appends one or more enrichers to the ordered enrichment chain.
func (r *EnricherRouter) Register(enrichers ...Enricher) {
	r.mu.Lock()
	r.enrichers = append(r.enrichers, enrichers...)
	r.mu.Unlock()
}

// SetEnrichers atomically replaces the ordered enrichment chain (S-0013 R3).
func (r *EnricherRouter) SetEnrichers(enrichers ...Enricher) {
	r.mu.Lock()
	r.enrichers = append([]Enricher(nil), enrichers...)
	r.mu.Unlock()
}

// Enrichers returns the currently registered enrichers in execution order.
func (r *EnricherRouter) Enrichers() []Enricher {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Enricher(nil), r.enrichers...)
}

// EnrichMachine runs the configured enricher chain, evaluates CEL LabelRules, auto-vivifies topology,
// updates facts and auto_labels without ever modifying manual_labels/managed_by/owner_ref (S-0004 R3),
// and transactionally re-evaluates cluster membership (S-0005 R2).
func (r *EnricherRouter) EnrichMachine(ctx context.Context, machineID string, forceMembership bool) (*EnrichResult, error) {
	m, err := r.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}

	mergedFacts := cloneAnyMap(m.Facts)
	allIDs := append([]store.MachineIdentifier(nil), m.Identifiers...)
	suggestedAuto := make(map[string]string)
	var topoPath []store.TopologySegment
	if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
		anc, err := Ancestors(ctx, r.store, *m.TopologyNodeID)
		if err != nil {
			return nil, err
		}
		for _, a := range anc {
			topoPath = append(topoPath, store.TopologySegment{
				Kind:       a.Kind,
				Name:       a.Name,
				ExternalID: a.ExternalID,
			})
		}
	}
	mgmtAddr := m.ManagementAddress
	var asyncOpID string

	for _, enricher := range r.Enrichers() {
		resp, err := enricher.Enrich(ctx, &EnrichRequest{
			MachineID:            m.ID,
			Name:                 m.Name,
			FQDN:                 m.FQDN,
			ProviderType:         m.ProviderType,
			Identifiers:          allIDs,
			ExistingFacts:        cloneAnyMap(mergedFacts),
			ExistingTopologyPath: append([]store.TopologySegment(nil), topoPath...),
		})
		if err != nil {
			return nil, fmt.Errorf("enricher %q: %w", enricher.Name(), err)
		}
		if resp == nil {
			continue
		}
		if resp.AsyncOperationID != "" {
			asyncOpID = resp.AsyncOperationID
			break
		}
		allIDs = mergeIdentifiers(allIDs, m.ID, resp.DiscoveredIdentifiers)
		maps.Copy(mergedFacts, resp.FactsPatch)
		maps.Copy(suggestedAuto, resp.SuggestedAutoLabels)
		if len(resp.TopologyPath) > 0 {
			topoPath = resp.TopologyPath
		}
		if resp.ManagementAddress != "" {
			mgmtAddr = resp.ManagementAddress
		}
	}

	var updated *store.Machine
	err = r.store.WithTx(ctx, func(tx store.Store) error {
		cur, err := tx.GetMachine(ctx, machineID)
		if err != nil {
			return err
		}
		if asyncOpID != "" {
			cur.ProvisioningState = "pending_enrichment"
			if err := tx.UpdateMachine(ctx, cur); err != nil {
				return err
			}
			updated = cur
			return nil
		}

		if len(topoPath) > 0 {
			leaf, err := EnsureTopologyPath(ctx, tx, topoPath)
			if err != nil {
				return err
			}
			id := leaf.ID
			cur.TopologyNodeID = &id
		}

		if len(allIDs) > 0 {
			if err := tx.AddMachineIdentifiers(ctx, cur.ID, allIDs); err != nil {
				return err
			}
			cur.Identifiers = allIDs
		}

		cur.Facts = mergedFacts
		if mgmtAddr != "" {
			cur.ManagementAddress = mgmtAddr
		}

		// Compute auto_labels from suggested_auto_labels + CEL LabelRules; never touch ManualLabels/ManagedBy/OwnerRef (S-0004 R3).
		newAuto := cloneStrMap(suggestedAuto)
		if r.cel != nil {
			rules, err := tx.ListLabelRules(ctx)
			if err != nil {
				return err
			}
			var anc []*store.TopologyNode
			if cur.TopologyNodeID != nil && *cur.TopologyNodeID != "" {
				anc, err = Ancestors(ctx, tx, *cur.TopologyNodeID)
				if err != nil {
					return err
				}
			}
			derived, err := r.cel.EvaluateRules(rules, BuildCELInput(cur, anc))
			if err != nil {
				return err
			}
			maps.Copy(newAuto, derived)
		}
		cur.AutoLabels = newAuto
		now := time.Now().UTC()
		cur.LastEnrichedAt = &now
		if cur.ProvisioningState == "discovered" || cur.ProvisioningState == "pending_enrichment" {
			cur.ProvisioningState = "enriched"
		}

		if err := tx.UpdateMachine(ctx, cur); err != nil {
			return err
		}
		if err := ReconcileMachineMembership(ctx, tx, cur, forceMembership); err != nil {
			return err
		}
		updated = cur
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &EnrichResult{
		Machine:          updated,
		AsyncOperationID: asyncOpID,
	}, nil
}

func mergeIdentifiers(existing []store.MachineIdentifier, machineID string, discovered []store.MachineIdentifier) []store.MachineIdentifier {
	seen := make(map[string]struct{}, len(existing)+len(discovered))
	out := make([]store.MachineIdentifier, 0, len(existing)+len(discovered))
	for _, id := range existing {
		k, v := store.NormalizeIdentifier(id.Kind, id.Value)
		if k == "" || v == "" {
			continue
		}
		key := k + "\x00" + v
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, store.MachineIdentifier{MachineID: machineID, Kind: k, Value: v})
		}
	}
	for _, id := range discovered {
		k, v := store.NormalizeIdentifier(id.Kind, id.Value)
		if k == "" || v == "" {
			continue
		}
		key := k + "\x00" + v
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, store.MachineIdentifier{MachineID: machineID, Kind: k, Value: v})
		}
	}
	return out
}
