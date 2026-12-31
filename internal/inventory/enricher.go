package inventory

import (
	"context"
	"errors"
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

type enricherGeneration struct {
	enrichers []Enricher
	cleanup   func() error

	mu       sync.Mutex
	inFlight int
	retired  bool
	cleaned  bool
	cleanErr error
	doneCh   chan struct{}
}

func newEnricherGeneration(enrichers []Enricher, cleanup func() error) *enricherGeneration {
	return &enricherGeneration{
		enrichers: append([]Enricher(nil), enrichers...),
		cleanup:   cleanup,
		doneCh:    make(chan struct{}),
	}
}

func (g *enricherGeneration) acquire() {
	g.mu.Lock()
	g.inFlight++
	g.mu.Unlock()
}

func (g *enricherGeneration) release(onErr func(error)) {
	g.mu.Lock()
	g.inFlight--
	if g.retired && g.inFlight == 0 {
		g.startCleanupLocked(onErr)
	}
	g.mu.Unlock()
}

func (g *enricherGeneration) retire(onErr func(error)) {
	g.mu.Lock()
	if !g.retired {
		g.retired = true
		if g.inFlight == 0 {
			g.startCleanupLocked(onErr)
		}
	}
	g.mu.Unlock()
}

func (g *enricherGeneration) startCleanupLocked(onErr func(error)) {
	if g.cleaned {
		return
	}
	g.cleaned = true
	fn := g.cleanup
	if fn == nil {
		close(g.doneCh)
		return
	}
	go func() {
		err := fn()
		g.mu.Lock()
		g.cleanErr = err
		g.mu.Unlock()
		close(g.doneCh)
		if err != nil && onErr != nil {
			onErr(err)
		}
	}()
}

func (g *enricherGeneration) forceCleanup(onErr func(error)) {
	g.mu.Lock()
	g.retired = true
	g.startCleanupLocked(onErr)
	g.mu.Unlock()
}

const defaultEnricherCloseTimeout = 5 * time.Second

// EnricherRouter orchestrates an ordered chain of enrichers and CEL LabelRules (S-0004 R1, R3; S-0008 R1; S-0013 R3).
type EnricherRouter struct {
	store        store.Store
	cel          *CELEngine
	closeCtx     context.Context
	closeCancel  context.CancelFunc
	closeTimeout time.Duration
	mu           sync.RWMutex
	current      *enricherGeneration
	retired      []*enricherGeneration
	onCleanErr   func(error)
}

// NewEnricherRouter constructs an EnricherRouter backed by s, celEngine, and ordered enrichers.
func NewEnricherRouter(s store.Store, celEngine *CELEngine, enrichers ...Enricher) *EnricherRouter {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &EnricherRouter{
		store:        s,
		cel:          celEngine,
		closeCtx:     closeCtx,
		closeCancel:  closeCancel,
		closeTimeout: defaultEnricherCloseTimeout,
		current:      newEnricherGeneration(enrichers, nil),
	}
}

// SetCloseTimeout configures the maximum wait for in-flight enrichments to finish releasing
// after Close cancels active enricher contexts before forcing cleanup.
func (r *EnricherRouter) SetCloseTimeout(d time.Duration) {
	if d > 0 {
		r.mu.Lock()
		r.closeTimeout = d
		r.mu.Unlock()
	}
}

// SetCleanupErrorHandler installs an optional callback invoked when deferred enricher cleanup fails.
func (r *EnricherRouter) SetCleanupErrorHandler(fn func(error)) {
	r.mu.Lock()
	r.onCleanErr = fn
	r.mu.Unlock()
}

// Register appends one or more enrichers to the ordered enrichment chain.
func (r *EnricherRouter) Register(enrichers ...Enricher) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var (
		combined []Enricher
		cleanup  func() error
	)
	if r.current != nil {
		combined = append(combined, r.current.enrichers...)
		r.current.mu.Lock()
		cleanup = r.current.cleanup
		r.current.cleanup = nil
		r.current.mu.Unlock()
	}
	combined = append(combined, enrichers...)
	r.current = newEnricherGeneration(combined, cleanup)
}

// SetEnrichers atomically replaces the ordered enrichment chain (S-0013 R3).
func (r *EnricherRouter) SetEnrichers(enrichers ...Enricher) {
	r.ReplaceEnrichers(enrichers, nil)
}

// ReplaceEnrichers atomically swaps the ordered enrichment chain and attaches cleanup for the new generation.
// Cleanup of the superseded generation is deferred until all in-flight enrichments using it finish (S-0013 R3).
func (r *EnricherRouter) ReplaceEnrichers(enrichers []Enricher, cleanup func() error) {
	next := newEnricherGeneration(enrichers, cleanup)
	r.mu.Lock()
	old := r.current
	r.current = next
	if old != nil && old.cleanup != nil {
		r.retired = append(r.retired, old)
	}
	onErr := r.onCleanErr
	r.mu.Unlock()

	if old != nil {
		old.retire(onErr)
		r.pruneRetired()
	}
}

func (r *EnricherRouter) pruneRetired() {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.retired[:0]
	for _, g := range r.retired {
		select {
		case <-g.doneCh:
		default:
			kept = append(kept, g)
		}
	}
	r.retired = kept
}

// Close cancels any remaining in-flight enrichments, retires active and superseded generations,
// and bounds total shutdown waiting by closeTimeout (returning context.DeadlineExceeded if
// an enrichment or cleanup callback exceeds the close budget).
func (r *EnricherRouter) Close() error {
	if r.closeCancel != nil {
		r.closeCancel()
	}
	r.mu.Lock()
	cur := r.current
	r.current = newEnricherGeneration(nil, nil)
	gens := make([]*enricherGeneration, 0, len(r.retired)+1)
	gens = append(gens, r.retired...)
	if cur != nil {
		gens = append(gens, cur)
	}
	r.retired = nil
	timeout := r.closeTimeout
	r.mu.Unlock()

	if timeout <= 0 {
		timeout = defaultEnricherCloseTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for _, g := range gens {
		if g != nil {
			g.retire(nil)
		}
	}

	timedOut := false
	var err error
	for _, g := range gens {
		if g == nil {
			continue
		}
		if timedOut {
			g.forceCleanup(nil)
			continue
		}
		select {
		case <-g.doneCh:
			g.mu.Lock()
			err = errors.Join(err, g.cleanErr)
			g.mu.Unlock()
		case <-timer.C:
			timedOut = true
			g.forceCleanup(nil)
		}
	}
	if timedOut {
		err = errors.Join(err, fmt.Errorf("enricher router close timed out after %s: %w", timeout, context.DeadlineExceeded))
	}
	return err
}

// Enrichers returns the currently registered enrichers in execution order.
func (r *EnricherRouter) Enrichers() []Enricher {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.current == nil {
		return nil
	}
	return append([]Enricher(nil), r.current.enrichers...)
}

func (r *EnricherRouter) acquireGeneration() (*enricherGeneration, func(error)) {
	r.mu.RLock()
	gen := r.current
	onErr := r.onCleanErr
	if gen != nil {
		gen.acquire()
	}
	r.mu.RUnlock()
	return gen, onErr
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

	enrichCtx := ctx
	if r.closeCtx != nil {
		var cancelEnrich context.CancelFunc
		enrichCtx, cancelEnrich = context.WithCancel(ctx)
		stopAfter := context.AfterFunc(r.closeCtx, cancelEnrich)
		defer func() {
			stopAfter()
			cancelEnrich()
		}()
	}

	gen, onCleanErr := r.acquireGeneration()
	var enricherList []Enricher
	if gen != nil {
		enricherList = gen.enrichers
		defer gen.release(onCleanErr)
	}
	for _, enricher := range enricherList {
		resp, err := enricher.Enrich(enrichCtx, &EnrichRequest{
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
