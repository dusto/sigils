package inventory_test

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

type blockingEnricher struct {
	name      string
	labelVal  string
	startedCh chan struct{}
	releaseCh chan struct{}
	cleaned   *atomic.Bool
}

func (e *blockingEnricher) Name() string { return e.name }

func (e *blockingEnricher) Enrich(ctx context.Context, _ *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	if e.startedCh != nil {
		close(e.startedCh)
	}
	if e.releaseCh != nil {
		select {
		case <-e.releaseCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if e.cleaned != nil && e.cleaned.Load() {
		return nil, context.Canceled
	}
	return &inventory.EnrichResponse{
		SuggestedAutoLabels: map[string]string{"gen": e.labelVal},
	}, nil
}

func TestEnricherRouterDefersCleanupUntilInFlightEnrichmentCompletes(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	celEng, err := inventory.NewCELEngine()
	if err != nil {
		t.Fatalf("NewCELEngine: %v", err)
	}
	m1 := &store.Machine{Name: "node-1"}
	m2 := &store.Machine{Name: "node-2"}
	if err := st.CreateMachine(ctx, m1); err != nil {
		t.Fatalf("CreateMachine m1: %v", err)
	}
	if err := st.CreateMachine(ctx, m2); err != nil {
		t.Fatalf("CreateMachine m2: %v", err)
	}

	router := inventory.NewEnricherRouter(st, celEng)

	var gen1Cleaned atomic.Bool
	gen1CleanupDone := make(chan struct{})
	e1 := &blockingEnricher{
		name:      "gen-1",
		labelVal:  "v1",
		startedCh: make(chan struct{}),
		releaseCh: make(chan struct{}),
		cleaned:   &gen1Cleaned,
	}
	router.ReplaceEnrichers([]inventory.Enricher{e1}, func() error {
		gen1Cleaned.Store(true)
		close(gen1CleanupDone)
		return nil
	})

	// Start an enrichment on generation 1 and wait until it is actively inside e1.Enrich.
	type enrichOutcome struct {
		res *inventory.EnrichResult
		err error
	}
	done1 := make(chan enrichOutcome, 1)
	go func() {
		res, err := router.EnrichMachine(ctx, m1.ID, false)
		done1 <- enrichOutcome{res: res, err: err}
	}()
	select {
	case <-e1.startedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for gen-1 enrichment to start")
	}

	// Replace with generation 2 while gen-1 is in flight.
	var gen2Cleaned atomic.Bool
	e2 := &blockingEnricher{name: "gen-2", labelVal: "v2"}
	router.ReplaceEnrichers([]inventory.Enricher{e2}, func() error {
		gen2Cleaned.Store(true)
		return nil
	})

	// Cleanup for generation 1 MUST NOT have run yet!
	time.Sleep(50 * time.Millisecond)
	if gen1Cleaned.Load() {
		t.Fatalf("superseded enricher generation was cleaned up while an enrichment was still in flight")
	}

	// New requests immediately use generation 2.
	res2, err := router.EnrichMachine(ctx, m2.ID, false)
	if err != nil {
		t.Fatalf("EnrichMachine m2 on gen-2 failed: %v", err)
	}
	if res2.Machine.AutoLabels["gen"] != "v2" {
		t.Fatalf("expected gen=v2 for m2, got %q", res2.Machine.AutoLabels["gen"])
	}

	// Release in-flight gen-1 request: it MUST complete cleanly, and THEN gen-1 cleanup MUST run.
	close(e1.releaseCh)
	select {
	case out := <-done1:
		if out.err != nil {
			t.Fatalf("in-flight gen-1 EnrichMachine failed: %v", out.err)
		}
		if out.res.Machine.AutoLabels["gen"] != "v1" {
			t.Fatalf("expected gen=v1 for m1, got %q", out.res.Machine.AutoLabels["gen"])
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for in-flight gen-1 enrichment to finish")
	}

	select {
	case <-gen1CleanupDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected deferred gen-1 cleanup to run after in-flight enrichment finished")
	}

	// Close MUST clean up the active generation 2 as well.
	if err := router.Close(); err != nil {
		t.Fatalf("router.Close: %v", err)
	}
	if !gen2Cleaned.Load() {
		t.Fatalf("expected router.Close to clean up generation 2")
	}
}
