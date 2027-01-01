package inventory_test

import (
	"context"
	"errors"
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

type uncooperativeEnricher struct {
	startedCh chan struct{}
	unblockCh chan struct{}
}

func (e *uncooperativeEnricher) Name() string { return "uncooperative" }

func (e *uncooperativeEnricher) Enrich(_ context.Context, _ *inventory.EnrichRequest) (*inventory.EnrichResponse, error) {
	close(e.startedCh)
	<-e.unblockCh
	return &inventory.EnrichResponse{}, nil
}

func TestEnricherRouterCloseCancelsAndBoundsHungEnricher(t *testing.T) {
	ctx := context.Background()

	t.Run("cancels context-aware slow enricher immediately", func(t *testing.T) {
		st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() { _ = st.Close() }()
		celEng, _ := inventory.NewCELEngine()
		m := &store.Machine{Name: "slow-node"}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}

		router := inventory.NewEnricherRouter(st, celEng)
		var cleaned atomic.Bool
		started := make(chan struct{})
		neverRelease := make(chan struct{})
		e := &blockingEnricher{
			name:      "slow-remote",
			startedCh: started,
			releaseCh: neverRelease,
		}
		router.ReplaceEnrichers([]inventory.Enricher{e}, func() error {
			cleaned.Store(true)
			return nil
		})

		done := make(chan error, 1)
		go func() {
			_, err := router.EnrichMachine(context.Background(), m.ID, false)
			done <- err
		}()
		<-started

		start := time.Now()
		if err := router.Close(); err != nil {
			t.Fatalf("router.Close: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("router.Close took too long (%s) to cancel context-aware enricher", elapsed)
		}
		if !cleaned.Load() {
			t.Fatalf("expected cleanup to run on router.Close")
		}
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("expected cancelled enrichment to return error")
			}
		case <-time.After(time.Second):
			t.Fatalf("in-flight enrichment did not exit after router.Close")
		}
	})

	t.Run("bounds wait and forces cleanup if enricher ignores cancellation", func(t *testing.T) {
		st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() { _ = st.Close() }()
		celEng, _ := inventory.NewCELEngine()
		m := &store.Machine{Name: "hung-node"}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}

		router := inventory.NewEnricherRouter(st, celEng)
		router.SetCloseTimeout(100 * time.Millisecond)

		cleanDone := make(chan struct{})
		e := &uncooperativeEnricher{
			startedCh: make(chan struct{}),
			unblockCh: make(chan struct{}),
		}
		defer close(e.unblockCh)
		router.ReplaceEnrichers([]inventory.Enricher{e}, func() error {
			close(cleanDone)
			return nil
		})

		go func() {
			_, _ = router.EnrichMachine(context.Background(), m.ID, false)
		}()
		<-e.startedCh

		start := time.Now()
		err = router.Close()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded when uncooperative enricher outlives close timeout, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("router.Close did not bound wait on uncooperative enricher (%s)", elapsed)
		}
		select {
		case <-cleanDone:
		case <-time.After(time.Second):
			t.Fatalf("expected forced cleanup to run after close timeout")
		}
	})

	t.Run("returns timeout error when cleanup callback exceeds close timeout", func(t *testing.T) {
		st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() { _ = st.Close() }()
		celEng, _ := inventory.NewCELEngine()

		router := inventory.NewEnricherRouter(st, celEng)
		router.SetCloseTimeout(25 * time.Millisecond)

		cleanupStarted := make(chan struct{})
		releaseCleanup := make(chan struct{})
		defer close(releaseCleanup)
		router.ReplaceEnrichers([]inventory.Enricher{&blockingEnricher{name: "e1", labelVal: "v1"}}, func() error {
			close(cleanupStarted)
			<-releaseCleanup
			return nil
		})

		start := time.Now()
		err = router.Close()
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded when cleanup callback blocks past close timeout, got %v", err)
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("router.Close blocked past close timeout (%s) waiting on slow cleanup callback", elapsed)
		}
		select {
		case <-cleanupStarted:
		case <-time.After(time.Second):
			t.Fatalf("expected cleanup callback to have started")
		}
	})
}
