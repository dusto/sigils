package repository_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/store"
)

// runVersionInventoryContract exercises the version inventory, defaults, and sync-run
// persistence identically on both backends (S-0001 R2).
func runVersionInventoryContract(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("ReleaseInsertIsIdempotentAndKeepsSource", func(t *testing.T) {
		tests := []struct {
			name string
			kind string
		}{
			{name: "talos", kind: store.ReleaseKindTalos},
			{name: "kubernetes", kind: store.ReleaseKindKubernetes},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				s := newStore(t)
				defer func() { _ = s.Close() }()

				first := &store.Release{Kind: tt.kind, Version: "v1.14.9", Minor: "1.14", Source: store.ReleaseSourceSeed}
				inserted, err := s.InsertRelease(ctx, first)
				if err != nil || !inserted {
					t.Fatalf("first InsertRelease = %v, %v; want inserted", inserted, err)
				}
				released := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
				again := &store.Release{Kind: tt.kind, Version: "v1.14.9", Minor: "1.14", Source: store.ReleaseSourceSync, ReleasedAt: &released}
				inserted, err = s.InsertRelease(ctx, again)
				if err != nil || inserted {
					t.Fatalf("duplicate InsertRelease = %v, %v; want not inserted", inserted, err)
				}
				got, err := s.GetRelease(ctx, tt.kind, "v1.14.9")
				if err != nil {
					t.Fatalf("GetRelease: %v", err)
				}
				if got.Source != store.ReleaseSourceSeed {
					t.Errorf("source = %q, want the original %q", got.Source, store.ReleaseSourceSeed)
				}
				if got.ReleasedAt == nil || !got.ReleasedAt.Equal(released) {
					t.Errorf("released_at = %v, want it filled with %v", got.ReleasedAt, released)
				}
				if got.Minor != "1.14" || got.DiscoveredAt.IsZero() {
					t.Errorf("unexpected release %+v", got)
				}
				if _, err := s.GetRelease(ctx, tt.kind, "v9.9.9"); !errors.Is(err, store.ErrNotFound) {
					t.Errorf("GetRelease unknown = %v, want ErrNotFound", err)
				}
			})
		}
	})

	t.Run("ReleaseKindsAreSeparate", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		for _, r := range []*store.Release{
			{Kind: store.ReleaseKindTalos, Version: "v1.13.5", Minor: "1.13", Source: store.ReleaseSourceSync},
			{Kind: store.ReleaseKindTalos, Version: "v1.14.9", Minor: "1.14", Source: store.ReleaseSourceSeed},
			{Kind: store.ReleaseKindKubernetes, Version: "v1.37.1", Minor: "1.37", Source: store.ReleaseSourceManual},
		} {
			if _, err := s.InsertRelease(ctx, r); err != nil {
				t.Fatalf("InsertRelease %s %s: %v", r.Kind, r.Version, err)
			}
		}
		talos, err := s.ListReleases(ctx, store.ReleaseKindTalos)
		if err != nil || len(talos) != 2 {
			t.Fatalf("ListReleases(talos) = %d, %v; want 2", len(talos), err)
		}
		k8s, err := s.ListReleases(ctx, store.ReleaseKindKubernetes)
		if err != nil || len(k8s) != 1 || k8s[0].Source != store.ReleaseSourceManual {
			t.Fatalf("ListReleases(kubernetes) = %+v, %v", k8s, err)
		}
		if _, err := s.ListReleases(ctx, "helm"); !errors.Is(err, store.ErrInvalidArgument) {
			t.Fatalf("ListReleases(helm) = %v, want ErrInvalidArgument", err)
		}
		if _, err := s.InsertRelease(ctx, &store.Release{Kind: "helm", Version: "v1.0.0"}); !errors.Is(err, store.ErrInvalidArgument) {
			t.Fatalf("InsertRelease(helm) = %v, want ErrInvalidArgument", err)
		}
	})

	t.Run("TalosReleaseArtifactsReplace", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		if err := s.ReplaceTalosReleaseArtifacts(ctx, "v1.14.9", nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("artifacts for unknown release = %v, want ErrNotFound", err)
		}
		if _, err := s.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: "v1.14.9", Minor: "1.14", Source: store.ReleaseSourceSync}); err != nil {
			t.Fatal(err)
		}
		first := []store.ReleaseArtifact{
			{Kind: store.ArtifactKindExtension, Name: "siderolabs/iscsi-tools", Ref: "ghcr.io/siderolabs/iscsi-tools:v0.2.0", Digest: "sha256:aa"},
			{Kind: store.ArtifactKindOverlay, Name: "rpi_generic", Ref: "ghcr.io/siderolabs/sbc-raspberrypi:v0.1.0"},
		}
		if err := s.ReplaceTalosReleaseArtifacts(ctx, "v1.14.9", first); err != nil {
			t.Fatalf("ReplaceTalosReleaseArtifacts: %v", err)
		}
		second := []store.ReleaseArtifact{{Kind: store.ArtifactKindExtension, Name: "siderolabs/nvidia-container-toolkit", Description: "NVIDIA"}}
		if err := s.ReplaceTalosReleaseArtifacts(ctx, "v1.14.9", second); err != nil {
			t.Fatalf("ReplaceTalosReleaseArtifacts second: %v", err)
		}
		got, err := s.ListTalosReleaseArtifacts(ctx, "v1.14.9")
		if err != nil || len(got) != 1 || got[0].Name != "siderolabs/nvidia-container-toolkit" || got[0].TalosVersion != "v1.14.9" {
			t.Fatalf("ListTalosReleaseArtifacts = %+v, %v; want only the replacement", got, err)
		}
		withArtifacts, err := s.ListTalosVersionsWithArtifacts(ctx)
		if err != nil || len(withArtifacts) != 1 || withArtifacts[0] != "v1.14.9" {
			t.Fatalf("ListTalosVersionsWithArtifacts = %v, %v", withArtifacts, err)
		}
	})

	t.Run("VersionDefaultsInitAndSet", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		if _, err := s.GetVersionDefaults(ctx); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetVersionDefaults before init = %v, want ErrNotFound", err)
		}
		ok, err := s.InitVersionDefaults(ctx, &store.VersionDefaults{Mode: store.VersionDefaultModeLatest, UpdatedBy: "system:seed"})
		if err != nil || !ok {
			t.Fatalf("InitVersionDefaults = %v, %v; want initialized", ok, err)
		}
		ok, err = s.InitVersionDefaults(ctx, &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.13.5"})
		if err != nil || ok {
			t.Fatalf("second InitVersionDefaults = %v, %v; want no-op", ok, err)
		}
		if err := s.SetVersionDefaults(ctx, &store.VersionDefaults{
			Mode: store.VersionDefaultModePinned, TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2", UpdatedBy: "alice",
		}); err != nil {
			t.Fatalf("SetVersionDefaults: %v", err)
		}
		got, err := s.GetVersionDefaults(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.Mode != store.VersionDefaultModePinned || got.TalosVersion != "v1.14.9" || got.KubernetesVersion != "v1.36.2" || got.UpdatedBy != "alice" || got.UpdatedAt.IsZero() {
			t.Fatalf("GetVersionDefaults = %+v", got)
		}
	})

	t.Run("VersionSyncRunsLatestAndPrune", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		runs := []struct {
			source string
			offset time.Duration
			result string
		}{
			{"image_factory", 0, store.SyncResultSuccess},
			{"image_factory", time.Hour, store.SyncResultFailed},
			// Whole-second vs fractional timestamps must still order correctly.
			{"image_factory", 2*time.Hour + 500*time.Millisecond, store.SyncResultFailed},
			{"kubelet_registry", 30 * time.Minute, store.SyncResultSuccess},
		}
		for _, r := range runs {
			started := base.Add(r.offset)
			finished := started.Add(time.Second)
			if err := s.InsertVersionSyncRun(ctx, &store.VersionSyncRun{
				Source: r.source, Trigger: "schedule", StartedAt: started, FinishedAt: &finished,
				Result: r.result, AddedCount: 2, AboveCeilingCount: 1,
			}); err != nil {
				t.Fatalf("InsertVersionSyncRun: %v", err)
			}
		}

		latest, err := s.ListLatestVersionSyncRuns(ctx, "")
		if err != nil || len(latest) != 2 {
			t.Fatalf("ListLatestVersionSyncRuns = %d, %v; want one per source", len(latest), err)
		}
		if latest[0].Source != "image_factory" || latest[0].Result != store.SyncResultFailed || !latest[0].StartedAt.Equal(base.Add(2*time.Hour+500*time.Millisecond)) {
			t.Errorf("latest image_factory run = %+v", latest[0])
		}
		if latest[0].FinishedAt == nil || latest[0].AddedCount != 2 || latest[0].AboveCeilingCount != 1 || latest[0].Trigger != "schedule" {
			t.Errorf("latest run fields not round-tripped: %+v", latest[0])
		}

		lastOK, err := s.ListLatestVersionSyncRuns(ctx, store.SyncResultSuccess)
		if err != nil || len(lastOK) != 2 || !lastOK[0].StartedAt.Equal(base) {
			t.Fatalf("ListLatestVersionSyncRuns(success) = %+v, %v", lastOK, err)
		}

		all, err := s.ListVersionSyncRuns(ctx, "image_factory", 10)
		if err != nil || len(all) != 3 || !all[0].StartedAt.After(all[1].StartedAt) {
			t.Fatalf("ListVersionSyncRuns = %+v, %v; want 3 newest first", all, err)
		}

		pruned, err := s.PruneVersionSyncRuns(ctx, "image_factory", 1)
		if err != nil || pruned != 2 {
			t.Fatalf("PruneVersionSyncRuns = %d, %v; want 2", pruned, err)
		}
		left, err := s.ListVersionSyncRuns(ctx, "", 10)
		if err != nil || len(left) != 2 {
			t.Fatalf("runs after prune = %d, %v; want 2 (one per source)", len(left), err)
		}
	})

	t.Run("VersionSyncLockIsExclusive", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		release, ok, err := s.TryVersionSyncLock(ctx)
		if err != nil || !ok {
			t.Fatalf("first TryVersionSyncLock = %v, %v; want acquired", ok, err)
		}
		_, ok2, err := s.TryVersionSyncLock(ctx)
		if err != nil || ok2 {
			t.Fatalf("second TryVersionSyncLock = %v, %v; want not acquired while held", ok2, err)
		}
		release()
		release() // idempotent
		release3, ok3, err := s.TryVersionSyncLock(ctx)
		if err != nil || !ok3 {
			t.Fatalf("TryVersionSyncLock after release = %v, %v; want acquired", ok3, err)
		}
		release3()
	})
}

// TestPostgresVersionSyncLockAcrossReplicas verifies two independent pools (two replicas) cannot
// both hold the version sync advisory lock (S-0013 R4 pattern).
func TestPostgresVersionSyncLockAcrossReplicas(t *testing.T) {
	dsn := os.Getenv("SIGILS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SIGILS_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	open := func() *postgres.Store {
		s, err := postgres.Open(ctx, postgres.OpenOptions{DSN: dsn, MaxConns: 1, AllowInsecurePlaintext: strings.Contains(dsn, "sslmode=disable")})
		if err != nil {
			t.Fatalf("postgres.Open: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	a, b := open(), open()
	releaseA, ok, err := a.TryVersionSyncLock(ctx)
	if err != nil || !ok {
		t.Fatalf("replica A TryVersionSyncLock = %v, %v", ok, err)
	}
	defer releaseA()
	// Readiness and inventory queries must keep working while upstream I/O
	// holds the advisory lock, even with a single pooled connection (S-0013 R1).
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := a.Ping(probe); err != nil {
		t.Fatalf("replica A readiness during sync: %v", err)
	}
	if _, ok, err := b.TryVersionSyncLock(ctx); err != nil || ok {
		t.Fatalf("replica B acquired the lock while A holds it (ok=%v, err=%v)", ok, err)
	}
	releaseA()
	releaseB, ok, err := b.TryVersionSyncLock(ctx)
	if err != nil || !ok {
		t.Fatalf("replica B TryVersionSyncLock after A released = %v, %v", ok, err)
	}
	releaseB()
}
