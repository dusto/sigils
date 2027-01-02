package postgres

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/dusto/sigils/internal/repository/postgres/sqlcgen"
	"github.com/dusto/sigils/internal/store"
)

func invalidReleaseKind(kind string) error {
	return fmt.Errorf("%w: unknown release kind %q", store.ErrInvalidArgument, kind)
}

// InsertRelease implements store.Store.
func (s *Store) InsertRelease(ctx context.Context, r *store.Release) (bool, error) {
	r.DiscoveredAt = nowIfZero(r.DiscoveredAt)
	var (
		n   int64
		err error
	)
	switch r.Kind {
	case store.ReleaseKindTalos:
		n, err = s.q.InsertTalosRelease(ctx, sqlcgen.InsertTalosReleaseParams{
			Version: r.Version, Minor: r.Minor, Source: r.Source,
			ReleasedAt: toPGNullTimestamp(r.ReleasedAt), DiscoveredAt: toPGTimestamp(r.DiscoveredAt),
		})
		if err == nil && n == 0 && r.ReleasedAt != nil {
			err = s.q.FillTalosReleaseReleasedAt(ctx, sqlcgen.FillTalosReleaseReleasedAtParams{
				ReleasedAt: toPGNullTimestamp(r.ReleasedAt), Version: r.Version,
			})
		}
	case store.ReleaseKindKubernetes:
		n, err = s.q.InsertKubernetesRelease(ctx, sqlcgen.InsertKubernetesReleaseParams{
			Version: r.Version, Minor: r.Minor, Source: r.Source,
			ReleasedAt: toPGNullTimestamp(r.ReleasedAt), DiscoveredAt: toPGTimestamp(r.DiscoveredAt),
		})
		if err == nil && n == 0 && r.ReleasedAt != nil {
			err = s.q.FillKubernetesReleaseReleasedAt(ctx, sqlcgen.FillKubernetesReleaseReleasedAtParams{
				ReleasedAt: toPGNullTimestamp(r.ReleasedAt), Version: r.Version,
			})
		}
	default:
		return false, invalidReleaseKind(r.Kind)
	}
	if err != nil {
		return false, mapErr(err)
	}
	return n > 0, nil
}

func toRelease(kind, version, minor, source string, releasedAt, discoveredAt pgtype.Timestamptz) *store.Release {
	return &store.Release{
		Kind: kind, Version: version, Minor: minor, Source: source,
		ReleasedAt: fromPGNullTimestamp(releasedAt), DiscoveredAt: discoveredAt.Time.UTC(),
	}
}

// GetRelease implements store.Store.
func (s *Store) GetRelease(ctx context.Context, kind, version string) (*store.Release, error) {
	switch kind {
	case store.ReleaseKindTalos:
		r, err := s.q.GetTalosRelease(ctx, version)
		if err != nil {
			return nil, mapErr(err)
		}
		rel := toRelease(kind, r.Version, r.Minor, r.Source, r.ReleasedAt, r.DiscoveredAt)
		rel.ArtifactsSyncedAt = fromPGNullTimestamp(r.ArtifactsSyncedAt)
		return rel, nil
	case store.ReleaseKindKubernetes:
		r, err := s.q.GetKubernetesRelease(ctx, version)
		if err != nil {
			return nil, mapErr(err)
		}
		return toRelease(kind, r.Version, r.Minor, r.Source, r.ReleasedAt, r.DiscoveredAt), nil
	default:
		return nil, invalidReleaseKind(kind)
	}
}

// ListReleases implements store.Store.
func (s *Store) ListReleases(ctx context.Context, kind string) ([]*store.Release, error) {
	switch kind {
	case store.ReleaseKindTalos:
		rows, err := s.q.ListTalosReleases(ctx)
		if err != nil {
			return nil, mapErr(err)
		}
		out := make([]*store.Release, 0, len(rows))
		for _, r := range rows {
			rel := toRelease(kind, r.Version, r.Minor, r.Source, r.ReleasedAt, r.DiscoveredAt)
			rel.ArtifactsSyncedAt = fromPGNullTimestamp(r.ArtifactsSyncedAt)
			out = append(out, rel)
		}
		return out, nil
	case store.ReleaseKindKubernetes:
		rows, err := s.q.ListKubernetesReleases(ctx)
		if err != nil {
			return nil, mapErr(err)
		}
		out := make([]*store.Release, 0, len(rows))
		for _, r := range rows {
			out = append(out, toRelease(kind, r.Version, r.Minor, r.Source, r.ReleasedAt, r.DiscoveredAt))
		}
		return out, nil
	default:
		return nil, invalidReleaseKind(kind)
	}
}

// ReplaceTalosReleaseArtifacts implements store.Store.
func (s *Store) ReplaceTalosReleaseArtifacts(ctx context.Context, talosVersion string, artifacts []store.ReleaseArtifact) error {
	return s.WithTx(ctx, func(tx store.Store) error {
		st := tx.(*Store)
		if _, err := st.q.GetTalosRelease(ctx, talosVersion); err != nil {
			return mapErr(err)
		}
		if err := st.q.DeleteTalosReleaseArtifacts(ctx, talosVersion); err != nil {
			return mapErr(err)
		}
		for _, a := range artifacts {
			if err := st.q.InsertTalosReleaseArtifact(ctx, sqlcgen.InsertTalosReleaseArtifactParams{
				TalosVersion: talosVersion, Kind: a.Kind, Name: a.Name,
				Ref: a.Ref, Digest: a.Digest, Description: a.Description,
			}); err != nil {
				return mapErr(err)
			}
		}
		now := time.Now().UTC()
		_, err := st.q.SetTalosArtifactsSyncedAt(ctx, sqlcgen.SetTalosArtifactsSyncedAtParams{
			ArtifactsSyncedAt: toPGNullTimestamp(&now), Version: talosVersion,
		})
		return mapErr(err)
	})
}

// ListTalosReleaseArtifacts implements store.Store.
func (s *Store) ListTalosReleaseArtifacts(ctx context.Context, talosVersion string) ([]store.ReleaseArtifact, error) {
	rows, err := s.q.ListTalosReleaseArtifacts(ctx, talosVersion)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]store.ReleaseArtifact, 0, len(rows))
	for _, r := range rows {
		out = append(out, store.ReleaseArtifact{
			TalosVersion: r.TalosVersion, Kind: r.Kind, Name: r.Name,
			Ref: r.Ref, Digest: r.Digest, Description: r.Description,
		})
	}
	return out, nil
}

// ListTalosVersionsWithArtifacts implements store.Store.
func (s *Store) ListTalosVersionsWithArtifacts(ctx context.Context) ([]string, error) {
	out, err := s.q.ListTalosVersionsWithArtifacts(ctx)
	return out, mapErr(err)
}

// GetVersionDefaults implements store.Store.
func (s *Store) GetVersionDefaults(ctx context.Context) (*store.VersionDefaults, error) {
	r, err := s.q.GetVersionDefaults(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	return &store.VersionDefaults{
		Mode: r.Mode, TalosVersion: r.TalosVersion, KubernetesVersion: r.KubernetesVersion,
		UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt.Time.UTC(),
	}, nil
}

// SetVersionDefaults implements store.Store.
func (s *Store) SetVersionDefaults(ctx context.Context, d *store.VersionDefaults) error {
	d.UpdatedAt = nowIfZero(d.UpdatedAt)
	return mapErr(s.q.UpsertVersionDefaults(ctx, sqlcgen.UpsertVersionDefaultsParams{
		Mode: d.Mode, TalosVersion: d.TalosVersion, KubernetesVersion: d.KubernetesVersion,
		UpdatedBy: d.UpdatedBy, UpdatedAt: toPGTimestamp(d.UpdatedAt),
	}))
}

// InitVersionDefaults implements store.Store.
func (s *Store) InitVersionDefaults(ctx context.Context, d *store.VersionDefaults) (bool, error) {
	d.UpdatedAt = nowIfZero(d.UpdatedAt)
	n, err := s.q.InsertVersionDefaultsIfAbsent(ctx, sqlcgen.InsertVersionDefaultsIfAbsentParams{
		Mode: d.Mode, TalosVersion: d.TalosVersion, KubernetesVersion: d.KubernetesVersion,
		UpdatedBy: d.UpdatedBy, UpdatedAt: toPGTimestamp(d.UpdatedAt),
	})
	if err != nil {
		return false, mapErr(err)
	}
	return n > 0, nil
}

// InsertVersionSyncRun implements store.Store.
func (s *Store) InsertVersionSyncRun(ctx context.Context, r *store.VersionSyncRun) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	r.StartedAt = nowIfZero(r.StartedAt)
	return mapErr(s.q.InsertVersionSyncRun(ctx, sqlcgen.InsertVersionSyncRunParams{
		ID:                r.ID,
		Source:            r.Source,
		TriggerKind:       r.Trigger,
		StartedAt:         toPGTimestamp(r.StartedAt),
		FinishedAt:        toPGNullTimestamp(r.FinishedAt),
		Result:            r.Result,
		Error:             r.Error,
		AddedCount:        int32(min(r.AddedCount, 1<<31-1)),        //nolint:gosec // clamped
		AboveCeilingCount: int32(min(r.AboveCeilingCount, 1<<31-1)), //nolint:gosec // clamped
	}))
}

func toVersionSyncRun(r sqlcgen.VersionSyncRun) *store.VersionSyncRun {
	return &store.VersionSyncRun{
		ID: r.ID, Source: r.Source, Trigger: r.TriggerKind,
		StartedAt: r.StartedAt.Time.UTC(), FinishedAt: fromPGNullTimestamp(r.FinishedAt),
		Result: r.Result, Error: r.Error,
		AddedCount: int(r.AddedCount), AboveCeilingCount: int(r.AboveCeilingCount),
	}
}

// ListVersionSyncRuns implements store.Store.
func (s *Store) ListVersionSyncRuns(ctx context.Context, source string, limit int) ([]*store.VersionSyncRun, error) {
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	rows, err := s.q.ListVersionSyncRuns(ctx, sqlcgen.ListVersionSyncRunsParams{Source: source, LimitCount: int32(limit)}) //nolint:gosec // bounded above
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.VersionSyncRun, 0, len(rows))
	for _, r := range rows {
		out = append(out, toVersionSyncRun(r))
	}
	return out, nil
}

// ListLatestVersionSyncRuns implements store.Store.
func (s *Store) ListLatestVersionSyncRuns(ctx context.Context, result string) ([]*store.VersionSyncRun, error) {
	rows, err := s.q.ListLatestVersionSyncRuns(ctx, result)
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]*store.VersionSyncRun, 0, len(rows))
	for _, r := range rows {
		out = append(out, toVersionSyncRun(r))
	}
	return out, nil
}

// PruneVersionSyncRuns implements store.Store.
func (s *Store) PruneVersionSyncRuns(ctx context.Context, source string, keep int) (int64, error) {
	keep = max(0, min(keep, 1<<31-1))
	n, err := s.q.PruneVersionSyncRuns(ctx, sqlcgen.PruneVersionSyncRunsParams{Source: source, KeepCount: int32(keep)}) //nolint:gosec // clamped
	return n, mapErr(err)
}

// postgresVersionSyncAdvisoryLockID is a fixed session advisory lock key ("SIGILSVS") so only
// one replica runs each version sync (same pattern as S-0013 R4 migrations).
const postgresVersionSyncAdvisoryLockID int64 = 0x534947494c535653

// TryVersionSyncLock implements store.Store with pg_try_advisory_lock held on a dedicated
// connection until the returned release function runs. Keep that session outside
// the pool so even a one-connection pool can serve readiness and inventory queries.
func (s *Store) TryVersionSyncLock(ctx context.Context) (func(), bool, error) {
	conn, err := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig)
	if err != nil {
		return func() {}, false, fmt.Errorf("acquire postgres connection for version sync lock: %w", err)
	}
	closeSession := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, postgresVersionSyncAdvisoryLockID).Scan(&ok); err != nil {
		closeSession()
		return func() {}, false, fmt.Errorf("try version sync advisory lock: %w", err)
	}
	if !ok {
		closeSession()
		return func() {}, false, nil
	}
	return sync.OnceFunc(func() {
		defer closeSession()
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Wait for the unlock acknowledgment before another replica tries.
		// Closing the session also releases the lock if this call fails.
		_, _ = conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, postgresVersionSyncAdvisoryLockID)
	}), true, nil
}
