package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/dusto/sigils/internal/repository/sqlite/sqlcgen"
	"github.com/dusto/sigils/internal/store"
)

// sortableTimeLayout is a fixed-width UTC timestamp so TEXT ordering in SQLite matches time
// ordering (RFC3339Nano trims trailing zeros, which breaks lexical comparison).
const sortableTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatSortableTime(t time.Time) string { return t.UTC().Format(sortableTimeLayout) }

func toNullSortableTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatSortableTime(*t), Valid: true}
}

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
			ReleasedAt: toNullTime(r.ReleasedAt), DiscoveredAt: formatTime(r.DiscoveredAt),
		})
		if err == nil && n == 0 && r.ReleasedAt != nil {
			err = s.q.FillTalosReleaseReleasedAt(ctx, sqlcgen.FillTalosReleaseReleasedAtParams{
				ReleasedAt: toNullTime(r.ReleasedAt), Version: r.Version,
			})
		}
	case store.ReleaseKindKubernetes:
		n, err = s.q.InsertKubernetesRelease(ctx, sqlcgen.InsertKubernetesReleaseParams{
			Version: r.Version, Minor: r.Minor, Source: r.Source,
			ReleasedAt: toNullTime(r.ReleasedAt), DiscoveredAt: formatTime(r.DiscoveredAt),
		})
		if err == nil && n == 0 && r.ReleasedAt != nil {
			err = s.q.FillKubernetesReleaseReleasedAt(ctx, sqlcgen.FillKubernetesReleaseReleasedAtParams{
				ReleasedAt: toNullTime(r.ReleasedAt), Version: r.Version,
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

func toRelease(kind, version, minor, source string, releasedAt sql.NullString, discoveredAt string) *store.Release {
	return &store.Release{
		Kind: kind, Version: version, Minor: minor, Source: source,
		ReleasedAt: fromNullTime(releasedAt), DiscoveredAt: parseTime(discoveredAt),
	}
}

// GetRelease implements store.Store.
func (s *Store) GetRelease(ctx context.Context, kind, version string) (*store.Release, error) {
	switch kind {
	case store.ReleaseKindTalos:
		r, err := s.reader().GetTalosRelease(ctx, version)
		if err != nil {
			return nil, mapErr(err)
		}
		rel := toRelease(kind, r.Version, r.Minor, r.Source, r.ReleasedAt, r.DiscoveredAt)
		rel.ArtifactsSyncedAt = fromNullTime(r.ArtifactsSyncedAt)
		return rel, nil
	case store.ReleaseKindKubernetes:
		r, err := s.reader().GetKubernetesRelease(ctx, version)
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
		rows, err := s.reader().ListTalosReleases(ctx)
		if err != nil {
			return nil, mapErr(err)
		}
		out := make([]*store.Release, 0, len(rows))
		for _, r := range rows {
			rel := toRelease(kind, r.Version, r.Minor, r.Source, r.ReleasedAt, r.DiscoveredAt)
			rel.ArtifactsSyncedAt = fromNullTime(r.ArtifactsSyncedAt)
			out = append(out, rel)
		}
		return out, nil
	case store.ReleaseKindKubernetes:
		rows, err := s.reader().ListKubernetesReleases(ctx)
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
			ArtifactsSyncedAt: toNullTime(&now), Version: talosVersion,
		})
		return mapErr(err)
	})
}

// ListTalosReleaseArtifacts implements store.Store.
func (s *Store) ListTalosReleaseArtifacts(ctx context.Context, talosVersion string) ([]store.ReleaseArtifact, error) {
	rows, err := s.reader().ListTalosReleaseArtifacts(ctx, talosVersion)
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
	out, err := s.reader().ListTalosVersionsWithArtifacts(ctx)
	return out, mapErr(err)
}

// GetVersionDefaults implements store.Store.
func (s *Store) GetVersionDefaults(ctx context.Context) (*store.VersionDefaults, error) {
	r, err := s.reader().GetVersionDefaults(ctx)
	if err != nil {
		return nil, mapErr(err)
	}
	return &store.VersionDefaults{
		Mode: r.Mode, TalosVersion: r.TalosVersion, KubernetesVersion: r.KubernetesVersion,
		UpdatedBy: r.UpdatedBy, UpdatedAt: parseTime(r.UpdatedAt),
	}, nil
}

// SetVersionDefaults implements store.Store.
func (s *Store) SetVersionDefaults(ctx context.Context, d *store.VersionDefaults) error {
	d.UpdatedAt = nowIfZero(d.UpdatedAt)
	return mapErr(s.q.UpsertVersionDefaults(ctx, sqlcgen.UpsertVersionDefaultsParams{
		Mode: d.Mode, TalosVersion: d.TalosVersion, KubernetesVersion: d.KubernetesVersion,
		UpdatedBy: d.UpdatedBy, UpdatedAt: formatTime(d.UpdatedAt),
	}))
}

// InitVersionDefaults implements store.Store.
func (s *Store) InitVersionDefaults(ctx context.Context, d *store.VersionDefaults) (bool, error) {
	d.UpdatedAt = nowIfZero(d.UpdatedAt)
	n, err := s.q.InsertVersionDefaultsIfAbsent(ctx, sqlcgen.InsertVersionDefaultsIfAbsentParams{
		Mode: d.Mode, TalosVersion: d.TalosVersion, KubernetesVersion: d.KubernetesVersion,
		UpdatedBy: d.UpdatedBy, UpdatedAt: formatTime(d.UpdatedAt),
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
		StartedAt:         formatSortableTime(r.StartedAt),
		FinishedAt:        toNullSortableTime(r.FinishedAt),
		Result:            r.Result,
		Error:             r.Error,
		AddedCount:        int64(r.AddedCount),
		AboveCeilingCount: int64(r.AboveCeilingCount),
	}))
}

func toVersionSyncRun(r sqlcgen.VersionSyncRun) *store.VersionSyncRun {
	return &store.VersionSyncRun{
		ID: r.ID, Source: r.Source, Trigger: r.TriggerKind,
		StartedAt: parseTime(r.StartedAt), FinishedAt: fromNullTime(r.FinishedAt),
		Result: r.Result, Error: r.Error,
		AddedCount: int(r.AddedCount), AboveCeilingCount: int(r.AboveCeilingCount),
	}
}

// ListVersionSyncRuns implements store.Store.
func (s *Store) ListVersionSyncRuns(ctx context.Context, source string, limit int) ([]*store.VersionSyncRun, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.reader().ListVersionSyncRuns(ctx, sqlcgen.ListVersionSyncRunsParams{Source: source, LimitCount: int64(limit)})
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
	rows, err := s.reader().ListLatestVersionSyncRuns(ctx, result)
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
	if keep < 0 {
		keep = 0
	}
	n, err := s.q.PruneVersionSyncRuns(ctx, sqlcgen.PruneVersionSyncRunsParams{Source: source, KeepCount: int64(keep)})
	return n, mapErr(err)
}

// TryVersionSyncLock implements store.Store with an in-process mutex.
func (s *Store) TryVersionSyncLock(_ context.Context) (func(), bool, error) {
	if s.versionSyncMu == nil || !s.versionSyncMu.TryLock() {
		return func() {}, false, nil
	}
	var once sync.Once
	mu := s.versionSyncMu
	return func() { once.Do(mu.Unlock) }, true, nil
}
