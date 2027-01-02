package catalog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Sync triggers (low-cardinality "trigger" metric label and version_sync_runs.trigger_kind).
const (
	TriggerSchedule = "schedule"
	TriggerManual   = "manual"
)

// Skips are counted in metrics without recording a new upstream attempt.
const (
	syncResultSkippedLocked = "skipped_locked"
	syncResultSkippedRecent = "skipped_recent"
)

// SyncPrincipal is the audit principal for default changes caused by sync (S-0009 R3).
const SyncPrincipal = "system:version-sync"

// Sync tuning defaults.
const (
	DefaultSyncInterval        = 6 * time.Hour
	DefaultRequestTimeout      = 30 * time.Second
	DefaultMaxArtifactReleases = 20
	syncRunsRetainedPerSource  = 100
	// syncTalosMinorsBack is how many Talos minors below the SDK ceiling sync tracks.
	syncTalosMinorsBack = 2
)

// SyncConfig configures upstream release discovery (S-0008 R1: stdlib HTTP only).
type SyncConfig struct {
	// Bootstrap permits plaintext sync only on 127.0.0.1 (S-0002 R1).
	Bootstrap bool
	// Interval between scheduled syncs; 0 disables the periodic job (manual SyncVersions still works).
	Interval time.Duration
	// InitialDelay before the first scheduled sync (default: 30s plus up to 30s jitter).
	InitialDelay time.Duration

	ImageFactoryURL    string
	GitHubAPIURL       string
	KubeletRegistryURL string
	DLK8sURL           string
	// MirrorURL, when set, replaces every other source with one JSON document (see MirrorDocument).
	MirrorURL string

	RequestTimeout      time.Duration
	MaxArtifactReleases int
	// HTTPClient must enforce TLS 1.3 + hybrid PQC for HTTPS (S-0002 R1); see NewSyncHTTPClient.
	HTTPClient *http.Client
}

func (c SyncConfig) withDefaults() SyncConfig {
	if c.ImageFactoryURL == "" {
		c.ImageFactoryURL = DefaultImageFactoryURL
	}
	if c.GitHubAPIURL == "" {
		c.GitHubAPIURL = DefaultGitHubAPIURL
	}
	if c.KubeletRegistryURL == "" {
		c.KubeletRegistryURL = DefaultKubeletRegistryURL
	}
	if c.DLK8sURL == "" {
		c.DLK8sURL = DefaultDLK8sURL
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = DefaultRequestTimeout
	}
	if c.MaxArtifactReleases <= 0 {
		c.MaxArtifactReleases = DefaultMaxArtifactReleases
	}
	return c
}

// Validate checks upstream URLs and the schedule before server startup or reload.
func (c SyncConfig) Validate() error {
	for name, raw := range map[string]string{
		"image_factory_url": c.ImageFactoryURL, "github_api_url": c.GitHubAPIURL,
		"kubelet_registry_url": c.KubeletRegistryURL, "dl_k8s_io_url": c.DLK8sURL, "mirror_url": c.MirrorURL,
	} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return fmt.Errorf("versions.%s %q is not an absolute URL", name, RedactURL(raw))
		}
		switch u.Scheme {
		case "https":
		case "http":
			if !c.Bootstrap || u.Hostname() != "127.0.0.1" {
				return fmt.Errorf("versions.%s must use https (plain http requires --bootstrap and 127.0.0.1)", name)
			}
		default:
			return fmt.Errorf("versions.%s has unsupported scheme %q", name, u.Scheme)
		}
	}
	if c.Interval < 0 {
		return errors.New("versions.sync_interval must not be negative")
	}
	return nil
}

// AuditFunc records an audit event (e.g. auth.AuditLogger.Record).
type AuditFunc func(ctx context.Context, ev *store.AuditEvent) error

// Syncer discovers releases upstream and records them in the inventory. It never changes what
// the SDK supports (S-0014 R1); under mode=latest the default simply follows the new inventory.
type Syncer struct {
	cat       *Catalog
	cfg       SyncConfig
	configErr error
	metrics   *Metrics
	logger    *slog.Logger
	audit     AuditFunc
	fetch     *fetcher
	now       func() time.Time

	mu      sync.Mutex
	nextRun time.Time
}

// NewSyncer constructs a Syncer. metrics, logger, and audit may be nil.
func NewSyncer(cat *Catalog, cfg SyncConfig, metrics *Metrics, logger *slog.Logger, audit AuditFunc) *Syncer {
	cfg = cfg.withDefaults()
	configErr := cfg.Validate()
	if configErr == nil && cfg.HTTPClient == nil {
		cfg.HTTPClient, configErr = NewSyncHTTPClient(false, "")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	metrics.setSyncEnabled(cfg.Interval > 0)
	return &Syncer{
		cat: cat, cfg: cfg, configErr: configErr, metrics: metrics, logger: logger, audit: audit,
		fetch: &fetcher{client: cfg.HTTPClient, timeout: cfg.RequestTimeout, metrics: metrics},
		now:   time.Now,
	}
}

// Config returns the effective configuration.
func (s *Syncer) Config() SyncConfig { return s.cfg }

// Enabled reports whether scheduled syncs run.
func (s *Syncer) Enabled() bool { return s.cfg.Interval > 0 }

// NextRun returns the next scheduled run time (zero when disabled or not yet scheduled).
func (s *Syncer) NextRun() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextRun
}

func (s *Syncer) setNextRun(t time.Time) {
	s.mu.Lock()
	s.nextRun = t
	s.mu.Unlock()
}

// SyncRun is the outcome of syncing one upstream source.
type SyncRun struct {
	store.VersionSyncRun
	// Discovered lists newly added versions (or versions that would be added on a dry run).
	Discovered []string
	Kind       string
}

// SyncResult summarizes one SyncVersions invocation.
type SyncResult struct {
	Skipped        bool
	SkippedReason  string
	DryRun         bool
	Runs           []SyncRun
	Defaults       *ResolvedDefaults
	DefaultChanged bool
}

// plannedSources lists the primary sources a sync uses, for skipped run accounting.
func (s *Syncer) plannedSources() []string {
	if s.cfg.MirrorURL != "" {
		return []string{SourceMirror}
	}
	return []string{SourceImageFactory, SourceKubeletRegistry}
}

func (s *Syncer) skipped(ctx context.Context, trigger, reason string, dryRun bool) (*SyncResult, error) {
	for _, src := range s.plannedSources() {
		s.metrics.observeRun(src, trigger, reason, time.Time{}, 0)
	}
	s.logger.Info("version sync skipped", "trigger", trigger, "reason", reason)
	// Refresh local gauges without counting the leader's changes twice.
	if _, err := s.cat.Refresh(ctx, ""); err != nil {
		return nil, err
	}
	if err := s.RestoreMetrics(ctx); err != nil {
		return nil, err
	}
	return &SyncResult{Skipped: true, SkippedReason: reason, DryRun: dryRun}, nil
}

// Sync runs one sync. Upstream failures are reported per source in the result.
func (s *Syncer) Sync(ctx context.Context, trigger string, dryRun bool) (*SyncResult, error) {
	if s.configErr != nil {
		return nil, s.configErr
	}
	st := s.cat.Store()
	release, ok, err := st.TryVersionSyncLock(ctx)
	if err != nil {
		return nil, fmt.Errorf("version sync lock: %w", err)
	}
	if !ok {
		return s.skipped(ctx, trigger, syncResultSkippedLocked, dryRun)
	}
	defer release()

	// Jitter can put a second replica just after the leader released the
	// lock. Check the first source's scheduled attempts while holding it.
	if trigger == TriggerSchedule && s.Enabled() {
		runs, err := st.ListVersionSyncRuns(ctx, s.plannedSources()[0], syncRunsRetainedPerSource)
		if err != nil {
			return nil, fmt.Errorf("last scheduled version sync: %w", err)
		}
		for _, run := range runs {
			if run.Trigger != TriggerSchedule {
				continue
			}
			if s.now().Before(run.StartedAt.Add(s.cfg.Interval)) {
				return s.skipped(ctx, trigger, syncResultSkippedRecent, dryRun)
			}
			break
		}
	}

	before, err := s.cat.ResolveDefault(ctx)
	if err != nil {
		return nil, err
	}
	res := &SyncResult{DryRun: dryRun}
	if s.cfg.MirrorURL != "" {
		res.Runs = append(res.Runs, s.syncMirror(ctx, trigger, dryRun)...)
	} else {
		res.Runs = append(res.Runs, s.syncTalos(ctx, trigger, dryRun)...)
		res.Runs = append(res.Runs, s.syncKubernetes(ctx, trigger, dryRun)...)
	}

	if !dryRun {
		for _, src := range []string{SourceImageFactory, SourceGitHub, SourceKubeletRegistry, SourceDLK8s, SourceMirror} {
			if _, err := st.PruneVersionSyncRuns(ctx, src, syncRunsRetainedPerSource); err != nil {
				s.logger.Warn("prune version sync runs failed", "source", src, "error", err)
			}
		}
	}
	if err := s.RefreshInventoryMetrics(ctx); err != nil {
		return nil, err
	}

	after, err := s.cat.ResolveDefault(ctx)
	if err != nil {
		return nil, err
	}
	res.Defaults = after
	res.DefaultChanged = !dryRun && syncMovedDefault(before, after, res.Runs)
	cause := ""
	if res.DefaultChanged {
		cause = CauseSync
	}
	s.cat.publish(after, cause, false)
	if res.DefaultChanged {
		s.auditDefaultChange(ctx, trigger, before, after)
	}
	return res, nil
}

// syncMovedDefault reports whether this sync, and not a concurrent administrator, moved the
// resolved default: the stored policy is unchanged and still "latest", and the new pair uses a
// release this sync added. Before/after alone cannot tell the two apart, and a wrong
// attribution would credit an administrator's change to system:version-sync (S-0009 R3).
func syncMovedDefault(before, after *ResolvedDefaults, runs []SyncRun) bool {
	if before.Pair == after.Pair || after.Stored.Mode != store.VersionDefaultModeLatest {
		return false
	}
	b, a := before.Stored, after.Stored
	if b.Mode != a.Mode || b.TalosVersion != a.TalosVersion || b.KubernetesVersion != a.KubernetesVersion ||
		b.UpdatedBy != a.UpdatedBy || !b.UpdatedAt.Equal(a.UpdatedAt) {
		return false
	}
	for _, r := range runs {
		for _, v := range r.Discovered {
			if (v == after.Pair.Talos && before.Pair.Talos != v) || (v == after.Pair.Kubernetes && before.Pair.Kubernetes != v) {
				return true
			}
		}
	}
	return false
}

func (s *Syncer) auditDefaultChange(ctx context.Context, trigger string, before, after *ResolvedDefaults) {
	s.logger.Info("default version pair advanced by sync",
		"mode", after.Stored.Mode, "talos_from", before.Pair.Talos, "kubernetes_from", before.Pair.Kubernetes,
		"talos_to", after.Pair.Talos, "kubernetes_to", after.Pair.Kubernetes)
	if s.audit == nil {
		return
	}
	ev := &store.AuditEvent{
		Issuer:       "sigils",
		Subject:      SyncPrincipal,
		AuthMethod:   "internal",
		Action:       "version.default.auto_advance",
		ResourceType: "version_defaults",
		ResourceID:   "default",
		Outcome:      "success",
		Detail: map[string]any{
			"mode":                        after.Stored.Mode,
			"trigger":                     trigger,
			"previous_talos_version":      before.Pair.Talos,
			"previous_kubernetes_version": before.Pair.Kubernetes,
			"talos_version":               after.Pair.Talos,
			"kubernetes_version":          after.Pair.Kubernetes,
		},
	}
	if err := s.audit(ctx, ev); err != nil {
		s.logger.Warn("failed to audit sync default change", "error", err)
	}
}

// trackedTalosMinor reports whether sync records a Talos minor (ceiling−2 and newer).
func trackedTalosMinor(m versions.Minor) bool {
	ceil := versions.Ceiling()
	if m.Major != ceil.Major {
		return m.Major > ceil.Major
	}
	return m.Minor+syncTalosMinorsBack >= ceil.Minor
}

// trackedK8sMinors returns the lowest Kubernetes minor any tracked Talos minor supports and the
// highest minor supported at the ceiling.
func trackedK8sMinors() (lo, hi versions.Minor) {
	hiRng, _ := versions.SupportedRange(versions.Ceiling())
	lo, hi = hiRng.Min, hiRng.Max
	for _, tm := range versions.SupportedTalosMinors() {
		if !trackedTalosMinor(tm) {
			continue
		}
		if r, ok := versions.SupportedRange(tm); ok && r.Min.Less(lo) {
			lo = r.Min
		}
	}
	return lo, hi
}

type filtered struct {
	rels         []*store.Release
	aboveCeiling int
}

func filterReleases(kind string, in []discovered) filtered {
	var out filtered
	seen := map[string]bool{}
	loK8s, hiK8s := trackedK8sMinors()
	for _, d := range in {
		v, err := versions.Parse(d.version)
		if err != nil || len(v.Pre) > 0 {
			continue
		}
		m := versions.MinorOf(v)
		above := false
		switch kind {
		case store.ReleaseKindTalos:
			if !trackedTalosMinor(m) {
				continue
			}
			above = versions.AboveCeiling(v)
		case store.ReleaseKindKubernetes:
			if m.Less(loK8s) {
				continue
			}
			above = hiK8s.Less(m)
		}
		canonical := "v" + v.String()
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		if above {
			out.aboveCeiling++
		}
		out.rels = append(out.rels, &store.Release{
			Kind: kind, Version: canonical, Minor: m.Label(), Source: store.ReleaseSourceSync, ReleasedAt: d.releasedAt,
		})
	}
	return out
}

// record inserts filtered releases, returning the newly added versions.
func (s *Syncer) record(ctx context.Context, f filtered, dryRun bool) ([]string, error) {
	st := s.cat.Store()
	var added []string
	for _, r := range f.rels {
		if dryRun {
			if _, err := st.GetRelease(ctx, r.Kind, r.Version); errors.Is(err, store.ErrNotFound) {
				added = append(added, r.Version)
			} else if err != nil {
				return added, storeErr(err)
			}
			continue
		}
		r.DiscoveredAt = s.now().UTC()
		ok, err := st.InsertRelease(ctx, r)
		if err != nil {
			return added, storeErr(err)
		}
		if ok {
			added = append(added, r.Version)
		}
	}
	return added, nil
}

// runSource executes one source attempt and records its run row, metrics, and log line.
func (s *Syncer) runSource(ctx context.Context, source, kind, trigger string, dryRun bool, fn func() (filtered, []string, string, error)) SyncRun {
	started := s.now().UTC()
	f, added, result, err := fn()
	finished := s.now().UTC()
	if result == "" {
		result = store.SyncResultSuccess
	}
	if err != nil {
		result = store.SyncResultFailed
		s.metrics.observeError(source, err)
	}
	run := SyncRun{
		VersionSyncRun: store.VersionSyncRun{
			Source: source, Trigger: trigger, StartedAt: started, FinishedAt: &finished,
			Result: result, AddedCount: len(added), AboveCeilingCount: f.aboveCeiling,
		},
		Discovered: added,
		Kind:       kind,
	}
	if err != nil {
		run.Error = err.Error()
	}
	logArgs := []any{
		"source", source, "kind", kind, "trigger", trigger, "result", result, "dry_run", dryRun,
		"duration", finished.Sub(started).String(), "added", len(added), "above_ceiling", f.aboveCeiling,
	}
	if err != nil {
		logArgs = append(logArgs, "error", err.Error())
		s.logger.Warn("version sync run", logArgs...)
	} else {
		s.logger.Info("version sync run", logArgs...)
	}
	if dryRun {
		return run
	}
	s.metrics.observeRun(source, trigger, result, started, finished.Sub(started))
	if kind != "" {
		s.metrics.observeDiscovered(kind, source, len(added))
	}
	if err := s.cat.Store().InsertVersionSyncRun(ctx, &run.VersionSyncRun); err != nil {
		s.metrics.observeError(source, storeErr(err))
		s.logger.Warn("failed to record version sync run", "source", source, "error", err)
	}
	return run
}

func (s *Syncer) syncTalos(ctx context.Context, trigger string, dryRun bool) []SyncRun {
	var runs []SyncRun
	factory := s.runSource(ctx, SourceImageFactory, store.ReleaseKindTalos, trigger, dryRun, func() (filtered, []string, string, error) {
		found, err := s.fetch.imageFactoryTalos(ctx, s.cfg.ImageFactoryURL)
		if err != nil {
			return filtered{}, nil, "", err
		}
		f := filterReleases(store.ReleaseKindTalos, found)
		added, err := s.record(ctx, f, dryRun)
		if err != nil {
			return f, added, "", err
		}
		result := store.SyncResultSuccess
		if !dryRun && !s.syncArtifacts(ctx, SourceImageFactory, s.cfg.MaxArtifactReleases, func(v string) ([]store.ReleaseArtifact, error) {
			return s.fetch.imageFactoryArtifacts(ctx, s.cfg.ImageFactoryURL, v)
		}) {
			result = store.SyncResultPartial
		}
		return f, added, result, nil
	})
	runs = append(runs, factory)
	if factory.Result != store.SyncResultFailed {
		return runs
	}
	// Fall back to GitHub releases when the Image Factory is unavailable.
	runs = append(runs, s.runSource(ctx, SourceGitHub, store.ReleaseKindTalos, trigger, dryRun, func() (filtered, []string, string, error) {
		found, err := s.fetch.githubTalos(ctx, s.cfg.GitHubAPIURL)
		if err != nil {
			return filtered{}, nil, "", err
		}
		f := filterReleases(store.ReleaseKindTalos, found)
		added, err := s.record(ctx, f, dryRun)
		return f, added, "", err
	}))
	return runs
}

func (s *Syncer) syncKubernetes(ctx context.Context, trigger string, dryRun bool) []SyncRun {
	var runs []SyncRun
	registry := s.runSource(ctx, SourceKubeletRegistry, store.ReleaseKindKubernetes, trigger, dryRun, func() (filtered, []string, string, error) {
		found, err := s.fetch.kubeletRegistryK8s(ctx, s.cfg.KubeletRegistryURL)
		if err != nil {
			return filtered{}, nil, "", err
		}
		f := filterReleases(store.ReleaseKindKubernetes, found)
		added, err := s.record(ctx, f, dryRun)
		return f, added, "", err
	})
	runs = append(runs, registry)
	if registry.Result != store.SyncResultFailed {
		return runs
	}
	// Fall back to dl.k8s.io stable markers (latest patch per minor only).
	runs = append(runs, s.runSource(ctx, SourceDLK8s, store.ReleaseKindKubernetes, trigger, dryRun, func() (filtered, []string, string, error) {
		lo, hi := trackedK8sMinors()
		var minors []versions.Minor
		for m := lo; !hi.Less(m) || m == (versions.Minor{Major: hi.Major, Minor: hi.Minor + 1}); m.Minor++ {
			minors = append(minors, m)
		}
		found, err := s.fetch.dlK8s(ctx, s.cfg.DLK8sURL, minors)
		if err != nil {
			return filtered{}, nil, "", err
		}
		f := filterReleases(store.ReleaseKindKubernetes, found)
		added, err := s.record(ctx, f, dryRun)
		return f, added, "", err
	}))
	return runs
}

func (s *Syncer) syncMirror(ctx context.Context, trigger string, dryRun bool) []SyncRun {
	return []SyncRun{s.runSource(ctx, SourceMirror, "", trigger, dryRun, func() (filtered, []string, string, error) {
		doc, err := s.fetch.mirror(ctx, s.cfg.MirrorURL)
		if err != nil {
			return filtered{}, nil, "", err
		}
		talos := filterReleases(store.ReleaseKindTalos, fromMirror(doc.Talos))
		k8s := filterReleases(store.ReleaseKindKubernetes, fromMirror(doc.Kubernetes))
		combined := filtered{rels: append(talos.rels, k8s.rels...), aboveCeiling: talos.aboveCeiling + k8s.aboveCeiling}
		added, err := s.record(ctx, combined, dryRun)
		if err != nil {
			return combined, added, "", err
		}
		if !dryRun {
			var nTalos, nK8s int
			for _, v := range added {
				if slices.ContainsFunc(talos.rels, func(r *store.Release) bool { return r.Version == v }) {
					nTalos++
				} else {
					nK8s++
				}
			}
			s.metrics.observeDiscovered(MetricKindTalos, SourceMirror, nTalos)
			s.metrics.observeDiscovered(MetricKindKubernetes, SourceMirror, nK8s)
		}
		result := store.SyncResultSuccess
		if !dryRun && !s.syncArtifacts(ctx, SourceMirror, 0, func(v string) ([]store.ReleaseArtifact, error) {
			a, ok := doc.TalosArtifacts[v]
			if !ok {
				return nil, nil
			}
			return append(toArtifacts(store.ArtifactKindExtension, a.Extensions), toArtifacts(store.ArtifactKindOverlay, a.Overlays)...), nil
		}) {
			result = store.SyncResultPartial
		}
		return combined, added, result, nil
	})}
}

// syncArtifacts fills Image Factory data for supported Talos releases that have none yet
// (releases are immutable, so each is fetched once), newest first. limit bounds the upstream
// fetches per run; 0 means no bound, for data already in memory (the mirror document), where a
// sparse document must not use up a budget and starve older entries. It reports false when
// any fetch or store write failed.
func (s *Syncer) syncArtifacts(ctx context.Context, source string, limit int, fetch func(version string) ([]store.ReleaseArtifact, error)) bool {
	st := s.cat.Store()
	have, err := st.ListTalosVersionsWithArtifacts(ctx)
	if err != nil {
		s.metrics.observeError(source, storeErr(err))
		return false
	}
	rels, err := s.cat.releases(ctx, st, store.ReleaseKindTalos)
	if err != nil {
		s.metrics.observeError(source, storeErr(err))
		return false
	}
	ok, fetched := true, 0
	for _, r := range rels {
		if limit > 0 && fetched >= limit {
			break
		}
		if versions.AboveCeiling(r.v) || !trackedTalosMinor(versions.MinorOf(r.v)) || slices.Contains(have, r.rel.Version) {
			continue
		}
		fetched++
		arts, err := fetch(r.rel.Version)
		if err != nil {
			ok = false
			s.metrics.observeError(source, err)
			s.logger.Warn("fetch Image Factory data failed", "source", source, "talos_version", r.rel.Version, "error", err)
			continue
		}
		if arts == nil {
			continue
		}
		if err := st.ReplaceTalosReleaseArtifacts(ctx, r.rel.Version, arts); err != nil {
			ok = false
			s.metrics.observeError(source, storeErr(err))
			continue
		}
		s.metrics.observeDiscovered(MetricKindSchematic, source, 1)
	}
	return ok
}

// RefreshInventoryMetrics recomputes sigils_version_releases_known and
// sigils_version_releases_above_ceiling from the inventory.
func (s *Syncer) RefreshInventoryMetrics(ctx context.Context) error {
	if s.metrics == nil {
		return nil
	}
	known := map[[2]string]int{}
	above := map[string]int{}
	_, hiK8s := trackedK8sMinors()
	for _, kind := range []string{store.ReleaseKindTalos, store.ReleaseKindKubernetes} {
		rels, err := s.cat.Store().ListReleases(ctx, kind)
		if err != nil {
			return err
		}
		for _, r := range rels {
			known[[2]string{kind, r.Source}]++
			v, err := versions.Parse(r.Version)
			if err != nil {
				continue
			}
			if (kind == store.ReleaseKindTalos && versions.AboveCeiling(v)) ||
				(kind == store.ReleaseKindKubernetes && hiK8s.Less(versions.MinorOf(v))) {
				above[kind]++
			}
		}
	}
	s.metrics.setInventory(known, above)
	return nil
}

// RestoreMetrics rebuilds the last-attempt / last-success gauges and inventory gauges from the
// store after a restart.
func (s *Syncer) RestoreMetrics(ctx context.Context) error {
	status, err := s.Status(ctx)
	if err != nil {
		return err
	}
	for _, source := range status.Sources {
		s.metrics.restoreRun(source.LastRun, false)
		s.metrics.restoreRun(source.LastSuccess, true)
	}
	return s.RefreshInventoryMetrics(ctx)
}

// Run executes scheduled syncs until ctx is done. It returns nil when disabled.
func (s *Syncer) Run(ctx context.Context) error {
	if !s.Enabled() {
		return nil
	}
	delay := s.cfg.InitialDelay
	if delay <= 0 {
		delay = 30*time.Second + rand.N(30*time.Second) //nolint:gosec // jitter only
	}
	for {
		s.setNextRun(s.now().Add(delay))
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if _, err := s.Sync(ctx, TriggerSchedule, false); err != nil && ctx.Err() == nil {
			s.logger.Warn("scheduled version sync failed", "error", err)
		}
		// Jitter only forward so the leader never skips its own next interval.
		jitter := time.Duration(rand.Int64N(int64(s.cfg.Interval)/10 + 1)) //nolint:gosec // jitter only
		delay = s.cfg.Interval + jitter
	}
}

// SourceStatus is the latest run and last success of one source.
type SourceStatus struct {
	Source      string
	LastRun     *store.VersionSyncRun
	LastSuccess *store.VersionSyncRun
}

// SyncStatus backs GetSyncStatus.
type SyncStatus struct {
	Enabled   bool
	Interval  time.Duration
	NextRun   time.Time
	MirrorURL string
	Sources   []SourceStatus
}

// Status reports per-source sync state from the store plus the local schedule.
func (s *Syncer) Status(ctx context.Context) (*SyncStatus, error) {
	st := store.FromContext(ctx, s.cat.Store())
	latest, err := st.ListLatestVersionSyncRuns(ctx, "")
	if err != nil {
		return nil, err
	}
	bySource := map[string]*SourceStatus{}
	var order []string
	for _, r := range latest {
		bySource[r.Source] = &SourceStatus{Source: r.Source, LastRun: r}
		order = append(order, r.Source)
	}
	for _, result := range []string{store.SyncResultSuccess, store.SyncResultPartial} {
		ok, err := st.ListLatestVersionSyncRuns(ctx, result)
		if err != nil {
			return nil, err
		}
		for _, r := range ok {
			ss := bySource[r.Source]
			if ss == nil {
				continue
			}
			if ss.LastSuccess == nil || r.StartedAt.After(ss.LastSuccess.StartedAt) {
				ss.LastSuccess = r
			}
		}
	}
	out := &SyncStatus{Enabled: s.Enabled(), Interval: s.cfg.Interval, MirrorURL: RedactURL(s.cfg.MirrorURL)}
	if out.Enabled {
		out.NextRun = s.NextRun()
	}
	slices.Sort(order)
	for _, src := range order {
		out.Sources = append(out.Sources, *bySource[src])
	}
	return out, nil
}

// FetchTalosArtifacts fetches one known Talos release's Image Factory extensions and overlays
// on demand, outside the per-run fetch budget, and records them (setting artifacts_synced_at).
// The rollout controller calls it for releases that block a rollout with extension_data_missing
// (S-0015 R7). With a mirror configured, only the mirror document is consulted; a release it
// does not list stays without data. It is a no-op when the release already has data.
func (s *Syncer) FetchTalosArtifacts(ctx context.Context, version string) error {
	if s == nil {
		return errors.New("version sync is not configured")
	}
	st := s.cat.Store()
	rel, err := st.GetRelease(ctx, store.ReleaseKindTalos, version)
	if err != nil {
		return err
	}
	if rel.ArtifactsSyncedAt != nil {
		return nil
	}
	var arts []store.ReleaseArtifact
	source := SourceImageFactory
	if s.cfg.MirrorURL != "" {
		source = SourceMirror
		doc, err := s.fetch.mirror(ctx, s.cfg.MirrorURL)
		if err != nil {
			s.metrics.observeError(source, err)
			return err
		}
		a, ok := doc.TalosArtifacts[version]
		if !ok {
			return fmt.Errorf("mirror document has no artifact data for Talos %s", version)
		}
		arts = append(toArtifacts(store.ArtifactKindExtension, a.Extensions), toArtifacts(store.ArtifactKindOverlay, a.Overlays)...)
	} else {
		arts, err = s.fetch.imageFactoryArtifacts(ctx, s.cfg.ImageFactoryURL, version)
		if err != nil {
			s.metrics.observeError(source, err)
			return err
		}
	}
	if err := st.ReplaceTalosReleaseArtifacts(ctx, version, arts); err != nil {
		return err
	}
	s.metrics.observeDiscovered(MetricKindSchematic, source, 1)
	return nil
}
