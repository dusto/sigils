package catalog

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Metrics holds the default-policy (and, with sync, inventory) Prometheus collectors served on
// the metrics listener (:9001). A nil *Metrics is a valid no-op.
type Metrics struct {
	defaultInfo    *prometheus.GaugeVec
	defaultInvalid prometheus.Gauge
	defaultChanges *prometheus.CounterVec

	syncRuns        *prometheus.CounterVec
	syncDuration    *prometheus.HistogramVec
	syncLastSuccess *prometheus.GaugeVec
	syncLastAttempt *prometheus.GaugeVec
	syncErrors      *prometheus.CounterVec
	upstreamHTTP    *prometheus.CounterVec
	discovered      *prometheus.CounterVec
	known           *prometheus.GaugeVec
	aboveCeiling    *prometheus.GaugeVec
	syncEnabled     prometheus.Gauge
}

// NewMetrics registers (or reuses) the catalog collectors on reg. A nil reg returns nil.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		return nil
	}
	return &Metrics{
		defaultInfo: versions.RegisterOrReuse(reg, prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_default_info",
			Help:      "Always 1; labels report the default mode and the Talos/Kubernetes pair new clusters get.",
		}, []string{"mode", "talos_version", "kubernetes_version"})),
		defaultInvalid: versions.RegisterOrReuse(reg, prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_default_invalid",
			Help:      "1 when the default version pair cannot be used (e.g. a pinned pair the compiled SDK no longer supports).",
		})),
		defaultChanges: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "version_default_changes_total",
			Help:      "Changes of the default version pair or mode, by mode and cause (sync, api, seed).",
		}, []string{"mode", "cause"})),

		syncRuns: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "version_sync_runs_total",
			Help:      "Version sync runs by source, trigger (schedule, manual), and result (success, partial, failed, skipped_locked, skipped_recent).",
		}, []string{"source", "trigger", "result"})),
		syncDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "sigils",
			Name:      "version_sync_duration_seconds",
			Help:      "Duration of version sync runs by source.",
			Buckets:   []float64{0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300},
		}, []string{"source"})),
		syncLastSuccess: versions.RegisterOrReuse(reg, prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_sync_last_success_timestamp_seconds",
			Help:      "Unix timestamp of the last successful (or partial) version sync run by source.",
		}, []string{"source"})),
		syncLastAttempt: versions.RegisterOrReuse(reg, prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_sync_last_attempt_timestamp_seconds",
			Help:      "Unix timestamp of the last version sync attempt by source, whatever its result.",
		}, []string{"source"})),
		syncErrors: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "version_sync_errors_total",
			Help:      "Version sync errors by source and reason (http_status, timeout, tls, network, parse, store).",
		}, []string{"source", "reason"})),
		upstreamHTTP: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "version_sync_upstream_http_requests_total",
			Help:      "Upstream HTTP requests made by version sync, by source and status code (\"error\" for transport failures).",
		}, []string{"source", "code"})),
		discovered: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "version_releases_discovered_total",
			Help:      "New releases (or per-release schematic data) recorded by version sync, by kind and source.",
		}, []string{"kind", "source"})),
		known: versions.RegisterOrReuse(reg, prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_releases_known",
			Help:      "Releases in the version inventory by kind and inventory source (seed, sync, manual).",
		}, []string{"kind", "source"})),
		aboveCeiling: versions.RegisterOrReuse(reg, prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_releases_above_ceiling",
			Help:      "Known releases newer than this build's Talos SDK supports (waiting on a Sigils upgrade), by kind.",
		}, []string{"kind"})),
		syncEnabled: versions.RegisterOrReuse(reg, prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_sync_enabled",
			Help:      "1 when scheduled version sync is enabled on this replica (versions.sync_interval > 0).",
		})),
	}
}

func (m *Metrics) setDefault(res *ResolvedDefaults) {
	if m == nil || res == nil {
		return
	}
	m.defaultInfo.Reset()
	m.defaultInfo.WithLabelValues(res.Stored.Mode, res.Pair.Talos, res.Pair.Kubernetes).Set(1)
	if res.Valid() {
		m.defaultInvalid.Set(0)
	} else {
		m.defaultInvalid.Set(1)
	}
}

func (m *Metrics) countDefaultChange(mode, cause string) {
	if m == nil {
		return
	}
	m.defaultChanges.WithLabelValues(mode, cause).Inc()
}

// Metric kinds for sigils_version_releases_discovered_total.
const (
	MetricKindTalos      = "talos"
	MetricKindKubernetes = "kubernetes"
	MetricKindSchematic  = "schematic"
)

func (m *Metrics) observeHTTP(source, code string) {
	if m == nil {
		return
	}
	m.upstreamHTTP.WithLabelValues(source, code).Inc()
}

func (m *Metrics) observeRun(source, trigger, result string, started time.Time, dur time.Duration) {
	if m == nil {
		return
	}
	m.syncRuns.WithLabelValues(source, trigger, result).Inc()
	if result == syncResultSkippedLocked || result == syncResultSkippedRecent {
		return
	}
	m.syncDuration.WithLabelValues(source).Observe(dur.Seconds())
	m.syncLastAttempt.WithLabelValues(source).Set(float64(started.Unix()))
	if result == store.SyncResultSuccess || result == store.SyncResultPartial {
		m.syncLastSuccess.WithLabelValues(source).Set(float64(started.Unix()))
	}
}

func (m *Metrics) observeError(source string, err error) {
	if m == nil || err == nil {
		return
	}
	m.syncErrors.WithLabelValues(source, errReason(err)).Inc()
}

func (m *Metrics) observeDiscovered(kind, source string, n int) {
	if m == nil || n == 0 {
		return
	}
	m.discovered.WithLabelValues(kind, source).Add(float64(n))
}

// restoreRun rebuilds the timestamp gauges from persisted runs after a restart.
func (m *Metrics) restoreRun(r *store.VersionSyncRun, success bool) {
	if m == nil || r == nil {
		return
	}
	if success {
		m.syncLastSuccess.WithLabelValues(r.Source).Set(float64(r.StartedAt.Unix()))
		return
	}
	m.syncLastAttempt.WithLabelValues(r.Source).Set(float64(r.StartedAt.Unix()))
}

func (m *Metrics) setInventory(known map[[2]string]int, above map[string]int) {
	if m == nil {
		return
	}
	m.known.Reset()
	for k, n := range known {
		m.known.WithLabelValues(k[0], k[1]).Set(float64(n))
	}
	m.aboveCeiling.Reset()
	for _, kind := range []string{store.ReleaseKindTalos, store.ReleaseKindKubernetes} {
		m.aboveCeiling.WithLabelValues(kind).Set(float64(above[kind]))
	}
}

func (m *Metrics) setSyncEnabled(enabled bool) {
	if m == nil {
		return
	}
	if enabled {
		m.syncEnabled.Set(1)
	} else {
		m.syncEnabled.Set(0)
	}
}
