package catalog

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/internal/versions"
)

// Metrics holds the default-policy (and, with sync, inventory) Prometheus collectors served on
// the metrics listener (:9001). A nil *Metrics is a valid no-op.
type Metrics struct {
	defaultInfo    *prometheus.GaugeVec
	defaultInvalid prometheus.Gauge
	defaultChanges *prometheus.CounterVec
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
