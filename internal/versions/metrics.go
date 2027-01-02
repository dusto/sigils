package versions

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds the SDK-check Prometheus collectors served on the metrics listener (:9001).
type Metrics struct {
	rejections *prometheus.CounterVec
	ceiling    *prometheus.GaugeVec
}

// NewMetrics registers (or reuses) sigils_version_check_rejections_total and
// sigils_version_sdk_ceiling_info on reg. A nil reg returns nil, which is a valid no-op *Metrics.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		return nil
	}
	m := &Metrics{
		rejections: RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "version_check_rejections_total",
			Help:      "Version compatibility or upgrade-path checks rejected, by check and reason.",
		}, []string{"check", "reason"})),
		ceiling: RegisterOrReuse(reg, prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: "sigils",
			Name:      "version_sdk_ceiling_info",
			Help:      "Always 1; labels report the newest Talos minor and SDK version this build supports.",
		}, []string{"talos_minor", "sdk_version"})),
	}
	m.ceiling.Reset()
	m.ceiling.WithLabelValues(Ceiling().Label(), SDKVersion()).Set(1)
	return m
}

// ObserveRejection counts err when it is (or wraps) a *CheckError. Safe on a nil receiver.
func (m *Metrics) ObserveRejection(err error) {
	if m == nil || err == nil {
		return
	}
	var ce *CheckError
	if errors.As(err, &ce) {
		m.rejections.WithLabelValues(string(ce.Check), string(ce.Reason)).Inc()
	}
}

// Checker runs the SDK checks and records rejections. The zero value and a nil *Checker are usable.
type Checker struct {
	metrics *Metrics
}

// NewChecker returns a Checker that records rejections on m (which may be nil).
func NewChecker(m *Metrics) *Checker { return &Checker{metrics: m} }

// Metrics returns the underlying metrics (possibly nil).
func (c *Checker) Metrics() *Metrics {
	if c == nil {
		return nil
	}
	return c.metrics
}

// Observe records err when it is a rejection and returns it unchanged, so callers can write
// `return c.Observe(err)`. Safe on a nil receiver.
func (c *Checker) Observe(err error) error {
	if c != nil {
		c.metrics.ObserveRejection(err)
	}
	return err
}

// CheckPair runs CheckPair and records any rejection.
func (c *Checker) CheckPair(check Check, talos, k8s string) error {
	return c.Observe(CheckPair(check, talos, k8s))
}

// CheckTalosUpgrade runs CheckTalosUpgrade and records any rejection.
func (c *Checker) CheckTalosUpgrade(current, target, clusterK8s string) error {
	return c.Observe(CheckTalosUpgrade(current, target, clusterK8s))
}

// CheckKubernetesUpgrade runs CheckKubernetesUpgrade and records any rejection.
func (c *Checker) CheckKubernetesUpgrade(clusterTalos, current, target string) error {
	return c.Observe(CheckKubernetesUpgrade(clusterTalos, current, target))
}

// RegisterOrReuse registers c on reg, returning the already-registered collector of the same
// type when one exists (so repeated construction in tests or reloads does not panic).
func RegisterOrReuse[T prometheus.Collector](reg prometheus.Registerer, c T) T {
	if err := reg.Register(c); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			if existing, ok := already.ExistingCollector.(T); ok {
				return existing
			}
		}
	}
	return c
}
