// Package rollout plans and drives declarative, topology-aware rollouts (S-0015).
package rollout

import (
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/internal/versions"
)

// DurationBuckets are histogram buckets sized for upgrade timescales:
// 30s, 1m, 2m, 5m, 10m, 15m, 30m, 1h, 2h, 4h, 8h.
var DurationBuckets = []float64{30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 28800}

// Machine upgrade steps reported in sigils_rollout_machine_attempts_total{step}.
const (
	StepPrecheckEtcdQuorum = "precheck_etcd_quorum"
	StepUpgrade            = "upgrade"
	StepVerify             = "verify"
)

// Attempt results reported in sigils_rollout_machine_attempts_total{result}.
const (
	AttemptSuccess   = "success"
	AttemptRetry     = "retry"
	AttemptExhausted = "exhausted"
)

// Rollout kinds used as the "kind" metric label and Rollout.Kind.
const (
	KindTalos      = "talos"
	KindKubernetes = "kubernetes"
)

// Metrics holds the rollout Prometheus collectors served on the metrics listener (:9001, S-0003 R2).
// Labels never carry machine, topology node, rollout, operation, or extension identifiers.
// A nil *Metrics is a valid no-op.
type Metrics struct {
	machineUpgradeDuration *prometheus.HistogramVec
	machineAttempts        *prometheus.CounterVec
	extensionRejections    *prometheus.CounterVec
	plannerDuration        prometheus.Histogram
	probes                 *prometheus.CounterVec
	probeDuration          prometheus.Histogram
}

// NewMetrics registers (or reuses) the rollout collectors on reg. A nil reg returns nil.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		return nil
	}
	return &Metrics{
		machineUpgradeDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "sigils",
			Name:      "rollout_machine_upgrade_duration_seconds",
			Help:      "Per machine: first precheck to final verify, across the whole hop chain.",
			Buckets:   DurationBuckets,
		}, []string{"kind", "role", "hops"})),
		machineAttempts: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "rollout_machine_attempts_total",
			Help:      "Machine upgrade step attempts by step and result (per hop).",
		}, []string{"kind", "step", "result"})),
		extensionRejections: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "extension_check_rejections_total",
			Help:      "Extension/overlay availability gate outcomes: stage edit rejects an API write, stage plan blocks a rollout.",
		}, []string{"stage", "reason"})),
		plannerDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "sigils",
			Name:      "rollout_planner_duration_seconds",
			Help:      "Rollout planner cost per plan (dry runs, controller re-plans, imperative upgrades).",
			Buckets:   []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5},
		})),
		probes: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils",
			Name:      "health_probes_total",
			Help:      "Talos apid health probe outcomes.",
		}, []string{"result"})),
		probeDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "sigils",
			Name:      "health_probe_duration_seconds",
			Help:      "Talos apid health probe latency.",
			Buckets:   prometheus.DefBuckets,
		})),
	}
}

// Probe results reported in sigils_health_probes_total{result}.
const (
	ProbeOK       = "ok"
	ProbeTimeout  = "timeout"
	ProbeTLSError = "tls_error"
	ProbeError    = "error"
)

// ObserveProbe records one health probe.
func (m *Metrics) ObserveProbe(result string, d time.Duration) {
	if m == nil {
		return
	}
	m.probes.WithLabelValues(result).Inc()
	m.probeDuration.Observe(d.Seconds())
}

// Extension-gate stages reported in sigils_extension_check_rejections_total{stage}.
const (
	StageEdit = "edit"
	StagePlan = "plan"
)

// CountExtensionRejection records one artifact-gate rejection.
func (m *Metrics) CountExtensionRejection(stage, reason string) {
	if m == nil {
		return
	}
	m.extensionRejections.WithLabelValues(stage, reason).Inc()
}

// HopsLabel buckets a hop count into the "hops" label values 1, 2, and 3+.
func HopsLabel(hops int) string {
	if hops >= 3 {
		return "3+"
	}
	if hops < 1 {
		hops = 1
	}
	return strconv.Itoa(hops)
}

// ObserveMachineUpgrade records one machine's full upgrade duration.
func (m *Metrics) ObserveMachineUpgrade(kind, role string, hops int, d time.Duration) {
	if m == nil {
		return
	}
	m.machineUpgradeDuration.WithLabelValues(kind, role, HopsLabel(hops)).Observe(d.Seconds())
}

// CountAttempt records one machine step attempt.
func (m *Metrics) CountAttempt(kind, step, result string) {
	if m == nil {
		return
	}
	m.machineAttempts.WithLabelValues(kind, step, result).Inc()
}
