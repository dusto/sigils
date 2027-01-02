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

	transitions       *prometheus.CounterVec
	completed         *prometheus.CounterVec
	rolloutDuration   *prometheus.HistogramVec
	waveDuration      *prometheus.HistogramVec
	catchupHops       *prometheus.CounterVec
	canaryOutcomes    *prometheus.CounterVec
	safetyViolations  *prometheus.CounterVec
	reconcileTicks    *prometheus.CounterVec
	reconcileDuration prometheus.Histogram
	reconcileLast     prometheus.Gauge
	dispatches        *prometheus.CounterVec
	leaseEvents       *prometheus.CounterVec
	rejections        *prometheus.CounterVec
	reprovisions      *prometheus.CounterVec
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
		transitions: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_transitions_total",
			Help: "Rollout state transitions by kind, from, to, and reason.",
		}, []string{"kind", "from", "to", "reason"})),
		completed: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollouts_completed_total",
			Help: "Rollouts that reached a terminal state, by kind, outcome, and trigger.",
		}, []string{"kind", "outcome", "trigger"})),
		rolloutDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "sigils", Name: "rollout_duration_seconds",
			Help: "Rollout duration from creation to a terminal state.", Buckets: DurationBuckets,
		}, []string{"kind", "outcome"})),
		waveDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "sigils", Name: "rollout_wave_duration_seconds",
			Help: "Wave duration from dispatch until every machine is healthy, excluding soak.", Buckets: DurationBuckets,
		}, []string{"kind", "phase"})),
		catchupHops: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_catchup_hops_total",
			Help: "Intermediate catch-up hops dispatched for lagging machines, by result.",
		}, []string{"kind", "result"})),
		canaryOutcomes: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_canary_outcomes_total",
			Help: "Canary wave outcomes (passed, aborted, unrecovered).",
		}, []string{"kind", "outcome"})),
		safetyViolations: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_safety_violations_total",
			Help: "Safety self-check breaches (budget or etcd margin exceeded by in-flight work). Must always be 0.",
		}, []string{"cluster", "constraint"})),
		reconcileTicks: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "reconcile_ticks_total",
			Help: "Reconcile loop iterations (machine sync and rollouts), by result.",
		}, []string{"result"})),
		reconcileDuration: versions.RegisterOrReuse(reg, prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "sigils", Name: "reconcile_tick_duration_seconds",
			Help: "Reconcile loop latency.", Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 5, 15, 30, 60},
		})),
		reconcileLast: versions.RegisterOrReuse(reg, prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "sigils", Name: "reconcile_last_success_timestamp_seconds",
			Help: "Unix time of the last successful reconcile loop iteration.",
		})),
		dispatches: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_dispatches_total",
			Help: "Wave and hop operations sent to executors, by executor and result.",
		}, []string{"executor", "result"})),
		leaseEvents: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_lease_events_total",
			Help: "Rollout lease ownership events (acquired, renewed, lost, stale_takeover, conflict).",
		}, []string{"event"})),
		rejections: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_rejections_total",
			Help: "Rollout create attempts refused, by trigger and reason.",
		}, []string{"trigger", "reason"})),
		reprovisions: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sigils", Name: "rollout_reprovisions_total",
			Help: "Catch-up reprovisions by mode, trigger, and result (refused = a guard tripped).",
		}, []string{"mode", "trigger", "result"})),
	}
}

// CountTransition records a rollout state transition.
func (m *Metrics) CountTransition(kind, from, to, reason string) {
	if m != nil {
		m.transitions.WithLabelValues(kind, from, to, reason).Inc()
	}
}

// ObserveCompleted records a terminal rollout.
func (m *Metrics) ObserveCompleted(kind, outcome, trigger string, d time.Duration) {
	if m != nil {
		m.completed.WithLabelValues(kind, outcome, trigger).Inc()
		m.rolloutDuration.WithLabelValues(kind, outcome).Observe(d.Seconds())
	}
}

// ObserveWave records a finished wave.
func (m *Metrics) ObserveWave(kind, phase string, d time.Duration) {
	if m != nil {
		m.waveDuration.WithLabelValues(kind, phase).Observe(d.Seconds())
	}
}

// CountCatchupHop records an intermediate hop outcome.
func (m *Metrics) CountCatchupHop(kind, result string) {
	if m != nil {
		m.catchupHops.WithLabelValues(kind, result).Inc()
	}
}

// CountCanary records a canary outcome.
func (m *Metrics) CountCanary(kind, outcome string) {
	if m != nil {
		m.canaryOutcomes.WithLabelValues(kind, outcome).Inc()
	}
}

// CountSafetyViolation records a self-check breach.
func (m *Metrics) CountSafetyViolation(cluster, constraint string) {
	if m != nil {
		m.safetyViolations.WithLabelValues(cluster, constraint).Inc()
	}
}

// ObserveReconcileTick records one reconcile loop iteration.
func (m *Metrics) ObserveReconcileTick(err error, d time.Duration, now time.Time) {
	if m == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	} else {
		m.reconcileLast.Set(float64(now.Unix()))
	}
	m.reconcileTicks.WithLabelValues(result).Inc()
	m.reconcileDuration.Observe(d.Seconds())
}

// CountDispatch records a wave/hop operation dispatch.
func (m *Metrics) CountDispatch(executor string, err error) {
	if m == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	m.dispatches.WithLabelValues(executor, result).Inc()
}

// CountLease records a lease event.
func (m *Metrics) CountLease(event string) {
	if m != nil {
		m.leaseEvents.WithLabelValues(event).Inc()
	}
}

// CountRejection records a refused rollout creation.
func (m *Metrics) CountRejection(trigger, reason string) {
	if m != nil {
		m.rejections.WithLabelValues(trigger, reason).Inc()
	}
}

// CountReprovision records a reprovision outcome.
func (m *Metrics) CountReprovision(mode, trigger, result string) {
	if m != nil {
		m.reprovisions.WithLabelValues(mode, trigger, result).Inc()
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
