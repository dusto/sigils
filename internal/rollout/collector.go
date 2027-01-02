package rollout

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/internal/store"
)

// CollectorCacheTTL bounds store reads: scrapes within the TTL reuse the last snapshot.
const CollectorCacheTTL = 15 * time.Second

var (
	descHealthMachines = prometheus.NewDesc("sigils_machine_health_machines",
		"Machines per Talos health state (healthy|degraded|unreachable|unknown).", []string{"cluster", "state"}, nil)
	descOldestObservation = prometheus.NewDesc("sigils_machine_health_oldest_observation_seconds",
		"Age of the stalest health probe among a cluster's probed machines; growth means the observer stalled.", []string{"cluster"}, nil)
	descEtcdMargin = prometheus.NewDesc("sigils_etcd_quorum_margin",
		"Control-plane nodes not known to be down minus etcd quorum; 0 means no control-plane disruption is allowed.", []string{"cluster"}, nil)
)

// Collector exports rollout and health state gauges by reading the store at scrape time through
// a short cache. Every replica reports the same values, so dashboards aggregate with
// `max by (cluster, …)`; gauges never depend on which replica holds a rollout lease.
type Collector struct {
	store  store.Store
	logger *slog.Logger
	now    func() time.Time
	ttl    time.Duration

	mu       sync.Mutex
	cached   []prometheus.Metric
	cachedAt time.Time
}

// NewCollector returns a Collector over s; register it on the metrics registry.
func NewCollector(s store.Store, logger *slog.Logger) *Collector {
	if logger == nil {
		logger = slog.Default()
	}
	return &Collector{store: s, logger: logger, now: time.Now, ttl: CollectorCacheTTL}
}

// SetCacheTTL overrides how long a snapshot is reused (0 reads the store on every scrape).
func (c *Collector) SetCacheTTL(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ttl = max(d, 0)
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descHealthMachines, descOldestObservation, descEtcdMargin} {
		ch <- d
	}
	describeRolloutGauges(ch)
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached == nil || c.now().Sub(c.cachedAt) >= c.ttl {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ms, err := c.snapshot(ctx)
		cancel()
		if err != nil {
			c.logger.Warn("rollout metrics snapshot failed", "error", err)
		} else {
			c.cached, c.cachedAt = ms, c.now()
		}
	}
	for _, m := range c.cached {
		ch <- m
	}
}

// clusterSnapshot is the per-cluster store state the gauges derive from.
type clusterSnapshot struct {
	cluster  *store.Cluster
	machines []*store.Machine
	statuses map[string]*store.MachineStatus
}

func (c *Collector) loadClusters(ctx context.Context) ([]clusterSnapshot, error) {
	clusters, err := c.store.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	statuses, err := c.store.ListMachineStatuses(ctx, "")
	if err != nil {
		return nil, err
	}
	byMachine := map[string]*store.MachineStatus{}
	for _, st := range statuses {
		byMachine[st.MachineID] = st
	}
	out := make([]clusterSnapshot, 0, len(clusters))
	for _, cl := range clusters {
		ms, err := c.store.ListMachines(ctx, store.MachineFilter{ClusterID: cl.ID})
		if err != nil {
			return nil, err
		}
		out = append(out, clusterSnapshot{cluster: cl, machines: ms, statuses: byMachine})
	}
	return out, nil
}

func (c *Collector) snapshot(ctx context.Context) ([]prometheus.Metric, error) {
	snaps, err := c.loadClusters(ctx)
	if err != nil {
		return nil, err
	}
	now := c.now()
	var out []prometheus.Metric
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		out = append(out, prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...))
	}
	for _, s := range snaps {
		name := s.cluster.Name
		counts := map[string]int{store.HealthHealthy: 0, store.HealthDegraded: 0, store.HealthUnreachable: 0, store.HealthUnknown: 0}
		var oldest time.Duration
		cps, cpUp := 0, 0
		for _, m := range s.machines {
			h := store.HealthUnknown
			if st := s.statuses[m.ID]; st != nil {
				h = st.Health
				if st.ProbedAt != nil {
					oldest = max(oldest, now.Sub(*st.ProbedAt))
				}
			}
			counts[h]++
			if strings.EqualFold(m.Role, "controlplane") {
				cps++
				if h != store.HealthDegraded && h != store.HealthUnreachable {
					cpUp++
				}
			}
		}
		for state, n := range counts {
			gauge(descHealthMachines, float64(n), name, state)
		}
		gauge(descOldestObservation, oldest.Seconds(), name)
		if cps > 0 {
			gauge(descEtcdMargin, float64(cpUp-(cps/2+1)), name)
		}
		out = append(out, c.rolloutGauges(ctx, s, now)...)
	}
	return out, nil
}

var (
	descDriftMachines = prometheus.NewDesc("sigils_cluster_drift_machines",
		"Machines whose observed state differs from desired, by drift kind (talos|schematic|kubernetes).", []string{"cluster", "kind"}, nil)
	descDriftAge = prometheus.NewDesc("sigils_cluster_drift_age_seconds",
		"Time since drift was first detected and is still unresolved.", []string{"cluster", "kind"}, nil)
	descLagging = prometheus.NewDesc("sigils_cluster_lagging_machines",
		"Machines more than one minor behind desired, by status (catching_up|awaiting_reprovision|reprovisioning).", []string{"cluster", "status"}, nil)
	descObservedVersions = prometheus.NewDesc("sigils_cluster_observed_talos_version_machines",
		"Machines per observed Talos version.", []string{"cluster", "version"}, nil)
	descSuppressed = prometheus.NewDesc("sigils_cluster_target_suppressed",
		"1 when an aborted target suppresses automatic rollouts.", []string{"cluster", "kind"}, nil)
	descHold = prometheus.NewDesc("sigils_cluster_rollout_hold",
		"1 when an operator hold suppresses declarative rollouts.", []string{"cluster"}, nil)
	descTrigger = prometheus.NewDesc("sigils_cluster_rollout_trigger",
		"1 for the cluster's effective rollout policy trigger.", []string{"cluster", "trigger"}, nil)
	descActive = prometheus.NewDesc("sigils_rollouts_active",
		"1 for the active rollout's current state.", []string{"cluster", "kind", "state"}, nil)
	descStateAge = prometheus.NewDesc("sigils_rollout_state_age_seconds",
		"Time the active rollout has spent in its current state.", []string{"cluster", "kind", "state"}, nil)
	descProgressRatio = prometheus.NewDesc("sigils_rollout_progress_ratio",
		"Machines done over machines targeted (a catch-up machine counts after its final hop).", []string{"cluster", "kind"}, nil)
	descRolloutMachines = prometheus.NewDesc("sigils_rollout_machines",
		"Machines of the active rollout per status.", []string{"cluster", "kind", "status"}, nil)
	descBlocked = prometheus.NewDesc("sigils_rollout_blocked_violations",
		"Blocking violations keeping the active rollout blocked, by constraint.", []string{"cluster", "constraint"}, nil)
	descBudgetUtilization = prometheus.NewDesc("sigils_rollout_budget_utilization_ratio",
		"Max over the nodes of a policy level of unavailable over allowed machines; should stay at or below 1.", []string{"cluster", "level"}, nil)
	descPreexisting = prometheus.NewDesc("sigils_rollout_preexisting_unavailable_machines",
		"Machines unavailable for reasons other than the rollout, consuming budget.", []string{"cluster"}, nil)
)

func describeRolloutGauges(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descDriftMachines, descDriftAge, descLagging, descObservedVersions, descSuppressed,
		descHold, descTrigger, descActive, descStateAge, descProgressRatio, descRolloutMachines, descBlocked,
		descBudgetUtilization, descPreexisting} {
		ch <- d
	}
}

// rolloutGauges derives drift, rollout, and budget gauges for one cluster.
func (c *Collector) rolloutGauges(ctx context.Context, s clusterSnapshot, now time.Time) []prometheus.Metric {
	var out []prometheus.Metric
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		out = append(out, prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...))
	}
	cl := s.cluster
	name := cl.Name
	policy, err := EffectivePolicy(ctx, c.store, cl)
	if err != nil {
		policy = DefaultPolicy()
	}
	for _, t := range []string{TriggerManual, TriggerAuto, TriggerMaintenanceWindow} {
		v := 0.0
		if policy.Trigger == t {
			v = 1
		}
		gauge(descTrigger, v, name, t)
	}
	// Drift counts from observed vs desired (schematic drift needs the resolver: reported by
	// the controller's drift_since and counted here from observed schematics when recorded).
	versionsSeen := map[string]int{}
	talosDrift, k8sDrift := 0, 0
	for _, m := range s.machines {
		if m.ObservedTalosVersion != "" {
			versionsSeen[m.ObservedTalosVersion]++
			if m.ObservedTalosVersion != cl.TalosVersion {
				talosDrift++
			}
		}
		if strings.EqualFold(m.Role, "controlplane") && m.ObservedK8sVersion != "" && m.ObservedK8sVersion != cl.KubernetesVersion {
			k8sDrift++
		}
	}
	for v, n := range versionsSeen {
		gauge(descObservedVersions, float64(n), name, v)
	}
	st, _ := c.store.GetClusterStatus(ctx, cl.ID)
	for _, kind := range []string{KindTalos, "schematic", KindKubernetes} {
		n := 0
		switch kind {
		case KindTalos:
			n = talosDrift
		case KindKubernetes:
			n = k8sDrift
		}
		age := 0.0
		if st != nil {
			if since, ok := st.DriftSince[kind]; ok {
				age = now.Sub(since).Seconds()
				if kind == "schematic" {
					n = max(n, 1)
				}
			}
		}
		gauge(descDriftMachines, float64(n), name, kind)
		gauge(descDriftAge, age, name, kind)
	}
	hold := 0.0
	if st != nil && st.Hold.Active(now) {
		hold = 1
	}
	gauge(descHold, hold, name)
	for _, kind := range []string{KindTalos, KindKubernetes} {
		v := 0.0
		if _, err := c.store.GetRolloutSuppression(ctx, cl.ID, kind); err == nil {
			v = 1
		}
		gauge(descSuppressed, v, name, kind)
	}

	r, err := c.store.GetActiveRollout(ctx, cl.ID)
	lagging := map[string]int{"catching_up": 0, "awaiting_reprovision": 0, "reprovisioning": 0}
	preexisting := 0
	inFlight := map[string]bool{}
	if err == nil {
		prog := ParseProgress(r.ProgressJSON)
		gauge(descActive, 1, name, r.Kind, r.State)
		gauge(descStateAge, now.Sub(r.StateEnteredAt).Seconds(), name, r.Kind, r.State)
		gauge(descProgressRatio, prog.Ratio(), name, r.Kind)
		for status, n := range prog.Counts() {
			gauge(descRolloutMachines, float64(n), name, r.Kind, status)
		}
		for _, v := range prog.BlockedViolations {
			if r.State == "blocked" {
				gauge(descBlocked, 1, name, v.Constraint)
			}
		}
		for id, m := range prog.Machines {
			switch m.Status {
			case MachineAwaitingReprovision:
				lagging["awaiting_reprovision"]++
			case MachineReprovisioning:
				lagging["reprovisioning"]++
			case MachineInProgress, MachinePending:
				if m.Lagging() {
					lagging["catching_up"]++
				}
			}
			if m.Status == MachineInProgress || m.Status == MachineReprovisioning {
				inFlight[id] = true
			}
		}
		if pol, err := ParsePolicy([]byte(r.PolicyJSON)); err == nil {
			policy = pol
		}
	}
	for status, n := range lagging {
		gauge(descLagging, float64(n), name, status)
	}
	// Budget utilization per policy level: unavailable (down or in flight) over allowed.
	workers := 0
	for _, m := range s.machines {
		if !strings.EqualFold(m.Role, "controlplane") {
			workers++
		}
	}
	perLevel := make([]map[string]int, len(policy.Workers.Levels))
	for i := range perLevel {
		perLevel[i] = map[string]int{}
	}
	unavailable := 0
	for _, m := range s.machines {
		if strings.EqualFold(m.Role, "controlplane") {
			continue
		}
		down := false
		if st := s.statuses[m.ID]; st != nil && (st.Health == store.HealthDegraded || st.Health == store.HealthUnreachable) {
			down = true
			if !inFlight[m.ID] {
				preexisting++
			}
		}
		if !down && !inFlight[m.ID] {
			continue
		}
		unavailable++
		if m.TopologyNodeID == nil {
			continue
		}
		anc, err := ancestorsOf(ctx, c.store, *m.TopologyNodeID)
		if err != nil {
			continue
		}
		for i, l := range policy.Workers.Levels {
			for _, n := range anc {
				if n.Kind == l.Kind {
					perLevel[i][n.ID]++
				}
			}
		}
	}
	if allowed := policy.Workers.MaxUnavailable.Resolve(workers); allowed > 0 {
		gauge(descBudgetUtilization, float64(unavailable)/float64(allowed), name, "cluster")
	}
	for i, l := range policy.Workers.Levels {
		if l.MaxUnavailablePerNode == 0 {
			continue
		}
		worst := 0.0
		for _, n := range perLevel[i] {
			worst = max(worst, float64(n)/float64(l.MaxUnavailablePerNode))
		}
		gauge(descBudgetUtilization, worst, name, l.Kind)
	}
	gauge(descPreexisting, float64(preexisting), name)
	return out
}
