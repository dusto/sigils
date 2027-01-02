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

// describeRolloutGauges and rolloutGauges are extended by the rollout controller.
func describeRolloutGauges(chan<- *prometheus.Desc) {}

func (c *Collector) rolloutGauges(context.Context, clusterSnapshot, time.Time) []prometheus.Metric {
	return nil
}
