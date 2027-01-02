package local

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/cosi-project/runtime/pkg/safe"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosruntime "github.com/siderolabs/talos/pkg/machinery/resources/runtime"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions"
)

// NodeProbe is one Talos-only health observation of a machine.
type NodeProbe struct {
	TalosVersion string
	SchematicID  string
	Healthy      bool
	Detail       string
}

// NodeProber probes a node over apid. Errors mean the node was not reachable; an unhealthy but
// reachable node returns a probe with Healthy=false.
type NodeProber interface {
	ProbeNode(ctx context.Context, addr string, talosConfigYAML []byte, controlPlane bool) (*NodeProbe, error)
}

// ProbeNode implements NodeProber with Talos Version and ServiceList: apid and machined (and
// etcd on control planes) must be running and healthy, and kubelet too when present. Health
// is Talos-only; Sigils core never calls the Kubernetes API (S-0008 R1).
func (c *TalosNodeClient) ProbeNode(ctx context.Context, addr string, talosConfigYAML []byte, controlPlane bool) (*NodeProbe, error) {
	cli, err := c.dial(ctx, addr, false, talosConfigYAML)
	if err != nil {
		return nil, err
	}
	defer func() { _ = cli.Close() }()
	ver, err := cli.Version(ctx)
	if err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	if ver == nil || len(ver.GetMessages()) == 0 {
		return nil, errors.New("empty version response")
	}
	tag := strings.TrimSpace(ver.GetMessages()[0].GetVersion().GetTag())
	if _, err := versions.Canonical(tag); err != nil {
		return nil, fmt.Errorf("invalid version %q: %w", tag, err)
	}
	probe := &NodeProbe{TalosVersion: tag, Healthy: true}
	svcResp, err := cli.ServiceList(ctx)
	if err != nil {
		probe.Healthy, probe.Detail = false, "service list: "+err.Error()
		return probe, nil
	}
	var services []*talosmachine.ServiceInfo
	for _, msg := range svcResp.GetMessages() {
		services = append(services, msg.GetServices()...)
	}
	probe.Healthy, probe.Detail = evaluateServices(services, controlPlane)
	if exts, err := safe.StateListAll[*talosruntime.ExtensionStatus](ctx, cli.COSI); err == nil {
		for ext := range exts.All() {
			md := ext.TypedSpec().Metadata
			if strings.EqualFold(md.Name, "schematic") {
				probe.SchematicID = strings.TrimSpace(md.Version)
				break
			}
		}
	}
	return probe, nil
}

// evaluateServices reports whether the Talos services a node needs are running and healthy.
func evaluateServices(services []*talosmachine.ServiceInfo, controlPlane bool) (bool, string) {
	byID := map[string]*talosmachine.ServiceInfo{}
	for _, s := range services {
		if s != nil {
			byID[s.GetId()] = s
		}
	}
	required := []string{"apid", "machined"}
	if controlPlane {
		required = append(required, "etcd")
	}
	if _, ok := byID["kubelet"]; ok {
		required = append(required, "kubelet")
	}
	var problems []string
	for _, id := range required {
		s, ok := byID[id]
		switch {
		case !ok:
			problems = append(problems, id+" missing")
		case !strings.EqualFold(s.GetState(), "Running"):
			problems = append(problems, fmt.Sprintf("%s %s", id, s.GetState()))
		case s.GetHealth() == nil || s.GetHealth().GetUnknown():
			problems = append(problems, id+" health unknown")
		case !s.GetHealth().GetHealthy():
			problems = append(problems, fmt.Sprintf("%s unhealthy: %s", id, s.GetHealth().GetLastMessage()))
		}
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ")
	}
	return true, ""
}

// HealthObserver periodically probes every assigned machine with a management address and
// records health, last_seen_at, and the observed Talos version (S-0015 R1).
type HealthObserver struct {
	store       store.Store
	km          sigilscrypto.KeyManager
	signer      sigilscrypto.CertSigner
	prober      NodeProber
	metrics     *rollout.Metrics
	logger      *slog.Logger
	timeout     time.Duration
	concurrency int
	now         func() time.Time
}

// NewHealthObserver constructs a HealthObserver. A nil prober uses the live Talos client.
func NewHealthObserver(s store.Store, km sigilscrypto.KeyManager, signer sigilscrypto.CertSigner, prober NodeProber, m *rollout.Metrics) *HealthObserver {
	if signer == nil {
		signer = sigilscrypto.NewDefaultCertSigner()
	}
	if prober == nil {
		prober = NewTalosNodeClient()
	}
	return &HealthObserver{store: s, km: km, signer: signer, prober: prober, metrics: m, logger: slog.Default(),
		timeout: 10 * time.Second, concurrency: 8, now: time.Now}
}

// SetLogger configures the observer's logger.
func (o *HealthObserver) SetLogger(l *slog.Logger) {
	if l != nil {
		o.logger = l
	}
}

// SetProbeTimeout bounds each probe.
func (o *HealthObserver) SetProbeTimeout(d time.Duration) {
	if d > 0 {
		o.timeout = d
	}
}

// Run probes every interval until ctx is cancelled. A non-positive interval disables it.
func (o *HealthObserver) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return nil
	}
	o.logger.Info("starting Talos health observer", "interval", interval.String())
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := o.ObserveOnce(ctx); err != nil && ctx.Err() == nil {
			o.logger.Warn("health observation sweep failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// ObserveOnce probes every assigned machine once.
func (o *HealthObserver) ObserveOnce(ctx context.Context) error {
	clusters, err := o.store.ListClusters(ctx)
	if err != nil {
		return err
	}
	sem := make(chan struct{}, max(o.concurrency, 1))
	var wg sync.WaitGroup
	for _, c := range clusters {
		machines, err := o.store.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
		if err != nil {
			return err
		}
		var (
			tcOnce sync.Once
			tc     []byte
			tcErr  error
		)
		mint := func() ([]byte, error) {
			tcOnce.Do(func() { tc, tcErr = o.mintTalosConfig(ctx, c, machines) })
			return tc, tcErr
		}
		for _, m := range machines {
			if strings.TrimSpace(m.ManagementAddress) == "" {
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(m *store.Machine) {
				defer wg.Done()
				defer func() { <-sem }()
				o.observeMachine(ctx, c, m, mint)
			}(m)
		}
	}
	wg.Wait()
	return nil
}

func (o *HealthObserver) mintTalosConfig(ctx context.Context, c *store.Cluster, machines []*store.Machine) ([]byte, error) {
	bundle, err := talos.OpenSecretsBundle(ctx, o.km, c)
	if err != nil {
		return nil, err
	}
	var endpoints []string
	for _, m := range machines {
		if a := strings.TrimSpace(m.ManagementAddress); a != "" {
			endpoints = append(endpoints, stripPort(a))
		}
	}
	// Short-lived, read-only, in-memory credentials (S-0002 R4, S-0008 R3).
	res, err := talos.MintTalosConfig(ctx, o.signer, bundle, c.Name, endpoints, "sigils-health-observer", []string{"os:reader"},
		sigilscrypto.DefaultWorkerCertTTL, sigilscrypto.DefaultWorkerCertTTL)
	if err != nil {
		return nil, err
	}
	return res.YAML, nil
}

func (o *HealthObserver) observeMachine(ctx context.Context, c *store.Cluster, m *store.Machine, mint func() ([]byte, error)) {
	tc, err := mint()
	if err != nil {
		o.logger.Warn("health observer could not mint credentials", "cluster", c.Name, "error", err)
		return
	}
	pctx, cancel := context.WithTimeout(ctx, o.timeout)
	started := o.now()
	probe, err := o.prober.ProbeNode(pctx, m.ManagementAddress, tc, strings.EqualFold(m.Role, "controlplane"))
	timedOut := errors.Is(pctx.Err(), context.DeadlineExceeded)
	cancel()
	result := rollout.ProbeOK
	switch {
	case err != nil && (timedOut || errors.Is(err, context.DeadlineExceeded)):
		result = rollout.ProbeTimeout
	case err != nil && strings.Contains(strings.ToLower(err.Error()), "tls"):
		result = rollout.ProbeTLSError
	case err != nil:
		result = rollout.ProbeError
	}
	o.metrics.ObserveProbe(result, o.now().Sub(started))
	if ctx.Err() != nil {
		return
	}
	if err := o.record(ctx, c, m, probe, err); err != nil {
		o.logger.Warn("record machine health failed", "machine_id", m.ID, "error", err)
	}
}

// record stores the observation: health in machine_status (keeping a catch-up Kubernetes
// version) and the observed Talos version on the machine when it changed.
func (o *HealthObserver) record(ctx context.Context, c *store.Cluster, m *store.Machine, probe *NodeProbe, probeErr error) error {
	now := o.now().UTC()
	return o.store.WithTx(ctx, func(tx store.Store) error {
		st, err := tx.GetMachineStatus(ctx, m.ID)
		if errors.Is(err, store.ErrNotFound) {
			st = &store.MachineStatus{MachineID: m.ID}
		} else if err != nil {
			return err
		}
		obsVer := ""
		if probe != nil && probe.TalosVersion != "" {
			if v, err := versions.Canonical(probe.TalosVersion); err == nil {
				obsVer = v
			}
		}
		st.ClusterID = c.ID
		st.ProbedAt = &now
		switch {
		case probeErr != nil:
			st.Health, st.HealthDetail = store.HealthUnreachable, truncate(probeErr.Error(), 512)
		case probe == nil:
			st.Health, st.HealthDetail = store.HealthUnreachable, "empty probe"
		case obsVer == "":
			detail := fmt.Sprintf("invalid observed Talos version %q", probe.TalosVersion)
			if probe.Detail != "" {
				detail += "; " + probe.Detail
			}
			st.Health, st.HealthDetail, st.LastSeenAt = store.HealthDegraded, truncate(detail, 512), &now
		case probe.Healthy:
			st.Health, st.HealthDetail, st.LastSeenAt = store.HealthHealthy, "", &now
		default:
			st.Health, st.HealthDetail, st.LastSeenAt = store.HealthDegraded, truncate(probe.Detail, 512), &now
		}
		if err := tx.UpsertMachineStatus(ctx, st); err != nil {
			return err
		}
		if probe == nil {
			return nil
		}
		fresh, err := tx.GetMachine(ctx, m.ID)
		if err != nil {
			return err
		}
		if fresh.ClusterID == nil || *fresh.ClusterID != c.ID {
			return nil
		}
		changed := false
		// Always record the freshly observed version (clearing a stale version when the probe
		// reported an empty or unparsable tag) so canary rollback verification cannot trust a
		// stale version (S-0015 R5).
		if fresh.ObservedTalosVersion != obsVer {
			fresh.ObservedTalosVersion = obsVer
			changed = true
		}
		// Always record the freshly observed schematic (including empty when unverifiable) so a
		// stale previously persisted schematic cannot satisfy canary rollback verification (S-0015 R5).
		if fresh.ObservedSchematicID != probe.SchematicID {
			fresh.ObservedSchematicID = probe.SchematicID
			changed = true
		}
		if !changed {
			return nil
		}
		return tx.UpdateMachine(ctx, fresh)
	})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
