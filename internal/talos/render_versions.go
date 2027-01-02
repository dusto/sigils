package talos

import (
	"context"
	"errors"
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// Sources of a rendered version.
const (
	VersionSourceObserved = "observed"
	VersionSourceDesired  = "desired"
	VersionSourceCatchup  = "catchup"
)

// Render fallback reasons reported in sigils_render_version_fallback_total{reason}. The last two
// match versions.CheckError reasons.
const (
	FallbackNoObserved     = "no_observed"
	FallbackAboveCeiling   = string(versions.ReasonAboveCeiling)
	FallbackInvalidVersion = string(versions.ReasonInvalidVersion)
)

// RenderMetrics counts Stage-0 render version fallbacks and refusals. A nil *RenderMetrics is a
// valid no-op.
type RenderMetrics struct {
	fallback *prometheus.CounterVec
}

// NewRenderMetrics registers (or reuses) sigils_render_version_fallback_total on reg. A nil reg
// returns nil.
func NewRenderMetrics(reg prometheus.Registerer) *RenderMetrics {
	if reg == nil {
		return nil
	}
	return &RenderMetrics{fallback: versions.RegisterOrReuse(reg, prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "sigils",
		Name:      "render_version_fallback_total",
		Help:      "Stage-0 renders that fell back to desired versions (no_observed) or refused an observed version.",
	}, []string{"reason"}))}
}

func (m *RenderMetrics) count(reason string) {
	if m != nil {
		m.fallback.WithLabelValues(reason).Inc()
	}
}

// RenderedVersions is the Talos/Kubernetes pair a machine's Stage 0 renders against.
type RenderedVersions struct {
	Talos            string
	Kubernetes       string
	TalosSource      string
	KubernetesSource string
}

// ClusterObservedK8sVersion returns the lowest observed Kubernetes version across the cluster's
// control-plane machines (the version the control plane actually runs), or "" when none has
// been observed.
func ClusterObservedK8sVersion(machines []*store.Machine) string {
	var vs []string
	for _, m := range machines {
		if strings.EqualFold(m.Role, "controlplane") && strings.TrimSpace(m.ObservedK8sVersion) != "" {
			vs = append(vs, m.ObservedK8sVersion)
		}
	}
	return versions.Lowest(vs)
}

// RenderVersions resolves the versions Stage 0 renders for m. Each machine renders against its
// own observed Talos version and the cluster's observed Kubernetes version (or its catch-up
// Kubernetes version while mid-chain), falling back to the cluster's desired versions only when
// nothing has been observed, so a desired edit never changes a node's render contract before the
// node is upgraded (S-0006 R1, S-0015 R1). The rendered Talos version must parse and stay within
// the SDK ceiling; it is never silently replaced by desired (S-0014 R3).
func (e *Engine) RenderVersions(ctx context.Context, cluster *store.Cluster, m *store.Machine) (RenderedVersions, error) {
	rv := RenderedVersions{
		Talos: cluster.TalosVersion, Kubernetes: cluster.KubernetesVersion,
		TalosSource: VersionSourceDesired, KubernetesSource: VersionSourceDesired,
	}
	persisted := m != nil && m.ID != ""
	if persisted && strings.TrimSpace(m.ObservedTalosVersion) != "" {
		v, err := versions.Canonical(m.ObservedTalosVersion)
		if err != nil {
			e.renderMetrics.count(FallbackInvalidVersion)
			return rv, &versions.CheckError{Check: versions.CheckNamePair, Reason: versions.ReasonInvalidVersion,
				Message: "machine " + m.Name + " reports an unparsable observed Talos version " + m.ObservedTalosVersion, Err: err}
		}
		rv.Talos, rv.TalosSource = v, VersionSourceObserved
	} else if persisted {
		e.renderMetrics.count(FallbackNoObserved)
	}
	if rv.Talos != "" {
		if err := versions.CheckTalosCeiling(versions.CheckNamePair, rv.Talos); err != nil {
			var ce *versions.CheckError
			if errors.As(err, &ce) {
				e.renderMetrics.count(string(ce.Reason))
			}
			return rv, err
		}
	}
	if !persisted {
		return rv, nil
	}
	if st, err := e.store.GetMachineStatus(ctx, m.ID); err == nil && st.CatchupK8sVersion != "" {
		rv.Kubernetes, rv.KubernetesSource = st.CatchupK8sVersion, VersionSourceCatchup
		return rv, nil
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return rv, err
	}
	machines, err := e.store.ListMachines(ctx, store.MachineFilter{ClusterID: cluster.ID})
	if err != nil {
		return rv, err
	}
	if k := ClusterObservedK8sVersion(machines); k != "" {
		rv.Kubernetes, rv.KubernetesSource = k, VersionSourceObserved
	} else {
		e.renderMetrics.count(FallbackNoObserved)
	}
	return rv, nil
}
