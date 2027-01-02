package talos

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

func TestRenderVersionsUseObservedState(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name         string
		observed     string // machine observed Talos
		cpObservedK8 []string
		catchupK8s   string
		wantTalos    string
		wantK8s      string
		wantErr      versions.Reason
		wantFallback map[string]float64
	}{
		{
			name: "nothing observed falls back to desired", wantTalos: "v1.14.9", wantK8s: "v1.33.0",
			wantFallback: map[string]float64{FallbackNoObserved: 2},
		},
		{
			name: "observed Talos and lowest control-plane Kubernetes", observed: "1.13.5",
			cpObservedK8: []string{"v1.33.0", "v1.32.4"}, wantTalos: "v1.13.5", wantK8s: "v1.32.4",
		},
		{
			name: "mid-chain worker renders its catch-up Kubernetes", observed: "v1.13.5",
			cpObservedK8: []string{"v1.33.0"}, catchupK8s: "v1.31.4", wantTalos: "v1.13.5", wantK8s: "v1.31.4",
		},
		{
			// Counted twice: RenderVersions, then the refused RenderMachineConfig.
			name: "observed Talos above the SDK ceiling is refused", observed: "v1.99.0",
			wantErr: versions.ReasonAboveCeiling, wantFallback: map[string]float64{FallbackAboveCeiling: 2},
		},
		{
			name: "unparsable observed Talos is refused", observed: "banana",
			wantErr: versions.ReasonInvalidVersion, wantFallback: map[string]float64{FallbackInvalidVersion: 2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")
			reg := prometheus.NewRegistry()
			metrics := NewRenderMetrics(reg)
			eng.SetRenderMetrics(metrics)
			for i, k := range tt.cpObservedK8 {
				cp := &store.Machine{Name: "cp-" + string(rune('a'+i)), ClusterID: &cluster.ID, Role: "controlplane", ObservedK8sVersion: k}
				if err := s.CreateMachine(ctx, cp); err != nil {
					t.Fatal(err)
				}
			}
			m := &store.Machine{Name: "w1", ClusterID: &cluster.ID, Role: "worker", ObservedTalosVersion: tt.observed}
			if err := s.CreateMachine(ctx, m); err != nil {
				t.Fatal(err)
			}
			if tt.catchupK8s != "" {
				if err := s.UpsertMachineStatus(ctx, &store.MachineStatus{MachineID: m.ID, ClusterID: cluster.ID, CatchupK8sVersion: tt.catchupK8s}); err != nil {
					t.Fatal(err)
				}
			}
			rv, err := eng.RenderVersions(ctx, cluster, m)
			if tt.wantErr != "" {
				var ce *versions.CheckError
				if !errors.As(err, &ce) || ce.Reason != tt.wantErr {
					t.Fatalf("RenderVersions err = %v, want %s", err, tt.wantErr)
				}
				if _, rErr := eng.RenderMachineConfig(ctx, m.ID); rErr == nil {
					t.Fatal("RenderMachineConfig succeeded with a refused observed version")
				}
			} else {
				if err != nil {
					t.Fatalf("RenderVersions: %v", err)
				}
				if rv.Talos != tt.wantTalos || rv.Kubernetes != tt.wantK8s {
					t.Fatalf("rendered %s/%s, want %s/%s", rv.Talos, rv.Kubernetes, tt.wantTalos, tt.wantK8s)
				}
			}
			for reason, want := range tt.wantFallback {
				if got := testutil.ToFloat64(metrics.fallback.WithLabelValues(reason)); got != want {
					t.Fatalf("fallback{%s} = %v, want %v", reason, got, want)
				}
			}
		})
	}
}

// A desired Kubernetes bump must not leak new kubelet images through reconcile before the
// Kubernetes rollout records the new observed version (S-0015 R1).
func TestDesiredKubernetesBumpDoesNotChangeRenderedConfig(t *testing.T) {
	ctx := context.Background()
	s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")
	cp := &store.Machine{Name: "cp-1", ClusterID: &cluster.ID, Role: "controlplane", ObservedTalosVersion: "v1.14.9", ObservedK8sVersion: "v1.33.0"}
	w := &store.Machine{Name: "w-1", ClusterID: &cluster.ID, Role: "worker", ObservedTalosVersion: "v1.14.9"}
	for _, m := range []*store.Machine{cp, w} {
		if err := s.CreateMachine(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	before := map[string]string{}
	for _, m := range []*store.Machine{cp, w} {
		res, err := eng.RenderMachineConfig(ctx, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		before[m.ID] = res.DesiredConfigHash
	}
	cluster.KubernetesVersion = "v1.34.1"
	if err := s.UpdateCluster(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*store.Machine{cp, w} {
		res, err := eng.RenderMachineConfig(ctx, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if res.DesiredConfigHash != before[m.ID] || strings.Contains(string(res.YAML), "kubelet:v1.34.1") {
			t.Fatalf("%s render changed after a desired Kubernetes edit", m.Name)
		}
	}
	// Once the control plane reports the new version, renders follow it.
	cp.ObservedK8sVersion = "v1.34.1"
	if err := s.UpdateMachine(ctx, cp); err != nil {
		t.Fatal(err)
	}
	res, err := eng.RenderMachineConfig(ctx, w.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.YAML), "ghcr.io/siderolabs/kubelet:v1.34.1") {
		t.Fatal("worker render did not follow the observed control-plane Kubernetes version")
	}
}
