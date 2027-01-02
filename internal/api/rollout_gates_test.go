package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/store"
)

// TestUpdateClusterChecksObservedVersions covers the desired-edit gates (§2a): path checks run
// against the lowest observed version, an SDK-valid order must exist when both components
// change, and recorded artifact data that proves a required extension absent rejects the edit
// (S-0014 R2, S-0015 R6, S-0015 R7).
func TestUpdateClusterChecksObservedVersions(t *testing.T) {
	ctx := context.Background()
	type machine struct {
		name, role, talos, k8s string
	}
	tests := []struct {
		name       string
		desired    [2]string // stored talos, k8s
		machines   []machine
		extension  string   // required by a cluster-scoped rule
		artifacts  []string // recorded extensions for the target (nil: no data)
		edit       [2]string
		wantCode   connect.Code
		wantReason string
	}{
		{
			name:    "minor skip from the lowest observed machine",
			desired: [2]string{"v1.13.5", "v1.34.1"},
			machines: []machine{
				{"cp", "controlplane", "v1.13.5", "v1.34.1"}, {"w-behind", "worker", "v1.12.4", ""},
			},
			edit: [2]string{"v1.14.9", ""}, wantCode: connect.CodeInvalidArgument, wantReason: "must not skip minor versions",
		},
		{
			name:    "a lagging machine being caught up does not lower the baseline",
			desired: [2]string{"v1.14.0", "v1.34.1"},
			machines: []machine{
				{"cp", "controlplane", "v1.14.0", "v1.34.1"}, {"w-lagging", "worker", "v1.12.4", ""},
			},
			edit: [2]string{"v1.14.9", ""},
		},
		{
			name:     "kubernetes minor skip from the observed control plane",
			desired:  [2]string{"v1.14.9", "v1.36.2"},
			machines: []machine{{"cp", "controlplane", "v1.14.9", "v1.35.2"}},
			edit:     [2]string{"", "v1.37.1"}, wantCode: connect.CodeInvalidArgument, wantReason: "must not skip minor versions",
		},
		{
			name:     "both change and kubernetes must go first",
			desired:  [2]string{"v1.13.5", "v1.31.4"},
			machines: []machine{{"cp", "controlplane", "v1.13.5", "v1.31.4"}},
			edit:     [2]string{"v1.14.9", "v1.32.3"},
		},
		{
			name:      "a required extension proven absent rejects the edit",
			desired:   [2]string{"v1.14.0", "v1.34.1"},
			machines:  []machine{{"cp", "controlplane", "v1.14.0", "v1.34.1"}},
			extension: "siderolabs/nvidia-container-toolkit", artifacts: []string{"siderolabs/iscsi-tools"},
			edit: [2]string{"v1.14.9", ""}, wantCode: connect.CodeFailedPrecondition, wantReason: "missing_extension",
		},
		{
			name:      "no artifact data yet is accepted",
			desired:   [2]string{"v1.14.0", "v1.34.1"},
			machines:  []machine{{"cp", "controlplane", "v1.14.0", "v1.34.1"}},
			extension: "siderolabs/nvidia-container-toolkit",
			edit:      [2]string{"v1.14.9", ""},
		},
		{
			name:      "a published extension passes",
			desired:   [2]string{"v1.14.0", "v1.34.1"},
			machines:  []machine{{"cp", "controlplane", "v1.14.0", "v1.34.1"}},
			extension: "siderolabs/nvidia-container-toolkit", artifacts: []string{"siderolabs/nvidia-container-toolkit"},
			edit: [2]string{"v1.14.9", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, _, srv, _ := newTestControlPlane(t, &spyExecutor{status: "RUNNING"})
			c := &store.Cluster{Name: "gates", Endpoint: "https://gates:6443", TalosVersion: tt.desired[0], KubernetesVersion: tt.desired[1],
				SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			for _, m := range tt.machines {
				if err := st.CreateMachine(ctx, &store.Machine{Name: m.name, ClusterID: &c.ID, Role: m.role,
					ObservedTalosVersion: m.talos, ObservedK8sVersion: m.k8s}); err != nil {
					t.Fatal(err)
				}
			}
			if tt.extension != "" {
				if err := st.CreateSchematicRule(ctx, &store.SchematicRule{Name: "gpu", ScopeKind: "cluster", ClusterID: &c.ID,
					SchematicID: "gpu-schematic", Extensions: []string{tt.extension}}); err != nil {
					t.Fatal(err)
				}
			}
			if tt.artifacts != nil {
				if _, err := st.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: tt.edit[0], Minor: "1.14", Source: store.ReleaseSourceManual}); err != nil {
					t.Fatal(err)
				}
				var arts []store.ReleaseArtifact
				for _, a := range tt.artifacts {
					arts = append(arts, store.ReleaseArtifact{Kind: store.ArtifactKindExtension, Name: a})
				}
				if err := st.ReplaceTalosReleaseArtifacts(ctx, tt.edit[0], arts); err != nil {
					t.Fatal(err)
				}
			}
			cli := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)
			_, err := cli.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, TalosVersion: tt.edit[0], KubernetesVersion: tt.edit[1]}))
			if tt.wantCode == 0 {
				if err != nil {
					t.Fatalf("UpdateCluster: %v", err)
				}
				return
			}
			if connect.CodeOf(err) != tt.wantCode || !strings.Contains(err.Error(), tt.wantReason) {
				t.Fatalf("UpdateCluster = %v, want %v naming %s", err, tt.wantCode, tt.wantReason)
			}
			after, _ := st.GetCluster(ctx, c.ID)
			if after.TalosVersion != tt.desired[0] || after.KubernetesVersion != tt.desired[1] {
				t.Fatalf("rejected edit persisted %s/%s", after.TalosVersion, after.KubernetesVersion)
			}
		})
	}
}

func TestSchematicRuleWritesCheckArtifacts(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, &spyExecutor{status: "RUNNING"})
	c := &store.Cluster{Name: "rules", Endpoint: "https://rules:6443", TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
		SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateMachine(ctx, &store.Machine{Name: "gpu-1", ClusterID: &c.ID, Role: "worker", ManualLabels: map[string]string{"gpu": "true"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: "v1.14.9", Minor: "1.14", Source: store.ReleaseSourceManual}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceTalosReleaseArtifacts(ctx, "v1.14.9", []store.ReleaseArtifact{
		{Kind: store.ArtifactKindExtension, Name: "siderolabs/iscsi-tools"}, {Kind: store.ArtifactKindOverlay, Name: "rpi_generic"},
	}); err != nil {
		t.Fatal(err)
	}
	cli := sigilsv1connect.NewSchematicServiceClient(http.DefaultClient, srv.URL)
	tests := []struct {
		name       string
		extensions []string
		overlay    string
		wantErr    string
	}{
		{name: "missing extension", extensions: []string{"siderolabs/nvidia-container-toolkit"}, wantErr: `extension "siderolabs/nvidia-container-toolkit" not published for Talos v1.14.9`},
		{name: "missing overlay", overlay: "rock5b", wantErr: `overlay "rock5b"`},
		{name: "published artifacts", extensions: []string{"siderolabs/iscsi-tools"}, overlay: "rpi_generic"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := cli.CreateSchematicRule(ctx, connect.NewRequest(&sigilsv1.CreateSchematicRuleRequest{
				Name: "gpu-" + strings.ReplaceAll(tt.name, " ", "-"), ScopeKind: "label_selector", Selector: map[string]string{"gpu": "true"},
				SchematicId: "gpu-schematic", Extensions: tt.extensions, Overlay: tt.overlay,
			}))
			if tt.wantErr == "" {
				if err != nil || len(resp.Msg.GetRule().GetExtensions()) != len(tt.extensions) {
					t.Fatalf("CreateSchematicRule = %v, %v", resp, err)
				}
				return
			}
			if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), "gpu-1") {
				t.Fatalf("CreateSchematicRule = %v, want FailedPrecondition naming gpu-1 and %s", err, tt.wantErr)
			}
			rules, _ := st.ListSchematicRules(ctx)
			for _, r := range rules {
				if r.Name == "gpu-"+strings.ReplaceAll(tt.name, " ", "-") {
					t.Fatal("rejected rule was persisted")
				}
			}
		})
	}
}
