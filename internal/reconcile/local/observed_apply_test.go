package local

import (
	"context"
	"path/filepath"
	"testing"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// Applying config after a desired bump records the versions the config was rendered with (the
// machine's observed ones), never the desired ones: a re-apply must not make an un-upgraded node
// look upgraded (S-0015 R1).
func TestApplyRecordsRenderedVersions(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name        string
		observed    string // machine observed Talos before the apply
		wantTalos   string
		wantK8s     string
		viaExecutor bool
	}{
		{name: "reconcile apply keeps observed Talos and records rendered Kubernetes", observed: "v1.14.2", wantTalos: "v1.14.2", wantK8s: "v1.33.0"},
		{name: "executor apply keeps observed Talos", observed: "v1.14.2", wantTalos: "v1.14.2", wantK8s: "v1.33.0", viaExecutor: true},
		{name: "first apply seeds Talos from the desired fallback", wantTalos: "v1.14.9", wantK8s: "v1.33.0", viaExecutor: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "apply.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			km, _ := sigilscrypto.NewEphemeralKeyManager()
			eng := talos.NewEngine(st, km)
			b, _ := talos.GenerateSecretsBundle("v1.14.0")
			enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
			c := &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.2", KubernetesVersion: "v1.33.0",
				ReconcilePolicy: "auto", SecretsBundleEnc: enc, SecretsNonce: nonce, SecretsKeyID: keyID}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			cp := &store.Machine{Name: "cp-1", ClusterID: &c.ID, Role: "controlplane", ManagementAddress: "10.0.0.1",
				ObservedTalosVersion: tt.observed, ObservedK8sVersion: "v1.33.0", SyncStatus: "in_sync"}
			if err := st.CreateMachine(ctx, cp); err != nil {
				t.Fatal(err)
			}
			// IaC bumps both desired versions; nothing is upgraded yet.
			c.TalosVersion, c.KubernetesVersion = "v1.14.9", "v1.34.1"
			if err := st.UpdateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			var reported *ProgressUpdate
			fake := &fakeNodeClient{}
			exec := NewExecutor(st, km, nil, eng, fake, func(_ context.Context, ev *ProgressUpdate) error {
				if ev.MachineID != "" && ev.Status == "SUCCEEDED" {
					reported = ev
				}
				return nil
			})
			exec.SetSyncMode(true)
			if tt.viaExecutor {
				op := &store.Operation{Kind: "APPLY_CONFIG", ClusterID: c.ID, MachineIDs: []string{cp.ID}, Status: "RUNNING",
					Progress: map[string]any{"machine_states": map[string]any{cp.ID: "PENDING"}}}
				if err := st.CreateOperation(ctx, op); err != nil {
					t.Fatal(err)
				}
				// The API claims the machine for the operation before the executor runs.
				claimed, _ := st.GetMachine(ctx, cp.ID)
				claimed.SyncStatus, claimed.ApplyingOwner = "applying", store.ApplyOwnerOperation(op.ID)
				if err := st.UpdateMachine(ctx, claimed); err != nil {
					t.Fatal(err)
				}
				if _, err := exec.StartOperation(ctx, &pluginv1.StartOperationRequest{OperationId: op.ID, Kind: "APPLY_CONFIG", ClusterId: c.ID, MachineIds: []string{cp.ID}}); err != nil {
					t.Fatal(err)
				}
				if reported == nil {
					t.Fatal("executor did not report success")
				}
				if reported.ObservedK8sVersion != tt.wantK8s || (tt.observed == "" && reported.ObservedTalosVersion != tt.wantTalos) || (tt.observed != "" && reported.ObservedTalosVersion != "") {
					t.Fatalf("reported observed talos=%q k8s=%q, want talos=%q k8s=%q", reported.ObservedTalosVersion, reported.ObservedK8sVersion, tt.wantTalos, tt.wantK8s)
				}
				return
			}
			fresh, _ := st.GetMachine(ctx, cp.ID)
			fresh.SyncStatus = "out_of_sync"
			_ = st.UpdateMachine(ctx, fresh)
			ctrl := NewReconcileController(st, eng, fake, exec)
			if _, err := ctrl.ReconcileMachineOnce(ctx, cp.ID); err != nil {
				t.Fatalf("ReconcileMachineOnce: %v", err)
			}
			got, _ := st.GetMachine(ctx, cp.ID)
			if got.ObservedTalosVersion != tt.wantTalos || got.ObservedK8sVersion != tt.wantK8s {
				t.Fatalf("observed after apply = %s/%s, want %s/%s", got.ObservedTalosVersion, got.ObservedK8sVersion, tt.wantTalos, tt.wantK8s)
			}
		})
	}
}
