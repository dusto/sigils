package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions/catalog"
)

func insertReleases(t *testing.T, st store.Store, source, kind string, vs ...string) {
	t.Helper()
	for _, v := range vs {
		r, err := catalog.NewRelease(kind, v, source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.InsertRelease(context.Background(), r); err != nil {
			t.Fatalf("InsertRelease %s: %v", v, err)
		}
	}
}

func created(r *connect.Response[sigilsv1.CreateClusterResponse], err error) (*sigilsv1.Cluster, error) {
	if err != nil {
		return nil, err
	}
	return r.Msg.GetCluster(), nil
}

func imported(r *connect.Response[sigilsv1.ImportClusterResponse], err error) (*sigilsv1.Cluster, error) {
	if err != nil {
		return nil, err
	}
	return r.Msg.GetCluster(), nil
}

func TestCreateImportUpdateClusterVersionChecks(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, nil)
	insertReleases(t, st, store.ReleaseSourceSync, store.ReleaseKindTalos, "v1.13.5", "v1.14.2", "v1.14.9", "v1.15.0")
	insertReleases(t, st, store.ReleaseSourceSync, store.ReleaseKindKubernetes, "v1.35.4", "v1.36.2", "v1.37.1")
	cli := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)

	bundle, err := talos.GenerateSecretsBundle("v1.14.9")
	if err != nil {
		t.Fatal(err)
	}
	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		call      func(name string) (*sigilsv1.Cluster, error)
		wantCode  connect.Code
		wantTalos string
		wantK8s   string
	}{
		{
			name: "create without versions uses the latest default",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return created(cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: name, Endpoint: "https://x:6443"})))
			},
			wantTalos: "v1.14.9", wantK8s: "v1.37.1",
		},
		{
			name: "create with only talos picks newest compatible kubernetes",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return created(cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: name, Endpoint: "https://x:6443", TalosVersion: "1.13.5"})))
			},
			wantTalos: "v1.13.5", wantK8s: "v1.36.2",
		},
		{
			name: "create with only kubernetes picks newest talos",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return created(cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: name, Endpoint: "https://x:6443", KubernetesVersion: "v1.35.4"})))
			},
			wantTalos: "v1.14.9", wantK8s: "v1.35.4",
		},
		{
			name: "create rejects an unsupported pair",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return created(cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: name, Endpoint: "https://x:6443", TalosVersion: "v1.14.9", KubernetesVersion: "v1.31.0"})))
			},
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name: "create rejects talos above the SDK ceiling",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return created(cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: name, Endpoint: "https://x:6443", TalosVersion: "v1.15.0", KubernetesVersion: "v1.37.1"})))
			},
			wantCode: connect.CodeFailedPrecondition,
		},
		{
			name: "create rejects an unknown patch in a synced minor",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return created(cli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{Name: name, Endpoint: "https://x:6443", TalosVersion: "v1.14.99", KubernetesVersion: "v1.37.1"})))
			},
			wantCode: connect.CodeFailedPrecondition,
		},
		{
			name: "import resolves missing versions",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return imported(cli.ImportCluster(ctx, connect.NewRequest(&sigilsv1.ImportClusterRequest{Name: name, Endpoint: "https://x:6443", SecretsBundleJson: bundleJSON})))
			},
			wantTalos: "v1.14.9", wantK8s: "v1.37.1",
		},
		{
			name: "import rejects an unsupported pair",
			call: func(name string) (*sigilsv1.Cluster, error) {
				return imported(cli.ImportCluster(ctx, connect.NewRequest(&sigilsv1.ImportClusterRequest{
					Name: name, Endpoint: "https://x:6443", SecretsBundleJson: bundleJSON, TalosVersion: "v1.13.5", KubernetesVersion: "v1.37.1",
				})))
			},
			wantCode: connect.CodeInvalidArgument,
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := "c" + string(rune('a'+i))
			got, err := tt.call(name)
			if tt.wantCode != 0 {
				if connect.CodeOf(err) != tt.wantCode {
					t.Fatalf("code = %v (%v), want %v", connect.CodeOf(err), err, tt.wantCode)
				}
				if _, gErr := st.GetClusterByName(ctx, name); gErr == nil {
					t.Fatalf("rejected request persisted cluster %s", name)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.GetTalosVersion() != tt.wantTalos || got.GetKubernetesVersion() != tt.wantK8s {
				t.Fatalf("versions = %s/%s, want %s/%s", got.GetTalosVersion(), got.GetKubernetesVersion(), tt.wantTalos, tt.wantK8s)
			}
		})
	}

}

func TestUpdateClusterKeepsSupportedPair(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, nil)
	insertReleases(t, st, store.ReleaseSourceSync, store.ReleaseKindTalos, "v1.13.5", "v1.14.9")
	insertReleases(t, st, store.ReleaseSourceSync, store.ReleaseKindKubernetes, "v1.36.2", "v1.37.1")
	cli := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)

	tests := []struct {
		name     string
		req      *sigilsv1.UpdateClusterRequest
		wantCode connect.Code
		wantK8s  string
	}{
		{name: "kubernetes out of range", req: &sigilsv1.UpdateClusterRequest{KubernetesVersion: "v1.31.0"}, wantCode: connect.CodeInvalidArgument, wantK8s: "v1.37.1"},
		{name: "talos too old for current kubernetes", req: &sigilsv1.UpdateClusterRequest{TalosVersion: "v1.13.5"}, wantCode: connect.CodeInvalidArgument, wantK8s: "v1.37.1"},
		{name: "supported kubernetes normalized", req: &sigilsv1.UpdateClusterRequest{KubernetesVersion: "1.36.2"}, wantK8s: "v1.36.2"},
		{name: "unrelated field skips version checks", req: &sigilsv1.UpdateClusterRequest{Endpoint: "https://y:6443"}, wantK8s: "v1.37.1"},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &store.Cluster{
				Name: "keep-" + string(rune('a'+i)), Endpoint: "https://x:6443",
				TalosVersion: "v1.14.9", KubernetesVersion: "v1.37.1",
				SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1",
			}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			tt.req.Id = c.ID
			_, err := cli.UpdateCluster(ctx, connect.NewRequest(tt.req))
			if connect.CodeOf(err) != tt.wantCode && (tt.wantCode != 0 || err != nil) {
				t.Fatalf("code = %v (%v), want %v", connect.CodeOf(err), err, tt.wantCode)
			}
			after, err := st.GetCluster(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if after.KubernetesVersion != tt.wantK8s || after.TalosVersion != "v1.14.9" {
				t.Fatalf("cluster versions = %s/%s, want v1.14.9/%s", after.TalosVersion, after.KubernetesVersion, tt.wantK8s)
			}
		})
	}
}

// TestVersionEditsDuringUpgrades covers desired edits while an upgrade runs: they are accepted
// (render follows observed versions, S-0015 R1), and finalization records observed state only.
func TestVersionEditsDuringUpgrades(t *testing.T) {
	ctx := context.Background()

	newCluster := func(t *testing.T, st store.Store, name string) *store.Cluster {
		t.Helper()
		c := &store.Cluster{
			Name: name, Endpoint: "https://x:6443",
			TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2",
			SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1",
		}
		if err := st.CreateCluster(ctx, c); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateMachine(ctx, &store.Machine{Name: "m-" + name, ClusterID: &c.ID, Role: "controlplane", ObservedTalosVersion: "v1.14.9"}); err != nil {
			t.Fatal(err)
		}
		return c
	}

	t.Run("version edit accepted while an upgrade runs", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, _ := newTestControlPlane(t, exec)
		c := newCluster(t, st, "inflight")
		ops := sigilsv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL)
		clusters := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)
		if _, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: c.ID, TargetK8SVersion: "v1.37.1", Hold: true})); err != nil {
			t.Fatalf("UpgradeKubernetes: %v", err)
		}
		resp, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, TalosVersion: "v1.13.5"}))
		if err != nil || resp.Msg.GetCluster().GetTalosVersion() != "v1.13.5" {
			t.Fatalf("UpdateCluster during an upgrade = %v, %v; want the edit accepted", resp, err)
		}
		if _, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, Endpoint: "https://y:6443"})); err != nil {
			t.Fatalf("non-version edit during upgrade: %v", err)
		}
	})

	t.Run("finalization records observed Kubernetes and never writes desired", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		c := newCluster(t, st, "finalize")
		var ids []string
		for _, name := range []string{"fin-cp", "fin-w"} {
			m := &store.Machine{Name: name, ClusterID: &c.ID, Role: "worker", ObservedK8sVersion: "v1.36.2"}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, m.ID)
		}
		op := &store.Operation{
			Kind: "UPGRADE_KUBERNETES", ClusterID: c.ID, TargetVersion: "v1.37.1", Status: "RUNNING", MachineIDs: ids,
			ExternalExecutionID: "ext-finalize",
			Progress:            map[string]any{"dry_run": false, "previous_version": "v1.36.2"},
		}
		if err := st.CreateOperation(ctx, op); err != nil {
			t.Fatal(err)
		}
		ops := sigilsv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL)
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: op.ID, Status: "SUCCEEDED", Step: "upgrade_k8s", ObservedK8SVersion: "v1.37.1",
		})); err != nil {
			t.Fatalf("ReportOperationProgress: %v", err)
		}
		after, err := st.GetCluster(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if after.TalosVersion != c.TalosVersion || after.KubernetesVersion != c.KubernetesVersion {
			t.Fatalf("cluster versions = %s/%s, want the desired %s/%s untouched", after.TalosVersion, after.KubernetesVersion, c.TalosVersion, c.KubernetesVersion)
		}
		for _, id := range ids {
			m, _ := st.GetMachine(ctx, id)
			if m.ObservedK8sVersion != "v1.37.1" {
				t.Fatalf("machine %s observed_k8s_version = %q, want v1.37.1", m.Name, m.ObservedK8sVersion)
			}
		}
		got, err := st.GetOperation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != "SUCCEEDED" {
			t.Fatalf("operation = %s (%q), want SUCCEEDED", got.Status, got.ErrorMessage)
		}
		if _, ok := got.Progress["version_rejected"]; ok {
			t.Fatal("finalization still records version_rejected")
		}
	})
}

// The asynchronous local executor reports through the real API. Finished Talos and Kubernetes
// upgrades record observed versions only and never write the cluster's desired versions
// (S-0015 R1); active watches end with the operation's own SUCCEEDED status.
func TestLocalUpgradeRecordsObservedOnly(t *testing.T) {
	tests := []struct {
		name    string
		upgrade func(ctx context.Context, ops sigilsv1connect.OperationsServiceClient, clusterID string) (string, error)
		check   func(t *testing.T, m *store.Machine)
	}{
		{
			name: "talos upgrade records each machine's observed version",
			upgrade: func(ctx context.Context, ops sigilsv1connect.OperationsServiceClient, id string) (string, error) {
				r, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: id, TargetTalosVersion: "v1.14.1", Hold: true}))
				return r.Msg.GetOperation().GetId(), err
			},
			check: func(t *testing.T, m *store.Machine) {
				t.Helper()
				if m.ObservedTalosVersion != "v1.14.1" {
					t.Fatalf("%s observed_talos_version = %q, want v1.14.1", m.Name, m.ObservedTalosVersion)
				}
			},
		},
		{
			name: "kubernetes upgrade records observed kubernetes on every machine",
			upgrade: func(ctx context.Context, ops sigilsv1connect.OperationsServiceClient, id string) (string, error) {
				r, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: id, TargetK8SVersion: "v1.37.1", Hold: true}))
				return r.Msg.GetOperation().GetId(), err
			},
			check: func(t *testing.T, m *store.Machine) {
				t.Helper()
				if m.ObservedK8sVersion != "v1.37.1" {
					t.Fatalf("%s observed_k8s_version = %q, want v1.37.1", m.Name, m.ObservedK8sVersion)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st, km, srv, svcs := newTestControlPlane(t, nil)
			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

			c, err := created(clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name: "local-observed", Endpoint: "https://local-observed.internal:6443",
				TalosVersion: "v1.14.0", KubernetesVersion: "v1.36.2", WorkerSelector: map[string]string{"env": "lo"},
			})))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			var ids []string
			for i, name := range []string{"lo-cp1", "lo-w1"} {
				mr, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
					Name: name, ManagementAddress: fmt.Sprintf("10.9.0.%d", i+1), ManualLabels: map[string]string{"env": "lo"},
				}))
				if err != nil {
					t.Fatalf("CreateMachine %s: %v", name, err)
				}
				ids = append(ids, mr.Msg.GetMachine().GetId())
				m, err := st.GetMachine(ctx, mr.Msg.GetMachine().GetId())
				if err != nil {
					t.Fatal(err)
				}
				m.ObservedTalosVersion = "v1.14.0"
				if i == 0 { // upgrade-k8s runs against a control-plane node
					m.Role = "controlplane"
				}
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatal(err)
				}
			}
			localExec := local.NewExecutor(st, km, nil, talos.NewEngine(st, km), &recordingNodeClient{}, func(rCtx context.Context, ev *local.ProgressUpdate) error {
				_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: ev.OperationID, MachineId: ev.MachineID, Status: ev.Status, Step: ev.Step,
					Message: ev.Message, ObservedTalosVersion: ev.ObservedTalosVersion, ErrorMessage: ev.ErrorMessage,
				}))
				return err
			})
			svcs.Operations.SetExecutor(localExec)

			if _, err := tt.upgrade(ctx, ops, c.GetId()); err != nil {
				t.Fatalf("upgrade: %v", err)
			}
			// Each finished wave nudges the rollout to its next wave until it succeeds.
			deadline := time.Now().Add(10 * time.Second)
			for {
				rs, err := st.ListRollouts(ctx, store.RolloutFilter{ClusterID: c.GetId()})
				if err != nil {
					t.Fatal(err)
				}
				if len(rs) == 1 && rs[0].State == store.RolloutSucceeded {
					break
				}
				if time.Now().After(deadline) || (len(rs) == 1 && store.IsTerminalRolloutState(rs[0].State)) {
					t.Fatalf("rollouts = %+v, want one succeeded rollout", rs)
				}
				time.Sleep(10 * time.Millisecond)
			}
			after, err := st.GetCluster(ctx, c.GetId())
			if err != nil {
				t.Fatal(err)
			}
			if after.TalosVersion != "v1.14.0" || after.KubernetesVersion != "v1.36.2" {
				t.Fatalf("cluster versions = %s/%s, want the desired v1.14.0/v1.36.2 untouched", after.TalosVersion, after.KubernetesVersion)
			}
			for _, id := range ids {
				m, err := st.GetMachine(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				tt.check(t, m)
			}
		})
	}
}

func TestUpgradeVersionChecksRunBeforePlanning(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	st, _, srv, _ := newTestControlPlane(t, exec)
	insertReleases(t, st, store.ReleaseSourceSync, store.ReleaseKindTalos, "v1.13.5", "v1.14.2", "v1.14.9")
	ops := sigilsv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL)

	tests := []struct {
		name         string
		clusterTalos string
		clusterK8s   string
		upgradeTalos string
		upgradeK8s   string
		wantCode     connect.Code
		wantTarget   string
	}{
		{name: "talos patch upgrade", clusterTalos: "v1.14.2", clusterK8s: "v1.35.0", upgradeTalos: "1.14.9", wantTarget: "v1.14.9"},
		{name: "talos one minor", clusterTalos: "v1.13.5", clusterK8s: "v1.36.2", upgradeTalos: "v1.14.9", wantTarget: "v1.14.9"},
		{name: "talos minor skip", clusterTalos: "v1.12.4", clusterK8s: "v1.34.0", upgradeTalos: "v1.14.9", wantCode: connect.CodeInvalidArgument},
		{name: "talos needs kubernetes first", clusterTalos: "v1.13.5", clusterK8s: "v1.31.4", upgradeTalos: "v1.14.9", wantCode: connect.CodeFailedPrecondition},
		{name: "talos above ceiling", clusterTalos: "v1.14.9", clusterK8s: "v1.37.1", upgradeTalos: "v1.15.0", wantCode: connect.CodeFailedPrecondition},
		{name: "talos unknown patch in synced minor", clusterTalos: "v1.14.2", clusterK8s: "v1.35.0", upgradeTalos: "v1.14.7", wantCode: connect.CodeFailedPrecondition},
		{name: "kubernetes one minor", clusterTalos: "v1.14.9", clusterK8s: "v1.36.2", upgradeK8s: "v1.37.1", wantTarget: "v1.37.1"},
		{name: "kubernetes minor skip", clusterTalos: "v1.14.9", clusterK8s: "v1.34.0", upgradeK8s: "v1.36.0", wantCode: connect.CodeInvalidArgument},
		{name: "kubernetes downgrade", clusterTalos: "v1.14.9", clusterK8s: "v1.36.0", upgradeK8s: "v1.35.9", wantCode: connect.CodeInvalidArgument},
		{name: "kubernetes needs talos first", clusterTalos: "v1.13.5", clusterK8s: "v1.36.2", upgradeK8s: "v1.37.1", wantCode: connect.CodeFailedPrecondition},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &store.Cluster{
				Name: "up-" + string(rune('a'+i)), Endpoint: "https://x:6443",
				TalosVersion: tt.clusterTalos, KubernetesVersion: tt.clusterK8s,
				SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1",
			}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			// A machine observing the cluster's versions, so the rollout has a wave to dispatch.
			if err := st.CreateMachine(ctx, &store.Machine{Name: "cp-" + c.Name, ClusterID: &c.ID, Role: "controlplane",
				ObservedTalosVersion: tt.clusterTalos, ObservedK8sVersion: tt.clusterK8s}); err != nil {
				t.Fatal(err)
			}
			before := exec.startCalls.Load()
			var (
				op  *sigilsv1.Operation
				err error
			)
			if tt.upgradeTalos != "" {
				var r *connect.Response[sigilsv1.UpgradeTalosResponse]
				if r, err = ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: c.ID, TargetTalosVersion: tt.upgradeTalos, Hold: true})); err == nil {
					op = r.Msg.GetOperation()
				}
			} else {
				var r *connect.Response[sigilsv1.UpgradeKubernetesResponse]
				if r, err = ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: c.ID, TargetK8SVersion: tt.upgradeK8s, Hold: true})); err == nil {
					op = r.Msg.GetOperation()
				}
			}
			opsList, lErr := st.ListOperations(ctx, c.ID)
			if lErr != nil {
				t.Fatal(lErr)
			}
			if tt.wantCode != 0 {
				if connect.CodeOf(err) != tt.wantCode {
					t.Fatalf("code = %v (%v), want %v", connect.CodeOf(err), err, tt.wantCode)
				}
				if len(opsList) != 0 || exec.startCalls.Load() != before {
					t.Fatalf("rejected upgrade created %d operations / dispatched %d", len(opsList), exec.startCalls.Load()-before)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if op.GetTargetVersion() != tt.wantTarget || len(opsList) != 1 {
				t.Fatalf("operation target = %q (ops %d), want %q", op.GetTargetVersion(), len(opsList), tt.wantTarget)
			}
		})
	}
}

func TestUpdateClusterVersionEditsWithAssignedMachines(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, nil)
	cli := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)

	tests := []struct {
		name      string
		assigned  bool
		req       *sigilsv1.UpdateClusterRequest
		wantCode  connect.Code
		wantTalos string
		wantK8s   string
	}{
		{name: "talos minor skip", assigned: true, req: &sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9"}, wantCode: connect.CodeInvalidArgument},
		{name: "kubernetes minor skip", assigned: true, req: &sigilsv1.UpdateClusterRequest{KubernetesVersion: "v1.35.2"}, wantCode: connect.CodeInvalidArgument},
		{
			name: "both edited checks kubernetes against the original talos", assigned: true,
			req:      &sigilsv1.UpdateClusterRequest{TalosVersion: "v1.13.5", KubernetesVersion: "v1.35.2"},
			wantCode: connect.CodeInvalidArgument,
		},
		{name: "talos one minor", assigned: true, req: &sigilsv1.UpdateClusterRequest{TalosVersion: "v1.13.5"}, wantTalos: "v1.13.5", wantK8s: "v1.33.0"},
		{name: "empty cluster may retarget", req: &sigilsv1.UpdateClusterRequest{TalosVersion: "v1.14.9", KubernetesVersion: "v1.35.2"}, wantTalos: "v1.14.9", wantK8s: "v1.35.2"},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &store.Cluster{
				Name: "edit-" + string(rune('a'+i)), Endpoint: "https://x:6443",
				TalosVersion: "v1.12.4", KubernetesVersion: "v1.33.0",
				SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1",
			}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			if tt.assigned {
				m := &store.Machine{Name: "m-" + c.Name, ClusterID: &c.ID, Role: "controlplane"}
				if err := st.CreateMachine(ctx, m); err != nil {
					t.Fatal(err)
				}
			}
			tt.req.Id = c.ID
			_, err := cli.UpdateCluster(ctx, connect.NewRequest(tt.req))
			wantTalos, wantK8s := tt.wantTalos, tt.wantK8s
			if tt.wantCode != 0 {
				if connect.CodeOf(err) != tt.wantCode {
					t.Fatalf("code = %v (%v), want %v", connect.CodeOf(err), err, tt.wantCode)
				}
				wantTalos, wantK8s = c.TalosVersion, c.KubernetesVersion
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			after, err := st.GetCluster(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if after.TalosVersion != wantTalos || after.KubernetesVersion != wantK8s {
				t.Fatalf("cluster versions = %s/%s, want %s/%s", after.TalosVersion, after.KubernetesVersion, wantTalos, wantK8s)
			}
		})
	}
}

func TestRenderRejectsClusterAboveSDKCeiling(t *testing.T) {
	ctx := context.Background()
	st, _, srv, _ := newTestControlPlane(t, nil)
	// As after ImportState from a server built with a newer SDK: the row bypasses API checks.
	c := &store.Cluster{
		Name: "restored", Endpoint: "https://x:6443", TalosVersion: "v1.15.0", KubernetesVersion: "v1.38.0",
		SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1",
	}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatal(err)
	}
	configs := sigilsv1connect.NewConfigServiceClient(http.DefaultClient, srv.URL)
	_, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{ClusterId: c.ID, Role: "controlplane"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("render above ceiling: code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
	}
}
