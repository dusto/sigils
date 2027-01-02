package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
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

// TestUpgradeFinalizationKeepsSupportedPair covers the other component moving while an
// upgrade runs: the API refuses version edits, and finalization refuses to persist a pair
// the SDK rejects (S-0014 R1).
func TestUpgradeFinalizationKeepsSupportedPair(t *testing.T) {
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
		if err := st.CreateMachine(ctx, &store.Machine{Name: "m-" + name, ClusterID: &c.ID, Role: "controlplane"}); err != nil {
			t.Fatal(err)
		}
		return c
	}

	t.Run("version edit refused while an upgrade runs", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, _ := newTestControlPlane(t, exec)
		c := newCluster(t, st, "inflight")
		ops := sigilsv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL)
		clusters := sigilsv1connect.NewClusterServiceClient(http.DefaultClient, srv.URL)
		if _, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: c.ID, TargetK8SVersion: "v1.37.1"})); err != nil {
			t.Fatalf("UpgradeKubernetes: %v", err)
		}
		_, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, TalosVersion: "v1.13.5"}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		if _, err := clusters.UpdateCluster(ctx, connect.NewRequest(&sigilsv1.UpdateClusterRequest{Id: c.ID, Endpoint: "https://y:6443"})); err != nil {
			t.Fatalf("non-version edit during upgrade: %v", err)
		}
	})

	t.Run("finalization refuses an unsupported pair", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		c := newCluster(t, st, "finalize")
		op := &store.Operation{
			Kind: "UPGRADE_KUBERNETES", ClusterID: c.ID, TargetVersion: "v1.37.1", Status: "RUNNING",
			ExternalExecutionID: "ext-finalize",
			Progress:            map[string]any{"dry_run": false, "previous_version": "v1.36.2"},
		}
		if err := st.CreateOperation(ctx, op); err != nil {
			t.Fatal(err)
		}
		// A concurrent Talos downgrade lands first: v1.13 supports Kubernetes only through v1.36.
		if ok, err := st.CompareAndSwapClusterVersions(ctx, c.ID,
			store.ClusterVersions{Talos: "v1.14.9", Kubernetes: "v1.36.2"}, store.ClusterVersions{Talos: "v1.13.5", Kubernetes: "v1.36.2"}); err != nil || !ok {
			t.Fatalf("CompareAndSwapClusterVersions = %v, %v", ok, err)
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
		if after.TalosVersion != "v1.13.5" || after.KubernetesVersion != "v1.36.2" {
			t.Fatalf("cluster versions = %s/%s, want v1.13.5/v1.36.2", after.TalosVersion, after.KubernetesVersion)
		}
		got, err := st.GetOperation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if applied, _ := got.Progress["version_applied"].(bool); applied {
			t.Fatal("version_applied = true for a rejected pair")
		}
		if reason, _ := got.Progress["version_rejected"].(string); reason == "" {
			t.Fatal("version_rejected not recorded")
		}
		if got.Status != "FAILED" || !strings.Contains(got.ErrorMessage, "unsupported") {
			t.Fatalf("operation = %s (%q), want FAILED naming the unsupported pair", got.Status, got.ErrorMessage)
		}
	})
}

// overlapNodeClient runs onUpgrade once, when the first Talos node upgrade or the upgrade-k8s call starts.
type overlapNodeClient struct {
	recordingNodeClient
	once      sync.Once
	onUpgrade func()
}

func (c *overlapNodeClient) Upgrade(ctx context.Context, addr string, tc []byte, img string) error {
	c.once.Do(c.onUpgrade)
	return c.recordingNodeClient.Upgrade(ctx, addr, tc, img)
}

func (c *overlapNodeClient) UpgradeKubernetes(ctx context.Context, addr string, tc []byte, target string, dryRun bool) error {
	c.once.Do(c.onUpgrade)
	return c.recordingNodeClient.UpgradeKubernetes(ctx, addr, tc, target, dryRun)
}

// watchUntilDone collects every event of an open WatchOperation stream until the server closes it.
func watchUntilDone(t *testing.T, stream *connect.ServerStreamForClient[sigilsv1.WatchOperationResponse]) <-chan []*sigilsv1.OperationEvent {
	t.Helper()
	done := make(chan []*sigilsv1.OperationEvent, 1)
	go func() {
		var evs []*sigilsv1.OperationEvent
		for stream.Receive() {
			evs = append(evs, stream.Msg().GetEvent())
		}
		done <- evs
	}()
	return done
}

// The asynchronous local executor reports through the real API. A Talos upgrade completes when its
// last machine reports, before the executor re-checks the pair; an upgrade-k8s completes only on the
// executor's own report. Either way a rejected pair must fail the operation, record version_rejected,
// and end active watches with FAILED.
func TestLocalUpgradeRejectionFailsOperation(t *testing.T) {
	tests := []struct {
		name          string
		upgrade       func(ctx context.Context, ops sigilsv1connect.OperationsServiceClient, clusterID string) (string, error)
		opKind        string
		concurrent    store.ClusterVersions // the other upgrade that lands while this one runs
		wantPersisted store.ClusterVersions
	}{
		{
			name: "talos downgrade after a concurrent kubernetes upgrade",
			upgrade: func(ctx context.Context, ops sigilsv1connect.OperationsServiceClient, id string) (string, error) {
				r, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: id, TargetTalosVersion: "v1.13.5"}))
				return r.Msg.GetOperation().GetId(), err
			},
			opKind:        "UPGRADE_TALOS",
			concurrent:    store.ClusterVersions{Talos: "v1.14.0", Kubernetes: "v1.37.1"},
			wantPersisted: store.ClusterVersions{Talos: "v1.14.0", Kubernetes: "v1.37.1"},
		},
		{
			name: "kubernetes upgrade after a concurrent talos downgrade",
			upgrade: func(ctx context.Context, ops sigilsv1connect.OperationsServiceClient, id string) (string, error) {
				r, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: id, TargetK8SVersion: "v1.37.1"}))
				return r.Msg.GetOperation().GetId(), err
			},
			opKind:        "UPGRADE_KUBERNETES",
			concurrent:    store.ClusterVersions{Talos: "v1.13.5", Kubernetes: "v1.36.2"},
			wantPersisted: store.ClusterVersions{Talos: "v1.13.5", Kubernetes: "v1.36.2"},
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
				Name: "local-reject", Endpoint: "https://local-reject.internal:6443",
				TalosVersion: "v1.14.0", KubernetesVersion: "v1.36.2", WorkerSelector: map[string]string{"env": "lr"},
			})))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			for i, name := range []string{"lr-cp1", "lr-w1"} {
				mr, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
					Name: name, ManagementAddress: fmt.Sprintf("10.9.0.%d", i+1), ManualLabels: map[string]string{"env": "lr"},
				}))
				if err != nil {
					t.Fatalf("CreateMachine %s: %v", name, err)
				}
				if i == 0 { // upgrade-k8s runs against a control-plane node
					m, err := st.GetMachine(ctx, mr.Msg.GetMachine().GetId())
					if err != nil {
						t.Fatal(err)
					}
					m.Role = "controlplane"
					if err := st.UpdateMachine(ctx, m); err != nil {
						t.Fatal(err)
					}
				}
			}

			// When the upgrade starts on a node: subscribe a watcher (before any completion can be
			// reported), then land the other component's upgrade.
			watched := make(chan (<-chan []*sigilsv1.OperationEvent), 1)
			nodes := &overlapNodeClient{onUpgrade: func() {
				all, err := st.ListOperations(ctx, c.GetId())
				if err != nil {
					t.Errorf("ListOperations: %v", err)
					return
				}
				for _, op := range all {
					if op.Kind != tt.opKind {
						continue
					}
					stream, err := ops.WatchOperation(ctx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: op.ID}))
					if err != nil || !stream.Receive() { // the snapshot: the watcher is subscribed
						t.Errorf("WatchOperation: %v", err)
						return
					}
					watched <- watchUntilDone(t, stream)
				}
				if ok, err := st.CompareAndSwapClusterVersions(ctx, c.GetId(),
					store.ClusterVersions{Talos: "v1.14.0", Kubernetes: "v1.36.2"}, tt.concurrent); err != nil || !ok {
					t.Errorf("concurrent upgrade: %v, %v", ok, err)
				}
			}}
			localExec := local.NewExecutor(st, km, nil, talos.NewEngine(st, km), nodes, func(rCtx context.Context, ev *local.ProgressUpdate) error {
				_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: ev.OperationID, MachineId: ev.MachineID, Status: ev.Status, Step: ev.Step,
					Message: ev.Message, ObservedTalosVersion: ev.ObservedTalosVersion, ErrorMessage: ev.ErrorMessage,
				}))
				return err
			})
			svcs.Operations.SetExecutor(localExec)

			opID, err := tt.upgrade(ctx, ops, c.GetId())
			if err != nil {
				t.Fatalf("upgrade: %v", err)
			}
			var events []*sigilsv1.OperationEvent
			select {
			case evCh := <-watched:
				select {
				case events = <-evCh:
				case <-time.After(10 * time.Second):
					t.Fatal("watch did not end")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("upgrade never reached a node")
			}
			if len(events) == 0 || events[len(events)-1].GetStatus() != "FAILED" {
				t.Fatalf("watch events = %v, want the stream to end with FAILED", events)
			}

			deadline := time.Now().Add(10 * time.Second)
			for {
				s, _ := localExec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: opID})
				if s.GetStatus() != "RUNNING" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("local executor did not finish")
				}
				time.Sleep(10 * time.Millisecond)
			}
			persisted, err := st.GetOperation(ctx, opID)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
			if err != nil {
				t.Fatal(err)
			}
			if persisted.Status != "FAILED" || got.Msg.GetOperation().GetStatus() != "FAILED" {
				t.Fatalf("operation persisted=%s api=%s, want FAILED", persisted.Status, got.Msg.GetOperation().GetStatus())
			}
			if !strings.Contains(persisted.ErrorMessage, "unsupported") {
				t.Fatalf("error = %q, want the unsupported pair", persisted.ErrorMessage)
			}
			if reason, _ := persisted.Progress["version_rejected"].(string); reason == "" {
				t.Fatal("version_rejected not recorded")
			}
			after, err := st.GetCluster(ctx, c.GetId())
			if err != nil {
				t.Fatal(err)
			}
			if after.TalosVersion != tt.wantPersisted.Talos || after.KubernetesVersion != tt.wantPersisted.Kubernetes {
				t.Fatalf("cluster versions = %s/%s, want %s/%s", after.TalosVersion, after.KubernetesVersion, tt.wantPersisted.Talos, tt.wantPersisted.Kubernetes)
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
			before := exec.startCalls.Load()
			var (
				op  *sigilsv1.Operation
				err error
			)
			if tt.upgradeTalos != "" {
				var r *connect.Response[sigilsv1.UpgradeTalosResponse]
				if r, err = ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: c.ID, TargetTalosVersion: tt.upgradeTalos})); err == nil {
					op = r.Msg.GetOperation()
				}
			} else {
				var r *connect.Response[sigilsv1.UpgradeKubernetesResponse]
				if r, err = ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: c.ID, TargetK8SVersion: tt.upgradeK8s})); err == nil {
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
