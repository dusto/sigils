//go:build integration

package talos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	talosmachine "github.com/siderolabs/talos/pkg/machinery/api/machine"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dusto/sigils/cmd"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

// TestSingleNodeMaintenanceBootstrapAndDay2 is Suite 1: one fresh Talos container booted into
// Maintenance Mode, registered + enriched + assigned by selector, provisioned outbound,
// bootstrapped, verified through Sigils-minted credentials, and reconciled Day-2 without reboot.
// It is a standalone multi-step test because each step depends on live state from the last (S-0011 R3).
func TestSingleNodeMaintenanceBootstrapAndDay2(t *testing.T) {
	cfg := LoadConfig(t, 0)
	env := NewEnv(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()

	// 1. Launch one Talos container in Maintenance Mode (S-0007 R1, R2).
	cp := env.Launch(ctx, NodeSpec{Name: "cp-1", Role: "controlplane"})[0]
	env.WaitMaintenance(ctx, cp)

	// 2. Real Sigils with a static-file enricher supplying address, facts, topology, and labels (S-0008 R2).
	inv := WriteStaticInventory(t, map[string]plugin.StaticFileRecord{
		cp.Name: ContainerRecord(env, cp, "site:it-lab / rack:rack-1", map[string]any{"cpu_arch": "amd64"}),
	})
	sig := StartSigils(t, SigilsOptions{
		Store:       cfg.Store,
		PostgresDSN: cfg.PostgresDSN,
		Enrichers:   []inventory.Enricher{plugin.NewStaticFileEnricher("inventory", inv)},
	})

	// CEL LabelRule deriving an auto label from enriched facts (S-0004 R3).
	if _, err := sig.LabelRules.CreateLabelRule(ctx, connect.NewRequest(&sigilsv1.CreateLabelRuleRequest{
		Name:       "platform-from-facts",
		Expression: `facts.platform == "container" ? {"it.sigils.dev/platform": "container"} : {}`,
		Priority:   10,
		Enabled:    true,
	})); err != nil {
		t.Fatalf("CreateLabelRule: %v", err)
	}
	BindContainerCompatPatch(ctx, t, sig, env.Mode)

	// 3. Cluster with selector-driven membership, auto HostnameConfig, and K8s label sync.
	createReq := &sigilsv1.CreateClusterRequest{
		Name:                 "it-smoke-" + env.RunID,
		Endpoint:             ClusterEndpoint(cp),
		ControlplaneSelector: map[string]string{"it-cluster": "smoke", "it-role": "cp"},
		AutoHostnameConfig:   true,
		K8SLabelSync:         &sigilsv1.K8SLabelSyncConfig{Enabled: true},
		ReconcilePolicy:      "auto_no_reboot",
	}
	if env.Mode == NetworkModePortmap {
		createReq.KubeconfigAuthJson = mustJSON(t, store.KubeconfigAuthConfig{ServerURL: KubeServerURL(cp)})
	}
	cResp, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(createReq))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	cluster := cResp.Msg.GetCluster()
	if cluster.GetTalosVersion() != versions.SDKVersion() || cluster.GetKubernetesVersion() != "v"+talosconstants.DefaultKubernetesVersion {
		t.Fatalf("unexpected seeded versions: Talos %s Kubernetes %s", cluster.GetTalosVersion(), cluster.GetKubernetesVersion())
	}
	clusterID := cluster.GetId()

	// 4. Register + enrich the machine.
	uResp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name:         cp.Name,
		Fqdn:         cp.FQDN,
		ProviderType: ProviderType,
		ManualLabels: map[string]string{"it-cluster": "smoke", "it-role": "cp"},
		Enrich:       true,
	}))
	if err != nil {
		t.Fatalf("UpsertMachine: %v", err)
	}
	m := uResp.Msg.GetMachine()
	machineID := m.GetId()
	if m.GetClusterId() != clusterID || m.GetRole() != "controlplane" {
		t.Fatalf("selector assignment: got cluster=%q role=%q, want %q/controlplane", m.GetClusterId(), m.GetRole(), clusterID)
	}
	if m.GetManagementAddress() != cp.MgmtAddr || m.GetProvisioningState() != "enriched" {
		t.Fatalf("enrichment: got mgmt=%q state=%q, want %q/enriched", m.GetManagementAddress(), m.GetProvisioningState(), cp.MgmtAddr)
	}
	for k, want := range map[string]string{RuntimeLabel: RuntimeValue, "it.sigils.dev/platform": "container"} {
		if got := m.GetAutoLabels()[k]; got != want {
			t.Fatalf("auto label %s = %q, want %q (auto_labels=%v)", k, got, want, m.GetAutoLabels())
		}
	}
	if m.GetTopologyNodeId() == "" {
		t.Fatal("enrichment did not auto-vivify the topology path (S-0004 R1)")
	}

	// 5. Outbound Maintenance Mode apply (S-0007 R1).
	aResp, err := sig.Operations.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId:               machineID,
		InsecureMaintenanceMode: true,
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig: %v", err)
	}
	sig.RequireSucceeded(ctx, t, aResp.Msg.GetOperation().GetId(), 3*time.Minute)
	m = getMachine(ctx, t, sig, machineID)
	if m.GetSyncStatus() != "in_sync" || m.GetAppliedConfigHash() == "" || m.GetAppliedConfigHash() != m.GetDesiredConfigHash() {
		t.Fatalf("after maintenance apply: sync=%q applied=%q desired=%q", m.GetSyncStatus(), m.GetAppliedConfigHash(), m.GetDesiredConfigHash())
	}
	env.LogStats(ctx, "config-applied")

	// 6. Bootstrap etcd once configured apid accepts cluster mTLS.
	adminTC := sig.MintTalosConfig(ctx, t, clusterID, []string{"os:admin"})
	WaitTalosAPI(ctx, t, adminTC, cp, 5*time.Minute)
	sig.BootstrapCluster(ctx, t, clusterID, machineID, 5*time.Minute)

	// 7. Kubernetes comes up; projected labels (excluding sigils.io/*) land on v1.Node (S-0006 R4).
	kube := sig.MintKube(ctx, t, clusterID, "system:masters")
	nodes, err := kube.WaitNodes(ctx, 12*time.Minute, func(ns []KubeNode) error {
		if len(ns) != 1 {
			return fmt.Errorf("want 1 node, got %d", len(ns))
		}
		if !ns[0].Ready {
			return fmt.Errorf("node %s not Ready", ns[0].Name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	env.LogStats(ctx, "node-ready")
	if got := nodes[0].KubeletVersion; got != cluster.GetKubernetesVersion() {
		t.Fatalf("kubelet version = %q, want default %q", got, cluster.GetKubernetesVersion())
	}
	if nodes[0].Name != cp.Name {
		t.Fatalf("kubernetes node name = %q, want %q from auto HostnameConfig (%s)", nodes[0].Name, cp.Name, cp.FQDN)
	}
	// Talos applies KubeNodeConfig labels asynchronously after node registration.
	wantLabels := map[string]string{"it-cluster": "smoke", "it-role": "cp", "it.sigils.dev/platform": "container"}
	nodes, err = kube.WaitNodes(ctx, 3*time.Minute, func(ns []KubeNode) error {
		for k, want := range wantLabels {
			if got := ns[0].Labels[k]; got != want {
				return fmt.Errorf("v1.Node label %s = %q, want %q (labels=%v)", k, got, want, ns[0].Labels)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	node := nodes[0]
	if _, leaked := node.Labels[RuntimeLabel]; leaked {
		t.Fatalf("sigils.io/* label %s must not be projected onto v1.Node", RuntimeLabel)
	}
	// Label projection merges into the base KubeNodeConfig; the control-plane NoSchedule taint
	// must survive alongside the projected labels.
	taints, err := kube.NodeTaints(ctx, node.Name)
	if err != nil {
		t.Fatalf("NodeTaints: %v", err)
	}
	if !HasTaint(taints, ControlPlaneNoScheduleTaint, "NoSchedule") {
		t.Fatalf("control-plane node %s lost %s:NoSchedule taint (taints=%+v)", node.Name, ControlPlaneNoScheduleTaint, taints)
	}

	// 8. Minted talosconfig RBAC enforced by live apid (S-0002 R4, S-0009 R2).
	t.Run("talosconfig os:admin", func(t *testing.T) {
		cli, err := DialTalos(ctx, adminTC, cp.MgmtAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cli.Close() }()
		ver, err := cli.Version(ctx)
		if err != nil {
			t.Fatalf("Version: %v", err)
		}
		if got := ver.GetMessages()[0].GetVersion().GetTag(); got != cluster.GetTalosVersion() {
			t.Fatalf("talos version = %q, want %q", got, cluster.GetTalosVersion())
		}
		svcs, err := cli.ServiceList(ctx)
		if err != nil {
			t.Fatalf("ServiceList: %v", err)
		}
		running := map[string]string{}
		for _, msg := range svcs.GetMessages() {
			for _, s := range msg.GetServices() {
				running[s.GetId()] = s.GetState()
			}
		}
		for _, id := range []string{"apid", "etcd", "kubelet"} {
			if running[id] != "Running" {
				t.Fatalf("service %s state = %q, want Running (services=%v)", id, running[id], running)
			}
		}
	})
	t.Run("talosconfig os:reader denied mutations", func(t *testing.T) {
		readerTC := sig.MintTalosConfig(ctx, t, clusterID, []string{"os:reader"})
		cli, err := DialTalos(ctx, readerTC, cp.MgmtAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cli.Close() }()
		if _, err := cli.Version(ctx); err != nil {
			t.Fatalf("os:reader Version: %v", err)
		}
		_, err = cli.ApplyConfiguration(ctx, &talosmachine.ApplyConfigurationRequest{Data: []byte("{}"), DryRun: true})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("os:reader ApplyConfiguration error = %v (code %s), want PermissionDenied", err, status.Code(err))
		}
	})

	// 9. Day-2: a live-applicable label change reconciled with auto_no_reboot (DryRun + NO_REBOOT).
	startedBefore, err := env.RT.StartedAt(ctx, cp.Container)
	if err != nil {
		t.Fatal(err)
	}
	before := getMachine(ctx, t, sig, machineID)
	if _, err := sig.Machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
		MachineId:    machineID,
		ManualLabels: map[string]string{"it-day2": "applied"},
	})); err != nil {
		t.Fatalf("SetMachineLabels: %v", err)
	}
	gotStatus, err := sig.Reconciler.ReconcileMachineOnce(ctx, machineID)
	if err != nil {
		t.Fatalf("ReconcileMachineOnce: %v", err)
	}
	after := getMachine(ctx, t, sig, machineID)
	if gotStatus != "in_sync" || after.GetSyncStatus() != "in_sync" {
		t.Fatalf("Day-2 reconcile status = %q (persisted %q), want in_sync", gotStatus, after.GetSyncStatus())
	}
	if after.GetAppliedConfigHash() == before.GetAppliedConfigHash() || after.GetAppliedConfigHash() != after.GetDesiredConfigHash() {
		t.Fatalf("Day-2 hashes: before applied=%q, after applied=%q desired=%q", before.GetAppliedConfigHash(), after.GetAppliedConfigHash(), after.GetDesiredConfigHash())
	}
	if _, err := kube.WaitNodes(ctx, 3*time.Minute, func(ns []KubeNode) error {
		if len(ns) != 1 || ns[0].Labels["it-day2"] != "applied" {
			return fmt.Errorf("it-day2 label not yet on node (labels=%v)", firstLabels(ns))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	startedAfter, err := env.RT.StartedAt(ctx, cp.Container)
	if err != nil {
		t.Fatal(err)
	}
	if startedAfter != startedBefore {
		t.Fatalf("container restarted during NO_REBOOT reconcile: %s -> %s", startedBefore, startedAfter)
	}

	// 10. CLI smoke: the real `sigils` CLI mints a talosconfig that works against live apid.
	t.Run("cli talosconfig", func(t *testing.T) {
		var out bytes.Buffer
		root := cmd.NewRoot(slog.Default(), prometheus.NewRegistry())
		root.SetOut(&out)
		root.SetArgs([]string{
			"--config", filepath.Join(t.TempDir(), "config.yaml"),
			"--endpoint", sig.URL, "--token", sig.Token, "--h2c",
			"talosconfig", "--cluster", clusterID, "--roles", "os:reader", "--ttl", "10m",
		})
		if err := root.ExecuteContext(ctx); err != nil {
			t.Fatalf("sigils talosconfig: %v", err)
		}
		cli, err := DialTalos(ctx, out.Bytes(), cp.MgmtAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cli.Close() }()
		if _, err := cli.Version(ctx); err != nil {
			t.Fatalf("Version with CLI-minted talosconfig: %v", err)
		}
	})
	env.LogStats(ctx, "done")
}

func getMachine(ctx context.Context, t testing.TB, s *Sigils, id string) *sigilsv1.Machine {
	t.Helper()
	resp, err := s.Machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: id}))
	if err != nil {
		t.Fatalf("GetMachine(%s): %v", id, err)
	}
	return resp.Msg.GetMachine()
}

func firstLabels(ns []KubeNode) map[string]string {
	if len(ns) == 0 {
		return nil
	}
	return ns[0].Labels
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	return string(raw)
}
