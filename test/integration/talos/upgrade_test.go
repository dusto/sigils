//go:build integration

package talos

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
)

// Kubernetes upgrade path for the opt-in live UpgradeKubernetes test; override with
// SIGILS_IT_K8S_UPGRADE_FROM / SIGILS_IT_K8S_UPGRADE_TO (both must be supported by the Talos image).
const defaultK8sUpgradeFrom = "1.37.0"

// controlPlaneRoleLabel is the v1.Node role label Talos upgrade-k8s uses to discover control planes.
const controlPlaneRoleLabel = "node-role.kubernetes.io/control-plane"

// TestKubernetesUpgradeLive is Suite 3d (opt-in, SIGILS_IT_INCLUDE_K8S_UPGRADE=1): a single-node
// cluster created at an older Kubernetes patch release is upgraded in place through
// OperationsService.UpgradeKubernetes (local executor, Talos upgrade-k8s SDK), after which the
// kubelet reports the target version, cluster.kubernetes_version is advanced, and the Sigils
// render converges with the live node without a reboot. Standalone multi-step test (S-0011 R3).
func TestKubernetesUpgradeLive(t *testing.T) {
	cfg := LoadConfig(t, 0)
	if !cfg.IncludeK8sUpgrade {
		t.Skip("set SIGILS_IT_INCLUDE_K8S_UPGRADE=1 to run the live UpgradeKubernetes test (pulls two Kubernetes releases)")
	}
	from := "v" + strings.TrimPrefix(envOr("SIGILS_IT_K8S_UPGRADE_FROM", defaultK8sUpgradeFrom), "v")
	to := "v" + strings.TrimPrefix(envOr("SIGILS_IT_K8S_UPGRADE_TO", talosconstants.DefaultKubernetesVersion), "v")
	if from == to {
		// An identical pair makes upgrade-k8s a no-op, so the test would pass without upgrading.
		t.Fatalf("Kubernetes upgrade source and target are both %s; set SIGILS_IT_K8S_UPGRADE_FROM/_TO to different versions", from)
	}
	env := NewEnv(t, cfg)
	if env.Mode == NetworkModePortmap {
		// Talos upgrade-k8s talks to the cluster endpoint (a bridge IP) from the Sigils host.
		t.Skip("UpgradeKubernetes needs the cluster endpoint reachable from the host (bridge network mode)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()

	cp := env.Launch(ctx, NodeSpec{Name: "cp-1", Role: "controlplane"})[0]
	env.WaitMaintenance(ctx, cp)
	sig := StartSigils(t, SigilsOptions{
		Store:       cfg.Store,
		PostgresDSN: cfg.PostgresDSN,
		Enrichers: []inventory.Enricher{plugin.NewStaticFileEnricher("inventory", WriteStaticInventory(t, map[string]plugin.StaticFileRecord{
			cp.Name: ContainerRecord(env, cp, "site:it-lab", nil),
		}))},
	})
	BindContainerCompatPatch(ctx, t, sig, env.Mode)
	cResp, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "it-k8s-upgrade-" + env.RunID,
		Endpoint:             ClusterEndpoint(cp),
		KubernetesVersion:    from,
		ControlplaneSelector: map[string]string{"it-cluster": "upgrade"},
		AutoHostnameConfig:   true,
		ReconcilePolicy:      "auto_no_reboot",
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()
	mResp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: cp.Name, Fqdn: cp.FQDN, ProviderType: ProviderType,
		ManualLabels: map[string]string{"it-cluster": "upgrade"}, Enrich: true,
	}))
	if err != nil {
		t.Fatalf("UpsertMachine: %v", err)
	}
	machineID := mResp.Msg.GetMachine().GetId()
	sig.ApplyMaintenance(ctx, t, machineID)
	adminTC := sig.MintTalosConfig(ctx, t, clusterID, []string{"os:admin"})
	WaitTalosAPI(ctx, t, adminTC, cp, 5*time.Minute)
	sig.BootstrapCluster(ctx, t, clusterID, machineID, 5*time.Minute)
	kube := sig.MintKube(ctx, t, clusterID, "system:masters")
	nodes := WaitReadyNodes(ctx, t, kube, []string{cp.Name}, 15*time.Minute)
	if got := nodes[0].KubeletVersion; got != from {
		t.Fatalf("kubelet version before upgrade = %q, want %q", got, from)
	}
	// Talos upgrade-k8s discovers control planes from v1.Node objects carrying the control-plane
	// role label and an InternalIP; both can lag Ready, which fails with "no controlplane nodes
	// discovered".
	if _, err := kube.WaitNodes(ctx, 5*time.Minute, func(ns []KubeNode) error {
		if len(ns) != 1 {
			return fmt.Errorf("want 1 node, got %d", len(ns))
		}
		if _, ok := ns[0].Labels[controlPlaneRoleLabel]; !ok {
			return fmt.Errorf("node %s lacks the %s role label (labels=%v)", ns[0].Name, controlPlaneRoleLabel, ns[0].Labels)
		}
		if len(ns[0].InternalIPs) == 0 {
			return fmt.Errorf("node %s has no InternalIP yet", ns[0].Name)
		}
		return nil
	}); err != nil {
		t.Fatalf("control plane not discoverable for upgrade-k8s: %v", err)
	}

	check, err := sig.Versions.CheckVersions(ctx, connect.NewRequest(&sigilsv1.CheckVersionsRequest{
		CurrentTalosVersion:      cResp.Msg.GetCluster().GetTalosVersion(),
		CurrentKubernetesVersion: from,
		KubernetesVersion:        strings.TrimPrefix(to, "v"),
	}))
	if err != nil {
		t.Fatalf("CheckVersions: %v", err)
	}
	if results := check.Msg.GetResults(); !check.Msg.GetOk() || len(results) != 1 || results[0].GetCheck() != "k8s_upgrade" || !results[0].GetOk() {
		t.Fatalf("expected a successful Kubernetes upgrade check, got %v", check.Msg)
	}
	start := time.Now()
	uResp, err := sig.Operations.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
		ClusterId:        clusterID,
		TargetK8SVersion: strings.TrimPrefix(to, "v"),
	}))
	if err != nil {
		t.Fatalf("UpgradeKubernetes: %v", err)
	}
	sig.RequireSucceeded(ctx, t, uResp.Msg.GetOperation().GetId(), 30*time.Minute)
	t.Logf("UpgradeKubernetes %s -> %s took %s", from, to, time.Since(start).Round(time.Second))
	if _, err := kube.WaitNodes(ctx, 10*time.Minute, func(ns []KubeNode) error {
		if len(ns) != 1 || !ns[0].Ready || ns[0].KubeletVersion != to {
			return fmt.Errorf("node not Ready on kubelet %s yet: %+v", to, ns)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	gc, err := sig.Clusters.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: clusterID}))
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if got := gc.Msg.GetCluster().GetKubernetesVersion(); got != to {
		t.Fatalf("cluster.kubernetes_version = %q after upgrade, want %s", got, to)
	}
	// Sigils' re-rendered config (new version) converges with the upgraded node without a reboot.
	startedBefore, err := env.RT.StartedAt(ctx, cp.Container)
	if err != nil {
		t.Fatal(err)
	}
	waitReconciled(ctx, t, sig, machineID, 5*time.Minute)
	if after, _ := env.RT.StartedAt(ctx, cp.Container); after != startedBefore {
		t.Fatalf("container restarted while converging after the upgrade: %s -> %s", startedBefore, after)
	}
	env.LogStats(ctx, "done")
}
