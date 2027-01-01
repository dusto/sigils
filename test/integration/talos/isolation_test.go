//go:build integration

package talos

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dusto/sigils/cmd"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/store"
)

// TestMultiClusterIsolationAndStateMigration is Suite 3b: two single-node clusters sharing one
// site get isolated secrets bundles, cluster-scoped Stage-5 selector patches that never leak
// across clusters, and overlapping selectors rejected with CodeFailedPrecondition (S-0005 R2).
// The live state then migrates to a second Sigils server with its own KeyManager (`sigils state
// migrate`), with zero desired_config_hash drift and working credentials (S-0001 R2, S-0007 R3).
// Standalone multi-step test (S-0011 R3).
func TestMultiClusterIsolationAndStateMigration(t *testing.T) {
	cfg := LoadConfig(t, 0)
	env := NewEnv(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	nodes := env.Launch(ctx,
		NodeSpec{Name: "a-cp-1", Role: "controlplane"},
		NodeSpec{Name: "b-cp-1", Role: "controlplane"},
	)
	env.WaitMaintenance(ctx, nodes...)
	aNode, bNode := nodes[0], nodes[1]

	inv := map[string]plugin.StaticFileRecord{
		aNode.Name: ContainerRecord(env, aNode, "site:it-dc1 / rack:rack-a", nil),
		bNode.Name: ContainerRecord(env, bNode, "site:it-dc1 / rack:rack-b", nil),
	}
	sig := StartSigils(t, SigilsOptions{
		Store:       cfg.Store,
		PostgresDSN: cfg.PostgresDSN,
		Enrichers:   []inventory.Enricher{plugin.NewStaticFileEnricher("cmdb", WriteStaticInventory(t, inv))},
	})
	BindContainerCompatPatch(ctx, t, sig, env.Mode)

	clusterIDs := map[string]string{}
	for _, c := range []struct {
		key string
		cp  *Node
	}{{"a", aNode}, {"b", bNode}} {
		req := &sigilsv1.CreateClusterRequest{
			Name:                 fmt.Sprintf("it-iso-%s-%s", c.key, env.RunID),
			Endpoint:             ClusterEndpoint(c.cp),
			TalosVersion:         "v1.14.9",
			KubernetesVersion:    "v" + talosconstants.DefaultKubernetesVersion,
			ControlplaneSelector: map[string]string{"it-cluster": c.key, "it-role": "cp"},
			AutoHostnameConfig:   true,
			K8SLabelSync:         &sigilsv1.K8SLabelSyncConfig{Enabled: true},
			ReconcilePolicy:      "auto_no_reboot",
		}
		if env.Mode == NetworkModePortmap {
			req.KubeconfigAuthJson = mustJSON(t, store.KubeconfigAuthConfig{ServerURL: KubeServerURL(c.cp)})
		}
		resp, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatalf("CreateCluster %s: %v", c.key, err)
		}
		clusterIDs[c.key] = resp.Msg.GetCluster().GetId()
	}

	machineIDs := map[string]string{}
	for key, n := range map[string]*Node{"a": aNode, "b": bNode} {
		resp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
			Name:         n.Name,
			Fqdn:         n.FQDN,
			ProviderType: ProviderType,
			ManualLabels: map[string]string{"it-cluster": key, "it-role": "cp", "it-site": "dc1"},
			Enrich:       true,
		}))
		if err != nil {
			t.Fatalf("UpsertMachine %s: %v", n.Name, err)
		}
		if got := resp.Msg.GetMachine().GetClusterId(); got != clusterIDs[key] {
			t.Fatalf("%s assigned to %q, want cluster %s", n.Name, got, key)
		}
		machineIDs[n.Name] = resp.Msg.GetMachine().GetId()
	}

	// Overlap guard: a third cluster whose selector matches both existing members is rejected.
	_, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "it-iso-overlap-" + env.RunID,
		Endpoint:             ClusterEndpoint(aNode),
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v" + talosconstants.DefaultKubernetesVersion,
		ControlplaneSelector: map[string]string{"it-site": "dc1", "it-role": "cp"},
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("overlapping CreateCluster error = %v (code %s), want FailedPrecondition", err, connect.CodeOf(err))
	}
	for name, id := range machineIDs {
		if m := getMachine(ctx, t, sig, id); m.GetClusterId() == "" {
			t.Fatalf("rejected overlap changed %s membership", name)
		}
	}

	// Stage 2 global selector patch reaches both clusters; the Stage 5 cluster-scoped selector
	// binding (same selector) only reaches cluster a.
	for _, p := range []struct {
		name      string
		clusterID string
		ann       map[string]string
	}{
		{"10-site-global", "", map[string]string{"it.sigils.dev/site-wide": "dc1"}},
		{"20-site-cluster-a", clusterIDs["a"], map[string]string{"it.sigils.dev/cluster-scoped": "a"}},
	} {
		pr, err := sig.Patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
			Name: p.name, Format: "strategic", RenderMode: "static", Stage: "all", Content: annotationPatch(p.ann),
		}))
		if err != nil {
			t.Fatalf("CreatePatch %s: %v", p.name, err)
		}
		if _, err := sig.Patches.CreatePatchBinding(ctx, connect.NewRequest(&sigilsv1.CreatePatchBindingRequest{
			PatchId:   pr.Msg.GetPatch().GetId(),
			ScopeKind: "label_selector",
			ClusterId: p.clusterID,
			Selector:  map[string]string{"it-site": "dc1"},
			Priority:  10,
		})); err != nil {
			t.Fatalf("CreatePatchBinding %s: %v", p.name, err)
		}
	}

	sig.ApplyMaintenance(ctx, t, machineIDs[aNode.Name], machineIDs[bNode.Name])
	talosconfigs := map[string][]byte{}
	kubes := map[string]*KubeClient{}
	for key, n := range map[string]*Node{"a": aNode, "b": bNode} {
		talosconfigs[key] = sig.MintTalosConfig(ctx, t, clusterIDs[key], []string{"os:admin"})
		WaitTalosAPI(ctx, t, talosconfigs[key], n, 5*time.Minute)
		sig.BootstrapCluster(ctx, t, clusterIDs[key], machineIDs[n.Name], 5*time.Minute)
	}
	for key, n := range map[string]*Node{"a": aNode, "b": bNode} {
		kubes[key] = sig.MintKube(ctx, t, clusterIDs[key], "system:masters")
		WaitReadyNodes(ctx, t, kubes[key], []string{n.Name}, 15*time.Minute)
	}
	env.LogStats(ctx, "nodes-ready")
	WaitNodeAnnotations(ctx, t, kubes["a"], map[string]map[string]string{
		aNode.Name: {"it.sigils.dev/site-wide": "dc1", "it.sigils.dev/cluster-scoped": "a"},
	}, 5*time.Minute)
	WaitNodeAnnotations(ctx, t, kubes["b"], map[string]map[string]string{
		bNode.Name: {"it.sigils.dev/site-wide": "dc1", "it.sigils.dev/cluster-scoped": ""},
	}, 5*time.Minute)

	// Isolated bundles: cluster a's credentials are rejected by cluster b's apid.
	t.Run("cross-cluster talosconfig rejected", func(t *testing.T) {
		if bytes.Equal(talosconfigs["a"], talosconfigs["b"]) {
			t.Fatal("clusters minted identical talosconfigs")
		}
		cctx, ccancel := context.WithTimeout(ctx, 20*time.Second)
		defer ccancel()
		cli, err := DialTalos(cctx, talosconfigs["a"], bNode.MgmtAddr)
		if err == nil {
			defer func() { _ = cli.Close() }()
			_, err = cli.Version(cctx)
		}
		if err == nil {
			t.Fatal("cluster a talosconfig authenticated against cluster b's node")
		}
		if !isCredentialRejectionErr(err) {
			t.Fatalf("expected TLS/credential rejection for cluster a talosconfig against b-cp-1, got unrelated error: %v", err)
		}
		t.Logf("cluster a credentials against b-cp-1: %v", err)
	})

	// Migrate a manual release and a pin distinct from both running clusters. The
	// target must adopt the pin without changing either existing cluster's render.
	const pin = "v1.14.7"
	added, err := sig.Versions.AddRelease(ctx, connect.NewRequest(&sigilsv1.AddReleaseRequest{
		Kind: sigilsv1.ReleaseKind_RELEASE_KIND_TALOS, Version: pin,
	}))
	if err != nil || !added.Msg.GetAdded() {
		t.Fatalf("add manual release %s: %v (err %v)", pin, added, err)
	}
	const pinned = sigilsv1.VersionDefaultMode_VERSION_DEFAULT_MODE_PINNED
	if _, err := sig.Versions.SetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.SetDefaultVersionsRequest{
		Mode: pinned, TalosVersion: pin, KubernetesVersion: "v" + talosconstants.DefaultKubernetesVersion,
	})); err != nil {
		t.Fatalf("pin versions: %v", err)
	}

	// Live state migration to a second server with a different KeyManager and store.
	targetStore, targetDSN := "sqlite", ""
	if cfg.Store == "sqlite" && cfg.PostgresDSN != "" {
		targetStore, targetDSN = "postgres", cfg.PostgresDSN
	}
	target := StartSigils(t, SigilsOptions{Store: targetStore, PostgresDSN: targetDSN})
	res, err := cmd.MigrateState(ctx,
		cmd.ClientContext{Endpoint: sig.URL, Token: sig.Token, H2C: true},
		cmd.ClientContext{Endpoint: target.URL, Token: target.Token, H2C: true},
	)
	if err != nil {
		t.Fatalf("MigrateState (-> %s): %v", targetStore, err)
	}
	if res.GetClustersImported() != 2 || res.GetMachinesImported() != 2 {
		t.Fatalf("MigrateState imported clusters=%d machines=%d, want 2/2", res.GetClustersImported(), res.GetMachinesImported())
	}
	t.Logf("migrated to %s: clusters=%d machines=%d topology=%d patches=%d", targetStore,
		res.GetClustersImported(), res.GetMachinesImported(), res.GetTopologyNodesImported(), res.GetPatchesImported())
	release, err := target.Versions.GetTalosRelease(ctx, connect.NewRequest(&sigilsv1.GetTalosReleaseRequest{Version: pin}))
	if err != nil || release.Msg.GetRelease().GetSource() != "manual" {
		t.Fatalf("migrated manual release: %v (err %v)", release, err)
	}
	policy, err := target.Versions.GetDefaultVersions(ctx, connect.NewRequest(&sigilsv1.GetDefaultVersionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if d := policy.Msg.GetDefaults(); !d.GetValid() || d.GetMode() != pinned || d.GetTalosVersion() != pin || d.GetKubernetesVersion() != "v"+talosconstants.DefaultKubernetesVersion {
		t.Fatalf("migrated default = %v", d)
	}

	for key, n := range map[string]*Node{"a": aNode, "b": bNode} {
		// Re-encrypted bundle on the target still authenticates to the live node.
		tc := target.MintTalosConfig(ctx, t, clusterIDs[key], []string{"os:reader"})
		cli, err := DialTalos(ctx, tc, n.MgmtAddr)
		if err != nil {
			t.Fatalf("target talosconfig %s: %v", key, err)
		}
		if _, err := cli.Version(ctx); err != nil {
			_ = cli.Close()
			t.Fatalf("target-minted talosconfig rejected by %s: %v", n.Name, err)
		}
		_ = cli.Close()
		kube := target.MintKube(ctx, t, clusterIDs[key], "system:masters")
		if _, err := kube.ListNodes(ctx); err != nil {
			t.Fatalf("target-minted kubeconfig %s: %v", key, err)
		}
		// Zero drift live: the target reconciler sees the applied hash as already desired.
		status, err := target.Reconciler.ReconcileMachineOnce(ctx, machineIDs[n.Name])
		if err != nil {
			t.Fatalf("target ReconcileMachineOnce %s: %v", n.Name, err)
		}
		m := getMachine(ctx, t, target, machineIDs[n.Name])
		if status != "in_sync" || m.GetAppliedConfigHash() != m.GetDesiredConfigHash() {
			t.Fatalf("%s on target: status=%q applied=%q desired=%q", n.Name, status, m.GetAppliedConfigHash(), m.GetDesiredConfigHash())
		}
	}

	env.LogStats(ctx, "done")
}

// isCredentialRejectionErr returns true only when err reflects an mTLS/TLS certificate or
// gRPC authentication/authorization rejection, excluding timeouts, EOF, resets, and other
// unrelated transport/dial errors.
func isCredentialRejectionErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	switch status.Code(err) {
	case codes.DeadlineExceeded, codes.Canceled:
		return false
	case codes.Unauthenticated, codes.PermissionDenied:
		return true
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"certificate signed by unknown authority",
		"failed to verify certificate",
		"bad certificate",
		"unknown certificate authority",
		"certificate required",
		"certificate is not valid",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
