//go:build integration

package talos

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/store"
)

// annotationPatch is a strategic KubeNodeConfig patch: Talos projects KubeNodeConfig annotations
// onto v1.Node, so every binding's effect (and which binding won) is observable on the live node.
func annotationPatch(kv map[string]string) string {
	out := "apiVersion: v1alpha1\nkind: KubeNodeConfig\nannotations:\n"
	for _, k := range sortedKeys(kv) {
		out += fmt.Sprintf("  %s: %q\n", k, kv[k])
	}
	return out
}

// TestTopologyPatchMatrixAndLabelPrecedence is Suite 3a: a datacenter build-out
// (site / cab-pair / cabinet) auto-vivified by enrichment, topology_node bindings with and without
// include_descendants, a text/template patch over .Topology, Stage 4 (cluster) vs 6a (machine_pool)
// vs 6b (machine) precedence, and the 5-tier effective-label precedence including Day-2 secondary
// links, all asserted on live v1.Node objects. Standalone multi-step test (S-0011 R3).
func TestTopologyPatchMatrixAndLabelPrecedence(t *testing.T) {
	cfg := LoadConfig(t, 2)
	env := NewEnv(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	nodes := env.Launch(ctx,
		NodeSpec{Name: "cp-1", Role: "controlplane"},
		NodeSpec{Name: "w-1", Role: "worker"},
		NodeSpec{Name: "w-2", Role: "worker"},
	)
	env.WaitMaintenance(ctx, nodes...)
	cp1, w1, w2 := nodes[0], nodes[1], nodes[2]

	// Placement: cp-1 and w-1 in cabinets under cab-pair pair-a; w-2 sits directly on the cab-pair.
	paths := map[string]string{
		cp1.Name: "site:it-dc1 / cab-pair:pair-a / cabinet:cab-1",
		w1.Name:  "site:it-dc1 / cab-pair:pair-a / cabinet:cab-2",
		w2.Name:  "site:it-dc1 / cab-pair:pair-a",
	}
	inv := map[string]plugin.StaticFileRecord{}
	for _, n := range nodes {
		rec := ContainerRecord(env, n, paths[n.Name], nil)
		if n == w2 {
			rec.SuggestedLabels["it-tier"] = "auto" // tier 4, overridden by w-2's manual label
			// Tier 4 vs tier 3 with no manual override, so auto-over-pool ordering is observable.
			rec.SuggestedLabels["it.sigils.dev/auto-vs-pool"] = "auto"
		}
		inv[n.Name] = rec
	}
	sig := StartSigils(t, SigilsOptions{
		Store:       cfg.Store,
		PostgresDSN: cfg.PostgresDSN,
		Enrichers:   []inventory.Enricher{plugin.NewStaticFileEnricher("cmdb", WriteStaticInventory(t, inv))},
	})
	BindContainerCompatPatch(ctx, t, sig, env.Mode)

	createReq := &sigilsv1.CreateClusterRequest{
		Name:                 "it-topo-" + env.RunID,
		Endpoint:             ClusterEndpoint(cp1),
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v" + talosconstants.DefaultKubernetesVersion,
		ControlplaneSelector: map[string]string{"it-cluster": "topo", "it-role": "cp"},
		WorkerSelector:       map[string]string{"it-cluster": "topo", "it-role": "worker"},
		AutoHostnameConfig:   true,
		K8SLabelSync:         &sigilsv1.K8SLabelSyncConfig{Enabled: true},
		ReconcilePolicy:      "auto_no_reboot",
	}
	if env.Mode == NetworkModePortmap {
		createReq.KubeconfigAuthJson = mustJSON(t, store.KubeconfigAuthConfig{ServerURL: KubeServerURL(cp1)})
	}
	cResp, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(createReq))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()
	pResp, err := sig.Pools.CreatePool(ctx, connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:         "it-az1-workers",
		ClusterId:    clusterID,
		Role:         "worker",
		ProviderType: ProviderType,
		Labels:       map[string]string{"it-tier": "pool", "it.sigils.dev/pool": "az1", "it.sigils.dev/auto-vs-pool": "pool"},
	}))
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	poolID := pResp.Msg.GetPool().GetId()

	// Register + enrich: topology auto-vivifies from the CMDB paths (S-0004 R1).
	machineIDs := map[string]string{}
	for _, n := range nodes {
		role := map[string]string{"controlplane": "cp", "worker": "worker"}[n.Role]
		req := &sigilsv1.UpsertMachineRequest{
			Name:         n.Name,
			Fqdn:         n.FQDN,
			ProviderType: ProviderType,
			ManualLabels: map[string]string{"it-cluster": "topo", "it-role": role},
			Enrich:       true,
		}
		if n.Role == "worker" {
			req.PoolId = poolID
		}
		if n == w2 {
			req.ManualLabels["it-tier"] = "manual"
		}
		resp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatalf("UpsertMachine %s: %v", n.Name, err)
		}
		if resp.Msg.GetMachine().GetClusterId() != clusterID {
			t.Fatalf("%s not assigned to cluster (role=%q)", n.Name, resp.Msg.GetMachine().GetRole())
		}
		machineIDs[n.Name] = resp.Msg.GetMachine().GetId()
	}
	topo := func(path string) string {
		t.Helper()
		resp, err := sig.Topology.EnsureTopologyPath(ctx, connect.NewRequest(&sigilsv1.EnsureTopologyPathRequest{Path: path}))
		if err != nil {
			t.Fatalf("EnsureTopologyPath(%s): %v", path, err)
		}
		return resp.Msg.GetLeaf().GetId()
	}
	siteID := topo("site:it-dc1")
	pairID := topo("site:it-dc1 / cab-pair:pair-a")
	cab1ID := topo(paths[cp1.Name])
	if got := getMachine(ctx, t, sig, machineIDs[cp1.Name]).GetTopologyNodeId(); got != cab1ID {
		t.Fatalf("cp-1 topology node = %q, want auto-vivified cabinet %q", got, cab1ID)
	}
	nl, err := sig.Topology.ListNodeMachines(ctx, connect.NewRequest(&sigilsv1.ListNodeMachinesRequest{TopologyNodeId: siteID, IncludeDescendants: true}))
	if err != nil {
		t.Fatalf("ListNodeMachines: %v", err)
	}
	if got := len(nl.Msg.GetMachineIds()); got != len(nodes) {
		t.Fatalf("site subtree holds %d machines, want %d", got, len(nodes))
	}

	// Tier-1 topology labels: leaf (cabinet) overrides root (site).
	for id, labels := range map[string]map[string]string{
		siteID: {"it-tier": "site", "it.sigils.dev/site": "dc1"},
		cab1ID: {"it-tier": "cabinet"},
	} {
		cur, err := sig.Topology.GetTopologyNode(ctx, connect.NewRequest(&sigilsv1.GetTopologyNodeRequest{Id: id}))
		if err != nil {
			t.Fatalf("GetTopologyNode: %v", err)
		}
		n := cur.Msg.GetNode()
		if _, err := sig.Topology.UpdateTopologyNode(ctx, connect.NewRequest(&sigilsv1.UpdateTopologyNodeRequest{
			Id: id, Kind: n.GetKind(), Name: n.GetName(), ParentId: n.GetParentId(), Labels: labels, ExternalId: n.GetExternalId(),
		})); err != nil {
			t.Fatalf("UpdateTopologyNode %s: %v", n.GetName(), err)
		}
	}

	// Patch matrix. Each binding writes a distinct annotation; "precedence" is written by the
	// cluster (Stage 4), pool (Stage 6a) and machine (Stage 6b) bindings so the last stage wins.
	bind := func(name, mode, content string, b *sigilsv1.CreatePatchBindingRequest) {
		t.Helper()
		p, err := sig.Patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
			Name: name, Format: "strategic", RenderMode: mode, Stage: "all", Content: content,
		}))
		if err != nil {
			t.Fatalf("CreatePatch %s: %v", name, err)
		}
		b.PatchId = p.Msg.GetPatch().GetId()
		if _, err := sig.Patches.CreatePatchBinding(ctx, connect.NewRequest(b)); err != nil {
			t.Fatalf("CreatePatchBinding %s: %v", name, err)
		}
	}
	bind("10-site", "static", annotationPatch(map[string]string{"it.sigils.dev/site-patch": "dc1"}),
		&sigilsv1.CreatePatchBindingRequest{ScopeKind: "topology_node", TopologyNodeId: siteID, IncludeDescendants: true})
	bind("20-pair-direct", "static", annotationPatch(map[string]string{"it.sigils.dev/pair-direct": "true"}),
		&sigilsv1.CreatePatchBindingRequest{ScopeKind: "topology_node", TopologyNodeId: pairID, IncludeDescendants: false})
	bind("30-site-template", "template",
		"apiVersion: v1alpha1\nkind: KubeNodeConfig\nannotations:\n  it.sigils.dev/templated: \"{{ .Topology.Nodes.site }}-{{ .Machine.Name }}\"\n",
		&sigilsv1.CreatePatchBindingRequest{ScopeKind: "topology_node", TopologyNodeId: siteID, IncludeDescendants: true})
	bind("40-cluster", "static", annotationPatch(map[string]string{"it.sigils.dev/precedence": "cluster"}),
		&sigilsv1.CreatePatchBindingRequest{ScopeKind: "cluster", ClusterId: clusterID, TargetRole: "all"})
	bind("50-pool", "static", annotationPatch(map[string]string{"it.sigils.dev/precedence": "pool"}),
		&sigilsv1.CreatePatchBindingRequest{ScopeKind: "machine_pool", PoolId: poolID})
	bind("60-machine", "static", annotationPatch(map[string]string{"it.sigils.dev/precedence": "machine"}),
		&sigilsv1.CreatePatchBindingRequest{ScopeKind: "machine", MachineId: machineIDs[w2.Name]})

	// Provenance proves the stage order before anything touches a node (S-0006 R1).
	rr, err := sig.Config.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: machineIDs[w2.Name]}))
	if err != nil {
		t.Fatalf("RenderMachineConfig w-2: %v", err)
	}
	var order []string
	for _, p := range rr.Msg.GetProvenance() {
		order = append(order, p.GetPatchName())
	}
	t.Logf("w-2 provenance: %v", order)
	// Stage 3 orders topology bindings root -> leaf (depth ASC), so both site patches precede the cab-pair one.
	wantOrder := []string{"00-container-compat", "10-site", "30-site-template", "20-pair-direct", "40-cluster", "50-pool", "60-machine"}
	if !subsequence(order, wantOrder) {
		t.Fatalf("w-2 provenance %v does not apply %v in stage order", order, wantOrder)
	}

	ids := []string{machineIDs[cp1.Name], machineIDs[w1.Name], machineIDs[w2.Name]}
	sig.ApplyMaintenance(ctx, t, ids...)
	adminTC := sig.MintTalosConfig(ctx, t, clusterID, []string{"os:admin"})
	WaitTalosAPI(ctx, t, adminTC, cp1, 5*time.Minute)
	sig.BootstrapCluster(ctx, t, clusterID, machineIDs[cp1.Name], 5*time.Minute)
	kube := sig.MintKube(ctx, t, clusterID, "system:masters")
	WaitReadyNodes(ctx, t, kube, []string{cp1.Name, w1.Name, w2.Name}, 20*time.Minute)
	env.LogStats(ctx, "nodes-ready")

	WaitNodeAnnotations(ctx, t, kube, map[string]map[string]string{
		cp1.Name: {
			"it.sigils.dev/site-patch": "dc1", "it.sigils.dev/pair-direct": "",
			"it.sigils.dev/templated": "it-dc1-cp-1", "it.sigils.dev/precedence": "cluster",
		},
		w1.Name: {
			"it.sigils.dev/site-patch": "dc1", "it.sigils.dev/pair-direct": "",
			"it.sigils.dev/templated": "it-dc1-w-1", "it.sigils.dev/precedence": "pool",
		},
		w2.Name: {
			"it.sigils.dev/site-patch": "dc1", "it.sigils.dev/pair-direct": "true",
			"it.sigils.dev/templated": "it-dc1-w-2", "it.sigils.dev/precedence": "machine",
		},
	}, 5*time.Minute)
	WaitNodeLabels(ctx, t, kube, map[string]map[string]string{
		cp1.Name: {"it-tier": "cabinet", "it.sigils.dev/site": "dc1"},                                      // tier 1: leaf over root
		w1.Name:  {"it-tier": "pool", "it.sigils.dev/pool": "az1", "it.sigils.dev/auto-vs-pool": "pool"},   // tier 3 over tier 1; no auto value
		w2.Name:  {"it-tier": "manual", "it.sigils.dev/pool": "az1", "it.sigils.dev/auto-vs-pool": "auto"}, // tier 5 over 4, 3, 1; tier 4 over 3
	}, 5*time.Minute)

	// Day-2 secondary links (tier 2): a gpu group outranks primary topology on cp-1 but not
	// the pool on w-1; both gain the group's label once reconciled (S-0004 R4).
	groupID := topo("group:it-gpu")
	gn, err := sig.Topology.GetTopologyNode(ctx, connect.NewRequest(&sigilsv1.GetTopologyNodeRequest{Id: groupID}))
	if err != nil {
		t.Fatalf("GetTopologyNode group: %v", err)
	}
	if _, err := sig.Topology.UpdateTopologyNode(ctx, connect.NewRequest(&sigilsv1.UpdateTopologyNodeRequest{
		Id: groupID, Kind: gn.Msg.GetNode().GetKind(), Name: gn.Msg.GetNode().GetName(),
		Labels: map[string]string{"it-tier": "secondary", "it.sigils.dev/gpu": "true"},
	})); err != nil {
		t.Fatalf("UpdateTopologyNode group: %v", err)
	}
	for _, n := range []*Node{cp1, w1} {
		m := getMachine(ctx, t, sig, machineIDs[n.Name])
		if _, err := sig.Machines.SetMachineTopology(ctx, connect.NewRequest(&sigilsv1.SetMachineTopologyRequest{
			MachineId:      m.GetId(),
			TopologyNodeId: m.GetTopologyNodeId(),
			SecondaryLinks: []*sigilsv1.MachineTopologyLink{{TopologyNodeId: groupID, Priority: 10}},
		})); err != nil {
			t.Fatalf("SetMachineTopology %s: %v", n.Name, err)
		}
	}
	rResp, err := sig.Operations.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: clusterID, ApplyMode: "NO_REBOOT"}))
	if err != nil {
		t.Fatalf("ReconcileCluster: %v", err)
	}
	sig.RequireSucceeded(ctx, t, rResp.Msg.GetOperation().GetId(), 10*time.Minute)
	WaitNodeLabels(ctx, t, kube, map[string]map[string]string{
		cp1.Name: {"it-tier": "secondary", "it.sigils.dev/gpu": "true"},
		w1.Name:  {"it-tier": "pool", "it.sigils.dev/gpu": "true"},
		w2.Name:  {"it-tier": "manual", "it.sigils.dev/gpu": ""},
	}, 5*time.Minute)
	for _, n := range nodes {
		if m := getMachine(ctx, t, sig, machineIDs[n.Name]); m.GetSyncStatus() != "in_sync" {
			t.Fatalf("%s sync_status = %q after secondary-link reconcile", n.Name, m.GetSyncStatus())
		}
	}
	env.LogStats(ctx, "done")
}

// subsequence reports whether want appears in got in order (other entries may interleave).
func subsequence(got, want []string) bool {
	i := 0
	for _, g := range got {
		if i < len(want) && g == want[i] {
			i++
		}
	}
	return i == len(want)
}
