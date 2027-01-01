//go:build integration

package talos

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/store"
)

const metadataWebhookToken = "it-metadata-token"

// TestMultiNodeEnrichmentChainAndReconcile is Suite 2: SIGILS_IT_CP_COUNT control planes plus
// SIGILS_IT_WORKER_COUNT workers (default 2) are enriched by a chained HTTPWebhookEnricher (cloud
// metadata) -> StaticFileEnricher (CMDB rack/topology) + CEL LabelRules, assigned by
// controlplane_selector / worker_selector, provisioned, bootstrapped, reconciled cluster-wide via
// ReconcileCluster + WatchOperation, and (with >= 3 control planes) exercised for etcd quorum
// safety. Standalone multi-step test: every step depends on the live cluster built by the last (S-0011 R3).
func TestMultiNodeEnrichmentChainAndReconcile(t *testing.T) {
	cfg := LoadConfig(t, 2)
	env := NewEnv(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()

	specs := make([]NodeSpec, 0, cfg.ControlPlanes+cfg.Workers)
	for i := 1; i <= cfg.ControlPlanes; i++ {
		specs = append(specs, NodeSpec{Name: fmt.Sprintf("cp-%d", i), Role: "controlplane"})
	}
	for i := 1; i <= cfg.Workers; i++ {
		specs = append(specs, NodeSpec{Name: fmt.Sprintf("w-%d", i), Role: "worker"})
	}
	nodes := env.Launch(ctx, specs...)
	env.WaitMaintenance(ctx, nodes...)
	byName := map[string]*Node{}
	var cps []*Node
	for _, n := range nodes {
		byName[n.Name] = n
		if n.Role == "controlplane" {
			cps = append(cps, n)
		}
	}
	cp1 := cps[0]
	env.LogStats(ctx, "maintenance")

	// 1. Enricher chain (S-0008 R2): the cloud-metadata webhook supplies the management address,
	// NIC/hardware facts, provider identity, and the it-role label; the CMDB static file then adds
	// the rack topology path and rack facts on top of the webhook's facts.
	webhook := NewMetadataWebhook(t, metadataWebhookToken, func(req *inventory.EnrichRequest) *inventory.EnrichResponse {
		n, ok := byName[req.Name]
		if !ok {
			return nil
		}
		role := "worker"
		instanceType := "it.worker"
		if n.Role == "controlplane" {
			role, instanceType = "cp", "it.controlplane"
		}
		return &inventory.EnrichResponse{
			DiscoveredIdentifiers: []store.MachineIdentifier{{Kind: "provider_id", Value: "container://" + n.Container}},
			FactsPatch: map[string]any{
				"platform": "container",
				"cloud": map[string]any{
					"instance_type": instanceType,
					"nics":          []any{map[string]any{"name": "eth0", "address": n.BridgeIP}},
				},
			},
			SuggestedAutoLabels: map[string]string{RuntimeLabel: RuntimeValue, "it-role": role},
			ManagementAddress:   n.MgmtAddr,
		}
	})
	cmdb := map[string]plugin.StaticFileRecord{}
	for i, n := range nodes {
		rack := fmt.Sprintf("rack-%d", i%2+1)
		cmdb[n.Name] = plugin.StaticFileRecord{
			Facts:        map[string]any{"cmdb_rack_unit": i + 1, "cmdb_asset": "asset-" + n.Name},
			TopologyPath: "site:it-dc1 / rack:" + rack,
		}
	}
	sig := StartSigils(t, SigilsOptions{
		Store:       cfg.Store,
		PostgresDSN: cfg.PostgresDSN,
		Enrichers: []inventory.Enricher{
			plugin.NewHTTPWebhookEnricher("cloud-metadata", webhook.URL, metadataWebhookToken, nil),
			plugin.NewStaticFileEnricher("cmdb", WriteStaticInventory(t, cmdb)),
		},
	})
	for _, rule := range []*sigilsv1.CreateLabelRuleRequest{
		{Name: "rack-from-topology", Expression: `has(topology.rack) ? {"it.sigils.dev/rack": topology.rack} : {}`, Priority: 10, Enabled: true},
		{Name: "instance-type-from-cloud", Expression: `has(facts.cloud) ? {"it.sigils.dev/instance-type": facts.cloud.instance_type} : {}`, Priority: 20, Enabled: true},
	} {
		if _, err := sig.LabelRules.CreateLabelRule(ctx, connect.NewRequest(rule)); err != nil {
			t.Fatalf("CreateLabelRule %s: %v", rule.GetName(), err)
		}
	}
	BindContainerCompatPatch(ctx, t, sig, env.Mode)

	// 2. One cluster; membership by controlplane_selector vs worker_selector over the
	// manual it-cluster label plus the enricher-supplied it-role auto label (S-0005 R1, R2).
	createReq := &sigilsv1.CreateClusterRequest{
		Name:                 "it-multi-" + env.RunID,
		Endpoint:             ClusterEndpoint(cp1),
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v" + talosconstants.DefaultKubernetesVersion,
		ControlplaneSelector: map[string]string{"it-cluster": "multi", "it-role": "cp"},
		WorkerSelector:       map[string]string{"it-cluster": "multi", "it-role": "worker"},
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

	machineIDs := map[string]string{}
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		resp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
			Name:         n.Name,
			Fqdn:         n.FQDN,
			ProviderType: ProviderType,
			ManualLabels: map[string]string{"it-cluster": "multi"},
			Enrich:       true,
		}))
		if err != nil {
			t.Fatalf("UpsertMachine %s: %v", n.Name, err)
		}
		m := resp.Msg.GetMachine()
		wantRole := n.Role
		if m.GetClusterId() != clusterID || m.GetRole() != wantRole {
			t.Fatalf("%s selector assignment: cluster=%q role=%q, want %q/%s", n.Name, m.GetClusterId(), m.GetRole(), clusterID, wantRole)
		}
		if m.GetManagementAddress() != n.MgmtAddr {
			t.Fatalf("%s management address = %q, want %q from the webhook enricher", n.Name, m.GetManagementAddress(), n.MgmtAddr)
		}
		var facts map[string]any
		if err := json.Unmarshal([]byte(m.GetFactsJson()), &facts); err != nil {
			t.Fatalf("%s facts_json: %v", n.Name, err)
		}
		if _, ok := facts["cloud"]; !ok {
			t.Fatalf("%s facts missing webhook 'cloud' (facts=%v)", n.Name, facts)
		}
		if facts["cmdb_asset"] != "asset-"+n.Name {
			t.Fatalf("%s facts missing CMDB asset after chained enrichment (facts=%v)", n.Name, facts)
		}
		for k, want := range map[string]string{
			"it.sigils.dev/rack":          strings.TrimPrefix(cmdb[n.Name].TopologyPath, "site:it-dc1 / rack:"),
			"it.sigils.dev/instance-type": map[string]string{"controlplane": "it.controlplane", "worker": "it.worker"}[n.Role],
		} {
			if got := m.GetAutoLabels()[k]; got != want {
				t.Fatalf("%s CEL auto label %s = %q, want %q (auto=%v)", n.Name, k, got, want, m.GetAutoLabels())
			}
		}
		machineIDs[n.Name] = m.GetId()
		ids = append(ids, m.GetId())
	}
	if got := len(webhook.Calls()); got < len(nodes) {
		t.Fatalf("metadata webhook received %d enrichment calls, want >= %d", got, len(nodes))
	}
	listResp, err := sig.Clusters.ListClusterMachines(ctx, connect.NewRequest(&sigilsv1.ListClusterMachinesRequest{ClusterId: clusterID}))
	if err != nil {
		t.Fatalf("ListClusterMachines: %v", err)
	}
	if got := len(listResp.Msg.GetMachines()); got != len(nodes) {
		t.Fatalf("ListClusterMachines = %d machines, want %d", got, len(nodes))
	}

	// 3. Maintenance apply to every node, bootstrap on CP-1, all nodes Ready with names + labels.
	sig.ApplyMaintenance(ctx, t, ids...)
	env.LogStats(ctx, "config-applied")
	adminTC := sig.MintTalosConfig(ctx, t, clusterID, []string{"os:admin"})
	WaitTalosAPI(ctx, t, adminTC, cp1, 5*time.Minute)
	sig.BootstrapCluster(ctx, t, clusterID, machineIDs[cp1.Name], 5*time.Minute)

	kube := sig.MintKube(ctx, t, clusterID, "system:masters")
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	start := time.Now()
	WaitReadyNodes(ctx, t, kube, names, 20*time.Minute)
	t.Logf("all %d nodes Ready %s after bootstrap", len(nodes), time.Since(start).Round(time.Second))
	env.LogStats(ctx, "nodes-ready")
	wantLabels := map[string]map[string]string{}
	for _, n := range nodes {
		role := map[string]string{"controlplane": "cp", "worker": "worker"}[n.Role]
		wantLabels[n.Name] = map[string]string{
			"it-cluster":         "multi",
			"it-role":            role,
			"it.sigils.dev/rack": strings.TrimPrefix(cmdb[n.Name].TopologyPath, "site:it-dc1 / rack:"),
			RuntimeLabel:         "", // sigils.io/* never projected (S-0006 R4)
		}
	}
	WaitNodeLabels(ctx, t, kube, wantLabels, 5*time.Minute)

	// 4. Cluster-wide Day-2 reconcile streamed through WatchOperation.
	startedAt := map[string]string{}
	for _, n := range nodes {
		if startedAt[n.Name], err = env.RT.StartedAt(ctx, n.Container); err != nil {
			t.Fatal(err)
		}
		if _, err := sig.Machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
			MachineId:    machineIDs[n.Name],
			ManualLabels: map[string]string{"it-wave": "2"},
		})); err != nil {
			t.Fatalf("SetMachineLabels %s: %v", n.Name, err)
		}
	}
	rResp, err := sig.Operations.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
		ClusterId: clusterID,
		ApplyMode: "NO_REBOOT",
	}))
	if err != nil {
		t.Fatalf("ReconcileCluster: %v", err)
	}
	opID := rResp.Msg.GetOperation().GetId()
	events := watchOperation(ctx, t, sig, opID, 10*time.Minute)
	last := events[len(events)-1]
	if last.GetStatus() != "SUCCEEDED" {
		t.Fatalf("ReconcileCluster stream ended %s at step %q: %s", last.GetStatus(), last.GetStep(), last.GetMessage())
	}
	perMachine := 0
	for _, ev := range events {
		if ev.GetMachineId() != "" && ev.GetStep() == "apply_config" && ev.GetStatus() == "SUCCEEDED" {
			perMachine++
		}
	}
	// Live applies are fast enough that the operation can finish before the stream subscribes;
	// the server then sends only the terminal snapshot, so per-machine results are asserted from
	// the persisted progress the same ReportOperationProgress calls fed to the stream.
	t.Logf("WatchOperation streamed %d events (%d live per-machine apply_config SUCCEEDED)", len(events), perMachine)
	op := sig.RequireSucceeded(ctx, t, opID, time.Minute)
	var progress struct {
		MachineStates map[string]string `json:"machine_states"`
	}
	if err := json.Unmarshal([]byte(op.GetProgressJson()), &progress); err != nil {
		t.Fatalf("ReconcileCluster progress_json: %v (%s)", err, op.GetProgressJson())
	}
	for _, n := range nodes {
		if got := progress.MachineStates[machineIDs[n.Name]]; got != "SUCCEEDED" {
			t.Fatalf("ReconcileCluster machine_states[%s] = %q, want SUCCEEDED (%s)", n.Name, got, op.GetProgressJson())
		}
	}
	for _, n := range nodes {
		m := getMachine(ctx, t, sig, machineIDs[n.Name])
		// Equality alone passes when both hashes are missing: require non-empty hashes that match
		// a fresh render of the machine's current inputs.
		rendered, err := sig.Config.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: machineIDs[n.Name]}))
		if err != nil {
			t.Fatalf("RenderMachineConfig %s: %v", n.Name, err)
		}
		freshHash := rendered.Msg.GetDesiredConfigHash()
		if freshHash == "" {
			t.Fatalf("%s: fresh render returned an empty desired_config_hash", n.Name)
		}
		if m.GetSyncStatus() != "in_sync" || m.GetAppliedConfigHash() != freshHash || m.GetDesiredConfigHash() != freshHash {
			t.Fatalf("%s after ReconcileCluster: sync=%q applied=%q desired=%q, want in_sync with both hashes = fresh render %q",
				n.Name, m.GetSyncStatus(), m.GetAppliedConfigHash(), m.GetDesiredConfigHash(), freshHash)
		}
		wantLabels[n.Name]["it-wave"] = "2"
	}
	WaitNodeLabels(ctx, t, kube, wantLabels, 5*time.Minute)
	for _, n := range nodes {
		got, err := env.RT.StartedAt(ctx, n.Container)
		if err != nil {
			t.Fatal(err)
		}
		if got != startedAt[n.Name] {
			t.Fatalf("%s restarted during NO_REBOOT ReconcileCluster: %s -> %s", n.Name, startedAt[n.Name], got)
		}
	}

	if len(cps) < 3 {
		t.Logf("SIGILS_IT_CP_COUNT=%d: skipping HA etcd checks (need >= 3)", len(cps))
		env.LogStats(ctx, "done")
		return
	}

	// 5. HA etcd: every control plane is a voting member; the executor's disruption guard passes
	// at full strength, rejects with one control plane frozen, and tracks EtcdLeave.
	nc := local.NewTalosNodeClient()
	cpAddrs := make([]string, 0, len(cps))
	for _, n := range cps {
		cpAddrs = append(cpAddrs, n.MgmtAddr)
	}
	waitEtcdVoters(ctx, t, adminTC, cp1, cps, 10*time.Minute)
	waitQuorumVerdict(ctx, t, "full strength", 5*time.Minute, func() error {
		return nc.VerifyEtcdQuorumForDisruption(ctx, cp1.MgmtAddr, adminTC, cpAddrs)
	}, "")

	victim := cps[len(cps)-1]
	if err := env.RT.Pause(ctx, victim.Container); err != nil {
		t.Fatalf("pause %s: %v", victim.Name, err)
	}
	paused := true
	t.Cleanup(func() {
		if paused {
			_ = env.RT.Unpause(context.Background(), victim.Container)
		}
	})
	if len(cps) == 3 {
		waitQuorumVerdict(ctx, t, victim.Name+" paused", 2*time.Minute, func() error {
			return nc.VerifyEtcdQuorumForDisruption(ctx, cp1.MgmtAddr, adminTC, cpAddrs)
		}, "insufficient etcd quorum margin")
	}
	if _, err := kube.ListNodes(ctx); err != nil {
		t.Fatalf("kube-apiserver unavailable with one of %d control planes paused: %v", len(cps), err)
	}
	if err := env.RT.Unpause(ctx, victim.Container); err != nil {
		t.Fatalf("unpause %s: %v", victim.Name, err)
	}
	paused = false
	waitQuorumVerdict(ctx, t, victim.Name+" resumed", 5*time.Minute, func() error {
		return nc.VerifyEtcdQuorumForDisruption(ctx, cp1.MgmtAddr, adminTC, cpAddrs)
	}, "")

	if err := nc.EtcdLeave(ctx, victim.MgmtAddr, adminTC); err != nil {
		t.Fatalf("EtcdLeave %s: %v", victim.Name, err)
	}
	remaining := cps[:len(cps)-1]
	waitEtcdVoters(ctx, t, adminTC, cp1, remaining, 5*time.Minute)
	remainingAddrs := cpAddrs[:len(cpAddrs)-1]
	verify := func() error { return nc.VerifyEtcdQuorumForDisruption(ctx, cp1.MgmtAddr, adminTC, remainingAddrs) }
	if len(remaining) == 2 {
		// 2 voters, quorum 2: disrupting either would lose quorum.
		err := verify()
		if err == nil || !strings.Contains(err.Error(), "insufficient etcd quorum margin") {
			t.Fatalf("2-voter disruption check = %v, want insufficient etcd quorum margin", err)
		}
	} else {
		waitQuorumVerdict(ctx, t, "after EtcdLeave", 2*time.Minute, verify, "")
	}
	env.LogStats(ctx, "done")
}

// watchOperation streams OperationsService.WatchOperation until the server closes the stream
// after the terminal event.
func watchOperation(ctx context.Context, t testing.TB, s *Sigils, opID string, timeout time.Duration) []*sigilsv1.OperationEvent {
	t.Helper()
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stream, err := s.Operations.WatchOperation(wctx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: opID}))
	if err != nil {
		t.Fatalf("WatchOperation(%s): %v", opID, err)
	}
	defer func() { _ = stream.Close() }()
	var events []*sigilsv1.OperationEvent
	for stream.Receive() {
		ev := stream.Msg().GetEvent()
		events = append(events, ev)
		t.Logf("watch %s: machine=%s status=%s step=%s %s", opID, ev.GetMachineId(), ev.GetStatus(), ev.GetStep(), ev.GetMessage())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("WatchOperation(%s) stream: %v", opID, err)
	}
	if len(events) == 0 {
		t.Fatalf("WatchOperation(%s) returned no events", opID)
	}
	return events
}

// waitEtcdVoters waits until exactly want are etcd voting members (learners promoted).
func waitEtcdVoters(ctx context.Context, t testing.TB, tc []byte, via *Node, want []*Node, timeout time.Duration) {
	t.Helper()
	wantNames := map[string]bool{}
	for _, n := range want {
		wantNames[n.Name] = true
	}
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		members, err := EtcdMembers(ctx, tc, via)
		if err != nil {
			last = err.Error()
		} else {
			voters := map[string]bool{}
			var desc []string
			for _, m := range members {
				desc = append(desc, fmt.Sprintf("%s(learner=%v)", m.GetHostname(), m.GetIsLearner()))
				if !m.GetIsLearner() {
					voters[m.GetHostname()] = true
				}
			}
			last = strings.Join(desc, ", ")
			if len(members) == len(wantNames) && len(voters) == len(wantNames) && sameKeys(voters, wantNames) {
				t.Logf("etcd voting members: %s", last)
				return
			}
		}
		time.Sleep(3 * time.Second)
	}
	t.Fatalf("etcd members never became exactly %v voters: %s", sortedKeys(wantNames), last)
}

// waitQuorumVerdict polls check until it passes (wantErrSub == "") or returns an error
// containing wantErrSub so unrelated timeouts or connection errors never satisfy a negative check.
func waitQuorumVerdict(ctx context.Context, t testing.TB, phase string, timeout time.Duration, check func() error, wantErrSub string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var err error
	for {
		err = check()
		if wantErrSub == "" && err == nil {
			t.Logf("etcd disruption guard (%s): ok=true", phase)
			return
		}
		if wantErrSub != "" && err != nil && strings.Contains(err.Error(), wantErrSub) {
			t.Logf("etcd disruption guard (%s): rejected as expected: %v", phase, err)
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if wantErrSub == "" {
		t.Fatalf("etcd disruption guard (%s): got err=%v, want nil", phase, err)
	}
	t.Fatalf("etcd disruption guard (%s): got err=%v, want error containing %q", phase, err, wantErrSub)
}

func sameKeys(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}
