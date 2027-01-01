//go:build integration

package talos

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	talosconstants "github.com/siderolabs/talos/pkg/machinery/constants"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/boothttp"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/store"
	talosengine "github.com/dusto/sigils/internal/talos"
)

// TestStagedUserDataAndBootHTTPProvisioning is Suite 3c: the two cluster-agnostic boot paths of
// S-0007 R2 against live nodes.
//
//   - w-1 boots configured from the coarse per-role Stage-1 USERDATA config rendered before enrichment
//     (RenderBootstrapConfig + mark_bootstrap_applied; its hostname comes from instance metadata,
//     here the container hostname): bootstrap_only patches apply and post_enrich
//     patches are deferred; after EnrichMachine the auto_post_bootstrap controller pushes the full
//     Stage-2 config and the machine reaches in_sync (S-0006 R3).
//   - w-2 is looked up by provider_id on the isolated Boot HTTP listener, which answers
//     503 Retry-After while enrichment is pending and 200 application/yaml afterwards; the served
//     config is applied to the live node (S-0003 R2).
//
// Standalone multi-step test (S-0011 R3).
func TestStagedUserDataAndBootHTTPProvisioning(t *testing.T) {
	cfg := LoadConfig(t, 0)
	env := NewEnv(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	// cp-1 and w-2 start in Maintenance Mode; w-1 is launched later with USERDATA.
	launched := env.Launch(ctx,
		NodeSpec{Name: "cp-1", Role: "controlplane"},
		NodeSpec{Name: "w-2", Role: "worker"},
	)
	env.WaitMaintenance(ctx, launched...)
	cp1, w2 := launched[0], launched[1]

	// The metadata webhook answers asynchronously for w-2 until released, modelling a slow CMDB.
	var mu sync.Mutex
	known := map[string]*Node{cp1.Name: cp1, w2.Name: w2}
	w2Async := true
	webhook := NewMetadataWebhook(t, metadataWebhookToken, func(req *inventory.EnrichRequest) *inventory.EnrichResponse {
		mu.Lock()
		defer mu.Unlock()
		n, ok := known[req.Name]
		if !ok {
			return nil
		}
		if n == w2 && w2Async {
			return &inventory.EnrichResponse{AsyncOperationID: "cmdb-job-" + n.Name}
		}
		return &inventory.EnrichResponse{
			DiscoveredIdentifiers: []store.MachineIdentifier{{Kind: "provider_id", Value: "container://" + n.Container}},
			FactsPatch:            map[string]any{"platform": "container", "rack": "rack-" + n.Name},
			SuggestedAutoLabels:   map[string]string{RuntimeLabel: RuntimeValue},
			ManagementAddress:     n.MgmtAddr,
		}
	})
	bootAddr := freeLoopbackAddr(t)
	sig := StartSigils(t, SigilsOptions{
		Store:       cfg.Store,
		PostgresDSN: cfg.PostgresDSN,
		Enrichers:   []inventory.Enricher{plugin.NewHTTPWebhookEnricher("cmdb-async", webhook.URL, metadataWebhookToken, nil)},
		BootHTTP:    boothttp.Options{Enabled: true, ListenAddr: bootAddr},
	})
	BindContainerCompatPatch(ctx, t, sig, env.Mode)

	createReq := &sigilsv1.CreateClusterRequest{
		Name:                 "it-staged-" + env.RunID,
		Endpoint:             ClusterEndpoint(cp1),
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v" + talosconstants.DefaultKubernetesVersion,
		ControlplaneSelector: map[string]string{"it-cluster": "staged", "it-role": "cp"},
		WorkerSelector:       map[string]string{"it-cluster": "staged", "it-role": "worker"},
		AutoHostnameConfig:   true,
		K8SLabelSync:         &sigilsv1.K8SLabelSyncConfig{Enabled: true},
		ReconcilePolicy:      "auto_post_bootstrap",
	}
	if env.Mode == NetworkModePortmap {
		createReq.KubeconfigAuthJson = mustJSON(t, store.KubeconfigAuthConfig{ServerURL: KubeServerURL(cp1)})
	}
	cResp, err := sig.Clusters.CreateCluster(ctx, connect.NewRequest(createReq))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	// Two-phase patches: bootstrap_only marks Stage-1 configs; post_enrich needs enriched facts
	// (missingkey=error would fail a Stage-1 render that did not defer it).
	for _, p := range []struct{ name, stage, mode, content string }{
		{"10-bootstrap-phase", "bootstrap_only", "static", annotationPatch(map[string]string{"it.sigils.dev/phase": "bootstrap"})},
		{"20-post-enrich", "post_enrich", "template", "apiVersion: v1alpha1\nkind: KubeNodeConfig\nannotations:\n  it.sigils.dev/phase: full\n  it.sigils.dev/rack: \"{{ .Machine.Facts.rack }}\"\n"},
	} {
		pr, err := sig.Patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
			Name: p.name, Format: "strategic", RenderMode: p.mode, Stage: p.stage, Content: p.content,
		}))
		if err != nil {
			t.Fatalf("CreatePatch %s: %v", p.name, err)
		}
		if _, err := sig.Patches.CreatePatchBinding(ctx, connect.NewRequest(&sigilsv1.CreatePatchBindingRequest{
			PatchId: pr.Msg.GetPatch().GetId(), ScopeKind: "cluster", ClusterId: clusterID, TargetRole: "all",
		})); err != nil {
			t.Fatalf("CreatePatchBinding %s: %v", p.name, err)
		}
	}

	// Control plane: the regular Maintenance Mode path.
	cpResp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: cp1.Name, Fqdn: cp1.FQDN, ProviderType: ProviderType,
		ManualLabels: map[string]string{"it-cluster": "staged", "it-role": "cp"}, Enrich: true,
	}))
	if err != nil {
		t.Fatalf("UpsertMachine cp-1: %v", err)
	}
	cpID := cpResp.Msg.GetMachine().GetId()
	sig.ApplyMaintenance(ctx, t, cpID)
	adminTC := sig.MintTalosConfig(ctx, t, clusterID, []string{"os:admin"})
	WaitTalosAPI(ctx, t, adminTC, cp1, 5*time.Minute)
	sig.BootstrapCluster(ctx, t, clusterID, cpID, 5*time.Minute)
	kube := sig.MintKube(ctx, t, clusterID, "system:masters")
	WaitReadyNodes(ctx, t, kube, []string{cp1.Name}, 15*time.Minute)

	// --- w-1: Stage-1 USERDATA before enrichment. ---
	w1Resp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: "w-1", Fqdn: "w-1." + NodeDomain, ProviderType: ProviderType,
		ManualLabels: map[string]string{"it-cluster": "staged", "it-role": "worker"},
	}))
	if err != nil {
		t.Fatalf("UpsertMachine w-1: %v", err)
	}
	w1ID := w1Resp.Msg.GetMachine().GetId()
	if got := w1Resp.Msg.GetMachine().GetRole(); got != "worker" {
		t.Fatalf("w-1 role = %q, want worker", got)
	}
	stage1, err := sig.Config.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId: clusterID, Role: "worker", MachineId: w1ID, MarkBootstrapApplied: true,
	}))
	if err != nil {
		t.Fatalf("RenderBootstrapConfig w-1: %v", err)
	}
	stage1YAML := string(stage1.Msg.GetYaml())
	if !strings.Contains(stage1YAML, "it.sigils.dev/phase: bootstrap") || strings.Contains(stage1YAML, "it.sigils.dev/rack") {
		t.Fatalf("Stage-1 config must include bootstrap_only and exclude post_enrich patches:\n%s", redactConfigForLog(stage1.Msg.GetYaml()))
	}
	if got := getMachine(ctx, t, sig, w1ID).GetSyncStatus(); got != "bootstrap_applied" {
		t.Fatalf("w-1 sync_status after mark_bootstrap_applied = %q, want bootstrap_applied", got)
	}
	w1 := env.Launch(ctx, NodeSpec{Name: "w-1", Role: "worker", Hostname: "w-1", UserData: stage1.Msg.GetYaml()})[0]
	mu.Lock()
	known[w1.Name] = w1
	mu.Unlock()
	WaitReadyNodes(ctx, t, kube, []string{cp1.Name, w1.Name}, 15*time.Minute)
	WaitNodeAnnotations(ctx, t, kube, map[string]map[string]string{
		w1.Name: {"it.sigils.dev/phase": "bootstrap", "it.sigils.dev/rack": ""},
	}, 5*time.Minute)

	// Enrichment supplies the management address and facts; the controller pushes Stage 2.
	if _, err := sig.Machines.EnrichMachine(ctx, connect.NewRequest(&sigilsv1.EnrichMachineRequest{MachineId: w1ID})); err != nil {
		t.Fatalf("EnrichMachine w-1: %v", err)
	}
	waitReconciled(ctx, t, sig, w1ID, 5*time.Minute)
	WaitNodeAnnotations(ctx, t, kube, map[string]map[string]string{
		w1.Name: {"it.sigils.dev/phase": "full", "it.sigils.dev/rack": "rack-w-1"},
	}, 5*time.Minute)

	// --- w-2: Boot HTTP lookup by provider_id, gated on async enrichment. ---
	w2Resp, err := sig.Machines.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: w2.Name, Fqdn: w2.FQDN, ProviderType: ProviderType,
		ManualLabels: map[string]string{"it-cluster": "staged", "it-role": "worker"},
		Identifiers:  []*sigilsv1.MachineIdentifier{{Kind: "provider_id", Value: "container://" + w2.Container}},
		Enrich:       true,
	}))
	if err != nil {
		t.Fatalf("UpsertMachine w-2: %v", err)
	}
	w2ID := w2Resp.Msg.GetMachine().GetId()
	if w2Resp.Msg.GetAsyncOperationId() == "" || w2Resp.Msg.GetMachine().GetProvisioningState() != "pending_enrichment" {
		t.Fatalf("w-2 async enrichment: op=%q state=%q", w2Resp.Msg.GetAsyncOperationId(), w2Resp.Msg.GetMachine().GetProvisioningState())
	}
	bootURL := "http://" + bootAddr + "/machineconfig?provider_id=" + url.QueryEscape("container://"+w2.Container)
	status, hdr, _ := httpGet(ctx, t, bootURL)
	if status != http.StatusServiceUnavailable || hdr.Get("Retry-After") != "5" {
		t.Fatalf("Boot HTTP while pending_enrichment: %d Retry-After=%q, want 503 / 5", status, hdr.Get("Retry-After"))
	}
	mu.Lock()
	w2Async = false
	mu.Unlock()
	if _, err := sig.Machines.EnrichMachine(ctx, connect.NewRequest(&sigilsv1.EnrichMachineRequest{MachineId: w2ID})); err != nil {
		t.Fatalf("EnrichMachine w-2: %v", err)
	}
	status, hdr, body := httpGet(ctx, t, bootURL)
	if status != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "application/yaml") {
		t.Fatalf("Boot HTTP after enrichment: %d %q: %s", status, hdr.Get("Content-Type"), redactConfigForLog(body))
	}
	rr, err := sig.Config.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: w2ID}))
	if err != nil {
		t.Fatalf("RenderMachineConfig w-2: %v", err)
	}
	if got := hdr.Get("X-Sigils-Config-Hash"); got != rr.Msg.GetDesiredConfigHash() {
		t.Fatalf("X-Sigils-Config-Hash = %q, want %q", got, rr.Msg.GetDesiredConfigHash())
	}
	if got := getMachine(ctx, t, sig, w2ID).GetSyncStatus(); got != "bootstrap_applied" {
		t.Fatalf("w-2 sync_status after Boot HTTP serve = %q, want bootstrap_applied", got)
	}
	// The booting agent applies what it fetched (Maintenance Mode, no Sigils credentials involved).
	if _, err := local.NewTalosNodeClient().ApplyConfiguration(ctx, w2.MgmtAddr, body, local.ApplyOptions{InsecureMaintenanceMode: true}); err != nil {
		t.Fatalf("apply Boot HTTP config to w-2: %v", err)
	}
	WaitReadyNodes(ctx, t, kube, []string{cp1.Name, w1.Name, w2.Name}, 15*time.Minute)
	WaitNodeAnnotations(ctx, t, kube, map[string]map[string]string{
		w2.Name: {"it.sigils.dev/phase": "full", "it.sigils.dev/rack": "rack-w-2"},
	}, 5*time.Minute)
	waitReconciled(ctx, t, sig, w2ID, 5*time.Minute)
	env.LogStats(ctx, "done")
}

// waitReconciled drives the reconcile controller (auto_post_bootstrap / auto_no_reboot) until the
// machine is in_sync; transient failures while the node restarts apid are retried.
func waitReconciled(ctx context.Context, t testing.TB, s *Sigils, machineID string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var status string
	var err error
	for time.Now().Before(deadline) {
		status, err = s.Reconciler.ReconcileMachineOnce(ctx, machineID)
		if err == nil && status == "in_sync" {
			m := getMachine(ctx, t, s, machineID)
			if m.GetAppliedConfigHash() == m.GetDesiredConfigHash() {
				return
			}
		}
		time.Sleep(3 * time.Second)
	}
	t.Fatalf("machine %s never reconciled to in_sync: status=%q err=%v", machineID, status, err)
}

func httpGet(ctx context.Context, t testing.TB, u string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		t.Fatalf("read %s: %v", u, err)
	}
	return resp.StatusCode, resp.Header, body
}

// redactConfigForLog strips CA private keys, cluster tokens, and encryption secrets before
// printing rendered machine config or Boot HTTP payloads in failure diagnostics (S-0008 R3).
func redactConfigForLog(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	redacted, err := talosengine.RedactSensitiveConfigYAML(raw)
	if err != nil || talosengine.ContainsIssuingPrivateKeys(redacted) {
		return fmt.Sprintf("<redacted unparseable config payload (%d bytes)>", len(raw))
	}
	return string(redacted)
}
