package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	"github.com/dusto/sigils/internal/auth"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type recordingNodeClient struct {
	mu           sync.Mutex
	upgradeOrder []string
	upgradeImgs  map[string]string
}

func (r *recordingNodeClient) WaitReachable(context.Context, string, time.Duration) error { return nil }
func (r *recordingNodeClient) WaitMaintenanceReady(context.Context, string, time.Duration) error {
	return nil
}
func (r *recordingNodeClient) ApplyConfiguration(context.Context, string, []byte, local.ApplyOptions) (*local.ApplyOutcome, error) {
	return &local.ApplyOutcome{Message: "ok"}, nil
}
func (r *recordingNodeClient) Bootstrap(context.Context, string, []byte) error   { return nil }
func (r *recordingNodeClient) EtcdLeave(context.Context, string, []byte) error   { return nil }
func (r *recordingNodeClient) Reset(context.Context, string, []byte, bool) error { return nil }
func (r *recordingNodeClient) Upgrade(_ context.Context, addr string, _ []byte, installerImage string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.upgradeOrder = append(r.upgradeOrder, addr)
	if r.upgradeImgs == nil {
		r.upgradeImgs = map[string]string{}
	}
	r.upgradeImgs[addr] = installerImage
	return nil
}
func (r *recordingNodeClient) HealthCheck(context.Context, string, []byte) error { return nil }
func (r *recordingNodeClient) VerifyEtcdQuorumForDisruption(context.Context, string, []byte, []string) error {
	return nil
}
func (r *recordingNodeClient) VerifyNodeUpgrade(_ context.Context, _ string, _ []byte, targetVersion string, _ bool, _ []string, _ int) (string, error) {
	return targetVersion, nil
}
func (r *recordingNodeClient) UpgradeKubernetes(context.Context, string, []byte, string, bool) error {
	return nil
}

func TestPhase5EndToEndChainedEnrichmentCELStage2AndFailureDomainUpgrade(t *testing.T) {
	ctx := context.Background()

	// 1. Mock Cloud -> CMDB enricher plugins.
	cloudMux := http.NewServeMux()
	cloudMux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(&mockEnricherServer{
		fn: func(req *pluginv1.EnrichRequest) *pluginv1.EnrichResponse {
			addr := "10.0.1.1"
			facts := `{"gpu_vendor":"none"}`
			switch req.GetName() {
			case "cp-01":
				addr = "10.0.0.1"
			case "gpu-w1":
				addr = "10.0.1.1"
				facts = `{"gpu_vendor":"nvidia"}`
			case "std-w2":
				addr = "10.0.2.1"
			}
			return &pluginv1.EnrichResponse{
				DiscoveredIdentifiers: []*pluginv1.Identifier{{Kind: "provider_id", Value: "prov-" + req.GetName()}},
				FactsPatchJson:        facts,
				ManagementAddress:     addr,
			}
		},
	}))
	cloudSrv := httptest.NewServer(cloudMux)
	defer cloudSrv.Close()

	cmdbMux := http.NewServeMux()
	cmdbMux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(&mockEnricherServer{
		fn: func(req *pluginv1.EnrichRequest) *pluginv1.EnrichResponse {
			pair := "pair-01"
			if req.GetName() == "std-w2" {
				pair = "pair-02"
			}
			return &pluginv1.EnrichResponse{
				DiscoveredIdentifiers: []*pluginv1.Identifier{{Kind: "cmdb_device_id", Value: "cmdb-" + req.GetName()}},
				TopologyPath: []*pluginv1.TopologySegment{
					{Kind: "site", Name: "dc1"},
					{Kind: "cab-pair", Name: pair},
					{Kind: "cabinet", Name: pair + "-a"},
				},
			}
		},
	}))
	cmdbSrv := httptest.NewServer(cmdbMux)
	defer cmdbSrv.Close()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)

	ce, _ := plugin.NewRemoteEnricher(plugin.ClientConfig{Name: "cloud-enricher", Endpoint: cloudSrv.URL}, cloudSrv.Client())
	me, _ := plugin.NewRemoteEnricher(plugin.ClientConfig{Name: "cmdb-enricher", Endpoint: cmdbSrv.URL}, cmdbSrv.Client())
	router := inventory.NewEnricherRouter(st, celEng, ce, me)

	svcs := api.NewServices(api.Dependencies{
		Store:          st,
		KeyManager:     km,
		CELEngine:      celEng,
		EnricherRouter: router,
		TalosEngine:    talosEng,
	})

	recorder := &recordingNodeClient{}
	localExec := local.NewExecutor(st, km, nil, talosEng, recorder, func(ctx context.Context, ev *local.ProgressUpdate) error {
		_, err := svcs.Operations.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:          ev.OperationID,
			MachineId:            ev.MachineID,
			Status:               ev.Status,
			Step:                 ev.Step,
			Message:              ev.Message,
			AppliedConfigHash:    ev.AppliedConfigHash,
			ObservedTalosVersion: ev.ObservedTalosVersion,
			ObservedK8SVersion:   ev.ObservedK8sVersion,
			ObservedSchematicId:  ev.ObservedSchematicID,
			ErrorMessage:         ev.ErrorMessage,
		}))
		return err
	})
	localExec.SetSyncMode(true)
	svcs.Operations.SetExecutor(localExec)

	srv := httptest.NewServer(api.NewMux(svcs))
	defer srv.Close()

	clusterCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machineCli := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ruleCli := sigilsv1connect.NewLabelRuleServiceClient(srv.Client(), srv.URL)
	schemCli := sigilsv1connect.NewSchematicServiceClient(srv.Client(), srv.URL)
	opsCli := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	// 2. Create CEL LabelRule + Cluster + Hardware SchematicRule.
	_, err = ruleCli.CreateLabelRule(ctx, connect.NewRequest(&sigilsv1.CreateLabelRuleRequest{
		Name:       "nvidia-gpu",
		Expression: `facts.gpu_vendor == "nvidia" ? {"accelerator": "nvidia"} : {}`,
		Priority:   10,
		Enabled:    true,
	}))
	if err != nil {
		t.Fatalf("CreateLabelRule: %v", err)
	}

	cResp, err := clusterCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "prod",
		Endpoint:             "https://prod.k8s.internal:6443",
		TalosVersion:         "v1.14.0",
		KubernetesVersion:    "v1.33.0",
		DefaultSchematicId:   "base-schem",
		ControlplaneSelector: map[string]string{"cluster": "prod", "role": "cp"},
		WorkerSelector:       map[string]string{"cluster": "prod", "role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	_, err = schemCli.CreateSchematicRule(ctx, connect.NewRequest(&sigilsv1.CreateSchematicRuleRequest{
		Name:        "nvidia-installer",
		ScopeKind:   "label_selector",
		Selector:    map[string]string{"accelerator": "nvidia"},
		SchematicId: "nvidia-schem-id",
		Priority:    10,
	}))
	if err != nil {
		t.Fatalf("CreateSchematicRule: %v", err)
	}

	// 3. Upsert & enrich 1 controlplane + 2 workers in pair-01 and pair-02.
	for _, spec := range []struct {
		name, role string
	}{
		{"cp-01", "cp"},
		{"gpu-w1", "worker"},
		{"std-w2", "worker"},
	} {
		mResp, err := machineCli.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
			Name:         spec.name,
			Fqdn:         spec.name + ".dc1.internal",
			ManualLabels: map[string]string{"cluster": "prod", "role": spec.role},
			Enrich:       true,
		}))
		if err != nil {
			t.Fatalf("UpsertMachine %s: %v", spec.name, err)
		}
		if _, err := opsCli.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
			MachineId:               mResp.Msg.GetMachine().GetId(),
			InsecureMaintenanceMode: true,
		})); err != nil {
			t.Fatalf("ApplyMachineConfig %s: %v", spec.name, err)
		}
	}

	// 4. Failure-domain rolling UpgradeTalos (v1.14.0 -> v1.14.9 across cab-pair).
	upgResp, err := opsCli.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          clusterID,
		TargetTalosVersion: "v1.14.9",
		FailureDomainKind:  "cab-pair", Hold: true}))
	if err != nil {
		t.Fatalf("UpgradeTalos: %v", err)
	}
	if upgResp.Msg.GetOperation().GetStatus() == "FAILED" {
		t.Fatalf("UpgradeTalos failed: %s", upgResp.Msg.GetOperation().GetErrorMessage())
	}

	// Verify order: controlplane (10.0.0.1) FIRST, then pair-01 worker (10.0.1.1), then pair-02 worker (10.0.2.1)!
	wantOrder := []string{"10.0.0.1", "10.0.1.1", "10.0.2.1"}
	if len(recorder.upgradeOrder) != 3 ||
		recorder.upgradeOrder[0] != wantOrder[0] ||
		recorder.upgradeOrder[1] != wantOrder[1] ||
		recorder.upgradeOrder[2] != wantOrder[2] {
		t.Fatalf("expected upgrade order %v, got %v", wantOrder, recorder.upgradeOrder)
	}
	// Verify per-node hardware schematic was preserved on upgrade!
	if !strings.Contains(recorder.upgradeImgs["10.0.1.1"], "nvidia-schem-id:v1.14.9") {
		t.Fatalf("expected GPU worker to keep nvidia schematic on v1.14.9, got %q", recorder.upgradeImgs["10.0.1.1"])
	}
	if !strings.Contains(recorder.upgradeImgs["10.0.2.1"], "base-schem:v1.14.9") {
		t.Fatalf("expected standard worker to use base schematic on v1.14.9, got %q", recorder.upgradeImgs["10.0.2.1"])
	}

	// 5. Orchestrated Kubernetes upgrade records observed versions; desired stays IaC-owned (S-0015 R1).
	if _, err := opsCli.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
		ClusterId:        clusterID,
		TargetK8SVersion: "v1.33.1", Hold: true})); err != nil {
		t.Fatalf("UpgradeKubernetes: %v", err)
	}
	gotC, _ := clusterCli.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: clusterID}))
	if gotC.Msg.GetCluster().GetKubernetesVersion() != "v1.33.0" || gotC.Msg.GetCluster().GetTalosVersion() != "v1.14.0" {
		t.Fatalf("expected desired cluster versions v1.14.0 / v1.33.0 untouched, got %s / %s",
			gotC.Msg.GetCluster().GetTalosVersion(), gotC.Msg.GetCluster().GetKubernetesVersion())
	}
}

type noopRemoteExecutor struct{}

func (noopRemoteExecutor) StartOperation(_ context.Context, req *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error) {
	return &pluginv1.StartOperationResponse{ExternalExecutionId: "ext-" + req.GetOperationId(), ExternalRunId: "run-1"}, nil
}
func (noopRemoteExecutor) GetOperationStatus(_ context.Context, req *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error) {
	return &pluginv1.OperationStatus{OperationId: req.GetOperationId(), Status: "RUNNING"}, nil
}
func (noopRemoteExecutor) CancelOperation(_ context.Context, req *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error) {
	return &pluginv1.OperationStatus{OperationId: req.GetOperationId(), Status: "CANCELLED"}, nil
}

func TestRemoteMoveCommitsMembershipOnlyOnMaintenanceReady(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "remote-move.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	talosEng := talos.NewEngine(st, km)
	svcs := api.NewServices(api.Dependencies{
		Store:       st,
		KeyManager:  km,
		CELEngine:   celEng,
		TalosEngine: talosEng,
	})
	svcs.Operations.SetExecutor(noopRemoteExecutor{})
	srv := httptest.NewServer(api.NewMux(svcs))
	defer srv.Close()

	clusterCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machineCli := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	opsCli := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	src, err := clusterCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "src",
		Endpoint:             "https://src.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"cluster": "src", "role": "cp"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster src: %v", err)
	}
	dst, err := clusterCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "dst",
		Endpoint:          "https://dst.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster dst: %v", err)
	}
	srcID := src.Msg.GetCluster().GetId()
	dstID := dst.Msg.GetCluster().GetId()

	mResp, err := machineCli.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "node-move",
		ManagementAddress: "10.9.0.10",
		ManualLabels:      map[string]string{"cluster": "src", "role": "cp"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()

	moveResp, err := opsCli.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:       mID,
		TargetClusterId: dstID,
		TargetRole:      "worker",
	}))
	if err != nil {
		t.Fatalf("MoveMachine: %v", err)
	}
	opID := moveResp.Msg.GetOperation().GetId()

	// Before maintenance_ready, machine MUST still belong to src cluster.
	gotM, _ := machineCli.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if gotM.Msg.GetMachine().GetClusterId() != srcID {
		t.Fatalf("expected machine still in src cluster before maintenance_ready, got %q", gotM.Msg.GetMachine().GetClusterId())
	}

	// Reporting maintenance_ready commits destination membership atomically.
	if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opID,
		MachineId:   mID,
		Status:      "RUNNING",
		Step:        "maintenance_ready",
		Message:     "maintenance mode verified",
	})); err != nil {
		t.Fatalf("ReportOperationProgress(maintenance_ready): %v", err)
	}
	gotM, _ = machineCli.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if gotM.Msg.GetMachine().GetClusterId() != dstID || gotM.Msg.GetMachine().GetRole() != "worker" {
		t.Fatalf("expected machine moved to dst/worker after maintenance_ready, got cluster=%q role=%q",
			gotM.Msg.GetMachine().GetClusterId(), gotM.Msg.GetMachine().GetRole())
	}

	// Overlapping MoveMachine while the first move still owns the machine MUST be rejected.
	if _, err := opsCli.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:       mID,
		TargetClusterId: srcID,
		TargetRole:      "worker",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for overlapping MoveMachine while first move owns machine, got %v", err)
	}

	// Complete the first move before dispatching the subsequent move back to srcID.
	if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:          opID,
		MachineId:            mID,
		Status:               "SUCCEEDED",
		Step:                 "apply_destination",
		ObservedTalosVersion: "v1.14.9",
	})); err != nil {
		t.Fatalf("ReportOperationProgress(SUCCEEDED): %v", err)
	}

	// Verify UpgradeTalos populates secret-free target-version upgrade_targets (NOT cluster's old version).
	upgResp, err := opsCli.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          dstID,
		TargetTalosVersion: "v1.14.10", Hold: true}))
	if err != nil {
		t.Fatalf("UpgradeTalos: %v", err)
	}
	var prog map[string]any
	if err := json.Unmarshal([]byte(upgResp.Msg.GetOperation().GetProgressJson()), &prog); err != nil {
		t.Fatalf("unmarshal upgrade progress: %v", err)
	}
	targets, _ := prog["upgrade_targets"].(map[string]any)
	entry, _ := targets[mID].(map[string]any)
	img, _ := entry["installer_image"].(string)
	if !strings.HasSuffix(img, ":v1.14.10") {
		t.Fatalf("expected secret-free upgrade_targets installer_image to use target v1.14.10 (not cluster v1.14.9), got %q", img)
	}

	// Verify an executor-worker scoped only to srcID cannot commit a move from dstID -> srcID,
	// AND two distinct executor-worker principals with IDENTICAL grants on BOTH clusters cannot
	// report maintenance_ready on each other's dispatched move operations.
	authz, err := auth.NewAuthorizer(st, []store.ClusterAccessPolicy{
		{
			Name:               "worker-src-only",
			Subject:            "scoped-worker",
			GroupName:          "executor-worker",
			ClusterIDPattern:   srcID,
			AllowedTalosRoles:  []string{"os:admin", "os:reader"},
			MaxTalosTTLSeconds: 300,
		},
		{
			Name:               "both-workers-all-clusters",
			GroupName:          "fleet-workers",
			ClusterIDPattern:   "*",
			ManagementRoles:    []string{"executor-worker"},
			AllowedTalosRoles:  []string{"os:admin", "os:reader"},
			MaxTalosTTLSeconds: 300,
		},
	})
	if err != nil {
		t.Fatalf("auth.NewAuthorizer: %v", err)
	}
	svcs.Operations.SetOpAccess(api.OpAccessFromAuthorizer(authz))
	svcs.Operations.SetExecutorIdentity("sigils:mtls", "worker-a")
	moveBack, err := opsCli.MoveMachine(auth.WithPrincipal(ctx, &auth.Principal{Subject: "admin", Roles: []string{"admin"}}), connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:       mID,
		TargetClusterId: srcID,
		TargetRole:      "worker",
	}))
	if err != nil {
		t.Fatalf("MoveMachine back: %v", err)
	}
	unauthWorkerCtx := auth.WithPrincipal(ctx, &auth.Principal{Issuer: "sigils:mtls", Subject: "scoped-worker", Groups: []string{"executor-worker"}})
	if _, err := svcs.Operations.ReportOperationProgress(unauthWorkerCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: moveBack.Msg.GetOperation().GetId(),
		MachineId:   mID,
		Status:      "RUNNING",
		Step:        "maintenance_ready",
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for worker lacking dstID grant on cross-cluster move, got %v", err)
	}

	// worker-b has IDENTICAL cluster grants on both srcID and dstID as worker-a,
	// but the operation was dispatched to ("sigils:mtls", "worker-a") -> MUST be denied!
	workerBCtx := auth.WithPrincipal(ctx, &auth.Principal{Issuer: "sigils:mtls", Subject: "worker-b", Groups: []string{"fleet-workers"}})
	if _, err := svcs.Operations.ReportOperationProgress(workerBCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: moveBack.Msg.GetOperation().GetId(),
		MachineId:   mID,
		Status:      "RUNNING",
		Step:        "maintenance_ready",
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when worker-b (identical grants) reports maintenance_ready on worker-a's move, got %v", err)
	}

	// Same subject ("worker-a") + identical grants from a DIFFERENT issuer -> MUST be denied!
	workerADiffIssuerCtx := auth.WithPrincipal(ctx, &auth.Principal{Issuer: "https://other-idp.example.com", Subject: "worker-a", Groups: []string{"fleet-workers"}})
	if _, err := svcs.Operations.ReportOperationProgress(workerADiffIssuerCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: moveBack.Msg.GetOperation().GetId(),
		MachineId:   mID,
		Status:      "RUNNING",
		Step:        "maintenance_ready",
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when same-subject different-issuer principal reports maintenance_ready, got %v", err)
	}
	stillDst, _ := st.GetMachine(ctx, mID)
	if stillDst.ClusterID == nil || *stillDst.ClusterID != dstID {
		t.Fatalf("denied maintenance_ready callbacks must NOT mutate cluster membership")
	}

	// Assigned owner worker-a succeeds and commits the move to srcID.
	workerACtx := auth.WithPrincipal(ctx, &auth.Principal{Issuer: "sigils:mtls", Subject: "worker-a", Groups: []string{"fleet-workers"}})
	if _, err := svcs.Operations.ReportOperationProgress(workerACtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: moveBack.Msg.GetOperation().GetId(),
		MachineId:   mID,
		Status:      "RUNNING",
		Step:        "maintenance_ready",
	})); err != nil {
		t.Fatalf("expected assigned owner worker-a to commit maintenance_ready move, got %v", err)
	}
	movedBack, _ := st.GetMachine(ctx, mID)
	if movedBack.ClusterID == nil || *movedBack.ClusterID != srcID {
		t.Fatalf("expected machine moved back to srcID after owner worker-a maintenance_ready, got %+v", movedBack)
	}
}
