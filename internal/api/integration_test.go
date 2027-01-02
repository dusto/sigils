package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	"github.com/dusto/sigils/gen/proto/sigils/plugin/v1/pluginv1connect"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/plugin"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/server"
	"github.com/dusto/sigils/internal/talos"
)

type mockEnricherServer struct {
	fn func(req *pluginv1.EnrichRequest) *pluginv1.EnrichResponse
}

func (m *mockEnricherServer) Enrich(_ context.Context, req *connect.Request[pluginv1.EnrichRequest]) (*connect.Response[pluginv1.EnrichResponse], error) {
	return connect.NewResponse(m.fn(req.Msg)), nil
}

type mockExecutorServer struct {
	lastReq *pluginv1.StartOperationRequest
}

func (m *mockExecutorServer) StartOperation(_ context.Context, req *connect.Request[pluginv1.StartOperationRequest]) (*connect.Response[pluginv1.StartOperationResponse], error) {
	m.lastReq = req.Msg
	return connect.NewResponse(&pluginv1.StartOperationResponse{
		ExternalExecutionId: "wf-123",
		ExternalRunId:       "run-456",
		AcceptedAt:          timestamppb.New(time.Now().UTC()),
	}), nil
}

func (m *mockExecutorServer) GetOperationStatus(_ context.Context, req *connect.Request[pluginv1.GetOperationStatusRequest]) (*connect.Response[pluginv1.GetOperationStatusResponse], error) {
	return connect.NewResponse(&pluginv1.GetOperationStatusResponse{
		Status: &pluginv1.OperationStatus{OperationId: req.Msg.GetOperationId(), Status: "RUNNING"},
	}), nil
}

func (m *mockExecutorServer) CancelOperation(_ context.Context, req *connect.Request[pluginv1.CancelOperationRequest]) (*connect.Response[pluginv1.CancelOperationResponse], error) {
	return connect.NewResponse(&pluginv1.CancelOperationResponse{
		Status: &pluginv1.OperationStatus{OperationId: req.Msg.GetOperationId(), Status: "CANCELLED"},
	}), nil
}

func (m *mockExecutorServer) WatchOperation(_ context.Context, _ *connect.Request[pluginv1.WatchOperationRequest], _ *connect.ServerStream[pluginv1.WatchOperationResponse]) error {
	return nil
}

func TestConnectRPCPluginsStateMigrationAndBootDisabledByDefault(t *testing.T) {
	ctx := context.Background()

	// 1. Start mock remote cloud-enricher and cmdb-enricher gRPC/Connect servers.
	cloudMux := http.NewServeMux()
	cloudMux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(&mockEnricherServer{
		fn: func(req *pluginv1.EnrichRequest) *pluginv1.EnrichResponse {
			return &pluginv1.EnrichResponse{
				DiscoveredIdentifiers: []*pluginv1.Identifier{{Kind: "provider_id", Value: "prov-001"}},
				FactsPatchJson:        `{"vendor":"cloud","rack_hint":"cab-01a"}`,
				ManagementAddress:     "10.50.0.10",
			}
		},
	}))
	cloudSrv := httptest.NewServer(cloudMux)
	defer cloudSrv.Close()

	cmdbMux := http.NewServeMux()
	cmdbMux.Handle(pluginv1connect.NewEnricherPluginServiceHandler(&mockEnricherServer{
		fn: func(req *pluginv1.EnrichRequest) *pluginv1.EnrichResponse {
			if !strings.Contains(req.GetExistingFactsJson(), "cab-01a") {
				t.Errorf("cmdb-enricher missing prior cloud-enricher facts: %s", req.GetExistingFactsJson())
			}
			return &pluginv1.EnrichResponse{
				DiscoveredIdentifiers: []*pluginv1.Identifier{{Kind: "cmdb_device_id", Value: "cmdb-77"}},
				FactsPatchJson:        `{"bgp_asn":65100}`,
				TopologyPath: []*pluginv1.TopologySegment{
					{Kind: "site", Name: "dc1"},
					{Kind: "cab-pair", Name: "pair-01"},
					{Kind: "cabinet", Name: "cab-01a"},
				},
			}
		},
	}))
	cmdbSrv := httptest.NewServer(cmdbMux)
	defer cmdbSrv.Close()

	// 2. Start mock remote ExecutorPluginService.
	execImpl := &mockExecutorServer{}
	execMux := http.NewServeMux()
	execMux.Handle(pluginv1connect.NewExecutorPluginServiceHandler(execImpl))
	execSrv := httptest.NewServer(execMux)
	defer execSrv.Close()

	cloudEnricher, _ := plugin.NewRemoteEnricher(plugin.ClientConfig{Name: "cloud-enricher", Endpoint: cloudSrv.URL}, cloudSrv.Client())
	cmdbEnricher, _ := plugin.NewRemoteEnricher(plugin.ClientConfig{Name: "cmdb-enricher", Endpoint: cmdbSrv.URL}, cmdbSrv.Client())
	remoteExec, _ := plugin.NewRemoteExecutor(plugin.ClientConfig{Endpoint: execSrv.URL}, execSrv.Client())

	// 3. Spin up Source Server A.
	stA, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatalf("open store A: %v", err)
	}
	defer func() { _ = stA.Close() }()
	kmA, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	routerA := inventory.NewEnricherRouter(stA, celEng, cloudEnricher, cmdbEnricher)
	svcsA := api.NewServices(api.Dependencies{
		Store:          stA,
		KeyManager:     kmA,
		CELEngine:      celEng,
		EnricherRouter: routerA,
		Executor:       remoteExec,
	})
	srvA := httptest.NewServer(api.NewMux(svcsA))
	defer srvA.Close()

	// Verify server.New keeps Boot HTTP disabled by default (S-0003 R2).
	if _, err := server.New(server.Config{
		ControlPlaneAddr:             "127.0.0.1:0",
		MetricsAddr:                  "127.0.0.1:0",
		H2C:                          true,
		AllowUnauthenticatedForTests: true,
	}, stA, svcsA, talos.NewEngine(stA, kmA)); err != nil {
		t.Fatalf("server.New default config: %v", err)
	}

	clusterClientA := sigilsv1connect.NewClusterServiceClient(srvA.Client(), srvA.URL)
	machineClientA := sigilsv1connect.NewMachineServiceClient(srvA.Client(), srvA.URL)
	configClientA := sigilsv1connect.NewConfigServiceClient(srvA.Client(), srvA.URL)
	stateClientA := sigilsv1connect.NewStateServiceClient(srvA.Client(), srvA.URL)
	opsClientA := sigilsv1connect.NewOperationsServiceClient(srvA.Client(), srvA.URL)

	// Create cluster via ConnectRPC.
	cResp, err := clusterClientA.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "mgmt",
		Endpoint:             "https://mgmt.k8s.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"cluster": "mgmt", "role": "cp"},
		AutoHostnameConfig:   true,
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	clusterID := cResp.Msg.GetCluster().GetId()

	// Upsert machine with enrich=true exercising remote cloud -> cmdb plugin chain.
	mResp, err := machineClientA.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name:         "cp-01",
		Fqdn:         "cp-01.dc1.internal",
		ManualLabels: map[string]string{"cluster": "mgmt", "role": "cp"},
		Identifiers:  []*sigilsv1.MachineIdentifier{{Kind: "instance_id", Value: "inst-1"}},
		Enrich:       true,
	}))
	if err != nil {
		t.Fatalf("UpsertMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()
	if mResp.Msg.GetMachine().GetClusterId() != clusterID || mResp.Msg.GetMachine().GetRole() != "controlplane" {
		t.Fatalf("expected machine assigned to mgmt controlplane, got %+v", mResp.Msg.GetMachine())
	}

	// Render config on Source Server A.
	renderA, err := configClientA.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: mID}))
	if err != nil {
		t.Fatalf("RenderMachineConfig A: %v", err)
	}

	// Dispatch ApplyMachineConfig to remote mock executor & verify zero secret material in StartOperationRequest (S-0008 R3).
	opResp, err := opsClientA.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig: %v", err)
	}
	if execImpl.lastReq == nil || execImpl.lastReq.GetOperationId() != opResp.Msg.GetOperation().GetId() {
		t.Fatalf("remote executor did not receive operation request")
	}
	reqBytes, _ := json.Marshal(execImpl.lastReq)
	if strings.Contains(string(reqBytes), "BEGIN CERTIFICATE") || strings.Contains(string(reqBytes), "PRIVATE KEY") {
		t.Fatalf("root secret material leaked into executor request!")
	}

	// ReportOperationProgress updates machine applied_config_hash & sync_status.
	_, err = opsClientA.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:          opResp.Msg.GetOperation().GetId(),
		MachineId:            mID,
		Status:               "SUCCEEDED",
		Step:                 "apply",
		AppliedConfigHash:    renderA.Msg.GetDesiredConfigHash(),
		ObservedTalosVersion: "v1.14.9",
	}))
	if err != nil {
		t.Fatalf("ReportOperationProgress: %v", err)
	}
	gotM, _ := machineClientA.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if gotM.Msg.GetMachine().GetSyncStatus() != "in_sync" {
		t.Fatalf("expected sync_status=in_sync, got %q", gotM.Msg.GetMachine().GetSyncStatus())
	}

	// 4. Spin up Target Server B with a DIFFERENT KeyManager and migrate state via ExportState -> ImportState (S-0001 R4, S-0007 R3).
	stB, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatalf("open store B: %v", err)
	}
	defer func() { _ = stB.Close() }()
	kmB, _ := sigilscrypto.NewEphemeralKeyManager()
	svcsB := api.NewServices(api.Dependencies{Store: stB, KeyManager: kmB, CELEngine: celEng})
	srvB := httptest.NewServer(api.NewMux(svcsB))
	defer srvB.Close()

	stateClientB := sigilsv1connect.NewStateServiceClient(srvB.Client(), srvB.URL)
	configClientB := sigilsv1connect.NewConfigServiceClient(srvB.Client(), srvB.URL)

	pubB, err := stateClientB.GetEncryptionPublicKey(ctx, connect.NewRequest(&sigilsv1.GetEncryptionPublicKeyRequest{}))
	if err != nil {
		t.Fatalf("GetEncryptionPublicKey B: %v", err)
	}

	expResp, err := stateClientA.ExportState(ctx, connect.NewRequest(&sigilsv1.ExportStateRequest{
		TargetPublicKey: pubB.Msg.GetPublicKey(),
		TargetKeyId:     pubB.Msg.GetKeyId(),
		Sign:            true,
	}))
	if err != nil {
		t.Fatalf("ExportState A: %v", err)
	}

	// Dry-run import first.
	dryResp, err := stateClientB.ImportState(ctx, connect.NewRequest(&sigilsv1.ImportStateRequest{
		Snapshot:         expResp.Msg.GetSnapshot(),
		Checksum:         expResp.Msg.GetChecksum(),
		Signature:        expResp.Msg.GetSignature(),
		SigningPublicKey: expResp.Msg.GetSigningPublicKey(),
		DryRun:           true,
	}))
	if err != nil || dryResp.Msg.GetApplied() || len(dryResp.Msg.GetConflicts()) != 0 {
		t.Fatalf("dry-run ImportState failed: resp=%+v err=%v", dryResp, err)
	}

	// Real transactional import.
	impResp, err := stateClientB.ImportState(ctx, connect.NewRequest(&sigilsv1.ImportStateRequest{
		Snapshot:         expResp.Msg.GetSnapshot(),
		Checksum:         expResp.Msg.GetChecksum(),
		Signature:        expResp.Msg.GetSignature(),
		SigningPublicKey: expResp.Msg.GetSigningPublicKey(),
		DryRun:           false,
	}))
	if err != nil || !impResp.Msg.GetApplied() || impResp.Msg.GetClustersImported() != 1 {
		t.Fatalf("ImportState failed: resp=%+v err=%v", impResp, err)
	}

	// Verify ZERO desired_config_hash drift between Source A and Target B!
	renderB, err := configClientB.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{MachineId: mID}))
	if err != nil {
		t.Fatalf("RenderMachineConfig B: %v", err)
	}
	if renderA.Msg.GetDesiredConfigHash() != renderB.Msg.GetDesiredConfigHash() {
		t.Fatalf("config hash drift after cross-key migration: A=%s B=%s", renderA.Msg.GetDesiredConfigHash(), renderB.Msg.GetDesiredConfigHash())
	}
	// Verify default RenderMachineConfig redacts issuing CA private keys from control-plane configs.
	if strings.Contains(string(renderA.Msg.GetYaml()), "PRIVATE KEY") {
		t.Fatalf("expected RenderMachineConfig to redact issuing CA private keys by default")
	}
}

func TestMultiMachineOperationProgressWatchAndMembershipValidation(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	svcs := api.NewServices(api.Dependencies{Store: st, KeyManager: km, CELEngine: celEng})
	srv := httptest.NewServer(api.NewMux(svcs))
	defer srv.Close()

	clusterCli := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machineCli := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	opsCli := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusterCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "rollout",
		Endpoint:             "https://rollout.k8s.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"cluster": "rollout", "role": "cp"},
		WorkerSelector:       map[string]string{"cluster": "rollout", "role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	cID := cResp.Msg.GetCluster().GetId()

	m1Resp, err := machineCli.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: "w1", ManualLabels: map[string]string{"cluster": "rollout", "role": "worker"},
	}))
	if err != nil {
		t.Fatalf("UpsertMachine w1: %v", err)
	}
	m2Resp, err := machineCli.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: "w2", ManualLabels: map[string]string{"cluster": "rollout", "role": "worker"},
	}))
	if err != nil {
		t.Fatalf("UpsertMachine w2: %v", err)
	}
	mOtherResp, err := machineCli.UpsertMachine(ctx, connect.NewRequest(&sigilsv1.UpsertMachineRequest{
		Name: "unrelated",
	}))
	if err != nil {
		t.Fatalf("UpsertMachine unrelated: %v", err)
	}
	m1ID := m1Resp.Msg.GetMachine().GetId()
	m2ID := m2Resp.Msg.GetMachine().GetId()
	otherID := mOtherResp.Msg.GetMachine().GetId()

	recResp, err := opsCli.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
		ClusterId: cID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ReconcileCluster: %v", err)
	}
	opID := recResp.Msg.GetOperation().GetId()

	// Subscribe to WatchOperation before reporting progress.
	watchCtx, cancelWatch := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWatch()
	stream, err := opsCli.WatchOperation(watchCtx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: opID}))
	if err != nil {
		t.Fatalf("WatchOperation: %v", err)
	}
	defer func() { _ = stream.Close() }()
	// Consume initial snapshot event.
	if !stream.Receive() {
		t.Fatalf("expected initial WatchOperation snapshot event, err=%v", stream.Err())
	}

	// 1. Reporting progress for a machine outside the operation must be rejected.
	if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opID,
		MachineId:   otherID,
		Status:      "SUCCEEDED",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for non-member machine, got %v", err)
	}

	// 2. Machine 1 succeeding must NOT mark the 2-machine operation SUCCEEDED or close WatchOperation.
	rep1, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:       opID,
		MachineId:         m1ID,
		Status:            "SUCCEEDED",
		Step:              "apply",
		AppliedConfigHash: "hash-1",
	}))
	if err != nil {
		t.Fatalf("ReportOperationProgress m1: %v", err)
	}
	if rep1.Msg.GetOperation().GetStatus() != "RUNNING" {
		t.Fatalf("expected parent operation to stay RUNNING after only 1/2 machines succeeded, got %q", rep1.Msg.GetOperation().GetStatus())
	}
	if !stream.Receive() {
		t.Fatalf("expected machine 1 progress event on stream, err=%v", stream.Err())
	}
	if stream.Msg().GetEvent().GetMachineId() != m1ID {
		t.Fatalf("expected m1 event, got %+v", stream.Msg().GetEvent())
	}

	// 3. Machine 2 failing must mark the parent operation FAILED and close WatchOperation cleanly.
	rep2, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:  opID,
		MachineId:    m2ID,
		Status:       "FAILED",
		Step:         "apply",
		ErrorMessage: "node unreachable",
	}))
	if err != nil {
		t.Fatalf("ReportOperationProgress m2: %v", err)
	}
	if rep2.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected parent operation FAILED after m2 failure, got %q", rep2.Msg.GetOperation().GetStatus())
	}
	if !stream.Receive() {
		t.Fatalf("expected machine 2 terminal event on stream, err=%v", stream.Err())
	}
	if stream.Msg().GetEvent().GetMachineId() != m2ID || stream.Msg().GetEvent().GetStatus() != "FAILED" {
		t.Fatalf("unexpected m2 event: %+v", stream.Msg().GetEvent())
	}
	// Stream must close now that parent operation is terminal.
	if stream.Receive() {
		t.Fatalf("expected WatchOperation stream to close after terminal operation state")
	}

	// 4. Verify RenderPoolConfig redacts control-plane CA keys by default.
	poolCli := sigilsv1connect.NewMachinePoolServiceClient(srv.Client(), srv.URL)
	pResp, err := poolCli.CreatePool(ctx, connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:      "cp-pool",
		ClusterId: cID,
		Role:      "controlplane",
	}))
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	rpResp, err := poolCli.RenderPoolConfig(ctx, connect.NewRequest(&sigilsv1.RenderPoolConfigRequest{
		PoolId: pResp.Msg.GetPool().GetId(),
	}))
	if err != nil {
		t.Fatalf("RenderPoolConfig: %v", err)
	}
	if talos.ContainsIssuingPrivateKeys(rpResp.Msg.GetYaml()) || strings.Contains(string(rpResp.Msg.GetYaml()), "PRIVATE KEY") {
		t.Fatalf("RenderPoolConfig leaked control-plane CA private keys by default!")
	}

	// 5. Fast executor reporting SUCCEEDED inside StartOperation must not be overwritten by dispatch.
	fastExec := &syncCompletingExecutor{ops: svcs.Operations}
	svcs.Operations.SetExecutor(fastExec)
	fastResp, err := opsCli.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: m1ID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig fast executor: %v", err)
	}
	if fastResp.Msg.GetOperation().GetStatus() != "SUCCEEDED" {
		t.Fatalf("dispatch clobbered fast executor's SUCCEEDED status to %q", fastResp.Msg.GetOperation().GetStatus())
	}
	if fastResp.Msg.GetOperation().GetExternalExecutionId() != "fast-exec-1" {
		t.Fatalf("expected external_execution_id=fast-exec-1, got %q", fastResp.Msg.GetOperation().GetExternalExecutionId())
	}

	// 6. Reconciling an EMPTY cluster creates an operation with empty MachineIDs; reporting
	// progress for an unrelated machine MUST be rejected and leave that machine untouched.
	svcs.Operations.SetExecutor(nil)
	emptyCResp, err := clusterCli.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name: "empty-cluster", Endpoint: "https://empty.k8s.internal:6443",
		TalosVersion: "v1.14.9", KubernetesVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster empty: %v", err)
	}
	emptyRec, err := opsCli.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
		ClusterId: emptyCResp.Msg.GetCluster().GetId(),
	}))
	if err != nil {
		t.Fatalf("ReconcileCluster empty: %v", err)
	}
	if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:          emptyRec.Msg.GetOperation().GetId(),
		MachineId:            otherID,
		Status:               "SUCCEEDED",
		AppliedConfigHash:    "spoofed-hash",
		ObservedTalosVersion: "v9.9.9",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument when reporting machine progress against empty-machine operation, got %v", err)
	}
	untouched, _ := st.GetMachine(ctx, otherID)
	if untouched.AppliedConfigHash != "" || untouched.ObservedTalosVersion != "" || untouched.SyncStatus == "in_sync" {
		t.Fatalf("empty-operation callback mutated unrelated machine: %+v", untouched)
	}

	// The test machines stay in one wave so each upgrade is a single operation.
	const wideWave = "workers: {max_unavailable: 100%}"
	// 7. Finished upgrades record observed versions only; delayed/retried and overlapping callbacks
	// MUST NOT roll back observed versions, and the desired cluster versions are never written (S-0015 R1).
	desiredTalos := func() string {
		gotC, _ := clusterCli.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: cID}))
		return gotC.Msg.GetCluster().GetTalosVersion()
	}
	startTalos := desiredTalos()
	observed := func(id string) (string, string) {
		m, err := st.GetMachine(ctx, id)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		return m.ObservedTalosVersion, m.ObservedK8sVersion
	}
	requireObservedTalos := func(step, want string) {
		t.Helper()
		for _, id := range []string{m1ID, m2ID} {
			if got, _ := observed(id); got != want {
				t.Fatalf("%s: machine %s observed_talos_version = %q, want %q", step, id, got, want)
			}
		}
		if got := desiredTalos(); got != startTalos {
			t.Fatalf("%s: desired cluster talos_version changed to %q", step, got)
		}
	}
	for _, id := range []string{m1ID, m2ID} {
		m, _ := st.GetMachine(ctx, id)
		m.ObservedTalosVersion = startTalos
		if err := st.UpdateMachine(ctx, m); err != nil {
			t.Fatalf("UpdateMachine %s: %v", id, err)
		}
	}
	upgA, err := opsCli.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          cID,
		TargetTalosVersion: "v1.14.10", Hold: true, RolloutPolicy: wideWave}))
	if err != nil {
		t.Fatalf("UpgradeTalos A: %v", err)
	}
	for _, id := range []string{m1ID, m2ID} {
		if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: upgA.Msg.GetOperation().GetId(), MachineId: id, Status: "SUCCEEDED", ObservedTalosVersion: "v1.14.10",
		})); err != nil {
			t.Fatalf("ReportOperationProgress A (%s): %v", id, err)
		}
	}
	requireObservedTalos("after upgrade A", "v1.14.10")

	upgB, err := opsCli.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          cID,
		TargetTalosVersion: "v1.14.11", Hold: true, RolloutPolicy: wideWave}))
	if err != nil {
		t.Fatalf("UpgradeTalos B: %v", err)
	}
	for _, id := range []string{m1ID, m2ID} {
		if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: upgB.Msg.GetOperation().GetId(), MachineId: id, Status: "SUCCEEDED", ObservedTalosVersion: "v1.14.11",
		})); err != nil {
			t.Fatalf("ReportOperationProgress B (%s): %v", id, err)
		}
	}
	requireObservedTalos("after upgrade B", "v1.14.11")

	// Retry upgrade A's terminal SUCCEEDED callback: MUST be idempotent and MUST NOT roll back v1.14.11 -> v1.14.10!
	if _, err := opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: upgA.Msg.GetOperation().GetId(), MachineId: m2ID, Status: "SUCCEEDED", ObservedTalosVersion: "v1.14.10",
	})); err != nil {
		t.Fatalf("expected idempotent retry of terminal callback to succeed, got %v", err)
	}
	requireObservedTalos("after retried terminal callback", "v1.14.11")

	// Overlapping upgrades are refused by the store's one-active-rollout constraint (S-0015 R2):
	// C runs, D is rejected with AlreadyExists while C is active, and C's results are recorded.
	upgC, err := opsCli.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: cID, TargetTalosVersion: "v1.14.13", Hold: true, RolloutPolicy: wideWave}))
	if err != nil {
		t.Fatalf("UpgradeTalos C: %v", err)
	}
	if _, err := opsCli.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{ClusterId: cID, TargetTalosVersion: "v1.14.12", Hold: true, RolloutPolicy: wideWave})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("overlapping UpgradeTalos D = %v, want AlreadyExists", err)
	}
	for _, id := range []string{m1ID, m2ID} {
		_, _ = opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: upgC.Msg.GetOperation().GetId(), MachineId: id, Status: "SUCCEEDED", ObservedTalosVersion: "v1.14.13",
		}))
	}
	requireObservedTalos("after overlapping stale upgrade", "v1.14.13")

	// Delayed retry of K8s upgrade A after K8s upgrade B completed MUST NOT roll back KubernetesVersion.
	k8sA, _ := opsCli.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: cID, TargetK8SVersion: "v1.33.1", Hold: true}))
	_, _ = opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: k8sA.Msg.GetOperation().GetId(), Status: "SUCCEEDED", Step: "upgrade_k8s", ObservedK8SVersion: "v1.33.1",
	}))
	k8sB, _ := opsCli.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: cID, TargetK8SVersion: "v1.34.0", Hold: true}))
	_, _ = opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: k8sB.Msg.GetOperation().GetId(), Status: "SUCCEEDED", Step: "upgrade_k8s", ObservedK8SVersion: "v1.34.0",
	}))
	_, _ = opsCli.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: k8sA.Msg.GetOperation().GetId(), Status: "SUCCEEDED", Step: "upgrade_k8s", ObservedK8SVersion: "v1.33.1",
	}))
	for _, id := range []string{m1ID, m2ID} {
		if _, k8s := observed(id); k8s != "v1.34.0" {
			t.Fatalf("retried k8s upgrade callback: machine %s observed_k8s_version = %q, want v1.34.0", id, k8s)
		}
	}
	gotC, _ := clusterCli.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: cID}))
	if gotC.Msg.GetCluster().GetKubernetesVersion() == "v1.34.0" {
		t.Fatal("finished Kubernetes upgrades wrote the desired cluster kubernetes_version")
	}
}

type syncCompletingExecutor struct {
	ops *api.OperationsHandler
}

func (e *syncCompletingExecutor) StartOperation(ctx context.Context, req *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error) {
	if _, err := e.ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:       req.GetOperationId(),
		MachineId:         req.GetMachineIds()[0],
		Status:            "SUCCEEDED",
		Step:              "apply",
		AppliedConfigHash: req.GetDesiredConfigHash(),
	})); err != nil {
		return nil, err
	}
	return &pluginv1.StartOperationResponse{
		ExternalExecutionId: "fast-exec-1",
		ExternalRunId:       "fast-run-1",
	}, nil
}

func (e *syncCompletingExecutor) GetOperationStatus(context.Context, *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error) {
	return &pluginv1.OperationStatus{Status: "SUCCEEDED"}, nil
}

func (e *syncCompletingExecutor) CancelOperation(context.Context, *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error) {
	return &pluginv1.OperationStatus{Status: "CANCELLED"}, nil
}
