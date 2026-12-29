package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type spyExecutor struct {
	startCalls atomic.Int32
	startErr   error
	status     string
	statusErr  error
	errDetail  string
}

func (e *spyExecutor) StartOperation(_ context.Context, req *pluginv1.StartOperationRequest) (*pluginv1.StartOperationResponse, error) {
	e.startCalls.Add(1)
	if e.startErr != nil {
		return nil, e.startErr
	}
	return &pluginv1.StartOperationResponse{
		ExternalExecutionId: "exec-" + req.GetOperationId(),
		ExternalRunId:       "run-1",
	}, nil
}

func (e *spyExecutor) GetOperationStatus(_ context.Context, req *pluginv1.GetOperationStatusRequest) (*pluginv1.OperationStatus, error) {
	if e.statusErr != nil {
		return nil, e.statusErr
	}
	st := e.status
	if st == "" {
		st = "RUNNING"
	}
	return &pluginv1.OperationStatus{
		OperationId: req.GetOperationId(),
		Status:      st,
		ErrorDetail: e.errDetail,
	}, nil
}

func (e *spyExecutor) CancelOperation(_ context.Context, req *pluginv1.CancelOperationRequest) (*pluginv1.OperationStatus, error) {
	return &pluginv1.OperationStatus{OperationId: req.GetOperationId(), Status: "CANCELLED"}, nil
}

func newTestControlPlane(t *testing.T, exec *spyExecutor) (store.Store, sigilscrypto.KeyManager, *httptest.Server, *api.Services) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, err := inventory.NewCELEngine()
	if err != nil {
		t.Fatalf("NewCELEngine: %v", err)
	}
	deps := api.Dependencies{
		Store:      st,
		KeyManager: km,
		CELEngine:  celEng,
	}
	if exec != nil {
		deps.Executor = exec
	}
	svcs := api.NewServices(deps)
	srv := httptest.NewServer(api.NewMux(svcs))
	t.Cleanup(srv.Close)
	return st, km, srv, svcs
}

func TestMoveMachineWithoutDestinationRejectedBeforeDispatch(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{}
	_, _, srv, _ := newTestControlPlane(t, exec)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "prod"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "node-01",
		ManagementAddress: "10.0.0.10",
		ManualLabels:      map[string]string{"env": "prod"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// Move with only machine_id (no destination) must fail with InvalidArgument and NEVER dispatch!
	if _, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId: mResp.Msg.GetMachine().GetId(),
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for destinationless move, got %v", err)
	}
	if exec.startCalls.Load() != 0 {
		t.Fatalf("expected 0 executor dispatches for invalid move, got %d", exec.startCalls.Load())
	}

	// No-op move targeting the same cluster and role must also be rejected before dispatch.
	if _, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:       mResp.Msg.GetMachine().GetId(),
		TargetClusterId: cResp.Msg.GetCluster().GetId(),
		TargetRole:      "worker",
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for same-cluster/same-role move, got %v", err)
	}
	if exec.startCalls.Load() != 0 {
		t.Fatalf("expected 0 executor dispatches for no-op move, got %d", exec.startCalls.Load())
	}
}

func TestPartialUpdateMachinePreservesClusterLockAndEnforcesPersistedOwnership(t *testing.T) {
	ctx := context.Background()
	_, _, srv, _ := newTestControlPlane(t, nil)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	pools := sigilsv1connect.NewMachinePoolServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)

	c1, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "c1",
		Endpoint:          "https://c1.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"pool": "p1"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster c1: %v", err)
	}
	if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "c2",
		Endpoint:          "https://c2.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"pool": "p2"},
	})); err != nil {
		t.Fatalf("CreateCluster c2: %v", err)
	}
	p1, err := pools.CreatePool(ctx, connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:   "pool-1",
		Labels: map[string]string{"pool": "p1"},
	}))
	if err != nil {
		t.Fatalf("CreatePool p1: %v", err)
	}
	p2, err := pools.CreatePool(ctx, connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:   "pool-2",
		Labels: map[string]string{"pool": "p2"},
	}))
	if err != nil {
		t.Fatalf("CreatePool p2: %v", err)
	}

	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "locked-node",
		ManagementAddress: "10.0.0.10",
		PoolId:            p1.Msg.GetPool().GetId(),
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()
	lockTrue := true
	lockResp, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
		Id:            mID,
		ClusterLocked: &lockTrue,
	}))
	if err != nil {
		t.Fatalf("UpdateMachine lock: %v", err)
	}
	if !lockResp.Msg.GetMachine().GetClusterLocked() || lockResp.Msg.GetMachine().GetClusterId() != c1.Msg.GetCluster().GetId() {
		t.Fatalf("expected locked machine in c1, got %+v", lockResp.Msg.GetMachine())
	}

	// 1. Address-only partial update MUST NOT clear cluster_locked.
	updResp, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
		Id:                mID,
		ManagementAddress: "10.0.0.99",
	}))
	if err != nil {
		t.Fatalf("UpdateMachine address-only: %v", err)
	}
	if !updResp.Msg.GetMachine().GetClusterLocked() {
		t.Fatalf("partial UpdateMachine silently cleared cluster_locked!")
	}
	if updResp.Msg.GetMachine().GetManagementAddress() != "10.0.0.99" {
		t.Fatalf("expected management_address updated to 10.0.0.99, got %q", updResp.Msg.GetMachine().GetManagementAddress())
	}

	// 2. Attempting to clear cluster_locked AND move to pool-2 in a single unforced request
	// MUST be rejected against persisted ownership state (S-0005 R3).
	unlock := false
	if _, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
		Id:            mID,
		PoolId:        p2.Msg.GetPool().GetId(),
		ClusterLocked: &unlock,
		Force:         false,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when bypassing persisted cluster_locked in one update, got %v", err)
	}
	after, err := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if err != nil {
		t.Fatalf("GetMachine: %v", err)
	}
	if !after.Msg.GetMachine().GetClusterLocked() || after.Msg.GetMachine().GetClusterId() != c1.Msg.GetCluster().GetId() {
		t.Fatalf("expected failed update rolled back completely, got %+v", after.Msg.GetMachine())
	}

	// 3. Explicit unlock without changing cluster succeeds.
	unlockResp, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
		Id:            mID,
		ClusterLocked: &unlock,
	}))
	if err != nil {
		t.Fatalf("explicit unlock UpdateMachine failed: %v", err)
	}
	if unlockResp.Msg.GetMachine().GetClusterLocked() {
		t.Fatalf("expected explicit cluster_locked=false to unlock machine")
	}
}

func TestDeletePoolAndDeleteClusterEnforceMembershipInvariants(t *testing.T) {
	ctx := context.Background()
	_, _, srv, _ := newTestControlPlane(t, nil)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	pools := sigilsv1connect.NewMachinePoolServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"pool_tag": "workers"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	pResp, err := pools.CreatePool(ctx, connect.NewRequest(&sigilsv1.CreatePoolRequest{
		Name:   "worker-pool",
		Labels: map[string]string{"pool_tag": "workers"},
	}))
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}

	// Machine assigned via pool labels, unlocked.
	m1, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:   "pool-worker-1",
		PoolId: pResp.Msg.GetPool().GetId(),
	}))
	if err != nil {
		t.Fatalf("CreateMachine m1: %v", err)
	}
	if m1.Msg.GetMachine().GetClusterId() != cResp.Msg.GetCluster().GetId() || m1.Msg.GetMachine().GetRole() != "worker" {
		t.Fatalf("expected m1 assigned to prod/worker via pool labels, got %+v", m1.Msg.GetMachine())
	}

	// Deleting the pool MUST reconcile affected machines and clear stale cluster assignment and role.
	if _, err := pools.DeletePool(ctx, connect.NewRequest(&sigilsv1.DeletePoolRequest{
		Id: pResp.Msg.GetPool().GetId(),
	})); err != nil {
		t.Fatalf("DeletePool: %v", err)
	}
	m1After, err := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: m1.Msg.GetMachine().GetId()}))
	if err != nil {
		t.Fatalf("GetMachine m1 after pool delete: %v", err)
	}
	if m1After.Msg.GetMachine().GetClusterId() != "" || m1After.Msg.GetMachine().GetRole() != "" {
		t.Fatalf("DeletePool left stale cluster/role on machine: cluster=%q role=%q",
			m1After.Msg.GetMachine().GetClusterId(), m1After.Msg.GetMachine().GetRole())
	}

	// Locked machine in cluster: DeleteCluster without force MUST fail with FailedPrecondition.
	mLocked, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:         "locked-worker",
		ManualLabels: map[string]string{"pool_tag": "workers"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine locked: %v", err)
	}
	lockTrue := true
	if _, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
		Id:            mLocked.Msg.GetMachine().GetId(),
		ClusterLocked: &lockTrue,
	})); err != nil {
		t.Fatalf("UpdateMachine lock: %v", err)
	}
	if _, err := clusters.DeleteCluster(ctx, connect.NewRequest(&sigilsv1.DeleteClusterRequest{
		Id:    cResp.Msg.GetCluster().GetId(),
		Force: false,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when deleting cluster with locked machine, got %v", err)
	}

	// DeleteCluster with force=true succeeds AND clears BOTH cluster_id and role.
	if _, err := clusters.DeleteCluster(ctx, connect.NewRequest(&sigilsv1.DeleteClusterRequest{
		Id:    cResp.Msg.GetCluster().GetId(),
		Force: true,
	})); err != nil {
		t.Fatalf("DeleteCluster force=true failed: %v", err)
	}
	lockedAfter, err := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mLocked.Msg.GetMachine().GetId()}))
	if err != nil {
		t.Fatalf("GetMachine lockedAfter: %v", err)
	}
	if lockedAfter.Msg.GetMachine().GetClusterId() != "" || lockedAfter.Msg.GetMachine().GetRole() != "" {
		t.Fatalf("DeleteCluster left stale cluster/role: cluster=%q role=%q",
			lockedAfter.Msg.GetMachine().GetClusterId(), lockedAfter.Msg.GetMachine().GetRole())
	}
}

func TestImportStateRejectsOverlappingClusterSelectors(t *testing.T) {
	ctx := context.Background()

	// Source server A: cluster-src (env=prod) + machine-src (env=prod, tier=edge).
	stA, kmA, _, _ := newTestControlPlane(t, nil)
	bundleA, _ := talos.GenerateSecretsBundle("v1.14.9")
	encA, nonceA, keyIDA, _ := talos.SealSecretsBundle(ctx, kmA, bundleA)
	cSrc := &store.Cluster{
		Name:              "cluster-src",
		Endpoint:          "https://src.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "prod"},
		SecretsBundleEnc:  encA,
		SecretsNonce:      nonceA,
		SecretsKeyID:      keyIDA,
	}
	if err := stA.CreateCluster(ctx, cSrc); err != nil {
		t.Fatalf("CreateCluster src: %v", err)
	}
	mSrc := &store.Machine{
		Name:         "machine-src",
		ClusterID:    &cSrc.ID,
		Role:         "worker",
		ManualLabels: map[string]string{"env": "prod", "tier": "edge"},
	}
	if err := stA.CreateMachine(ctx, mSrc); err != nil {
		t.Fatalf("CreateMachine src: %v", err)
	}

	// Target server B already has cluster-target matching tier=edge!
	stB, kmB, _, _ := newTestControlPlane(t, nil)
	bundleB, _ := talos.GenerateSecretsBundle("v1.14.9")
	encB, nonceB, keyIDB, _ := talos.SealSecretsBundle(ctx, kmB, bundleB)
	cDst := &store.Cluster{
		Name:              "cluster-target",
		Endpoint:          "https://dst.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"tier": "edge"},
		SecretsBundleEnc:  encB,
		SecretsNonce:      nonceB,
		SecretsKeyID:      keyIDB,
	}
	if err := stB.CreateCluster(ctx, cDst); err != nil {
		t.Fatalf("CreateCluster dst: %v", err)
	}

	pubB, err := kmB.PublicKey()
	if err != nil {
		t.Fatalf("kmB.PublicKey: %v", err)
	}
	mgrA := state.NewManager(stA, kmA, nil)
	exp, err := mgrA.Export(ctx, state.ExportOptions{TargetPublicKey: pubB, TargetKeyID: kmB.KeyID()})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}

	mgrB := state.NewManager(stB, kmB, nil)

	// 1. Dry-run MUST report selector overlap conflict and leave target untouched.
	dryRes, err := mgrB.Import(ctx, exp.SnapshotBytes, exp.Checksum, exp.Signature, exp.SigningPublicKey, true)
	if err != nil {
		t.Fatalf("dry-run Import returned unexpected error: %v", err)
	}
	if dryRes.Applied || len(dryRes.Conflicts) == 0 {
		t.Fatalf("expected dry-run Import to report selector overlap conflict, got %+v", dryRes)
	}

	// 2. Commit import MUST fail with ErrSelectorConflict and roll back completely (S-0005 R2).
	if _, err := mgrB.Import(ctx, exp.SnapshotBytes, exp.Checksum, exp.Signature, exp.SigningPublicKey, false); err == nil {
		t.Fatalf("expected commit Import to fail on overlapping cluster selectors")
	}
	if _, err := stB.GetMachineByName(ctx, "machine-src"); err == nil {
		t.Fatalf("expected failed Import transaction to roll back machine-src")
	}
	if _, err := stB.GetClusterByName(ctx, "cluster-src"); err == nil {
		t.Fatalf("expected failed Import transaction to roll back cluster-src")
	}
}

func TestWatchOperationDeliversTerminalUnderBurstOverflowAndRecoversExecutorFailure(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	st, _, srv, svcs := newTestControlPlane(t, exec)

	// 1. Burst overflow test: fill subscriber buffer (>128 events) followed by a terminal event;
	// watcher MUST NOT hang and MUST receive the terminal state.
	op := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  "c-1",
		MachineIDs: []string{"m-1"},
		Status:     "RUNNING",
	}
	if err := st.CreateOperation(ctx, op); err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}

	sub, unsub := svcs.Operations.Broker().Subscribe(op.ID)
	defer unsub()

	for i := range 250 {
		svcs.Operations.Broker().Publish(&sigilsv1.OperationEvent{
			OperationId: op.ID,
			Status:      "RUNNING",
			Step:        "progress",
			Message:     http.StatusText(http.StatusOK),
		}, false)
		_ = i
	}
	svcs.Operations.Broker().Publish(&sigilsv1.OperationEvent{
		OperationId: op.ID,
		Status:      "SUCCEEDED",
		Step:        "complete",
		Message:     "done",
	}, true)

	// Drain via WatchOperation over a real streaming RPC by publishing during active stream.
	opsCli := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	watchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stream, err := opsCli.WatchOperation(watchCtx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: op.ID}))
	if err != nil {
		t.Fatalf("WatchOperation: %v", err)
	}
	if !stream.Receive() {
		t.Fatalf("expected initial snapshot event, err=%v", stream.Err())
	}
	// Burst 200 non-terminal events then a terminal FAILED event into the live watcher.
	for range 200 {
		svcs.Operations.Broker().Publish(&sigilsv1.OperationEvent{
			OperationId: op.ID,
			Status:      "RUNNING",
			Step:        "burst",
		}, false)
	}
	svcs.Operations.Broker().Publish(&sigilsv1.OperationEvent{
		OperationId: op.ID,
		Status:      "FAILED",
		Step:        "terminal",
		Message:     "boom",
	}, true)

	var sawTerminal bool
	for stream.Receive() {
		if stream.Msg().GetEvent().GetStatus() == "FAILED" {
			sawTerminal = true
		}
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("WatchOperation stream error: %v", err)
	}
	if !sawTerminal {
		t.Fatalf("WatchOperation missed terminal event under burst overflow")
	}
	_ = sub

	// 2. Executor terminal recovery: operation stuck in RUNNING in DB while executor reports
	// WORKFLOW_EXECUTION_STATUS_FAILED -> GetOperation MUST recover FAILED and persist it.
	op2 := &store.Operation{
		Kind:                "UPGRADE_TALOS",
		ClusterID:           "c-1",
		MachineIDs:          []string{"m-1"},
		Status:              "RUNNING",
		ExternalExecutionID: "sigils-op-stuck",
	}
	if err := st.CreateOperation(ctx, op2); err != nil {
		t.Fatalf("CreateOperation op2: %v", err)
	}
	exec.status = "WORKFLOW_EXECUTION_STATUS_FAILED"
	exec.errDetail = "temporal workflow exhausted retries"

	got, err := opsCli.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: op2.ID}))
	if err != nil {
		t.Fatalf("GetOperation: %v", err)
	}
	if got.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected GetOperation to recover FAILED from executor, got %q", got.Msg.GetOperation().GetStatus())
	}
	if got.Msg.GetOperation().GetErrorMessage() != "temporal workflow exhausted retries" {
		t.Fatalf("expected error detail preserved, got %q", got.Msg.GetOperation().GetErrorMessage())
	}
}

func TestExecutorPollingFinalizesKubernetesUpgradeClusterVersion(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	_, _, srv, _ := newTestControlPlane(t, exec)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "k8s-poll-cluster",
		Endpoint:          "https://k8s-poll.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.32.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	cID := cResp.Msg.GetCluster().GetId()

	upgResp, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
		ClusterId:        cID,
		TargetK8SVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("UpgradeKubernetes: %v", err)
	}
	opID := upgResp.Msg.GetOperation().GetId()

	// Executor finishes BEFORE callback arrives; GetOperation polls SUCCEEDED from executor.
	exec.status = "WORKFLOW_EXECUTION_STATUS_COMPLETED"
	gotOp, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
	if err != nil {
		t.Fatalf("GetOperation: %v", err)
	}
	if gotOp.Msg.GetOperation().GetStatus() != "SUCCEEDED" {
		t.Fatalf("expected SUCCEEDED from executor polling, got %q", gotOp.Msg.GetOperation().GetStatus())
	}

	// Cluster kubernetes_version MUST be updated to v1.33.0 atomically on polling finalization!
	gotCluster, err := clusters.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: cID}))
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if gotCluster.Msg.GetCluster().GetKubernetesVersion() != "v1.33.0" {
		t.Fatalf("executor polling finalized SUCCEEDED without updating cluster.kubernetes_version: got %q want v1.33.0",
			gotCluster.Msg.GetCluster().GetKubernetesVersion())
	}

	// Subsequent delayed SUCCEEDED callback stays an idempotent no-op.
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:        opID,
		Status:             "SUCCEEDED",
		Step:               "upgrade_k8s",
		ObservedK8SVersion: "v1.33.0",
	})); err != nil {
		t.Fatalf("idempotent post-polling ReportOperationProgress(SUCCEEDED) failed: %v", err)
	}
}

func TestRemoteExecutorRejectsControlPlaneDestinationMoveBeforeReset(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	_, _, srv, svcs := newTestControlPlane(t, exec)
	svcs.Operations.SetRemoteExecutor(true)
	svcs.Operations.SetExecutorIdentity("sigils:mtls", "temporal-worker")

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cSrc, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "src-cluster",
		Endpoint:          "https://src.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"cluster": "src"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster src: %v", err)
	}
	cDst, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "dst-cluster",
		Endpoint:             "https://dst.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"cluster": "dst", "role": "cp"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster dst: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "node-cp-dest",
		ManagementAddress: "10.0.5.10",
		ManualLabels:      map[string]string{"cluster": "src"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()

	// Moving to controlplane destination via external executor MUST be rejected before dispatch.
	if _, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:       mID,
		TargetClusterId: cDst.Msg.GetCluster().GetId(),
		TargetRole:      "controlplane",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for remote controlplane move, got %v", err)
	}
	if _, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:           mID,
		UpdatedManualLabels: map[string]string{"cluster": "dst", "role": "cp"},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for label-driven remote controlplane move, got %v", err)
	}
	if exec.startCalls.Load() != 0 {
		t.Fatalf("expected 0 executor dispatches for unsupported remote controlplane move, got %d", exec.startCalls.Load())
	}

	// Moving to worker destination via external executor still succeeds.
	if _, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
		MachineId:       mID,
		TargetClusterId: cDst.Msg.GetCluster().GetId(),
		TargetRole:      "worker",
	})); err != nil {
		t.Fatalf("expected remote worker move to succeed, got %v", err)
	}
	if exec.startCalls.Load() != 1 {
		t.Fatalf("expected 1 executor dispatch for worker move, got %d", exec.startCalls.Load())
	}
	_ = cSrc
}

func TestRenderBootstrapConfigPreviewDoesNotMutateSyncStatusUnlessOptedIn(t *testing.T) {
	ctx := context.Background()
	_, _, srv, _ := newTestControlPlane(t, nil)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	configs := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "boot-preview",
		Endpoint:          "https://boot.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "boot"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:         "boot-node",
		ManualLabels: map[string]string{"env": "boot"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()

	// Preview render (default mark_bootstrap_applied=false) MUST NOT mark bootstrap_applied!
	if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId: cResp.Msg.GetCluster().GetId(),
		Role:      "worker",
		MachineId: mID,
	})); err != nil {
		t.Fatalf("RenderBootstrapConfig preview: %v", err)
	}
	afterPreview, _ := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if afterPreview.Msg.GetMachine().GetSyncStatus() != "pending_bootstrap" {
		t.Fatalf("preview RenderBootstrapConfig prematurely mutated sync_status to %q", afterPreview.Msg.GetMachine().GetSyncStatus())
	}

	// Mismatched role (confirming controlplane bootstrap config against a worker machine) MUST fail!
	if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            cResp.Msg.GetCluster().GetId(),
		Role:                 "controlplane",
		MachineId:            mID,
		MarkBootstrapApplied: true,
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for mismatched bootstrap role confirmation, got %v", err)
	}
	afterMismatch, _ := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if afterMismatch.Msg.GetMachine().GetSyncStatus() != "pending_bootstrap" {
		t.Fatalf("mismatched role confirmation mutated sync_status to %q", afterMismatch.Msg.GetMachine().GetSyncStatus())
	}

	// mark_bootstrap_applied=true without machine_id MUST fail rather than silently succeeding!
	if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            cResp.Msg.GetCluster().GetId(),
		Role:                 "worker",
		MarkBootstrapApplied: true,
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument when mark_bootstrap_applied=true without machine_id, got %v", err)
	}

	// Explicit mark_bootstrap_applied=true with matching role transitions pending_bootstrap -> bootstrap_applied.
	if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            cResp.Msg.GetCluster().GetId(),
		Role:                 "worker",
		MachineId:            mID,
		MarkBootstrapApplied: true,
	})); err != nil {
		t.Fatalf("RenderBootstrapConfig mark_bootstrap_applied=true: %v", err)
	}
	afterApply, _ := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
	if afterApply.Msg.GetMachine().GetSyncStatus() != "bootstrap_applied" {
		t.Fatalf("expected bootstrap_applied when mark_bootstrap_applied=true, got %q", afterApply.Msg.GetMachine().GetSyncStatus())
	}
}

func TestRenderBootstrapConfigRevalidatesRoleInsideTransactionOnConcurrentChange(t *testing.T) {
	ctx := context.Background()
	st, _, srv, svcs := newTestControlPlane(t, nil)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	configs := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:                 "role-race",
		Endpoint:             "https://race.internal:6443",
		TalosVersion:         "v1.14.9",
		KubernetesVersion:    "v1.33.0",
		ControlplaneSelector: map[string]string{"role": "cp"},
		WorkerSelector:       map[string]string{"role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:         "race-node",
		ManualLabels: map[string]string{"role": "worker"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()

	// Inject a concurrent role mutation right after RenderBootstrapConfig finishes rendering
	// and before its post-render WithTx runs.
	svcs.Config.SetRenderAccess(func(rCtx context.Context, _, _ string) (bool, error) {
		cur, gErr := st.GetMachine(rCtx, mID)
		if gErr != nil {
			return false, gErr
		}
		cur.Role = "controlplane"
		if uErr := st.UpdateMachine(rCtx, cur); uErr != nil {
			return false, uErr
		}
		return false, nil
	})

	if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            cResp.Msg.GetCluster().GetId(),
		Role:                 "worker",
		MachineId:            mID,
		MarkBootstrapApplied: true,
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on concurrent role change during bootstrap confirmation, got %v", err)
	}
	after, _ := st.GetMachine(ctx, mID)
	if after.SyncStatus != "pending_bootstrap" {
		t.Fatalf("concurrent role change must not mark machine bootstrap_applied, got %q", after.SyncStatus)
	}
}

func TestGetOperationRecoversCrashedLocalExecutorUnknownStatus(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "UNKNOWN"}
	st, _, srv, svcs := newTestControlPlane(t, exec)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "local-crash",
		Endpoint:          "https://local-crash.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "crash"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "crash-w1",
		ManagementAddress: "10.9.0.1",
		ManualLabels:      map[string]string{"env": "crash"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()

	op := &store.Operation{
		Kind:                "APPLY_CONFIG",
		ClusterID:           cResp.Msg.GetCluster().GetId(),
		MachineIDs:          []string{mID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-op-crashed",
	}
	if err := st.CreateOperation(ctx, op); err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}
	m, _ := st.GetMachine(ctx, mID)
	m.SyncStatus = "applying"
	m.ApplyingOwner = store.ApplyOwnerOperation(op.ID)
	if err := st.UpdateMachine(ctx, m); err != nil {
		t.Fatalf("UpdateMachine applying: %v", err)
	}

	// 1. Fresh heartbeat (within lease window): sibling server polling UNKNOWN MUST NOT fail the live local op!
	gotFresh, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: op.ID}))
	if err != nil {
		t.Fatalf("GetOperation fresh: %v", err)
	}
	if gotFresh.Msg.GetOperation().GetStatus() != "RUNNING" {
		t.Fatalf("fresh local-* operation within lease must remain RUNNING on UNKNOWN poll, got %q", gotFresh.Msg.GetOperation().GetStatus())
	}

	// 2. Once lease expires, polling UNKNOWN recovers local-* op to FAILED and releases machine to apply_failed.
	svcs.Operations.SetLocalOpLeaseTimeout(30 * time.Millisecond)
	time.Sleep(50 * time.Millisecond)

	got, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: op.ID}))
	if err != nil {
		t.Fatalf("GetOperation expired: %v", err)
	}
	if got.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected expired local-* operation returning UNKNOWN to transition to FAILED, got %q", got.Msg.GetOperation().GetStatus())
	}
	afterM, _ := st.GetMachine(ctx, mID)
	if afterM.SyncStatus != "apply_failed" || afterM.ApplyingOwner != "" {
		t.Fatalf("expected machine released from applying to apply_failed with empty owner, got status=%q owner=%q", afterM.SyncStatus, afterM.ApplyingOwner)
	}

	// 3. Interrupted operation with empty ExternalExecutionID (PENDING) also recovers once lease expires.
	unattachedOp := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  cResp.Msg.GetCluster().GetId(),
		MachineIDs: []string{mID},
		Status:     "PENDING",
	}
	if err := st.CreateOperation(ctx, unattachedOp); err != nil {
		t.Fatalf("CreateOperation unattached: %v", err)
	}
	m, _ = st.GetMachine(ctx, mID)
	m.SyncStatus = "applying"
	m.ApplyingOwner = store.ApplyOwnerOperation(unattachedOp.ID)
	_ = st.UpdateMachine(ctx, m)
	time.Sleep(50 * time.Millisecond)
	gotUnattached, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: unattachedOp.ID}))
	if err != nil {
		t.Fatalf("GetOperation unattached: %v", err)
	}
	if gotUnattached.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected expired unattached PENDING op to recover to FAILED, got %q", gotUnattached.Msg.GetOperation().GetStatus())
	}
	afterUnattached, _ := st.GetMachine(ctx, mID)
	if afterUnattached.SyncStatus != "apply_failed" || afterUnattached.ApplyingOwner != "" {
		t.Fatalf("expected machine released to apply_failed after unattached op recovery, got status=%q owner=%q", afterUnattached.SyncStatus, afterUnattached.ApplyingOwner)
	}

	// 4. Recovering an orphaned dry-run operation MUST leave a separate live apply's "applying" status untouched!
	m, _ = st.GetMachine(ctx, mID)
	m.SyncStatus = "applying"
	m.ApplyingOwner = store.ApplyOwnerReconcile("live-reconcile-claim")
	_ = st.UpdateMachine(ctx, m)
	dryOp := &store.Operation{
		Kind:                "APPLY_CONFIG",
		ClusterID:           cResp.Msg.GetCluster().GetId(),
		MachineIDs:          []string{mID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-op-dryrun",
		Progress:            map[string]any{"dry_run": true},
	}
	if err := st.CreateOperation(ctx, dryOp); err != nil {
		t.Fatalf("CreateOperation dryOp: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	gotDry, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: dryOp.ID}))
	if err != nil {
		t.Fatalf("GetOperation dryOp: %v", err)
	}
	if gotDry.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected expired orphaned dry-run op to mark FAILED, got %q", gotDry.Msg.GetOperation().GetStatus())
	}
	afterDry, _ := st.GetMachine(ctx, mID)
	if afterDry.SyncStatus != "applying" || afterDry.ApplyingOwner != store.ApplyOwnerReconcile("live-reconcile-claim") {
		t.Fatalf("recovering orphaned dry-run mutated live applying machine: status=%q owner=%q", afterDry.SyncStatus, afterDry.ApplyingOwner)
	}

	// 5. Recovering an expired NON-dry-run operation OR failing an unrelated UpgradeTalos dispatch
	// MUST NOT clear a machine currently owned by a newer live apply!
	oldNonDryOp := &store.Operation{
		Kind:                "APPLY_CONFIG",
		ClusterID:           cResp.Msg.GetCluster().GetId(),
		MachineIDs:          []string{mID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-op-old-nondry",
	}
	if err := st.CreateOperation(ctx, oldNonDryOp); err != nil {
		t.Fatalf("CreateOperation oldNonDryOp: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	gotOld, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: oldNonDryOp.ID}))
	if err != nil {
		t.Fatalf("GetOperation oldNonDryOp: %v", err)
	}
	if gotOld.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected expired older non-dry-run op marked FAILED, got %q", gotOld.Msg.GetOperation().GetStatus())
	}
	afterOld, _ := st.GetMachine(ctx, mID)
	if afterOld.SyncStatus != "applying" || afterOld.ApplyingOwner != store.ApplyOwnerReconcile("live-reconcile-claim") {
		t.Fatalf("expired older non-dry-run op stole newer apply claim! status=%q owner=%q", afterOld.SyncStatus, afterOld.ApplyingOwner)
	}

	// Failing an unrelated UpgradeTalos StartOperation dispatch MUST NOT clear the live apply claim!
	exec.startErr = connect.NewError(connect.CodeUnavailable, context.DeadlineExceeded)
	if _, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          cResp.Msg.GetCluster().GetId(),
		TargetTalosVersion: "v1.15.0",
	})); err == nil {
		t.Fatalf("expected UpgradeTalos to fail when StartOperation errors")
	}
	exec.startErr = nil
	afterUpgFail, _ := st.GetMachine(ctx, mID)
	if afterUpgFail.SyncStatus != "applying" || afterUpgFail.ApplyingOwner != store.ApplyOwnerReconcile("live-reconcile-claim") {
		t.Fatalf("failed unrelated UpgradeTalos dispatch cleared live apply claim! status=%q owner=%q", afterUpgFail.SyncStatus, afterUpgFail.ApplyingOwner)
	}
}

func TestTransientRemotePollingErrorDoesNotFailUnattachedLiveUpgrade(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{statusErr: connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)}
	st, _, srv, svcs := newTestControlPlane(t, exec)
	svcs.Operations.SetRemoteExecutor(true)
	svcs.Operations.SetLocalOpLeaseTimeout(30 * time.Millisecond)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "remote-transient",
		Endpoint:          "https://remote-transient.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.32.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	cID := cResp.Msg.GetCluster().GetId()

	// Simulate an upgrade interrupted after CreateOperation before AttachOperationExecution
	// while the remote workflow actually started and is running.
	liveOp := &store.Operation{
		Kind:          "UPGRADE_KUBERNETES",
		ClusterID:     cID,
		TargetVersion: "v1.33.0",
		Status:        "PENDING",
		Progress: map[string]any{
			"dry_run":          false,
			"previous_version": "v1.32.0",
		},
	}
	if err := st.CreateOperation(ctx, liveOp); err != nil {
		t.Fatalf("CreateOperation liveOp: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// 1. Transient polling timeout after lease expiry MUST NOT mark the live upgrade FAILED!
	gotTimeout, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: liveOp.ID}))
	if err != nil {
		t.Fatalf("GetOperation during transient timeout: %v", err)
	}
	if gotTimeout.Msg.GetOperation().GetStatus() != "PENDING" {
		t.Fatalf("transient remote polling timeout permanently failed live upgrade: got %q", gotTimeout.Msg.GetOperation().GetStatus())
	}

	// 2. Subsequent successful completion callback MUST be accepted and finalize cluster version!
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId:        liveOp.ID,
		Status:             "SUCCEEDED",
		Step:               "upgrade_k8s",
		ObservedK8SVersion: "v1.33.0",
	})); err != nil {
		t.Fatalf("completion callback after transient polling timeout was rejected: %v", err)
	}
	gotCluster, _ := clusters.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: cID}))
	if gotCluster.Msg.GetCluster().GetKubernetesVersion() != "v1.33.0" {
		t.Fatalf("expected cluster kubernetes_version v1.33.0 after callback, got %q", gotCluster.Msg.GetCluster().GetKubernetesVersion())
	}

	// 3. Conversely, a CONFIRMED missing execution (CodeNotFound) after lease expiry DOES recover to FAILED.
	missingOp := &store.Operation{
		Kind:          "UPGRADE_KUBERNETES",
		ClusterID:     cID,
		TargetVersion: "v1.34.0",
		Status:        "PENDING",
	}
	if err := st.CreateOperation(ctx, missingOp); err != nil {
		t.Fatalf("CreateOperation missingOp: %v", err)
	}
	exec.statusErr = connect.NewError(connect.CodeNotFound, store.ErrNotFound)
	time.Sleep(50 * time.Millisecond)
	gotMissing, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: missingOp.ID}))
	if err != nil {
		t.Fatalf("GetOperation confirmed missing: %v", err)
	}
	if gotMissing.Msg.GetOperation().GetStatus() != "FAILED" {
		t.Fatalf("expected confirmed NotFound unattached op to recover to FAILED, got %q", gotMissing.Msg.GetOperation().GetStatus())
	}
}

func TestCancelledRemoteOperationReleasesApplyingOwnerForRetry(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	st, _, srv, svcs := newTestControlPlane(t, exec)
	svcs.Operations.SetRemoteExecutor(true)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "cancel-retry",
		Endpoint:          "https://cancel-retry.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "cancel"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "cancel-w1",
		ManagementAddress: "10.9.1.1",
		ManualLabels:      map[string]string{"env": "cancel"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()
	_ = cResp

	// 1. Operation-level CANCELLED callback releases applying_owner so retry succeeds.
	apply1, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig #1: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: apply1.Msg.GetOperation().GetId(),
		Status:      "CANCELLED",
		Step:        "workflow_cancelled",
	})); err != nil {
		t.Fatalf("ReportOperationProgress op-level CANCELLED: %v", err)
	}
	after1, _ := st.GetMachine(ctx, mID)
	if after1.SyncStatus == "applying" || after1.ApplyingOwner != "" {
		t.Fatalf("op-level CANCELLED callback left machine claimed: status=%q owner=%q", after1.SyncStatus, after1.ApplyingOwner)
	}

	// 2. Per-machine CANCELLED callback releases applying_owner so retry succeeds.
	apply2, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig #2 (retry after op-level cancel): %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: apply2.Msg.GetOperation().GetId(),
		MachineId:   mID,
		Status:      "CANCELLED",
		Step:        "apply_config",
	})); err != nil {
		t.Fatalf("ReportOperationProgress per-machine CANCELLED: %v", err)
	}
	after2, _ := st.GetMachine(ctx, mID)
	if after2.SyncStatus == "applying" || after2.ApplyingOwner != "" {
		t.Fatalf("per-machine CANCELLED callback left machine claimed: status=%q owner=%q", after2.SyncStatus, after2.ApplyingOwner)
	}

	// 3. Executor polling observing WORKFLOW_EXECUTION_STATUS_CANCELED releases applying_owner so retry succeeds.
	apply3, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig #3 (retry after per-machine cancel): %v", err)
	}
	exec.status = "WORKFLOW_EXECUTION_STATUS_CANCELED"
	polled, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{
		Id: apply3.Msg.GetOperation().GetId(),
	}))
	if err != nil {
		t.Fatalf("GetOperation polled CANCELLED: %v", err)
	}
	if polled.Msg.GetOperation().GetStatus() != "CANCELLED" {
		t.Fatalf("expected CANCELLED from polling, got %q", polled.Msg.GetOperation().GetStatus())
	}
	after3, _ := st.GetMachine(ctx, mID)
	if after3.SyncStatus == "applying" || after3.ApplyingOwner != "" {
		t.Fatalf("polled CANCELLED left machine claimed: status=%q owner=%q", after3.SyncStatus, after3.ApplyingOwner)
	}

	// 4. Subsequent retry MUST succeed (not FailedPrecondition!).
	exec.status = "RUNNING"
	if _, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mID,
		ApplyMode: "AUTO",
	})); err != nil {
		t.Fatalf("ApplyMachineConfig #4 (retry after polled cancel) blocked: %v", err)
	}
}

func TestCancellationRestoresBootstrapStatesAndPropagatesReleaseErrors(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	st, km, srv, svcs := newTestControlPlane(t, exec)
	svcs.Operations.SetRemoteExecutor(true)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	configs := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "cancel-boot",
		Endpoint:          "https://cancel-boot.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "boot"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	cID := cResp.Msg.GetCluster().GetId()

	// Case 1: pending_bootstrap -> cancelled -> MUST restore pending_bootstrap so RenderBootstrapConfig(mark_bootstrap_applied=true) still works!
	mPendResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "pend-node",
		ManagementAddress: "10.9.2.1",
		ManualLabels:      map[string]string{"env": "boot"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine pend: %v", err)
	}
	mPendID := mPendResp.Msg.GetMachine().GetId()

	opPend, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mPendID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig pending_bootstrap: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opPend.Msg.GetOperation().GetId(),
		Status:      "CANCELLED",
		Step:        "cancelled",
	})); err != nil {
		t.Fatalf("ReportOperationProgress CANCELLED pending: %v", err)
	}
	afterPend, _ := st.GetMachine(ctx, mPendID)
	if afterPend.SyncStatus != "pending_bootstrap" || afterPend.ApplyingOwner != "" {
		t.Fatalf("expected pending_bootstrap restored on cancel, got status=%q owner=%q", afterPend.SyncStatus, afterPend.ApplyingOwner)
	}
	// Subsequent bootstrap confirmation must transition pending_bootstrap -> bootstrap_applied!
	if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
		ClusterId:            cID,
		Role:                 "worker",
		MachineId:            mPendID,
		MarkBootstrapApplied: true,
	})); err != nil {
		t.Fatalf("RenderBootstrapConfig after cancel: %v", err)
	}
	afterConfirm, _ := st.GetMachine(ctx, mPendID)
	if afterConfirm.SyncStatus != "bootstrap_applied" {
		t.Fatalf("expected bootstrap_applied after confirmation post-cancel, got %q", afterConfirm.SyncStatus)
	}

	// Case 2: bootstrap_applied -> cancelled via polling -> MUST restore bootstrap_applied so Stage-2 auto-provisioning continues!
	opBoot, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mPendID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig bootstrap_applied: %v", err)
	}
	exec.status = "WORKFLOW_EXECUTION_STATUS_CANCELED"
	if _, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{
		Id: opBoot.Msg.GetOperation().GetId(),
	})); err != nil {
		t.Fatalf("GetOperation polled CANCELLED: %v", err)
	}
	afterBootCancel, _ := st.GetMachine(ctx, mPendID)
	if afterBootCancel.SyncStatus != "bootstrap_applied" || afterBootCancel.ApplyingOwner != "" {
		t.Fatalf("expected bootstrap_applied restored on polled cancel, got status=%q owner=%q", afterBootCancel.SyncStatus, afterBootCancel.ApplyingOwner)
	}

	// Case 3: DB write error during machine release MUST fail and roll back cancellation rather than stranding the machine claimed!
	exec.status = "RUNNING"
	opErr, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mPendID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig for rollback test: %v", err)
	}
	failStore := &failMachineUpdateStore{Store: st}
	failStore.failUpdate.Store(true)
	celEng, _ := inventory.NewCELEngine()
	failSvcs := api.NewServices(api.Dependencies{
		Store:      failStore,
		KeyManager: km,
		CELEngine:  celEng,
		Executor:   exec,
	})
	failSrv := httptest.NewServer(api.NewMux(failSvcs))
	defer failSrv.Close()
	failOps := sigilsv1connect.NewOperationsServiceClient(failSrv.Client(), failSrv.URL)

	if _, err := failOps.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opErr.Msg.GetOperation().GetId(),
		Status:      "CANCELLED",
		Step:        "cancelled",
	})); err == nil {
		t.Fatalf("expected ReportOperationProgress CANCELLED to fail when machine release UpdateMachine fails")
	}
	// Transaction must have rolled back: operation is STILL non-terminal so retry can succeed once DB recovers!
	opStillActive, _ := st.GetOperation(ctx, opErr.Msg.GetOperation().GetId())
	if opStillActive.Status == "CANCELLED" {
		t.Fatalf("cancellation committed despite machine release failure, stranding machine claimed!")
	}
	failStore.failUpdate.Store(false)
	if _, err := failOps.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: opErr.Msg.GetOperation().GetId(),
		Status:      "CANCELLED",
		Step:        "cancelled",
	})); err != nil {
		t.Fatalf("retry ReportOperationProgress CANCELLED after transient DB error failed: %v", err)
	}
	afterRetry, _ := st.GetMachine(ctx, mPendID)
	if afterRetry.SyncStatus != "bootstrap_applied" || afterRetry.ApplyingOwner != "" {
		t.Fatalf("expected machine cleanly released to bootstrap_applied after retry, got status=%q owner=%q", afterRetry.SyncStatus, afterRetry.ApplyingOwner)
	}
}

type failMachineUpdateStore struct {
	store.Store
	failUpdate atomic.Bool
}

type failMachineUpdateTx struct {
	store.Store
	fail *atomic.Bool
}

func (f *failMachineUpdateTx) UpdateMachine(ctx context.Context, m *store.Machine) error {
	if f.fail.Load() {
		return context.DeadlineExceeded
	}
	return f.Store.UpdateMachine(ctx, m)
}

func (s *failMachineUpdateStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	return s.Store.WithTx(ctx, func(tx store.Store) error {
		return fn(&failMachineUpdateTx{Store: tx, fail: &s.failUpdate})
	})
}

func TestParallelOperationFailureOrCancellationReleasesSiblingMachines(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	st, _, srv, svcs := newTestControlPlane(t, exec)
	svcs.Operations.SetRemoteExecutor(true)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "par-cancel",
		Endpoint:          "https://par-cancel.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "par"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	cID := cResp.Msg.GetCluster().GetId()

	m1Resp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "par-w1",
		ManagementAddress: "10.9.3.1",
		ManualLabels:      map[string]string{"env": "par"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine w1: %v", err)
	}
	m2Resp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "par-w2",
		ManagementAddress: "10.9.3.2",
		ManualLabels:      map[string]string{"env": "par"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine w2: %v", err)
	}
	m1ID := m1Resp.Msg.GetMachine().GetId()
	m2ID := m2Resp.Msg.GetMachine().GetId()

	// Pre-set w2 to bootstrap_applied so we verify sibling restoration preserves pre-apply state too!
	m2, _ := st.GetMachine(ctx, m2ID)
	m2.SyncStatus = "bootstrap_applied"
	_ = st.UpdateMachine(ctx, m2)

	for _, termStatus := range []string{"CANCELLED", "FAILED"} {
		upg, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
			ClusterId:          cID,
			TargetTalosVersion: "v1.15.0",
		}))
		if err != nil {
			t.Fatalf("UpgradeTalos (%s): %v", termStatus, err)
		}
		opID := upg.Msg.GetOperation().GetId()

		// Both machines enter RUNNING in parallel (both acquire applying_owner = op:<opID>).
		for _, id := range []string{m1ID, m2ID} {
			if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
				OperationId: opID,
				MachineId:   id,
				Status:      "RUNNING",
				Step:        "upgrade_talos",
			})); err != nil {
				t.Fatalf("ReportOperationProgress RUNNING %s: %v", id, err)
			}
		}

		// Only w1 reports terminal CANCELLED / FAILED -> parent op becomes terminal, and sibling
		// w2 MUST ALSO have its applying_owner released immediately so retries are never blocked!
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: opID,
			MachineId:   m1ID,
			Status:      termStatus,
			Step:        "upgrade_talos",
		})); err != nil {
			t.Fatalf("ReportOperationProgress %s w1: %v", termStatus, err)
		}

		got2, _ := st.GetMachine(ctx, m2ID)
		if got2.SyncStatus == "applying" || got2.ApplyingOwner != "" {
			t.Fatalf("%s on w1 stranded sibling w2 claimed: status=%q owner=%q", termStatus, got2.SyncStatus, got2.ApplyingOwner)
		}
		if termStatus == "CANCELLED" && got2.SyncStatus != "bootstrap_applied" {
			t.Fatalf("expected sibling w2 restored to bootstrap_applied on CANCELLED, got %q", got2.SyncStatus)
		}

		// Retry on sibling w2 MUST be accepted (not FailedPrecondition!).
		retryOp, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
			MachineId: m2ID,
			ApplyMode: "AUTO",
		}))
		if err != nil {
			t.Fatalf("retry ApplyMachineConfig on sibling w2 after %s failed: %v", termStatus, err)
		}
		// Clean up retryOp so next iteration starts unowned.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: retryOp.Msg.GetOperation().GetId(),
			Status:      "CANCELLED",
			Step:        "cleanup",
		})); err != nil {
			t.Fatalf("cleanup retryOp: %v", err)
		}
	}
}

type retryWithInterleavedUpdateStore struct {
	store.Store
	targetMachineID string
	newSyncStatus   string
	injected        atomic.Bool
}

func (s *retryWithInterleavedUpdateStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if !s.injected.CompareAndSwap(false, true) {
		return s.Store.WithTx(ctx, fn)
	}
	// Attempt 1: run fn inside a rolled-back transaction simulating PostgreSQL 40001 conflict.
	_ = s.Store.WithTx(ctx, func(tx store.Store) error {
		if err := fn(tx); err != nil {
			return err
		}
		return context.DeadlineExceeded
	})
	// Interleaved concurrent bootstrap confirmation commits between attempt 1 and attempt 2.
	m, err := s.GetMachine(ctx, s.targetMachineID)
	if err != nil {
		return err
	}
	m.SyncStatus = s.newSyncStatus
	if err := s.UpdateMachine(ctx, m); err != nil {
		return err
	}
	// Attempt 2: retry fn against the updated persisted state.
	return s.Store.WithTx(ctx, fn)
}

func TestApplyMachineConfigSerializationRetryRecordsUpdatedBootstrapStatus(t *testing.T) {
	ctx := context.Background()
	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "retry-prev-status.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawStore.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	celEng, _ := inventory.NewCELEngine()
	exec := &spyExecutor{status: "RUNNING"}

	baseSvcs := api.NewServices(api.Dependencies{
		Store:      rawStore,
		KeyManager: km,
		CELEngine:  celEng,
		Executor:   exec,
	})
	baseSrv := httptest.NewServer(api.NewMux(baseSvcs))
	defer baseSrv.Close()

	clusters := sigilsv1connect.NewClusterServiceClient(baseSrv.Client(), baseSrv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(baseSrv.Client(), baseSrv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "retry-boot",
		Endpoint:          "https://retry-boot.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "retry"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	_ = cResp
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "retry-node",
		ManagementAddress: "10.9.4.1",
		ManualLabels:      map[string]string{"env": "retry"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	mID := mResp.Msg.GetMachine().GetId()

	// Wrap store to simulate 40001 retry where bootstrap confirmation commits bootstrap_applied
	// between ApplyMachineConfig attempt 1 (saw pending_bootstrap) and attempt 2 (sees bootstrap_applied).
	retryStore := &retryWithInterleavedUpdateStore{
		Store:           rawStore,
		targetMachineID: mID,
		newSyncStatus:   "bootstrap_applied",
	}
	retrySvcs := api.NewServices(api.Dependencies{
		Store:      retryStore,
		KeyManager: km,
		CELEngine:  celEng,
		Executor:   exec,
	})
	retrySrv := httptest.NewServer(api.NewMux(retrySvcs))
	defer retrySrv.Close()
	retryOps := sigilsv1connect.NewOperationsServiceClient(retrySrv.Client(), retrySrv.URL)

	applyResp, err := retryOps.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
		MachineId: mID,
		ApplyMode: "AUTO",
	}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig with retry: %v", err)
	}

	// Cancel the operation: MUST restore bootstrap_applied (NOT stale pending_bootstrap from attempt 1!).
	if _, err := retryOps.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: applyResp.Msg.GetOperation().GetId(),
		Status:      "CANCELLED",
		Step:        "cancelled",
	})); err != nil {
		t.Fatalf("ReportOperationProgress CANCELLED: %v", err)
	}
	after, _ := rawStore.GetMachine(ctx, mID)
	if after.SyncStatus != "bootstrap_applied" || after.ApplyingOwner != "" {
		t.Fatalf("serialization retry leaked stale previous_sync_status: got status=%q owner=%q want bootstrap_applied",
			after.SyncStatus, after.ApplyingOwner)
	}
}

func TestUpgradeTalosGroupsIdenticallyNamedFailureDomainsAcrossSitesSeparately(t *testing.T) {
	ctx := context.Background()
	_, _, srv, _ := newTestControlPlane(t, nil)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "multi-site",
		Endpoint:          "https://multi-site.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "prod"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	// Two distinct sites each containing a cab-pair named "pair-01".
	if _, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "dc1-w1",
		ManagementAddress: "10.1.0.1",
		TopologyPath:      "site:dc1/cab-pair:pair-01/cabinet:cab-a",
		ManualLabels:      map[string]string{"env": "prod"},
	})); err != nil {
		t.Fatalf("CreateMachine dc1-w1: %v", err)
	}
	if _, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "dc2-w1",
		ManagementAddress: "10.2.0.1",
		TopologyPath:      "site:dc2/cab-pair:pair-01/cabinet:cab-a",
		ManualLabels:      map[string]string{"env": "prod"},
	})); err != nil {
		t.Fatalf("CreateMachine dc2-w1: %v", err)
	}

	upgResp, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          cResp.Msg.GetCluster().GetId(),
		TargetTalosVersion: "v1.15.0",
		FailureDomainKind:  "cab-pair",
	}))
	if err != nil {
		t.Fatalf("UpgradeTalos: %v", err)
	}
	var prog map[string]any
	if err := json.Unmarshal([]byte(upgResp.Msg.GetOperation().GetProgressJson()), &prog); err != nil {
		t.Fatalf("unmarshal progress: %v", err)
	}
	waves, _ := prog["upgrade_waves"].([]any)
	if len(waves) != 2 {
		t.Fatalf("expected 2 separate failure-domain waves for dc1/pair-01 and dc2/pair-01, got %d: %+v", len(waves), waves)
	}
	w0, _ := waves[0].(map[string]any)
	w1, _ := waves[1].(map[string]any)
	if w0["domain_id"] == "" || w1["domain_id"] == "" || w0["domain_id"] == w1["domain_id"] {
		t.Fatalf("expected distinct topology node domain_ids for waves, got %+v and %+v", w0, w1)
	}
	if w0["domain"] != "site:dc1/cab-pair:pair-01" || w1["domain"] != "site:dc2/cab-pair:pair-01" {
		t.Fatalf("unexpected wave labels: %+v and %+v", w0["domain"], w1["domain"])
	}
}
