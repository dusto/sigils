package api_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	_ "modernc.org/sqlite"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/gen/proto/sigils/v1/sigilsv1connect"
	"github.com/dusto/sigils/internal/api"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/reconcile/local"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/state"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/migrations"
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

	tests := []struct {
		name     string
		req      *sigilsv1.MoveMachineRequest
		wantCode connect.Code
	}{
		{
			name: "destinationless move rejected before dispatch",
			req: &sigilsv1.MoveMachineRequest{
				MachineId: mResp.Msg.GetMachine().GetId(),
			},
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name: "same-cluster and same-role no-op move rejected before dispatch",
			req: &sigilsv1.MoveMachineRequest{
				MachineId:       mResp.Msg.GetMachine().GetId(),
				TargetClusterId: cResp.Msg.GetCluster().GetId(),
				TargetRole:      "worker",
			},
			wantCode: connect.CodeInvalidArgument,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := exec.startCalls.Load()
			_, err := ops.MoveMachine(ctx, connect.NewRequest(tc.req))
			if connect.CodeOf(err) != tc.wantCode {
				t.Fatalf("MoveMachine code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
			}
			if exec.startCalls.Load() != before {
				t.Fatalf("expected 0 executor dispatches, got %d", exec.startCalls.Load()-before)
			}
		})
	}
}

func TestPartialUpdateMachinePreservesClusterLockAndEnforcesPersistedOwnership(t *testing.T) {
	ctx := context.Background()

	seedLockedMachine := func(t *testing.T) (sigilsv1connect.MachineServiceClient, string, string, string) {
		t.Helper()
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
		return machines, mID, c1.Msg.GetCluster().GetId(), p2.Msg.GetPool().GetId()
	}

	unlock := false
	tests := []struct {
		name       string
		buildReq   func(mID, p2ID string) *sigilsv1.UpdateMachineRequest
		wantCode   connect.Code
		wantLocked bool
		wantAddr   string
	}{
		{
			name: "address-only partial update preserves cluster_locked",
			buildReq: func(mID, _ string) *sigilsv1.UpdateMachineRequest {
				return &sigilsv1.UpdateMachineRequest{
					Id:                mID,
					ManagementAddress: "10.0.0.99",
				}
			},
			wantLocked: true,
			wantAddr:   "10.0.0.99",
		},
		{
			name: "simultaneous unlock and pool move without force fails and rolls back",
			buildReq: func(mID, p2ID string) *sigilsv1.UpdateMachineRequest {
				return &sigilsv1.UpdateMachineRequest{
					Id:            mID,
					PoolId:        p2ID,
					ClusterLocked: &unlock,
					Force:         false,
				}
			},
			wantCode:   connect.CodeFailedPrecondition,
			wantLocked: true,
			wantAddr:   "10.0.0.10",
		},
		{
			name: "explicit unlock without cluster change succeeds",
			buildReq: func(mID, _ string) *sigilsv1.UpdateMachineRequest {
				return &sigilsv1.UpdateMachineRequest{
					Id:            mID,
					ClusterLocked: &unlock,
				}
			},
			wantLocked: false,
			wantAddr:   "10.0.0.10",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			machines, mID, c1ID, p2ID := seedLockedMachine(t)
			_, err := machines.UpdateMachine(ctx, connect.NewRequest(tc.buildReq(mID, p2ID)))
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("UpdateMachine code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("UpdateMachine unexpected error: %v", err)
			}

			got, err := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			m := got.Msg.GetMachine()
			if m.GetClusterLocked() != tc.wantLocked {
				t.Fatalf("cluster_locked = %v, want %v", m.GetClusterLocked(), tc.wantLocked)
			}
			if m.GetClusterId() != c1ID {
				t.Fatalf("cluster_id = %q, want %q", m.GetClusterId(), c1ID)
			}
			if m.GetManagementAddress() != tc.wantAddr {
				t.Fatalf("management_address = %q, want %q", m.GetManagementAddress(), tc.wantAddr)
			}
		})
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

	t.Run("delete pool clears stale cluster assignment and role", func(t *testing.T) {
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
	})

	deleteClusterTests := []struct {
		name        string
		force       bool
		wantCode    connect.Code
		wantCleared bool
	}{
		{
			name:        "delete cluster with locked machine without force fails",
			force:       false,
			wantCode:    connect.CodeFailedPrecondition,
			wantCleared: false,
		},
		{
			name:        "delete cluster with locked machine and force clears cluster and role",
			force:       true,
			wantCode:    0,
			wantCleared: true,
		},
	}

	for _, tc := range deleteClusterTests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, subSrv, _ := newTestControlPlane(t, nil)
			subClusters := sigilsv1connect.NewClusterServiceClient(subSrv.Client(), subSrv.URL)
			subMachines := sigilsv1connect.NewMachineServiceClient(subSrv.Client(), subSrv.URL)

			subC, err := subClusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "prod-lock",
				Endpoint:          "https://prod.k8s.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"pool_tag": "workers"},
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			mLocked, err := subMachines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:         "locked-worker",
				ManualLabels: map[string]string{"pool_tag": "workers"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine locked: %v", err)
			}
			lockTrue := true
			if _, err := subMachines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
				Id:            mLocked.Msg.GetMachine().GetId(),
				ClusterLocked: &lockTrue,
			})); err != nil {
				t.Fatalf("UpdateMachine lock: %v", err)
			}

			_, err = subClusters.DeleteCluster(ctx, connect.NewRequest(&sigilsv1.DeleteClusterRequest{
				Id:    subC.Msg.GetCluster().GetId(),
				Force: tc.force,
			}))
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("DeleteCluster code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("DeleteCluster unexpected error: %v", err)
			}

			lockedAfter, err := subMachines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mLocked.Msg.GetMachine().GetId()}))
			if err != nil {
				t.Fatalf("GetMachine lockedAfter: %v", err)
			}
			if tc.wantCleared {
				if lockedAfter.Msg.GetMachine().GetClusterId() != "" || lockedAfter.Msg.GetMachine().GetRole() != "" {
					t.Fatalf("DeleteCluster left stale cluster/role: cluster=%q role=%q",
						lockedAfter.Msg.GetMachine().GetClusterId(), lockedAfter.Msg.GetMachine().GetRole())
				}
			} else if lockedAfter.Msg.GetMachine().GetClusterId() != subC.Msg.GetCluster().GetId() {
				t.Fatalf("expected machine to remain in cluster after rejected delete, got %q", lockedAfter.Msg.GetMachine().GetClusterId())
			}
		})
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

func TestExecutorPollingFinalizesKubernetesUpgradeObservedVersion(t *testing.T) {
	ctx := context.Background()
	exec := &spyExecutor{status: "RUNNING"}
	st, _, srv, _ := newTestControlPlane(t, exec)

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
	if err := st.CreateMachine(ctx, &store.Machine{Name: "k8s-poll-cp", ClusterID: &cID, Role: "controlplane", ObservedTalosVersion: "v1.14.9"}); err != nil {
		t.Fatal(err)
	}

	upgResp, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
		ClusterId:        cID,
		TargetK8SVersion: "v1.33.0", Hold: true}))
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

	// Polling finalization never writes the desired cluster.kubernetes_version (S-0015 R1).
	gotCluster, err := clusters.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: cID}))
	if err != nil {
		t.Fatalf("GetCluster: %v", err)
	}
	if gotCluster.Msg.GetCluster().GetKubernetesVersion() != "v1.32.0" {
		t.Fatalf("executor polling finalization wrote desired cluster.kubernetes_version: got %q want v1.32.0",
			gotCluster.Msg.GetCluster().GetKubernetesVersion())
	}
	persisted, err := st.GetOperation(ctx, opID)
	if err != nil {
		t.Fatal(err)
	}
	if recorded, _ := persisted.Progress["observed_recorded"].(bool); !recorded {
		t.Fatalf("polling finalization did not record the observed version: %+v", persisted.Progress)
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

	tests := []struct {
		name           string
		req            *sigilsv1.MoveMachineRequest
		wantCode       connect.Code
		wantDispatches int32
	}{
		{
			name: "explicit controlplane destination rejected before reset",
			req: &sigilsv1.MoveMachineRequest{
				MachineId:       mID,
				TargetClusterId: cDst.Msg.GetCluster().GetId(),
				TargetRole:      "controlplane",
			},
			wantCode:       connect.CodeFailedPrecondition,
			wantDispatches: 0,
		},
		{
			name: "label-driven controlplane destination rejected before reset",
			req: &sigilsv1.MoveMachineRequest{
				MachineId:           mID,
				UpdatedManualLabels: map[string]string{"cluster": "dst", "role": "cp"},
			},
			wantCode:       connect.CodeFailedPrecondition,
			wantDispatches: 0,
		},
		{
			name: "worker destination succeeds",
			req: &sigilsv1.MoveMachineRequest{
				MachineId:       mID,
				TargetClusterId: cDst.Msg.GetCluster().GetId(),
				TargetRole:      "worker",
			},
			wantCode:       0,
			wantDispatches: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := exec.startCalls.Load()
			_, err := ops.MoveMachine(ctx, connect.NewRequest(tc.req))
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("MoveMachine code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("MoveMachine unexpected error: %v", err)
			}
			if got := exec.startCalls.Load() - before; got != tc.wantDispatches {
				t.Fatalf("executor dispatches = %d, want %d", got, tc.wantDispatches)
			}
		})
	}
	_ = cSrc
}

func TestRenderBootstrapConfigPreviewDoesNotMutateSyncStatusUnlessOptedIn(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name           string
		role           string
		includeMachine bool
		markApplied    bool
		wantCode       connect.Code
		wantSyncStatus string
	}{
		{
			name:           "preview render leaves pending_bootstrap untouched",
			role:           "worker",
			includeMachine: true,
			markApplied:    false,
			wantCode:       0,
			wantSyncStatus: "pending_bootstrap",
		},
		{
			name:           "mismatched role confirmation rejected without mutation",
			role:           "controlplane",
			includeMachine: true,
			markApplied:    true,
			wantCode:       connect.CodeInvalidArgument,
			wantSyncStatus: "pending_bootstrap",
		},
		{
			name:           "mark_bootstrap_applied without machine_id rejected",
			role:           "worker",
			includeMachine: false,
			markApplied:    true,
			wantCode:       connect.CodeInvalidArgument,
			wantSyncStatus: "pending_bootstrap",
		},
		{
			name:           "explicit confirmation with matching role sets bootstrap_applied",
			role:           "worker",
			includeMachine: true,
			markApplied:    true,
			wantCode:       0,
			wantSyncStatus: "bootstrap_applied",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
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

			req := &sigilsv1.RenderBootstrapConfigRequest{
				ClusterId:            cResp.Msg.GetCluster().GetId(),
				Role:                 tc.role,
				MarkBootstrapApplied: tc.markApplied,
			}
			if tc.includeMachine {
				req.MachineId = mID
			}
			_, err = configs.RenderBootstrapConfig(ctx, connect.NewRequest(req))
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("RenderBootstrapConfig code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("RenderBootstrapConfig unexpected error: %v", err)
			}

			after, err := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			if got := after.Msg.GetMachine().GetSyncStatus(); got != tc.wantSyncStatus {
				t.Fatalf("sync_status = %q, want %q", got, tc.wantSyncStatus)
			}
		})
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

func TestRenderContainerValidationReturnsInvalidArgument(t *testing.T) {
	ctx := context.Background()
	const disableForwardPatch = "apiVersion: v1alpha1\nkind: ResolverConfig\nhostDNS:\n  forwardKubeDNSToHost: false\n"

	tests := []struct {
		name           string
		bootstrap      bool
		providerType   string
		wantCode       connect.Code
		wantSyncStatus string
	}{
		{
			name:           "full render rejects container disabled DNS forwarding with InvalidArgument",
			providerType:   "container",
			wantCode:       connect.CodeInvalidArgument,
			wantSyncStatus: "pending_bootstrap",
		},
		{
			name:           "full render accepts baremetal disabled DNS forwarding",
			providerType:   "baremetal",
			wantCode:       0,
			wantSyncStatus: "pending_bootstrap",
		},
		{
			name:           "bootstrap render rejects container disabled DNS forwarding without marking bootstrap_applied",
			bootstrap:      true,
			providerType:   "container",
			wantCode:       connect.CodeInvalidArgument,
			wantSyncStatus: "pending_bootstrap",
		},
		{
			name:           "bootstrap render accepts baremetal disabled DNS forwarding and marks bootstrap_applied",
			bootstrap:      true,
			providerType:   "baremetal",
			wantCode:       0,
			wantSyncStatus: "bootstrap_applied",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, srv, _ := newTestControlPlane(t, nil)
			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			patches := sigilsv1connect.NewPatchServiceClient(srv.Client(), srv.URL)
			configs := sigilsv1connect.NewConfigServiceClient(srv.Client(), srv.URL)

			cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "container-val",
				Endpoint:          "https://container-val.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"env": "val"},
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			cID := cResp.Msg.GetCluster().GetId()

			pResp, err := patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
				Name:       "disable-forward",
				Format:     "strategic",
				RenderMode: "static",
				Stage:      "all",
				Content:    disableForwardPatch,
			}))
			if err != nil {
				t.Fatalf("CreatePatch: %v", err)
			}
			if _, err := patches.CreatePatchBinding(ctx, connect.NewRequest(&sigilsv1.CreatePatchBindingRequest{
				PatchId:    pResp.Msg.GetPatch().GetId(),
				ScopeKind:  "cluster",
				ClusterId:  cID,
				TargetRole: "all",
				Priority:   10,
			})); err != nil {
				t.Fatalf("CreatePatchBinding: %v", err)
			}

			mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:         "node-01",
				ProviderType: tc.providerType,
				ManualLabels: map[string]string{"env": "val"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			mID := mResp.Msg.GetMachine().GetId()

			if tc.bootstrap {
				_, err = configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
					ClusterId:            cID,
					Role:                 "worker",
					MachineId:            mID,
					MarkBootstrapApplied: true,
				}))
			} else {
				_, err = configs.RenderMachineConfig(ctx, connect.NewRequest(&sigilsv1.RenderMachineConfigRequest{
					MachineId: mID,
				}))
			}
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("render code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("unexpected render error: %v", err)
			}

			after, err := machines.GetMachine(ctx, connect.NewRequest(&sigilsv1.GetMachineRequest{Id: mID}))
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			if got := after.Msg.GetMachine().GetSyncStatus(); got != tc.wantSyncStatus {
				t.Fatalf("sync_status = %q, want %q", got, tc.wantSyncStatus)
			}
		})
	}
}

func TestGetOperationRecoversCrashedLocalExecutorUnknownStatus(t *testing.T) {
	ctx := context.Background()
	liveReconcileOwner := store.ApplyOwnerReconcile("live-reconcile-claim")

	seedCrashFixture := func(t *testing.T) (store.Store, *spyExecutor, sigilsv1connect.OperationsServiceClient, *api.Services, string, string) {
		t.Helper()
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
		return st, exec, ops, svcs, cResp.Msg.GetCluster().GetId(), mResp.Msg.GetMachine().GetId()
	}

	tests := []struct {
		name              string
		opStatus          string
		externalExecID    string
		progress          map[string]any
		machineOwner      string // empty means store.ApplyOwnerOperation(op.ID)
		expireLease       bool
		wantOpStatus      string
		wantMachineStatus string
		wantMachineOwner  string // "__OP__" means store.ApplyOwnerOperation(op.ID)
	}{
		{
			name:              "fresh local op within lease remains RUNNING on UNKNOWN poll",
			opStatus:          "RUNNING",
			externalExecID:    "local-op-crashed",
			expireLease:       false,
			wantOpStatus:      "RUNNING",
			wantMachineStatus: "applying",
			wantMachineOwner:  "__OP__",
		},
		{
			name:              "expired local op transitions to FAILED and releases owner",
			opStatus:          "RUNNING",
			externalExecID:    "local-op-crashed",
			expireLease:       true,
			wantOpStatus:      "FAILED",
			wantMachineStatus: "apply_failed",
			wantMachineOwner:  "",
		},
		{
			name:              "expired unattached PENDING op recovers to FAILED and releases owner",
			opStatus:          "PENDING",
			externalExecID:    "",
			expireLease:       true,
			wantOpStatus:      "FAILED",
			wantMachineStatus: "apply_failed",
			wantMachineOwner:  "",
		},
		{
			name:              "expired orphaned dry-run op leaves live applying machine untouched",
			opStatus:          "RUNNING",
			externalExecID:    "local-op-dryrun",
			progress:          map[string]any{"dry_run": true},
			machineOwner:      liveReconcileOwner,
			expireLease:       true,
			wantOpStatus:      "FAILED",
			wantMachineStatus: "applying",
			wantMachineOwner:  liveReconcileOwner,
		},
		{
			name:              "expired older non-dry-run op does not steal newer live apply claim",
			opStatus:          "RUNNING",
			externalExecID:    "local-op-old-nondry",
			machineOwner:      liveReconcileOwner,
			expireLease:       true,
			wantOpStatus:      "FAILED",
			wantMachineStatus: "applying",
			wantMachineOwner:  liveReconcileOwner,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, _, ops, svcs, cID, mID := seedCrashFixture(t)
			op := &store.Operation{
				Kind:                "APPLY_CONFIG",
				ClusterID:           cID,
				MachineIDs:          []string{mID},
				Status:              tc.opStatus,
				ExternalExecutionID: tc.externalExecID,
				Progress:            tc.progress,
			}
			if err := st.CreateOperation(ctx, op); err != nil {
				t.Fatalf("CreateOperation: %v", err)
			}
			m, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			m.SyncStatus = "applying"
			if tc.machineOwner != "" {
				m.ApplyingOwner = tc.machineOwner
			} else {
				m.ApplyingOwner = store.ApplyOwnerOperation(op.ID)
			}
			if err := st.UpdateMachine(ctx, m); err != nil {
				t.Fatalf("UpdateMachine: %v", err)
			}
			if tc.expireLease {
				svcs.Operations.SetLocalOpLeaseTimeout(30 * time.Millisecond)
				time.Sleep(50 * time.Millisecond)
			}

			got, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: op.ID}))
			if err != nil {
				t.Fatalf("GetOperation: %v", err)
			}
			if got.Msg.GetOperation().GetStatus() != tc.wantOpStatus {
				t.Fatalf("operation status = %q, want %q", got.Msg.GetOperation().GetStatus(), tc.wantOpStatus)
			}
			afterM, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine after: %v", err)
			}
			wantOwner := tc.wantMachineOwner
			if wantOwner == "__OP__" {
				wantOwner = store.ApplyOwnerOperation(op.ID)
			}
			if afterM.SyncStatus != tc.wantMachineStatus || afterM.ApplyingOwner != wantOwner {
				t.Fatalf("machine = (status=%q owner=%q), want (status=%q owner=%q)",
					afterM.SyncStatus, afterM.ApplyingOwner, tc.wantMachineStatus, wantOwner)
			}
		})
	}

	t.Run("failed unrelated UpgradeTalos dispatch does not clear live apply claim", func(t *testing.T) {
		st, exec, ops, _, cID, mID := seedCrashFixture(t)
		m, _ := st.GetMachine(ctx, mID)
		m.ObservedTalosVersion = "v1.14.9"
		m.SyncStatus = "applying"
		m.ApplyingOwner = liveReconcileOwner
		if err := st.UpdateMachine(ctx, m); err != nil {
			t.Fatalf("UpdateMachine: %v", err)
		}
		exec.startErr = connect.NewError(connect.CodeUnavailable, context.DeadlineExceeded)
		// The rollout records the failed dispatch on the machine and retries it later; no
		// operation owns the machine.
		resp, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
			ClusterId:          cID,
			TargetTalosVersion: "v1.14.10", Hold: true}))
		if err != nil {
			t.Fatalf("UpgradeTalos: %v", err)
		}
		if resp.Msg.GetOperation() != nil {
			t.Fatalf("a failed dispatch returned operation %s", resp.Msg.GetOperation().GetId())
		}
		dispatchFailed := false
		for _, rm := range resp.Msg.GetRollout().GetMachines() {
			if strings.Contains(rm.GetLastError(), "dispatch") {
				dispatchFailed = true
			}
		}
		if !dispatchFailed {
			t.Fatalf("rollout does not record the failed dispatch: %+v", resp.Msg.GetRollout().GetMachines())
		}
		afterM, _ := st.GetMachine(ctx, mID)
		if afterM.SyncStatus != "applying" || afterM.ApplyingOwner != liveReconcileOwner {
			t.Fatalf("failed unrelated UpgradeTalos dispatch cleared live apply claim: status=%q owner=%q",
				afterM.SyncStatus, afterM.ApplyingOwner)
		}
	})
}

func TestTransientRemotePollingErrorDoesNotFailUnattachedLiveUpgrade(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name             string
		pollErr          error
		wantPolledStatus string
		sendCallback     bool
		wantObservedK8s  string
	}{
		{
			name:             "transient deadline exceeded keeps PENDING and accepts later SUCCEEDED callback",
			pollErr:          connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded),
			wantPolledStatus: "PENDING",
			sendCallback:     true,
			wantObservedK8s:  "v1.33.0",
		},
		{
			name:             "confirmed NotFound after lease expiry recovers to FAILED",
			pollErr:          connect.NewError(connect.CodeNotFound, store.ErrNotFound),
			wantPolledStatus: "FAILED",
			sendCallback:     false,
			wantObservedK8s:  "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := &spyExecutor{statusErr: tc.pollErr}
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

			m := &store.Machine{Name: "remote-transient-cp", ClusterID: &cID, Role: "controlplane"}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatal(err)
			}
			op := &store.Operation{
				Kind:          "UPGRADE_KUBERNETES",
				ClusterID:     cID,
				MachineIDs:    []string{m.ID},
				TargetVersion: "v1.33.0",
				Status:        "PENDING",
				Progress: map[string]any{
					"dry_run":          false,
					"previous_version": "v1.32.0",
				},
			}
			if err := st.CreateOperation(ctx, op); err != nil {
				t.Fatalf("CreateOperation: %v", err)
			}
			time.Sleep(50 * time.Millisecond)

			got, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: op.ID}))
			if err != nil {
				t.Fatalf("GetOperation: %v", err)
			}
			if got.Msg.GetOperation().GetStatus() != tc.wantPolledStatus {
				t.Fatalf("polled status = %q, want %q", got.Msg.GetOperation().GetStatus(), tc.wantPolledStatus)
			}
			if tc.sendCallback {
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId:        op.ID,
					Status:             "SUCCEEDED",
					Step:               "upgrade_k8s",
					ObservedK8SVersion: "v1.33.0",
				})); err != nil {
					t.Fatalf("completion callback after transient polling error failed: %v", err)
				}
			}
			gotCluster, err := clusters.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Id: cID}))
			if err != nil {
				t.Fatalf("GetCluster: %v", err)
			}
			if gotCluster.Msg.GetCluster().GetKubernetesVersion() != "v1.32.0" {
				t.Fatalf("cluster kubernetes_version = %q, want the desired v1.32.0 untouched", gotCluster.Msg.GetCluster().GetKubernetesVersion())
			}
			gotM, err := st.GetMachine(ctx, m.ID)
			if err != nil {
				t.Fatal(err)
			}
			if gotM.ObservedK8sVersion != tc.wantObservedK8s {
				t.Fatalf("observed_k8s_version = %q, want %q", gotM.ObservedK8sVersion, tc.wantObservedK8s)
			}
		})
	}
}

func TestCancelledRemoteOperationReleasesApplyingOwnerForRetry(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name   string
		cancel func(t *testing.T, exec *spyExecutor, ops sigilsv1connect.OperationsServiceClient, opID, mID string)
	}{
		{
			name: "operation-level CANCELLED callback",
			cancel: func(t *testing.T, _ *spyExecutor, ops sigilsv1connect.OperationsServiceClient, opID, _ string) {
				t.Helper()
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: opID,
					Status:      "CANCELLED",
					Step:        "workflow_cancelled",
				})); err != nil {
					t.Fatalf("ReportOperationProgress op-level CANCELLED: %v", err)
				}
			},
		},
		{
			name: "per-machine CANCELLED callback",
			cancel: func(t *testing.T, _ *spyExecutor, ops sigilsv1connect.OperationsServiceClient, opID, mID string) {
				t.Helper()
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: opID,
					MachineId:   mID,
					Status:      "CANCELLED",
					Step:        "apply_config",
				})); err != nil {
					t.Fatalf("ReportOperationProgress per-machine CANCELLED: %v", err)
				}
			},
		},
		{
			name: "polled WORKFLOW_EXECUTION_STATUS_CANCELED",
			cancel: func(t *testing.T, exec *spyExecutor, ops sigilsv1connect.OperationsServiceClient, opID, _ string) {
				t.Helper()
				exec.status = "WORKFLOW_EXECUTION_STATUS_CANCELED"
				polled, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
				if err != nil {
					t.Fatalf("GetOperation polled CANCELLED: %v", err)
				}
				if polled.Msg.GetOperation().GetStatus() != "CANCELLED" {
					t.Fatalf("expected CANCELLED from polling, got %q", polled.Msg.GetOperation().GetStatus())
				}
				exec.status = "RUNNING"
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := &spyExecutor{status: "RUNNING"}
			st, _, srv, svcs := newTestControlPlane(t, exec)
			svcs.Operations.SetRemoteExecutor(true)

			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

			if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "cancel-retry",
				Endpoint:          "https://cancel-retry.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"env": "cancel"},
			})); err != nil {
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

			apply1, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId: mID,
				ApplyMode: "AUTO",
			}))
			if err != nil {
				t.Fatalf("ApplyMachineConfig initial: %v", err)
			}

			tc.cancel(t, exec, ops, apply1.Msg.GetOperation().GetId(), mID)

			after, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			if after.SyncStatus == "applying" || after.ApplyingOwner != "" {
				t.Fatalf("cancel left machine claimed: status=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
			}

			if _, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId: mID,
				ApplyMode: "AUTO",
			})); err != nil {
				t.Fatalf("retry ApplyMachineConfig after cancel blocked: %v", err)
			}
		})
	}
}

func TestCancellationRestoresBootstrapStatesAndPropagatesReleaseErrors(t *testing.T) {
	ctx := context.Background()

	seedCancelBootFixture := func(t *testing.T, initialStatus string) (store.Store, sigilscrypto.KeyManager, *spyExecutor, sigilsv1connect.ConfigServiceClient, sigilsv1connect.OperationsServiceClient, string, string) {
		t.Helper()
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
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "boot-node",
			ManagementAddress: "10.9.2.1",
			ManualLabels:      map[string]string{"env": "boot"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()
		if initialStatus != "pending_bootstrap" {
			m, _ := st.GetMachine(ctx, mID)
			m.SyncStatus = initialStatus
			if err := st.UpdateMachine(ctx, m); err != nil {
				t.Fatalf("UpdateMachine initial status: %v", err)
			}
		}
		return st, km, exec, configs, ops, cResp.Msg.GetCluster().GetId(), mID
	}

	restoreTests := []struct {
		name           string
		initialStatus  string
		viaPolling     bool
		confirmBootApp bool
	}{
		{
			name:           "pending_bootstrap restored on callback cancel and allows later confirmation",
			initialStatus:  "pending_bootstrap",
			viaPolling:     false,
			confirmBootApp: true,
		},
		{
			name:          "bootstrap_applied restored on polled cancel",
			initialStatus: "bootstrap_applied",
			viaPolling:    true,
		},
	}

	for _, tc := range restoreTests {
		t.Run(tc.name, func(t *testing.T) {
			st, _, exec, configs, ops, cID, mID := seedCancelBootFixture(t, tc.initialStatus)
			applyResp, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId: mID,
				ApplyMode: "AUTO",
			}))
			if err != nil {
				t.Fatalf("ApplyMachineConfig: %v", err)
			}
			opID := applyResp.Msg.GetOperation().GetId()

			if tc.viaPolling {
				exec.status = "WORKFLOW_EXECUTION_STATUS_CANCELED"
				if _, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID})); err != nil {
					t.Fatalf("GetOperation polled CANCELLED: %v", err)
				}
			} else {
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: opID,
					Status:      "CANCELLED",
					Step:        "cancelled",
				})); err != nil {
					t.Fatalf("ReportOperationProgress CANCELLED: %v", err)
				}
			}

			after, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			if after.SyncStatus != tc.initialStatus || after.ApplyingOwner != "" {
				t.Fatalf("expected %q restored with empty owner, got status=%q owner=%q",
					tc.initialStatus, after.SyncStatus, after.ApplyingOwner)
			}

			if tc.confirmBootApp {
				if _, err := configs.RenderBootstrapConfig(ctx, connect.NewRequest(&sigilsv1.RenderBootstrapConfigRequest{
					ClusterId:            cID,
					Role:                 "worker",
					MachineId:            mID,
					MarkBootstrapApplied: true,
				})); err != nil {
					t.Fatalf("RenderBootstrapConfig after cancel: %v", err)
				}
				afterConfirm, _ := st.GetMachine(ctx, mID)
				if afterConfirm.SyncStatus != "bootstrap_applied" {
					t.Fatalf("expected bootstrap_applied after confirmation post-cancel, got %q", afterConfirm.SyncStatus)
				}
			}
		})
	}

	t.Run("release DB error rolls back cancellation and allows retry after recovery", func(t *testing.T) {
		st, km, exec, _, ops, _, mID := seedCancelBootFixture(t, "bootstrap_applied")
		opErr, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
			MachineId: mID,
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
		opStillActive, _ := st.GetOperation(ctx, opErr.Msg.GetOperation().GetId())
		if opStillActive.Status == "CANCELLED" {
			t.Fatalf("cancellation committed despite machine release failure, stranding machine claimed")
		}
		failStore.failUpdate.Store(false)
		if _, err := failOps.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: opErr.Msg.GetOperation().GetId(),
			Status:      "CANCELLED",
			Step:        "cancelled",
		})); err != nil {
			t.Fatalf("retry ReportOperationProgress CANCELLED after transient DB error failed: %v", err)
		}
		afterRetry, _ := st.GetMachine(ctx, mID)
		if afterRetry.SyncStatus != "bootstrap_applied" || afterRetry.ApplyingOwner != "" {
			t.Fatalf("expected machine cleanly released to bootstrap_applied after retry, got status=%q owner=%q",
				afterRetry.SyncStatus, afterRetry.ApplyingOwner)
		}
	})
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

	tests := []struct {
		name              string
		termStatus        string
		wantSiblingStatus string
	}{
		{
			name:              "CANCELLED on one machine restores sibling to pre-apply bootstrap_applied",
			termStatus:        "CANCELLED",
			wantSiblingStatus: "bootstrap_applied",
		},
		{
			name:              "FAILED on one machine releases sibling to apply_failed",
			termStatus:        "FAILED",
			wantSiblingStatus: "apply_failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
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

			m1, _ := st.GetMachine(ctx, m1ID)
			m1.ObservedTalosVersion = "v1.14.9"
			if err := st.UpdateMachine(ctx, m1); err != nil {
				t.Fatalf("UpdateMachine w1: %v", err)
			}
			m2, _ := st.GetMachine(ctx, m2ID)
			m2.ObservedTalosVersion = "v1.14.9"
			m2.SyncStatus = "bootstrap_applied"
			if err := st.UpdateMachine(ctx, m2); err != nil {
				t.Fatalf("UpdateMachine w2: %v", err)
			}

			upg, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
				ClusterId:          cID,
				TargetTalosVersion: "v1.14.10", Hold: true, RolloutPolicy: "workers: {max_unavailable: 100%}"}))
			if err != nil {
				t.Fatalf("UpgradeTalos: %v", err)
			}
			opID := upg.Msg.GetOperation().GetId()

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

			if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
				OperationId: opID,
				MachineId:   m1ID,
				Status:      tc.termStatus,
				Step:        "upgrade_talos",
			})); err != nil {
				t.Fatalf("ReportOperationProgress %s w1: %v", tc.termStatus, err)
			}

			got2, err := st.GetMachine(ctx, m2ID)
			if err != nil {
				t.Fatalf("GetMachine w2: %v", err)
			}
			if got2.SyncStatus != tc.wantSiblingStatus || got2.ApplyingOwner != "" {
				t.Fatalf("sibling w2 = (status=%q owner=%q), want (status=%q owner=\"\")",
					got2.SyncStatus, got2.ApplyingOwner, tc.wantSiblingStatus)
			}

			if _, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId: m2ID,
				ApplyMode: "AUTO",
			})); err != nil {
				t.Fatalf("retry ApplyMachineConfig on sibling w2 after %s failed: %v", tc.termStatus, err)
			}
		})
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
	st, _, srv, _ := newTestControlPlane(t, nil)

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
	m1Resp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "dc1-w1",
		ManagementAddress: "10.1.0.1",
		TopologyPath:      "site:dc1/cab-pair:pair-01/cabinet:cab-a",
		ManualLabels:      map[string]string{"env": "prod"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine dc1-w1: %v", err)
	}
	m2Resp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "dc2-w1",
		ManagementAddress: "10.2.0.1",
		TopologyPath:      "site:dc2/cab-pair:pair-01/cabinet:cab-a",
		ManualLabels:      map[string]string{"env": "prod"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine dc2-w1: %v", err)
	}
	for _, id := range []string{m1Resp.Msg.GetMachine().GetId(), m2Resp.Msg.GetMachine().GetId()} {
		m, _ := st.GetMachine(ctx, id)
		m.ObservedTalosVersion = "v1.14.9"
		if err := st.UpdateMachine(ctx, m); err != nil {
			t.Fatalf("UpdateMachine %s: %v", id, err)
		}
	}

	// The legacy failure_domain_kind maps to a single-level rollout policy: one cab-pair at a time,
	// grouped by TopologyNode identity so identically named domains never share a wave (S-0015 R3).
	rollouts := sigilsv1connect.NewRolloutServiceClient(srv.Client(), srv.URL)
	planResp, err := rollouts.PlanRollout(ctx, connect.NewRequest(&sigilsv1.PlanRolloutRequest{
		ClusterId:          cResp.Msg.GetCluster().GetId(),
		TargetTalosVersion: "v1.14.10",
		FailureDomainKind:  "cab-pair",
	}))
	if err != nil {
		t.Fatalf("PlanRollout: %v", err)
	}
	waves := planResp.Msg.GetPlan().GetWaves()
	if len(waves) != 2 || len(waves[0].GetMachines()) != 1 || len(waves[1].GetMachines()) != 1 {
		t.Fatalf("expected 2 separate failure-domain waves for dc1/pair-01 and dc2/pair-01, got %+v", waves)
	}
	w0 := map[string]any{"domain": waves[0].GetMachines()[0].GetDomain()}
	w1 := map[string]any{"domain": waves[1].GetMachines()[0].GetDomain()}
	// The imperative upgrade dispatches the first domain's wave.
	upgResp, err := ops.UpgradeTalos(ctx, connect.NewRequest(&sigilsv1.UpgradeTalosRequest{
		ClusterId:          cResp.Msg.GetCluster().GetId(),
		TargetTalosVersion: "v1.14.10",
		FailureDomainKind:  "cab-pair", Hold: true}))
	if err != nil {
		t.Fatalf("UpgradeTalos: %v", err)
	}
	if ids := upgResp.Msg.GetOperation().GetMachineIds(); len(ids) != 1 || ids[0] != waves[0].GetMachines()[0].GetMachineId() {
		t.Fatalf("first dispatched wave = %v, want the dc1 machine", ids)
	}
	if w0["domain"] != "site:dc1/cab-pair:pair-01" || w1["domain"] != "site:dc2/cab-pair:pair-01" {
		t.Fatalf("unexpected wave labels: %+v and %+v", w0["domain"], w1["domain"])
	}
}

type hookCreateOpStore struct {
	store.Store
	onCreateOp func()
}

func (s *hookCreateOpStore) CreateOperation(ctx context.Context, op *store.Operation) error {
	if err := s.Store.CreateOperation(ctx, op); err != nil {
		return err
	}
	if s.onCreateOp != nil {
		s.onCreateOp()
	}
	return nil
}

func (s *hookCreateOpStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	var created bool
	err := s.Store.WithTx(ctx, func(tx store.Store) error {
		return fn(&hookCreateOpTxStore{
			Store: tx,
			onCreate: func() {
				created = true
			},
		})
	})
	if err == nil && created && s.onCreateOp != nil {
		s.onCreateOp()
	}
	return err
}

type hookCreateOpTxStore struct {
	store.Store
	onCreate func()
}

func (s *hookCreateOpTxStore) CreateOperation(ctx context.Context, op *store.Operation) error {
	if err := s.Store.CreateOperation(ctx, op); err != nil {
		return err
	}
	if s.onCreate != nil {
		s.onCreate()
	}
	return nil
}

func TestOperationsDispatchCapturesExecutorAndIdentityAtomicallyAcrossReload(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		run  func(t *testing.T, ops sigilsv1connect.OperationsServiceClient, clusterID, machineID string) (*sigilsv1.Operation, error)
	}{
		{
			name: "ApplyMachineConfig persists and dispatches to same executor across rotation",
			run: func(_ *testing.T, ops sigilsv1connect.OperationsServiceClient, _, machineID string) (*sigilsv1.Operation, error) {
				resp, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
					MachineId: machineID,
					ApplyMode: "AUTO",
				}))
				if err != nil {
					return nil, err
				}
				return resp.Msg.GetOperation(), nil
			},
		},
		{
			name: "ReconcileCluster dispatch persists and dispatches to same executor across rotation",
			run: func(_ *testing.T, ops sigilsv1connect.OperationsServiceClient, clusterID, _ string) (*sigilsv1.Operation, error) {
				resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
					ClusterId: clusterID,
					ApplyMode: "AUTO",
				}))
				if err != nil {
					return nil, err
				}
				return resp.Msg.GetOperation(), nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = rawStore.Close() }()

			km, _ := sigilscrypto.NewEphemeralKeyManager()
			celEng, _ := inventory.NewCELEngine()
			exec1 := &spyExecutor{status: "RUNNING"}
			exec2 := &spyExecutor{status: "RUNNING"}

			wrapped := &hookCreateOpStore{Store: rawStore}
			svcs := api.NewServices(api.Dependencies{
				Store:      wrapped,
				KeyManager: km,
				CELEngine:  celEng,
				Executor:   exec1,
			})
			svcs.Operations.ConfigureExecutor(exec1, true, "https://issuer-1", "worker-1")

			srv := httptest.NewServer(api.NewMux(svcs))
			defer srv.Close()

			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

			cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "exec-rot",
				Endpoint:          "https://exec-rot.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"env": "rot"},
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              "rot-node-1",
				ManagementAddress: "10.8.0.1",
				ManualLabels:      map[string]string{"env": "rot"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}

			// Rotate executor to exec2/worker-2 right after CreateOperation persists the operation
			// and right before StartOperation is invoked!
			rotated := false
			wrapped.onCreateOp = func() {
				if !rotated {
					rotated = true
					svcs.Operations.ConfigureExecutor(exec2, true, "https://issuer-2", "worker-2")
				}
			}

			op, err := tc.run(t, ops, cResp.Msg.GetCluster().GetId(), mResp.Msg.GetMachine().GetId())
			if err != nil {
				t.Fatalf("dispatch RPC failed: %v", err)
			}
			if !rotated {
				t.Fatalf("expected CreateOperation hook to trigger executor rotation")
			}

			var prog map[string]any
			if err := json.Unmarshal([]byte(op.GetProgressJson()), &prog); err != nil {
				t.Fatalf("unmarshal progress: %v", err)
			}
			assigned, _ := prog["assigned_executor"].(map[string]any)
			if assigned["issuer"] != "https://issuer-1" || assigned["subject"] != "worker-1" {
				t.Fatalf("expected assigned_executor=issuer-1/worker-1, got %+v", assigned)
			}
			if exec1.startCalls.Load() != 1 || exec2.startCalls.Load() != 0 {
				t.Fatalf("expected operation to dispatch to captured exec1 (1) and NOT rotated exec2 (0); got exec1=%d exec2=%d",
					exec1.startCalls.Load(), exec2.startCalls.Load())
			}

			// A subsequent operation MUST pick up the rotated exec2 and worker-2 identity.
			wrapped.onCreateOp = nil
			op2, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
				ClusterId: cResp.Msg.GetCluster().GetId(),
				ApplyMode: "AUTO",
			}))
			if err != nil {
				t.Fatalf("second ReconcileCluster failed: %v", err)
			}
			var prog2 map[string]any
			if err := json.Unmarshal([]byte(op2.Msg.GetOperation().GetProgressJson()), &prog2); err != nil {
				t.Fatalf("unmarshal progress2: %v", err)
			}
			assigned2, _ := prog2["assigned_executor"].(map[string]any)
			if assigned2["issuer"] != "https://issuer-2" || assigned2["subject"] != "worker-2" {
				t.Fatalf("expected second op assigned_executor=issuer-2/worker-2, got %+v", assigned2)
			}
			if exec2.startCalls.Load() != 1 {
				t.Fatalf("expected second op to dispatch to exec2, got %d", exec2.startCalls.Load())
			}
		})
	}
}

func TestSucceededApplyReportRecordsAppliedHashAsDesired(t *testing.T) {
	ctx := context.Background()
	const staleDesired = "sha384:stale"
	tests := []struct {
		name           string
		dryRun         bool
		useCurrentHash bool
		wantApplied    bool
		wantDesiredNew bool
		wantSync       string
	}{
		{
			name:           "applied hash replaces stale desired hash",
			useCurrentHash: true,
			wantApplied:    true,
			wantDesiredNew: true,
			wantSync:       "in_sync",
		},
		{
			name:     "success without applied hash keeps desired hash",
			wantSync: "in_sync",
		},
		{
			name:           "dry run never records applied or desired hash",
			dryRun:         true,
			useCurrentHash: true,
			wantSync:       "out_of_sync",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := &spyExecutor{status: "RUNNING"}
			st, km, srv, svcs := newTestControlPlane(t, exec)
			svcs.Operations.SetRemoteExecutor(true)
			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

			if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "desired-hash",
				Endpoint:          "https://desired-hash.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"env": "desired"},
			})); err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              "desired-w1",
				ManagementAddress: "10.9.2.1",
				ManualLabels:      map[string]string{"env": "desired"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			mID := mResp.Msg.GetMachine().GetId()
			rendered, err := talos.NewEngine(st, km).RenderMachineConfig(ctx, mID)
			if err != nil {
				t.Fatalf("RenderMachineConfig: %v", err)
			}
			m, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			m.DesiredConfigHash = staleDesired
			m.SyncStatus = "out_of_sync"
			if err := st.UpdateMachine(ctx, m); err != nil {
				t.Fatalf("UpdateMachine: %v", err)
			}

			// ReconcileCluster dispatches without re-rendering each machine, so the persisted
			// desired hash is whatever the last render recorded.
			cl, err := clusters.GetCluster(ctx, connect.NewRequest(&sigilsv1.GetClusterRequest{Name: "desired-hash"}))
			if err != nil {
				t.Fatalf("GetCluster: %v", err)
			}
			apply, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
				ClusterId: cl.Msg.GetCluster().GetId(),
				ApplyMode: "NO_REBOOT",
				DryRun:    tc.dryRun,
			}))
			if err != nil {
				t.Fatalf("ReconcileCluster: %v", err)
			}
			appliedHash := ""
			if tc.useCurrentHash {
				appliedHash = rendered.DesiredConfigHash
			}
			if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
				OperationId:       apply.Msg.GetOperation().GetId(),
				MachineId:         mID,
				Status:            "SUCCEEDED",
				Step:              "apply_config",
				AppliedConfigHash: appliedHash,
			})); err != nil {
				t.Fatalf("ReportOperationProgress: %v", err)
			}

			after, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			wantApplied := ""
			if tc.wantApplied {
				wantApplied = rendered.DesiredConfigHash
			}
			wantDesired := staleDesired
			if tc.wantDesiredNew {
				wantDesired = rendered.DesiredConfigHash
			}
			if after.AppliedConfigHash != wantApplied || after.DesiredConfigHash != wantDesired {
				t.Fatalf("hashes: applied=%q desired=%q, want applied=%q desired=%q", after.AppliedConfigHash, after.DesiredConfigHash, wantApplied, wantDesired)
			}
			if tc.wantSync != "" && after.SyncStatus != tc.wantSync {
				t.Fatalf("sync_status = %q, want %q", after.SyncStatus, tc.wantSync)
			}
		})
	}
}

func TestStalePerMachineCallbacksDoNotOverwriteNewerHashes(t *testing.T) {
	ctx := context.Background()

	// Helper sentinel replaced with the machine's actual rendered hash in each subtest.
	const curRendered = "__CURRENT_RENDERED__"

	tests := []struct {
		name        string
		run         func(t *testing.T, st store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, m2ID, renderedHash string) error
		wantCode    connect.Code
		wantApplied string
		wantDesired string
		wantSync    string
		wantOwned   bool
	}{
		{
			name: "overlapping ReconcileCluster rejects delayed older SUCCEEDED after newer op succeeded",
			run: func(t *testing.T, _ store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, renderedHash string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				op2, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op2: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				})); err != nil {
					t.Fatalf("op2 SUCCEEDED: %v", err)
				}
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:old",
				}))
				return err
			},
			wantCode:    connect.CodeFailedPrecondition,
			wantApplied: curRendered,
			wantDesired: curRendered,
			wantSync:    "in_sync",
		},
		{
			name: "delayed older SUCCEEDED rejected while another op actively owns machine",
			run: func(t *testing.T, st store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, _ string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				op2, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op2: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "RUNNING", Step: "apply_config",
				})); err != nil {
					t.Fatalf("op2 RUNNING: %v", err)
				}
				m, _ := st.GetMachine(ctx, m1ID)
				m.DesiredConfigHash = "sha384:new"
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatalf("UpdateMachine: %v", err)
				}
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:old",
				}))
				return err
			},
			wantCode:    connect.CodeFailedPrecondition,
			wantApplied: curRendered,
			wantDesired: "sha384:new",
			wantSync:    "applying",
			wantOwned:   true,
		},
		{
			name: "delayed older SUCCEEDED rejected when newer operation superseded machine and left it out_of_sync",
			run: func(t *testing.T, st store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, _ string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				// A newer ApplyMachineConfig claims m1 (advancing operation_generation) and is then
				// cancelled, leaving m1 out_of_sync with a newer desired hash.
				op2, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{MachineId: m1ID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ApplyMachineConfig op2: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "CANCELLED", Step: "cancelled",
				})); err != nil {
					t.Fatalf("Cancel op2: %v", err)
				}
				m, _ := st.GetMachine(ctx, m1ID)
				m.DesiredConfigHash = "sha384:new"
				m.SyncStatus = "out_of_sync"
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatalf("UpdateMachine: %v", err)
				}
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:old",
				}))
				return err
			},
			wantCode:    connect.CodeFailedPrecondition,
			wantApplied: curRendered,
			wantDesired: "sha384:new",
			wantSync:    "out_of_sync",
		},
		{
			name: "duplicate SUCCEEDED callback on still-running multi-machine op does not clobber newer desired hash or out_of_sync",
			run: func(t *testing.T, st store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, renderedHash string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				// m1 succeeds in op1 while m2 remains PENDING, so op1 stays non-terminal (RUNNING).
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				})); err != nil {
					t.Fatalf("op1 initial m1 SUCCEEDED: %v", err)
				}
				// Newer desired hash arrives for m1 (machine is now out_of_sync).
				m, _ := st.GetMachine(ctx, m1ID)
				m.DesiredConfigHash = "sha384:new"
				m.SyncStatus = "out_of_sync"
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatalf("UpdateMachine: %v", err)
				}
				// Duplicate SUCCEEDED callback from op1 must be an idempotent no-op.
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				}))
				return err
			},
			wantCode:    0,
			wantApplied: curRendered,
			wantDesired: "sha384:new",
			wantSync:    "out_of_sync",
		},
		{
			name: "conflicting status callback for already-terminal machine in multi-machine op rejected",
			run: func(t *testing.T, _ store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, renderedHash string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				})); err != nil {
					t.Fatalf("op1 initial m1 SUCCEEDED: %v", err)
				}
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "FAILED", Step: "apply_config",
				}))
				return err
			},
			wantCode:    connect.CodeFailedPrecondition,
			wantApplied: curRendered,
			wantDesired: curRendered,
			wantSync:    "in_sync",
		},
		{
			name: "delayed RUNNING then stale SUCCEEDED rejected after newer operation superseded machine",
			run: func(t *testing.T, st store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, _ string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				// A newer ApplyMachineConfig claims m1 (advancing operation_generation) and is then
				// cancelled, leaving m1 out_of_sync with a newer desired hash.
				op2, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{MachineId: m1ID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ApplyMachineConfig op2: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "CANCELLED", Step: "cancelled",
				})); err != nil {
					t.Fatalf("Cancel op2: %v", err)
				}
				m, _ := st.GetMachine(ctx, m1ID)
				m.DesiredConfigHash = "sha384:new"
				m.SyncStatus = "out_of_sync"
				if err := st.UpdateMachine(ctx, m); err != nil {
					t.Fatalf("UpdateMachine: %v", err)
				}
				// Delayed RUNNING from superseded op1 MUST be rejected.
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "RUNNING", Step: "apply_config",
				})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
					t.Fatalf("delayed RUNNING after superseding op code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
				}
				// Subsequent stale SUCCEEDED with an older render MUST still be rejected.
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:old",
				}))
				return err
			},
			wantCode:    connect.CodeFailedPrecondition,
			wantApplied: curRendered,
			wantDesired: "sha384:new",
			wantSync:    "out_of_sync",
		},
		{
			name: "reverted config (ABA) still rejects delayed older operation via monotonic operation_generation",
			run: func(t *testing.T, _ store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, renderedHash string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				op2, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op2: %v", err)
				}
				// op2 reverts back to renderedHash (matching op1's original baseline — classic ABA!).
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				})); err != nil {
					t.Fatalf("op2 revert SUCCEEDED: %v", err)
				}
				// Delayed RUNNING from older op1 MUST be rejected.
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "RUNNING", Step: "apply_config",
				})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
					t.Fatalf("delayed op1 RUNNING after ABA revert code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
				}
				// Delayed SUCCEEDED with changed hash from older op1 MUST be rejected.
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:changed",
				}))
				return err
			},
			wantCode:    connect.CodeFailedPrecondition,
			wantApplied: curRendered,
			wantDesired: curRendered,
			wantSync:    "in_sync",
		},
		{
			name: "stale FAILED after rejected older SUCCEEDED transitions op to FAILED without marking in_sync machine apply_failed",
			run: func(t *testing.T, _ store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, renderedHash string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				op2, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op2: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				})); err != nil {
					t.Fatalf("op2 SUCCEEDED: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:old",
				})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
					t.Fatalf("stale SUCCEEDED code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
				}
				// Follow-up FAILED from op1 finalizes op1 without clobbering the in_sync machine.
				resp, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "FAILED", Step: "apply_config", ErrorMessage: "superseded",
				}))
				if err != nil {
					return err
				}
				if got := resp.Msg.GetOperation().GetStatus(); got != "FAILED" {
					t.Fatalf("op1 status after stale FAILED = %q, want FAILED", got)
				}
				return nil
			},
			wantCode:    0,
			wantApplied: curRendered,
			wantDesired: curRendered,
			wantSync:    "in_sync",
		},
		{
			name: "sequential ReconcileCluster dispatched after older op finishes succeeds cleanly",
			run: func(t *testing.T, _ store.Store, ops sigilsv1connect.OperationsServiceClient, cID, m1ID, _, renderedHash string) error {
				t.Helper()
				op1, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op1: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op1.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				})); err != nil {
					t.Fatalf("op1 SUCCEEDED: %v", err)
				}
				op2, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: cID, ApplyMode: "NO_REBOOT"}))
				if err != nil {
					t.Fatalf("ReconcileCluster op2: %v", err)
				}
				if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "RUNNING", Step: "apply_config",
				})); err != nil {
					t.Fatalf("op2 RUNNING: %v", err)
				}
				_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
					OperationId: op2.Msg.GetOperation().GetId(), MachineId: m1ID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: renderedHash,
				}))
				return err
			},
			wantCode:    0,
			wantApplied: curRendered,
			wantDesired: curRendered,
			wantSync:    "in_sync",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := &spyExecutor{status: "RUNNING"}
			st, km, srv, svcs := newTestControlPlane(t, exec)
			svcs.Operations.SetRemoteExecutor(true)
			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

			cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "stale-cb",
				Endpoint:          "https://stale-cb.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"env": "stale"},
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			cID := cResp.Msg.GetCluster().GetId()

			m1Resp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              "stale-w1",
				ManagementAddress: "10.9.5.1",
				ManualLabels:      map[string]string{"env": "stale"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine w1: %v", err)
			}
			m2Resp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              "stale-w2",
				ManagementAddress: "10.9.5.2",
				ManualLabels:      map[string]string{"env": "stale"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine w2: %v", err)
			}
			m1ID := m1Resp.Msg.GetMachine().GetId()
			m2ID := m2Resp.Msg.GetMachine().GetId()

			renderedRes, err := talos.NewEngine(st, km).RenderMachineConfig(ctx, m1ID)
			if err != nil {
				t.Fatalf("RenderMachineConfig w1: %v", err)
			}
			renderedHash := renderedRes.DesiredConfigHash

			m1, err := st.GetMachine(ctx, m1ID)
			if err != nil {
				t.Fatalf("GetMachine w1: %v", err)
			}
			m1.AppliedConfigHash = renderedHash
			m1.DesiredConfigHash = renderedHash
			m1.SyncStatus = "in_sync"
			if err := st.UpdateMachine(ctx, m1); err != nil {
				t.Fatalf("UpdateMachine w1: %v", err)
			}

			err = tc.run(t, st, ops, cID, m1ID, m2ID, renderedHash)
			if tc.wantCode != 0 {
				if connect.CodeOf(err) != tc.wantCode {
					t.Fatalf("ReportOperationProgress code=%v (err=%v), want %v", connect.CodeOf(err), err, tc.wantCode)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			wantApplied := tc.wantApplied
			if wantApplied == curRendered {
				wantApplied = renderedHash
			}
			wantDesired := tc.wantDesired
			if wantDesired == curRendered {
				wantDesired = renderedHash
			}
			after, err := st.GetMachine(ctx, m1ID)
			if err != nil {
				t.Fatalf("GetMachine after: %v", err)
			}
			if after.AppliedConfigHash != wantApplied || after.DesiredConfigHash != wantDesired {
				t.Fatalf("hashes: applied=%q desired=%q, want applied=%q desired=%q",
					after.AppliedConfigHash, after.DesiredConfigHash, wantApplied, wantDesired)
			}
			if after.SyncStatus != tc.wantSync {
				t.Fatalf("sync_status = %q, want %q", after.SyncStatus, tc.wantSync)
			}
			if (after.ApplyingOwner != "") != tc.wantOwned {
				t.Fatalf("applying_owner = %q, wantOwned=%v", after.ApplyingOwner, tc.wantOwned)
			}
		})
	}
}

type barrierApplyNodeClient struct {
	recordingNodeClient
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (b *barrierApplyNodeClient) ApplyConfiguration(ctx context.Context, _ string, _ []byte, _ local.ApplyOptions) (*local.ApplyOutcome, error) {
	if b.calls.Add(1) == 1 {
		close(b.entered)
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &local.ApplyOutcome{Message: "ok"}, nil
}

func TestOverlappingLocalReconciliationsTerminateWithoutLeavingOpRunning(t *testing.T) {
	ctx := context.Background()

	waitOpTerminal := func(t *testing.T, ops sigilsv1connect.OperationsServiceClient, opID string) *sigilsv1.Operation {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
			if err != nil {
				t.Fatalf("GetOperation(%s): %v", opID, err)
			}
			st := resp.Msg.GetOperation().GetStatus()
			if st == "SUCCEEDED" || st == "FAILED" || st == "CANCELLED" {
				return resp.Msg.GetOperation()
			}
			time.Sleep(20 * time.Millisecond)
		}
		resp, _ := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
		t.Fatalf("operation %s stuck non-terminal: status=%q", opID, resp.Msg.GetOperation().GetStatus())
		return nil
	}

	setupLocal := func(t *testing.T) (store.Store, *barrierApplyNodeClient, sigilsv1connect.OperationsServiceClient, string, string) {
		t.Helper()
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		barrier := &barrierApplyNodeClient{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, barrier, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		svcs.Operations.SetExecutor(localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "overlap-local",
			Endpoint:          "https://overlap-local.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "overlap"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "overlap-w1",
			ManagementAddress: "10.9.6.1",
			ManualLabels:      map[string]string{"env": "overlap"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		return st, barrier, ops, cResp.Msg.GetCluster().GetId(), mResp.Msg.GetMachine().GetId()
	}

	t.Run("overlapping ReconcileCluster fails fast while first op owns machine and never stays RUNNING", func(t *testing.T) {
		st, barrier, ops, cID, mID := setupLocal(t)

		op1Resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster op1: %v", err)
		}
		<-barrier.entered

		// Launch overlapping second ReconcileCluster while op1 owns mID and is applying.
		op2Resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster op2: %v", err)
		}
		op2 := waitOpTerminal(t, ops, op2Resp.Msg.GetOperation().GetId())
		if op2.GetStatus() != "FAILED" {
			t.Fatalf("overlapping op2 status = %q, want FAILED", op2.GetStatus())
		}
		if barrier.calls.Load() != 1 {
			t.Fatalf("overlapping op2 should not have called ApplyConfiguration while op1 owned machine (calls=%d)", barrier.calls.Load())
		}

		// Release op1 and verify it succeeds cleanly and leaves machine in_sync.
		close(barrier.release)
		op1 := waitOpTerminal(t, ops, op1Resp.Msg.GetOperation().GetId())
		if op1.GetStatus() != "SUCCEEDED" {
			t.Fatalf("op1 status = %q, want SUCCEEDED (err=%q)", op1.GetStatus(), op1.GetErrorMessage())
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus != "in_sync" || after.ApplyingOwner != "" || after.AppliedConfigHash == "" || after.AppliedConfigHash != after.DesiredConfigHash {
			t.Fatalf("machine after op1: sync=%q owner=%q applied=%q desired=%q", after.SyncStatus, after.ApplyingOwner, after.AppliedConfigHash, after.DesiredConfigHash)
		}
	})

	t.Run("mid-apply supersession rejected at SUCCEEDED transitions op to FAILED instead of staying RUNNING", func(t *testing.T) {
		st, barrier, ops, cID, mID := setupLocal(t)

		op1Resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster op1: %v", err)
		}
		<-barrier.entered

		// Simulate another operation superseding ownership and advancing operation_generation while op1 is mid-apply.
		m, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		m.SyncStatus = "in_sync"
		m.ApplyingOwner = ""
		m.OperationGeneration++
		m.AppliedConfigHash = "sha384:superseding"
		m.DesiredConfigHash = "sha384:superseding"
		if err := st.UpdateMachine(ctx, m); err != nil {
			t.Fatalf("UpdateMachine: %v", err)
		}

		close(barrier.release)
		op1 := waitOpTerminal(t, ops, op1Resp.Msg.GetOperation().GetId())
		if op1.GetStatus() != "FAILED" {
			t.Fatalf("superseded op1 status = %q, want FAILED", op1.GetStatus())
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine after: %v", err)
		}
		if after.SyncStatus != "in_sync" || after.AppliedConfigHash != "sha384:superseding" || after.DesiredConfigHash != "sha384:superseding" {
			t.Fatalf("superseded op1 mutated machine: sync=%q applied=%q desired=%q", after.SyncStatus, after.AppliedConfigHash, after.DesiredConfigHash)
		}
	})

	t.Run("background controller sweep on second worker does not interrupt active ReconcileCluster", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		barrier := &barrierApplyNodeClient{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, barrier, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		svcs.Operations.SetExecutor(localExec)
		reconciler := local.NewReconcileController(st, talosEng, barrier, localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "sweep-reconcile",
			Endpoint:          "https://sweep-reconcile.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "sweep"},
			K8SLabelSync:      &sigilsv1.K8SLabelSyncConfig{Enabled: true},
			ReconcilePolicy:   "manual",
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cID := cResp.Msg.GetCluster().GetId()

		var workerIDs []string
		for _, name := range []string{"sweep-w1", "sweep-w2"} {
			mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              name,
				ManagementAddress: "10.9.7." + name[len(name)-1:],
				ManualLabels:      map[string]string{"env": "sweep", "wave": "1"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine %s: %v", name, err)
			}
			mID := mResp.Msg.GetMachine().GetId()
			workerIDs = append(workerIDs, mID)
			rr, err := talosEng.RenderMachineConfig(ctx, mID)
			if err != nil {
				t.Fatalf("RenderMachineConfig %s: %v", name, err)
			}
			m, _ := st.GetMachine(ctx, mID)
			m.AppliedConfigHash = rr.DesiredConfigHash
			m.DesiredConfigHash = rr.DesiredConfigHash
			m.SyncStatus = "in_sync"
			if err := st.UpdateMachine(ctx, m); err != nil {
				t.Fatalf("UpdateMachine %s: %v", name, err)
			}
		}

		// Edit labels on both workers to wave 2.
		for _, mID := range workerIDs {
			if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
				MachineId:    mID,
				ManualLabels: map[string]string{"env": "sweep", "wave": "2"},
			})); err != nil {
				t.Fatalf("SetMachineLabels: %v", err)
			}
		}

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		<-barrier.entered

		// While worker 1 is mid-apply, a routine controller sweep updates worker 2's desired_config_hash.
		for _, mID := range workerIDs {
			if _, err := reconciler.ReconcileMachineOnce(ctx, mID); err != nil {
				t.Fatalf("ReconcileMachineOnce(%s): %v", mID, err)
			}
		}

		close(barrier.release)
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "SUCCEEDED" {
			t.Fatalf("ReconcileCluster status = %q (err=%q), want SUCCEEDED after background sweep", op.GetStatus(), op.GetErrorMessage())
		}
		if barrier.calls.Load() != 2 {
			t.Fatalf("expected ApplyConfiguration on both workers, got %d calls", barrier.calls.Load())
		}
		for _, mID := range workerIDs {
			rr, err := talosEng.RenderMachineConfig(ctx, mID)
			if err != nil {
				t.Fatalf("RenderMachineConfig %s: %v", mID, err)
			}
			m, _ := st.GetMachine(ctx, mID)
			if m.SyncStatus != "in_sync" || m.AppliedConfigHash != rr.DesiredConfigHash || m.DesiredConfigHash != rr.DesiredConfigHash {
				t.Fatalf("worker %s: sync=%q applied=%q desired=%q want %q", mID, m.SyncStatus, m.AppliedConfigHash, m.DesiredConfigHash, rr.DesiredConfigHash)
			}
		}
	})

	t.Run("MoveMachine requires ownership before destructive reset or membership change", func(t *testing.T) {
		st, barrier, ops, srcID, mID := setupLocal(t)
		srcCluster, err := st.GetCluster(ctx, srcID)
		if err != nil {
			t.Fatalf("GetCluster src: %v", err)
		}
		dstCluster := &store.Cluster{
			Name:              "move-dst",
			Endpoint:          "https://move-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			SecretsBundleEnc:  srcCluster.SecretsBundleEnc,
			SecretsNonce:      srcCluster.SecretsNonce,
			SecretsKeyID:      srcCluster.SecretsKeyID,
		}
		if err := st.CreateCluster(ctx, dstCluster); err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}

		// Start ReconcileCluster on srcID so op1 holds ownership of mID.
		op1Resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: srcID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster op1: %v", err)
		}
		<-barrier.entered

		// MoveMachine dispatch MUST be rejected while op1 owns mID.
		if _, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:       mID,
			TargetClusterId: dstCluster.ID,
			TargetRole:      "worker",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("MoveMachine while owned code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}

		// Even a pre-existing MOVE_MACHINE operation reporting RUNNING/maintenance_ready
		// MUST be rejected while op1 owns mID and MUST NOT mutate cluster membership.
		preMove := &store.Operation{
			Kind:       "MOVE_MACHINE",
			ClusterID:  dstCluster.ID,
			MachineIDs: []string{mID},
			Status:     "RUNNING",
			Progress: map[string]any{
				"dry_run":        false,
				"machine_states": map[string]any{mID: "PENDING"},
				"move": map[string]any{
					"source_cluster_id": srcID,
					"source_role":       "worker",
					"target_cluster_id": dstCluster.ID,
					"target_role":       "worker",
				},
			},
		}
		if err := st.CreateOperation(ctx, preMove); err != nil {
			t.Fatalf("CreateOperation preMove: %v", err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: preMove.ID,
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "maintenance_ready",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("preMove maintenance_ready while owned code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		cur, _ := st.GetMachine(ctx, mID)
		if cur.ClusterID == nil || *cur.ClusterID != srcID {
			t.Fatalf("rejected MOVE_MACHINE mutated cluster membership: got %v, want %s", cur.ClusterID, srcID)
		}

		close(barrier.release)
		op1 := waitOpTerminal(t, ops, op1Resp.Msg.GetOperation().GetId())
		if op1.GetStatus() != "SUCCEEDED" {
			t.Fatalf("op1 status = %q, want SUCCEEDED", op1.GetStatus())
		}
	})

	t.Run("failed MoveMachine preserves generation so delayed source callback cannot overwrite destination state", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "failed-move-src",
			Endpoint:          "https://failed-move-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "failed-move-dst",
			Endpoint:          "https://failed-move-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "move-fail-w1",
			ManagementAddress: "10.9.8.1",
			ManualLabels:      map[string]string{"env": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		// 1. Source cluster starts a ReconcileCluster op (older generation).
		srcOpResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: srcID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster src: %v", err)
		}

		// 2. MoveMachine claims mID, commits destination membership at maintenance_ready, then FAILS.
		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:       mID,
			TargetClusterId: dstID,
			TargetRole:      "worker",
		}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: moveResp.Msg.GetOperation().GetId(),
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "maintenance_ready",
		})); err != nil {
			t.Fatalf("MoveMachine maintenance_ready: %v", err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:  moveResp.Msg.GetOperation().GetId(),
			MachineId:    mID,
			Status:       "FAILED",
			Step:         "apply_destination",
			ErrorMessage: "destination apply timed out",
		})); err != nil {
			t.Fatalf("MoveMachine FAILED: %v", err)
		}

		// 3. Delayed SUCCEEDED (and RUNNING) from the older source ReconcileCluster MUST be rejected.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: srcOpResp.Msg.GetOperation().GetId(),
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "apply_config",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("delayed src RUNNING after failed move code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       srcOpResp.Msg.GetOperation().GetId(),
			MachineId:         mID,
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: "sha384:source-cluster-hash",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("delayed src SUCCEEDED after failed move code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}

		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != dstID {
			t.Fatalf("cluster_id = %v, want %q", after.ClusterID, dstID)
		}
		if after.SyncStatus != "apply_failed" || after.ApplyingOwner != "" {
			t.Fatalf("machine state after rejected source callback: sync=%q owner=%q, want apply_failed / empty", after.SyncStatus, after.ApplyingOwner)
		}
		if after.AppliedConfigHash == "sha384:source-cluster-hash" || after.DesiredConfigHash == "sha384:source-cluster-hash" {
			t.Fatalf("source cluster hash leaked onto destination machine: applied=%q desired=%q", after.AppliedConfigHash, after.DesiredConfigHash)
		}
	})

	t.Run("second label edit after background controller sweep still succeeds in active ReconcileCluster", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		barrier := &barrierApplyNodeClient{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, barrier, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		svcs.Operations.SetExecutor(localExec)
		reconciler := local.NewReconcileController(st, talosEng, barrier, localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "double-edit",
			Endpoint:          "https://double-edit.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "de"},
			K8SLabelSync:      &sigilsv1.K8SLabelSyncConfig{Enabled: true},
			ReconcilePolicy:   "manual",
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cID := cResp.Msg.GetCluster().GetId()

		var workerIDs []string
		for _, name := range []string{"de-w1", "de-w2"} {
			mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              name,
				ManagementAddress: "10.9.9." + name[len(name)-1:],
				ManualLabels:      map[string]string{"env": "de", "wave": "1"},
			}))
			if err != nil {
				t.Fatalf("CreateMachine %s: %v", name, err)
			}
			mID := mResp.Msg.GetMachine().GetId()
			workerIDs = append(workerIDs, mID)
			rr, err := talosEng.RenderMachineConfig(ctx, mID)
			if err != nil {
				t.Fatalf("RenderMachineConfig %s: %v", name, err)
			}
			m, _ := st.GetMachine(ctx, mID)
			m.AppliedConfigHash = rr.DesiredConfigHash
			m.DesiredConfigHash = rr.DesiredConfigHash
			m.SyncStatus = "in_sync"
			if err := st.UpdateMachine(ctx, m); err != nil {
				t.Fatalf("UpdateMachine %s: %v", name, err)
			}
		}

		// Edit 1: both workers move to wave=2.
		for _, mID := range workerIDs {
			if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
				MachineId:    mID,
				ManualLabels: map[string]string{"env": "de", "wave": "2"},
			})); err != nil {
				t.Fatalf("SetMachineLabels wave=2: %v", err)
			}
		}

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		<-barrier.entered

		// Routine controller sweep updates worker 2's cached desired_config_hash to wave=2.
		for _, mID := range workerIDs {
			if _, err := reconciler.ReconcileMachineOnce(ctx, mID); err != nil {
				t.Fatalf("ReconcileMachineOnce(%s): %v", mID, err)
			}
		}

		// Edit 2: worker 2's labels change again to wave=3 BEFORE the executor renders it.
		if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
			MachineId:    workerIDs[1],
			ManualLabels: map[string]string{"env": "de", "wave": "3"},
		})); err != nil {
			t.Fatalf("SetMachineLabels wave=3: %v", err)
		}

		close(barrier.release)
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "SUCCEEDED" {
			t.Fatalf("ReconcileCluster status = %q (err=%q), want SUCCEEDED after second label edit", op.GetStatus(), op.GetErrorMessage())
		}
		if barrier.calls.Load() != 2 {
			t.Fatalf("expected ApplyConfiguration on both workers, got %d calls", barrier.calls.Load())
		}
		for _, mID := range workerIDs {
			rr, err := talosEng.RenderMachineConfig(ctx, mID)
			if err != nil {
				t.Fatalf("RenderMachineConfig %s: %v", mID, err)
			}
			m, _ := st.GetMachine(ctx, mID)
			if m.SyncStatus != "in_sync" || m.AppliedConfigHash != rr.DesiredConfigHash || m.DesiredConfigHash != rr.DesiredConfigHash {
				t.Fatalf("worker %s: sync=%q applied=%q desired=%q want %q", mID, m.SyncStatus, m.AppliedConfigHash, m.DesiredConfigHash, rr.DesiredConfigHash)
			}
		}
	})
}

func TestDecommissionMachineValidatesPrerequisitesBeforeClaimingOwnership(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name           string
		assignCluster  bool
		mgmtAddr       string
		wantErrContain string
	}{
		{
			name:           "unassigned machine rejected without locking",
			assignCluster:  false,
			mgmtAddr:       "10.10.0.1",
			wantErrContain: "not assigned to a cluster",
		},
		{
			name:           "machine without management_address rejected without locking",
			assignCluster:  true,
			mgmtAddr:       "",
			wantErrContain: "no management_address",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := &spyExecutor{status: "RUNNING"}
			st, _, srv, _ := newTestControlPlane(t, exec)
			clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
			machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
			ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

			cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
				Name:              "decomm-prereq",
				Endpoint:          "https://decomm-prereq.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				WorkerSelector:    map[string]string{"env": "decomm"},
			}))
			if err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			labels := map[string]string{}
			if tc.assignCluster {
				labels["env"] = "decomm"
			}
			mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
				Name:              "decomm-node",
				ManagementAddress: tc.mgmtAddr,
				ManualLabels:      labels,
			}))
			if err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			mID := mResp.Msg.GetMachine().GetId()

			_, err = ops.DecommissionMachine(ctx, connect.NewRequest(&sigilsv1.DecommissionMachineRequest{
				MachineId: mID,
			}))
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("DecommissionMachine code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
			}
			if exec.startCalls.Load() != 0 {
				t.Fatalf("executor StartOperation called %d times, want 0", exec.startCalls.Load())
			}

			after, err := st.GetMachine(ctx, mID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			if after.SyncStatus == "applying" || after.ApplyingOwner != "" {
				t.Fatalf("rejected DecommissionMachine locked machine: sync=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
			}

			// Fixing prerequisites allows a subsequent ApplyMachineConfig without being blocked.
			cID := cResp.Msg.GetCluster().GetId()
			after.ClusterID = &cID
			after.Role = "worker"
			after.ManagementAddress = "10.10.0.99"
			if err := st.UpdateMachine(ctx, after); err != nil {
				t.Fatalf("UpdateMachine: %v", err)
			}
			if _, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
				MachineId: mID,
				ApplyMode: "NO_REBOOT",
			})); err != nil {
				t.Fatalf("subsequent ApplyMachineConfig blocked after rejected decommission: %v", err)
			}
		})
	}
}

type listOpsCountingStore struct {
	store.Store
	listOpsCalls *atomic.Int64
}

func (s *listOpsCountingStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	return s.Store.WithTx(ctx, func(tx store.Store) error {
		return fn(&listOpsCountingStore{Store: tx, listOpsCalls: s.listOpsCalls})
	})
}

func (s *listOpsCountingStore) ListOperations(ctx context.Context, clusterID string) ([]*store.Operation, error) {
	s.listOpsCalls.Add(1)
	return s.Store.ListOperations(ctx, clusterID)
}

func TestOperationDispatchAndProgressDoNotScanOperationHistory(t *testing.T) {
	ctx := context.Background()
	rawSt, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "o1.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = rawSt.Close() })

	var listCalls atomic.Int64
	countingSt := &listOpsCountingStore{Store: rawSt, listOpsCalls: &listCalls}

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	celEng, err := inventory.NewCELEngine()
	if err != nil {
		t.Fatalf("NewCELEngine: %v", err)
	}
	exec := &spyExecutor{status: "RUNNING"}
	svcs := api.NewServices(api.Dependencies{
		Store:      countingSt,
		KeyManager: km,
		CELEngine:  celEng,
		Executor:   exec,
	})
	srv := httptest.NewServer(api.NewMux(svcs))
	t.Cleanup(srv.Close)

	clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
	machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	c1Resp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "o1-c1",
		Endpoint:          "https://o1-c1.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		WorkerSelector:    map[string]string{"env": "o1"},
	}))
	if err != nil {
		t.Fatalf("CreateCluster c1: %v", err)
	}
	c2Resp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
		Name:              "o1-c2",
		Endpoint:          "https://o1-c2.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
	}))
	if err != nil {
		t.Fatalf("CreateCluster c2: %v", err)
	}
	mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
		Name:              "o1-w1",
		ManagementAddress: "10.11.0.1",
		ManualLabels:      map[string]string{"env": "o1"},
	}))
	if err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	c1ID := c1Resp.Msg.GetCluster().GetId()
	c2ID := c2Resp.Msg.GetCluster().GetId()
	mID := mResp.Msg.GetMachine().GetId()

	// Seed historical operations directly via rawSt to verify neither dispatch nor callbacks scan them.
	for i := range 25 {
		if err := rawSt.CreateOperation(ctx, &store.Operation{
			Kind:       "APPLY_CONFIG",
			ClusterID:  c1ID,
			MachineIDs: []string{mID},
			Status:     "SUCCEEDED",
			Progress:   map[string]any{"seed": i},
		}); err != nil {
			t.Fatalf("seed CreateOperation %d: %v", i, err)
		}
	}

	listCalls.Store(0)

	// 1. ReconcileCluster + RUNNING + SUCCEEDED
	recResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{ClusterId: c1ID, ApplyMode: "NO_REBOOT"}))
	if err != nil {
		t.Fatalf("ReconcileCluster: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: recResp.Msg.GetOperation().GetId(), MachineId: mID, Status: "RUNNING", Step: "apply_config",
	})); err != nil {
		t.Fatalf("ReconcileCluster RUNNING: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: recResp.Msg.GetOperation().GetId(), MachineId: mID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:h1",
	})); err != nil {
		t.Fatalf("ReconcileCluster SUCCEEDED: %v", err)
	}

	// 2. ApplyMachineConfig + SUCCEEDED
	appResp, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{MachineId: mID, ApplyMode: "NO_REBOOT"}))
	if err != nil {
		t.Fatalf("ApplyMachineConfig: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: appResp.Msg.GetOperation().GetId(), MachineId: mID, Status: "SUCCEEDED", Step: "apply_config", AppliedConfigHash: "sha384:h2",
	})); err != nil {
		t.Fatalf("ApplyMachineConfig SUCCEEDED: %v", err)
	}

	// 3. MoveMachine + FAILED
	mvResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{MachineId: mID, TargetClusterId: c2ID, TargetRole: "worker"}))
	if err != nil {
		t.Fatalf("MoveMachine: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: mvResp.Msg.GetOperation().GetId(), MachineId: mID, Status: "FAILED", Step: "apply_destination", ErrorMessage: "boom",
	})); err != nil {
		t.Fatalf("MoveMachine FAILED: %v", err)
	}

	// 4. DecommissionMachine + SUCCEEDED
	dcResp, err := ops.DecommissionMachine(ctx, connect.NewRequest(&sigilsv1.DecommissionMachineRequest{MachineId: mID}))
	if err != nil {
		t.Fatalf("DecommissionMachine: %v", err)
	}
	if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
		OperationId: dcResp.Msg.GetOperation().GetId(), MachineId: mID, Status: "SUCCEEDED", Step: "reset",
	})); err != nil {
		t.Fatalf("DecommissionMachine SUCCEEDED: %v", err)
	}

	if got := listCalls.Load(); got != 0 {
		t.Fatalf("expected 0 ListOperations scans during dispatch and progress callbacks, got %d", got)
	}
}

func TestCrossClusterReconciliationAndLegacyOperationsRejected(t *testing.T) {
	ctx := context.Background()

	t.Run("reconciliation dispatched during MoveMachine cannot overwrite destination state after move fails", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "midmove-src",
			Endpoint:          "https://midmove-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "midmove-src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "midmove-dst",
			Endpoint:          "https://midmove-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "midmove-w1",
			ManagementAddress: "10.12.0.1",
			ManualLabels:      map[string]string{"env": "midmove-src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		// 1. MoveMachine claims ownership FIRST (advancing generation while m is still in srcID).
		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:       mID,
			TargetClusterId: dstID,
			TargetRole:      "worker",
		}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}

		// 2. Source-cluster ReconcileCluster is dispatched DURING the move (capturing the move's generation).
		srcRecResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: srcID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster src during move: %v", err)
		}

		// 3. Move commits destination membership at maintenance_ready, then FAILS.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: moveResp.Msg.GetOperation().GetId(),
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "maintenance_ready",
		})); err != nil {
			t.Fatalf("MoveMachine maintenance_ready: %v", err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:  moveResp.Msg.GetOperation().GetId(),
			MachineId:    mID,
			Status:       "FAILED",
			Step:         "apply_destination",
			ErrorMessage: "destination apply failed",
		})); err != nil {
			t.Fatalf("MoveMachine FAILED: %v", err)
		}

		// 4. Delayed source-cluster RUNNING and SUCCEEDED MUST be rejected.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: srcRecResp.Msg.GetOperation().GetId(),
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "apply_config",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("delayed src RUNNING after mid-move dispatch code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       srcRecResp.Msg.GetOperation().GetId(),
			MachineId:         mID,
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: "sha384:source-hash",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("delayed src SUCCEEDED after mid-move dispatch code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}

		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != dstID || after.SyncStatus != "apply_failed" || after.AppliedConfigHash == "sha384:source-hash" || after.DesiredConfigHash == "sha384:source-hash" {
			t.Fatalf("destination machine corrupted: cluster=%v sync=%q applied=%q desired=%q",
				after.ClusterID, after.SyncStatus, after.AppliedConfigHash, after.DesiredConfigHash)
		}
	})

	t.Run("selector-driven reassignment rejects delayed source-cluster reconciliation callback", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "sel-src",
			Endpoint:          "https://sel-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "sel-src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "sel-dst",
			Endpoint:          "https://sel-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "sel-dst"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "sel-w1",
			ManagementAddress: "10.12.1.1",
			ManualLabels:      map[string]string{"env": "sel-src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		srcRecResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: srcID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster src: %v", err)
		}

		// Selector-driven reassignment moves m from sel-src to sel-dst.
		if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
			MachineId:    mID,
			ManualLabels: map[string]string{"env": "sel-dst"},
		})); err != nil {
			t.Fatalf("SetMachineLabels reassign: %v", err)
		}

		// Delayed callback from sel-src reconciliation MUST be rejected.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       srcRecResp.Msg.GetOperation().GetId(),
			MachineId:         mID,
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: "sha384:sel-src-hash",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("delayed src SUCCEEDED after selector reassignment code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}

		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != dstID || after.SyncStatus == "in_sync" || after.AppliedConfigHash == "sha384:sel-src-hash" {
			t.Fatalf("reassigned machine corrupted: cluster=%v sync=%q applied=%q", after.ClusterID, after.SyncStatus, after.AppliedConfigHash)
		}
	})

	t.Run("pre-migration 0002 operation without machine_generations cannot overwrite post-migration apply", func(t *testing.T) {
		ddl0001, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/0001_init.sql")
		if err != nil {
			t.Fatalf("read 0001_init.sql: %v", err)
		}
		ddl0002, err := fs.ReadFile(migrations.SQLiteFS, "sqlite/0002_machine_applying_owner.sql")
		if err != nil {
			t.Fatalf("read 0002_machine_applying_owner.sql: %v", err)
		}
		dbPath := filepath.Join(t.TempDir(), "legacy-0002.db")
		rawDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
			t.Fatalf("create schema_migrations: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, string(ddl0001)); err != nil {
			t.Fatalf("exec 0001: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, string(ddl0002)); err != nil {
			t.Fatalf("exec 0002: %v", err)
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?), (2, ?)`, now, now); err != nil {
			t.Fatalf("record migrations 1..2: %v", err)
		}
		km, err := sigilscrypto.NewEphemeralKeyManager()
		if err != nil {
			t.Fatalf("NewEphemeralKeyManager: %v", err)
		}
		bundle, err := talos.GenerateSecretsBundle("v1.14.9")
		if err != nil {
			t.Fatalf("GenerateSecretsBundle: %v", err)
		}
		enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, km, bundle)
		if err != nil {
			t.Fatalf("SealSecretsBundle: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `
			INSERT INTO clusters (
				id, name, endpoint, talos_version, kubernetes_version,
				secrets_bundle_enc, secrets_nonce, secrets_key_id,
				controlplane_selector_json, worker_selector_json,
				reconcile_policy, k8s_label_sync_json, kubeconfig_auth_json,
				created_at, updated_at
			) VALUES ('c-legacy', 'legacy-cluster', 'https://legacy.internal:6443', 'v1.14.9', 'v1.33.0',
				?, ?, ?, '{}', '{}', 'manual', '{}', '{}', ?, ?)`,
			enc, nonce, keyID, now, now); err != nil {
			t.Fatalf("insert legacy cluster: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `
			INSERT INTO machines (
				id, name, fqdn, provider_type, cluster_id, role, management_address,
				facts_json, auto_labels_json, manual_labels_json, managed_by, owner_ref,
				cluster_locked, provisioning_state, sync_status, applying_owner,
				desired_config_hash, applied_config_hash, observed_talos_version,
				observed_k8s_version, observed_schematic_id, created_at, updated_at
			) VALUES ('m-legacy', 'legacy-w1', '', 'generic', 'c-legacy', 'worker', '10.12.2.1',
				'{}', '{}', '{}', 'sigils', '', 0, 'enriched', 'out_of_sync', '',
				'sha384:legacy', 'sha384:legacy', '', '', '', ?, ?)`,
			now, now); err != nil {
			t.Fatalf("insert legacy machine: %v", err)
		}
		// Insert a pre-0003 operation WITHOUT machine_generations in progress_json.
		if _, err := rawDB.ExecContext(ctx, `
			INSERT INTO operations (
				id, kind, cluster_id, machine_ids_json, desired_config_hash, apply_mode,
				status, progress_json, created_at, updated_at
			) VALUES ('op-legacy', 'APPLY_CONFIG', 'c-legacy', '["m-legacy"]', 'sha384:legacy', 'NO_REBOOT',
				'RUNNING', '{"dry_run":false,"machine_states":{"m-legacy":"PENDING"}}', ?, ?)`,
			now, now); err != nil {
			t.Fatalf("insert legacy operation: %v", err)
		}
		if err := rawDB.Close(); err != nil {
			t.Fatalf("close rawDB: %v", err)
		}

		// Upgrade DB from 0002 -> 0003 via sqlite.Open.
		st, err := sqlite.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("sqlite.Open upgrade 0002->0003: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		celEng, err := inventory.NewCELEngine()
		if err != nil {
			t.Fatalf("NewCELEngine: %v", err)
		}
		exec := &spyExecutor{status: "RUNNING"}
		svcs := api.NewServices(api.Dependencies{
			Store:      st,
			KeyManager: km,
			CELEngine:  celEng,
			Executor:   exec,
		})
		srv := httptest.NewServer(api.NewMux(svcs))
		t.Cleanup(srv.Close)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		// Post-migration apply succeeds and advances operation_generation.
		postMigRes, err := talos.NewEngine(st, km).RenderMachineConfig(ctx, "m-legacy")
		if err != nil {
			t.Fatalf("RenderMachineConfig m-legacy: %v", err)
		}
		newOp, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
			MachineId: "m-legacy",
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ApplyMachineConfig post-migration: %v", err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       newOp.Msg.GetOperation().GetId(),
			MachineId:         "m-legacy",
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: postMigRes.DesiredConfigHash,
		})); err != nil {
			t.Fatalf("post-migration SUCCEEDED: %v", err)
		}

		// Delayed callback from pre-migration op-legacy (missing machine_generations) MUST be rejected.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       "op-legacy",
			MachineId:         "m-legacy",
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: "sha384:stale-legacy",
		})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("delayed legacy SUCCEEDED code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}

		after, err := st.GetMachine(ctx, "m-legacy")
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.AppliedConfigHash != postMigRes.DesiredConfigHash || after.DesiredConfigHash != postMigRes.DesiredConfigHash || after.SyncStatus != "in_sync" {
			t.Fatalf("legacy op overwrote post-migration machine: applied=%q desired=%q sync=%q",
				after.AppliedConfigHash, after.DesiredConfigHash, after.SyncStatus)
		}
	})
}

func TestLocalExecutorAcquiresOwnershipBeforeRenderingAndRejectsMidApplyDrift(t *testing.T) {
	ctx := context.Background()

	waitOpTerminal := func(t *testing.T, ops sigilsv1connect.OperationsServiceClient, opID string) *sigilsv1.Operation {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
			if err != nil {
				t.Fatalf("GetOperation(%s): %v", opID, err)
			}
			st := resp.Msg.GetOperation().GetStatus()
			if st == "SUCCEEDED" || st == "FAILED" || st == "CANCELLED" {
				return resp.Msg.GetOperation()
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("operation %s stuck non-terminal", opID)
		return nil
	}

	t.Run("label edit and drift sweep right before RUNNING are picked up by post-claim render", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		nodeClient := &recordingNodeClient{}
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "pre-run-drift",
			Endpoint:          "https://pre-run-drift.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "prd"},
			K8SLabelSync:      &sigilsv1.K8SLabelSyncConfig{Enabled: true},
			ReconcilePolicy:   "manual",
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cID := cResp.Msg.GetCluster().GetId()
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "prd-w1",
			ManagementAddress: "10.13.0.1",
			ManualLabels:      map[string]string{"env": "prd", "wave": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		var reconciler *local.ReconcileController
		var injected sync.Once
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			// Inject a label edit + controller drift sweep RIGHT BEFORE the RUNNING callback
			// is processed. Because runApplyConfig acquires ownership (RUNNING) BEFORE rendering,
			// the render that follows MUST observe wave=2 instead of obsolete wave=1.
			if ev.MachineID == mID && ev.Status == "RUNNING" {
				injected.Do(func() {
					if _, lErr := machines.SetMachineLabels(rCtx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
						MachineId:    mID,
						ManualLabels: map[string]string{"env": "prd", "wave": "2"},
					})); lErr != nil {
						t.Errorf("SetMachineLabels wave=2: %v", lErr)
					}
					if _, sErr := reconciler.ReconcileMachineOnce(rCtx, mID); sErr != nil {
						t.Errorf("ReconcileMachineOnce: %v", sErr)
					}
				})
			}
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		reconciler = local.NewReconcileController(st, talosEng, nodeClient, localExec)
		svcs.Operations.SetExecutor(localExec)

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "SUCCEEDED" {
			t.Fatalf("ReconcileCluster status = %q (err=%q), want SUCCEEDED", op.GetStatus(), op.GetErrorMessage())
		}

		wantRes, err := talosEng.RenderMachineConfig(ctx, mID)
		if err != nil {
			t.Fatalf("RenderMachineConfig wave=2: %v", err)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus != "in_sync" || after.AppliedConfigHash != wantRes.DesiredConfigHash || after.DesiredConfigHash != wantRes.DesiredConfigHash {
			t.Fatalf("expected wave=2 applied and in_sync: sync=%q applied=%q desired=%q want=%q",
				after.SyncStatus, after.AppliedConfigHash, after.DesiredConfigHash, wantRes.DesiredConfigHash)
		}
	})

	t.Run("mid-apply label edit prevents obsolete config from falsely marking machine in_sync", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		barrier := &barrierApplyNodeClient{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, barrier, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		svcs.Operations.SetExecutor(localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "mid-apply-edit",
			Endpoint:          "https://mid-apply-edit.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "mae"},
			K8SLabelSync:      &sigilsv1.K8SLabelSyncConfig{Enabled: true},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "mae-w1",
			ManagementAddress: "10.13.1.1",
			ManualLabels:      map[string]string{"env": "mae", "wave": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cResp.Msg.GetCluster().GetId(),
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		<-barrier.entered

		// Change labels WHILE ApplyConfiguration(wave=1) is in flight.
		if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
			MachineId:    mID,
			ManualLabels: map[string]string{"env": "mae", "wave": "2"},
		})); err != nil {
			t.Fatalf("SetMachineLabels wave=2: %v", err)
		}

		close(barrier.release)
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("operation status after mid-apply config drift = %q, want FAILED", op.GetStatus())
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus == "in_sync" || after.ApplyingOwner != "" {
			t.Fatalf("mid-apply drift should not mark machine in_sync or leave owner set: sync=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
		}
	})
}

type countingApplyNodeClient struct {
	recordingNodeClient
	applyCalls atomic.Int32
	resetCalls atomic.Int32
}

func (c *countingApplyNodeClient) ApplyConfiguration(context.Context, string, []byte, local.ApplyOptions) (*local.ApplyOutcome, error) {
	c.applyCalls.Add(1)
	return &local.ApplyOutcome{Message: "ok"}, nil
}

func (c *countingApplyNodeClient) Reset(context.Context, string, []byte, bool) error {
	c.resetCalls.Add(1)
	return nil
}

func TestLocalExecutorSafetyAcrossDeletionLabelMoveReassignmentPatchAndEndpointDrift(t *testing.T) {
	ctx := context.Background()

	waitOpTerminal := func(t *testing.T, ops sigilsv1connect.OperationsServiceClient, opID string) *sigilsv1.Operation {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
			if err != nil {
				t.Fatalf("GetOperation(%s): %v", opID, err)
			}
			st := resp.Msg.GetOperation().GetStatus()
			if st == "SUCCEEDED" || st == "FAILED" || st == "CANCELLED" {
				return resp.Msg.GetOperation()
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for operation %s to reach terminal state", opID)
		return nil
	}

	reportTo := func(svcs *api.Services) local.ProgressReporter {
		return func(rCtx context.Context, ev *local.ProgressUpdate) error {
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		}
	}

	t.Run("machine deletion right after RUNNING fails cleanly without panicking", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		nodeClient := &countingApplyNodeClient{}

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "del-after-running",
			Endpoint:          "https://del-after-running.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "del"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "del-w1",
			ManagementAddress: "10.14.0.1",
			ManualLabels:      map[string]string{"env": "del"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		var deleted sync.Once
		baseReport := reportTo(svcs)
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			err := baseReport(rCtx, ev)
			if err == nil && ev.MachineID == mID && ev.Status == "RUNNING" {
				deleted.Do(func() {
					if _, dErr := machines.DeleteMachine(rCtx, connect.NewRequest(&sigilsv1.DeleteMachineRequest{Id: mID})); dErr != nil {
						t.Errorf("DeleteMachine: %v", dErr)
					}
				})
			}
			return err
		})
		svcs.Operations.SetExecutor(localExec)

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cResp.Msg.GetCluster().GetId(),
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("operation status after deletion = %q, want FAILED", op.GetStatus())
		}
		if got := nodeClient.applyCalls.Load(); got != 0 {
			t.Fatalf("ApplyConfiguration called %d times for deleted machine, want 0", got)
		}
	})

	t.Run("label-based local MoveMachine succeeds and synchronizes operation generation", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		nodeClient := &countingApplyNodeClient{}
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, reportTo(svcs))
		svcs.Operations.SetExecutor(localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "move-src",
			Endpoint:          "https://move-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"cluster": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "move-dst",
			Endpoint:          "https://move-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"cluster": "dst"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		dstID := dstResp.Msg.GetCluster().GetId()
		_ = srcResp

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "move-label-w1",
			ManagementAddress: "10.14.1.1",
			ManualLabels:      map[string]string{"cluster": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:           mID,
			UpdatedManualLabels: map[string]string{"cluster": "dst"},
		}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}
		op := waitOpTerminal(t, ops, moveResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "SUCCEEDED" {
			t.Fatalf("label-based local MoveMachine status = %q (err=%q), want SUCCEEDED", op.GetStatus(), op.GetErrorMessage())
		}
		if gotReset, gotApply := nodeClient.resetCalls.Load(), nodeClient.applyCalls.Load(); gotReset != 1 || gotApply != 1 {
			t.Fatalf("expected 1 reset + 1 destination apply, got reset=%d apply=%d", gotReset, gotApply)
		}
		wantDestRes, err := talosEng.RenderMachineConfig(ctx, mID)
		if err != nil {
			t.Fatalf("RenderMachineConfig dst: %v", err)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != dstID {
			t.Fatalf("machine cluster = %v, want %q", after.ClusterID, dstID)
		}
		if after.SyncStatus != "in_sync" || after.ApplyingOwner != "" || after.AppliedConfigHash != wantDestRes.DesiredConfigHash || after.DesiredConfigHash != wantDestRes.DesiredConfigHash {
			t.Fatalf("moved machine state unexpected: sync=%q owner=%q applied=%q desired=%q want=%q",
				after.SyncStatus, after.ApplyingOwner, after.AppliedConfigHash, after.DesiredConfigHash, wantDestRes.DesiredConfigHash)
		}
	})

	t.Run("reassignment right after RUNNING aborts before ApplyConfiguration", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		nodeClient := &countingApplyNodeClient{}

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "reassign-src",
			Endpoint:          "https://reassign-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"pool": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "reassign-dst",
			Endpoint:          "https://reassign-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"pool": "dst"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "reassign-w1",
			ManagementAddress: "10.14.2.1",
			ManualLabels:      map[string]string{"pool": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		var reassigned sync.Once
		baseReport := reportTo(svcs)
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			err := baseReport(rCtx, ev)
			if err == nil && ev.MachineID == mID && ev.Status == "RUNNING" {
				reassigned.Do(func() {
					if _, lErr := machines.SetMachineLabels(rCtx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
						MachineId:    mID,
						ManualLabels: map[string]string{"pool": "dst"},
					})); lErr != nil {
						t.Errorf("SetMachineLabels dst: %v", lErr)
					}
				})
			}
			return err
		})
		svcs.Operations.SetExecutor(localExec)

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: srcID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster src: %v", err)
		}
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("source reconciliation status after reassignment = %q, want FAILED", op.GetStatus())
		}
		if got := nodeClient.applyCalls.Load(); got != 0 {
			t.Fatalf("source reconciliation called ApplyConfiguration %d times after reassignment, want 0", got)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != dstID {
			t.Fatalf("machine cluster = %v, want %q", after.ClusterID, dstID)
		}
		if after.SyncStatus == "in_sync" {
			t.Fatalf("reassigned destination machine must not be marked in_sync by stale source reconciliation")
		}
	})

	t.Run("invalid patch introduced during apply fails post-apply verification", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		barrier := &barrierApplyNodeClient{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, barrier, reportTo(svcs))
		svcs.Operations.SetExecutor(localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		patches := sigilsv1connect.NewPatchServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "bad-patch-during-apply",
			Endpoint:          "https://bad-patch-during-apply.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "badpatch"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cID := cResp.Msg.GetCluster().GetId()
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "bp-w1",
			ProviderType:      "container",
			ManagementAddress: "10.14.3.1",
			ManualLabels:      map[string]string{"env": "badpatch"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		<-barrier.entered

		// Bind a container-invalid patch while ApplyConfiguration is in flight so post-apply
		// RenderMachineConfig fails validation.
		pResp, err := patches.CreatePatch(ctx, connect.NewRequest(&sigilsv1.CreatePatchRequest{
			Name:       "invalid-container-dns-forward",
			Format:     "strategic",
			RenderMode: "static",
			Stage:      "all",
			Content:    "machine:\n  features:\n    hostDNS:\n      enabled: true\n      forwardKubeDNSToHost: false\n",
		}))
		if err != nil {
			t.Fatalf("CreatePatch: %v", err)
		}
		if _, err := patches.CreatePatchBinding(ctx, connect.NewRequest(&sigilsv1.CreatePatchBindingRequest{
			PatchId:    pResp.Msg.GetPatch().GetId(),
			ScopeKind:  "cluster",
			ClusterId:  cID,
			TargetRole: "all",
			Priority:   10,
		})); err != nil {
			t.Fatalf("CreatePatchBinding: %v", err)
		}

		close(barrier.release)
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("operation status after invalid mid-apply patch = %q, want FAILED", op.GetStatus())
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus == "in_sync" || after.ApplyingOwner != "" {
			t.Fatalf("invalid post-apply render must not mark machine in_sync or leave owner: sync=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
		}
	})

	t.Run("management_address drift during apply fails post-apply verification", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		barrier := &barrierApplyNodeClient{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, barrier, reportTo(svcs))
		svcs.Operations.SetExecutor(localExec)

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "addr-drift-apply",
			Endpoint:          "https://addr-drift-apply.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "addrdrift"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "ad-w1",
			ManagementAddress: "10.14.4.1",
			ManualLabels:      map[string]string{"env": "addrdrift"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cResp.Msg.GetCluster().GetId(),
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}
		<-barrier.entered

		// Change management_address WHILE ApplyConfiguration(10.14.4.1) is in flight.
		if _, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
			Id:                mID,
			ManagementAddress: "10.14.4.99",
		})); err != nil {
			t.Fatalf("UpdateMachine management_address: %v", err)
		}

		close(barrier.release)
		op := waitOpTerminal(t, ops, opResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("operation status after management_address drift = %q, want FAILED", op.GetStatus())
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ManagementAddress != "10.14.4.99" {
			t.Fatalf("management_address = %q, want 10.14.4.99", after.ManagementAddress)
		}
		if after.SyncStatus == "in_sync" || after.ApplyingOwner != "" {
			t.Fatalf("new management endpoint must not be marked in_sync or left owned: sync=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
		}
	})
}

type hookWaitMaintNodeClient struct {
	countingApplyNodeClient
	onWaitMaint func(ctx context.Context, addr string)
}

func (h *hookWaitMaintNodeClient) WaitMaintenanceReady(ctx context.Context, addr string, _ time.Duration) error {
	if h.onWaitMaint != nil {
		h.onWaitMaint(ctx, addr)
	}
	return nil
}

func TestDestructiveOperationsPinEndpointDestinationAndOwnership(t *testing.T) {
	ctx := context.Background()

	waitOpTerminal := func(t *testing.T, ops sigilsv1connect.OperationsServiceClient, opID string) *sigilsv1.Operation {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := ops.GetOperation(ctx, connect.NewRequest(&sigilsv1.GetOperationRequest{Id: opID}))
			if err != nil {
				t.Fatalf("GetOperation(%s): %v", opID, err)
			}
			st := resp.Msg.GetOperation().GetStatus()
			if st == "SUCCEEDED" || st == "FAILED" || st == "CANCELLED" {
				return resp.Msg.GetOperation()
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for operation %s to reach terminal state", opID)
		return nil
	}

	reportTo := func(svcs *api.Services) local.ProgressReporter {
		return func(rCtx context.Context, ev *local.ProgressUpdate) error {
			_, err := svcs.Operations.ReportOperationProgress(rCtx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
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
		}
	}

	t.Run("MoveMachine pins verified endpoint across maintenance wait and refuses drifted address", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "pin-move-src",
			Endpoint:          "https://pin-move-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"pin": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "pin-move-dst",
			Endpoint:          "https://pin-move-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"pin": "dst"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "pin-w1",
			ManagementAddress: "10.9.2.1",
			ManualLabels:      map[string]string{"pin": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		nodeClient := &hookWaitMaintNodeClient{
			onWaitMaint: func(wCtx context.Context, addr string) {
				if addr != "10.9.2.1" {
					t.Errorf("WaitMaintenanceReady addr = %q, want 10.9.2.1", addr)
				}
				// Change management_address during maintenance wait; move MUST NOT push to 10.9.2.11!
				if _, uErr := machines.UpdateMachine(wCtx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
					Id:                mID,
					ManagementAddress: "10.9.2.11",
				})); uErr != nil {
					t.Errorf("UpdateMachine addr: %v", uErr)
				}
			},
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, reportTo(svcs))
		svcs.Operations.SetExecutor(localExec)

		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:       mID,
			TargetClusterId: dstID,
			TargetRole:      "worker",
		}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}
		op := waitOpTerminal(t, ops, moveResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("MoveMachine status after endpoint drift = %q, want FAILED", op.GetStatus())
		}
		if gotReset, gotApply := nodeClient.resetCalls.Load(), nodeClient.applyCalls.Load(); gotReset != 1 || gotApply != 0 {
			t.Fatalf("expected 1 reset and 0 destination applies after endpoint drift, got reset=%d apply=%d", gotReset, gotApply)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != srcID {
			t.Fatalf("machine cluster = %v, want unchanged source %q", after.ClusterID, srcID)
		}
		if after.SyncStatus == "in_sync" || after.ApplyingOwner != "" {
			t.Fatalf("unexpected machine state after failed move: sync=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
		}
	})

	t.Run("label-based local MoveMachine rejects secondary label drift to unintended cluster C", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cAResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "drift-cluster-a",
			Endpoint:          "https://drift-a.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "a"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster A: %v", err)
		}
		cBResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "drift-cluster-b",
			Endpoint:          "https://drift-b.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "b", "tier": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster B: %v", err)
		}
		if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "drift-cluster-c",
			Endpoint:          "https://drift-c.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "b", "tier": "2"},
		})); err != nil {
			t.Fatalf("CreateCluster C: %v", err)
		}
		cAID := cAResp.Msg.GetCluster().GetId()
		cBID := cBResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "drift-label-w1",
			ManagementAddress: "10.9.4.1",
			ManualLabels:      map[string]string{"env": "a", "tier": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		nodeClient := &hookWaitMaintNodeClient{
			onWaitMaint: func(wCtx context.Context, _ string) {
				// Change secondary label tier=1 -> tier=2 while staying in cluster A.
				// Merging updated_manual_labels {env: b} would now match cluster C instead of B!
				if _, lErr := machines.SetMachineLabels(wCtx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
					MachineId:    mID,
					ManualLabels: map[string]string{"env": "a", "tier": "2"},
				})); lErr != nil {
					t.Errorf("SetMachineLabels tier=2: %v", lErr)
				}
			},
		}
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, reportTo(svcs))
		svcs.Operations.SetExecutor(localExec)

		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:           mID,
			TargetClusterId:     cBID,
			UpdatedManualLabels: map[string]string{"env": "b"},
		}))
		if err != nil {
			t.Fatalf("MoveMachine A->B: %v", err)
		}
		op := waitOpTerminal(t, ops, moveResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("MoveMachine status after secondary label drift = %q, want FAILED", op.GetStatus())
		}
		if gotApply := nodeClient.applyCalls.Load(); gotApply != 0 {
			t.Fatalf("unintended cluster C config was applied (%d calls), want 0", gotApply)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != cAID {
			t.Fatalf("machine cluster = %v, want rolled-back source cluster A %q", after.ClusterID, cAID)
		}
		if after.ManualLabels["env"] != "a" {
			t.Fatalf("rolled-back machine labels = %v, want env=a", after.ManualLabels)
		}
	})

	t.Run("remote maintenance_ready callback rejects secondary label drift to unintended cluster C", func(t *testing.T) {
		exec := &spyExecutor{}
		st, _, srv, _ := newTestControlPlane(t, exec)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cAResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "rem-drift-a",
			Endpoint:          "https://rem-drift-a.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "ra"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster A: %v", err)
		}
		cBResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "rem-drift-b",
			Endpoint:          "https://rem-drift-b.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "rb", "tier": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster B: %v", err)
		}
		if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "rem-drift-c",
			Endpoint:          "https://rem-drift-c.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "rb", "tier": "2"},
		})); err != nil {
			t.Fatalf("CreateCluster C: %v", err)
		}
		cAID := cAResp.Msg.GetCluster().GetId()
		cBID := cBResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "rem-drift-w1",
			ManagementAddress: "10.9.5.1",
			ManualLabels:      map[string]string{"env": "ra", "tier": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:           mID,
			TargetClusterId:     cBID,
			UpdatedManualLabels: map[string]string{"env": "rb"},
		}))
		if err != nil {
			t.Fatalf("MoveMachine A->B: %v", err)
		}
		moveOpID := moveResp.Msg.GetOperation().GetId()

		// Mutate secondary label while staying in A so merging {env: rb} would resolve to C.
		if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
			MachineId:    mID,
			ManualLabels: map[string]string{"env": "ra", "tier": "2"},
		})); err != nil {
			t.Fatalf("SetMachineLabels tier=2: %v", err)
		}

		_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: moveOpID,
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "maintenance_ready",
		}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("maintenance_ready with drifted destination code = %v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != cAID {
			t.Fatalf("machine cluster = %v, want unchanged source A %q", after.ClusterID, cAID)
		}
		if after.ManualLabels["env"] != "ra" {
			t.Fatalf("machine labels mutated on rejected commit: %v", after.ManualLabels)
		}
	})

	t.Run("concurrent cluster_locked=true after RUNNING blocks unforced MoveMachine (S-0005 R3)", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		nodeClient := &countingApplyNodeClient{}

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "lock-move-src",
			Endpoint:          "https://lock-move-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"lk": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "lock-move-dst",
			Endpoint:          "https://lock-move-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"lk": "dst"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "lock-move-w1",
			ManagementAddress: "10.9.6.1",
			ManualLabels:      map[string]string{"lk": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		var locked sync.Once
		baseReport := reportTo(svcs)
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			err := baseReport(rCtx, ev)
			if err == nil && ev.MachineID == mID && ev.Status == "RUNNING" {
				locked.Do(func() {
					lockTrue := true
					if _, uErr := machines.UpdateMachine(rCtx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
						Id:            mID,
						ClusterLocked: &lockTrue,
					})); uErr != nil {
						t.Errorf("UpdateMachine cluster_locked=true: %v", uErr)
					}
				})
			}
			return err
		})
		svcs.Operations.SetExecutor(localExec)

		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:       mID,
			TargetClusterId: dstID,
			TargetRole:      "worker",
			Force:           false,
		}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}
		op := waitOpTerminal(t, ops, moveResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("unforced MoveMachine status after cluster_locked=true = %q, want FAILED", op.GetStatus())
		}
		if gotReset, gotApply := nodeClient.resetCalls.Load(), nodeClient.applyCalls.Load(); gotReset != 0 || gotApply != 0 {
			t.Fatalf("locked machine must not be reset or provisioned: reset=%d apply=%d", gotReset, gotApply)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != srcID || !after.ClusterLocked || after.ApplyingOwner != "" {
			t.Fatalf("machine state after blocked locked move: cluster=%v locked=%v owner=%q", after.ClusterID, after.ClusterLocked, after.ApplyingOwner)
		}
	})

	t.Run("DecommissionMachine aborts before Reset when management_address changes after RUNNING", func(t *testing.T) {
		st, km, srv, svcs := newTestControlPlane(t, nil)
		talosEng := talos.NewEngine(st, km)
		nodeClient := &countingApplyNodeClient{}

		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "decomm-addr-drift",
			Endpoint:          "https://decomm-addr-drift.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"dc": "drift"},
		})); err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "decomm-w1",
			ManagementAddress: "10.9.3.1",
			ManualLabels:      map[string]string{"dc": "drift"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		var drifted sync.Once
		baseReport := reportTo(svcs)
		localExec := local.NewExecutor(st, km, nil, talosEng, nodeClient, func(rCtx context.Context, ev *local.ProgressUpdate) error {
			err := baseReport(rCtx, ev)
			if err == nil && ev.MachineID == mID && ev.Status == "RUNNING" {
				drifted.Do(func() {
					if _, uErr := machines.UpdateMachine(rCtx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
						Id:                mID,
						ManagementAddress: "10.9.3.99",
					})); uErr != nil {
						t.Errorf("UpdateMachine addr: %v", uErr)
					}
				})
			}
			return err
		})
		svcs.Operations.SetExecutor(localExec)

		decommResp, err := ops.DecommissionMachine(ctx, connect.NewRequest(&sigilsv1.DecommissionMachineRequest{
			MachineId: mID,
		}))
		if err != nil {
			t.Fatalf("DecommissionMachine: %v", err)
		}
		op := waitOpTerminal(t, ops, decommResp.Msg.GetOperation().GetId())
		if op.GetStatus() != "FAILED" {
			t.Fatalf("DecommissionMachine status after endpoint drift = %q, want FAILED", op.GetStatus())
		}
		if gotReset := nodeClient.resetCalls.Load(); gotReset != 0 {
			t.Fatalf("DecommissionMachine reset stale endpoint (%d calls), want 0", gotReset)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ManagementAddress != "10.9.3.99" || after.SyncStatus == "in_sync" || after.ApplyingOwner != "" {
			t.Fatalf("machine state after aborted decommission: addr=%q sync=%q owner=%q", after.ManagementAddress, after.SyncStatus, after.ApplyingOwner)
		}
	})
}

func TestCallbackCorrectnessAndFreshnessGuards(t *testing.T) {
	ctx := context.Background()

	t.Run("delayed SUCCEEDED does not overwrite newer desired hash from label edit + controller sweep", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, km, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		talosEng := talos.NewEngine(st, km)
		reconciler := local.NewReconcileController(st, talosEng, &recordingNodeClient{}, nil)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "delayed-hash-c",
			Endpoint:          "https://delayed-hash-c.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"env": "dh"},
			K8SLabelSync:      &sigilsv1.K8SLabelSyncConfig{Enabled: true},
			ReconcilePolicy:   "manual",
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "dh-w1",
			ManagementAddress: "10.15.0.1",
			ManualLabels:      map[string]string{"env": "dh", "wave": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		resV1, err := talosEng.RenderMachineConfig(ctx, mID)
		if err != nil {
			t.Fatalf("RenderMachineConfig v1: %v", err)
		}
		opResp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cResp.Msg.GetCluster().GetId(),
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster: %v", err)
		}

		// Concurrent label edit + controller sweep establishes a newer desired hash without
		// advancing operation_generation.
		if _, err := machines.SetMachineLabels(ctx, connect.NewRequest(&sigilsv1.SetMachineLabelsRequest{
			MachineId:    mID,
			ManualLabels: map[string]string{"env": "dh", "wave": "2"},
		})); err != nil {
			t.Fatalf("SetMachineLabels wave=2: %v", err)
		}
		if _, err := reconciler.ReconcileMachineOnce(ctx, mID); err != nil {
			t.Fatalf("ReconcileMachineOnce: %v", err)
		}
		resV2, err := talosEng.RenderMachineConfig(ctx, mID)
		if err != nil {
			t.Fatalf("RenderMachineConfig v2: %v", err)
		}
		if resV1.DesiredConfigHash == resV2.DesiredConfigHash {
			t.Fatalf("expected distinct hashes for wave=1 and wave=2")
		}

		// Delayed SUCCEEDED with obsolete wave=1 hash MUST NOT restore wave=1 as desired or in_sync.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       opResp.Msg.GetOperation().GetId(),
			MachineId:         mID,
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: resV1.DesiredConfigHash,
		})); err != nil {
			t.Fatalf("ReportOperationProgress: %v", err)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.AppliedConfigHash != resV1.DesiredConfigHash {
			t.Fatalf("applied_config_hash = %q, want %q", after.AppliedConfigHash, resV1.DesiredConfigHash)
		}
		if after.DesiredConfigHash != resV2.DesiredConfigHash {
			t.Fatalf("desired_config_hash = %q, want newer %q (obsolete %q)", after.DesiredConfigHash, resV2.DesiredConfigHash, resV1.DesiredConfigHash)
		}
		if after.SyncStatus != "out_of_sync" {
			t.Fatalf("sync_status = %q, want out_of_sync", after.SyncStatus)
		}
	})

	t.Run("MOVE_MACHINE rejects SUCCEEDED before membership_committed", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		srcResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "precommit-src",
			Endpoint:          "https://precommit-src.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"pc": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster src: %v", err)
		}
		dstResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "precommit-dst",
			Endpoint:          "https://precommit-dst.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"pc": "dst"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster dst: %v", err)
		}
		srcID := srcResp.Msg.GetCluster().GetId()
		dstID := dstResp.Msg.GetCluster().GetId()

		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "pc-w1",
			ManagementAddress: "10.15.1.1",
			ManualLabels:      map[string]string{"pc": "src"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		moveResp, err := ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{
			MachineId:       mID,
			TargetClusterId: dstID,
			TargetRole:      "worker",
		}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}
		moveOpID := moveResp.Msg.GetOperation().GetId()

		// Attempt to report SUCCEEDED without ever committing destination membership.
		_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: moveOpID,
			MachineId:   mID,
			Status:      "SUCCEEDED",
			Step:        "move_machine",
		}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("MOVE_MACHINE SUCCEEDED before membership_committed code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ClusterID == nil || *after.ClusterID != srcID || after.SyncStatus == "in_sync" {
			t.Fatalf("pre-commit SUCCEEDED mutated machine: cluster=%v sync=%q", after.ClusterID, after.SyncStatus)
		}
	})

	t.Run("DECOMMISSION_MACHINE completion callback rejects drifted replacement management_address", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		if _, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "decomm-cb-c",
			Endpoint:          "https://decomm-cb-c.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"dcb": "1"},
		})); err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "dcb-w1",
			ManagementAddress: "10.15.2.1",
			ManualLabels:      map[string]string{"dcb": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		decommResp, err := ops.DecommissionMachine(ctx, connect.NewRequest(&sigilsv1.DecommissionMachineRequest{
			MachineId: mID,
		}))
		if err != nil {
			t.Fatalf("DecommissionMachine: %v", err)
		}

		// Replace management_address before completion callback arrives.
		if _, err := machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{
			Id:                mID,
			ManagementAddress: "10.15.2.99",
		})); err != nil {
			t.Fatalf("UpdateMachine addr: %v", err)
		}

		_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: decommResp.Msg.GetOperation().GetId(),
			MachineId:   mID,
			Status:      "SUCCEEDED",
			Step:        "DECOMMISSION_MACHINE",
		}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("decommission SUCCEEDED after endpoint drift code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus == "in_sync" {
			t.Fatalf("replacement endpoint 10.15.2.99 must NOT be marked in_sync")
		}
	})

	t.Run("UpgradeKubernetes captures machine_generations so per-machine callbacks succeed after prior apply", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, km, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "k8s-upg-gen",
			Endpoint:          "https://k8s-upg-gen.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"k8s": "upg"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cID := cResp.Msg.GetCluster().GetId()
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "k8s-w1",
			ManagementAddress: "10.15.3.1",
			ManualLabels:      map[string]string{"k8s": "upg"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()
		if mRec, err := st.GetMachine(ctx, mID); err != nil {
			t.Fatalf("GetMachine: %v", err)
		} else {
			mRec.ObservedTalosVersion = "v1.14.9"
			if err := st.UpdateMachine(ctx, mRec); err != nil {
				t.Fatalf("UpdateMachine observed Talos: %v", err)
			}
		}

		// Complete a prior ApplyMachineConfig so m.OperationGeneration > 0.
		rendered, err := talos.NewEngine(st, km).RenderMachineConfig(ctx, mID)
		if err != nil {
			t.Fatalf("RenderMachineConfig: %v", err)
		}
		applyResp, err := ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{
			MachineId: mID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ApplyMachineConfig: %v", err)
		}
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       applyResp.Msg.GetOperation().GetId(),
			MachineId:         mID,
			Status:            "SUCCEEDED",
			Step:              "apply_config",
			AppliedConfigHash: rendered.DesiredConfigHash,
		})); err != nil {
			t.Fatalf("ApplyMachineConfig SUCCEEDED: %v", err)
		}

		// Dispatch UpgradeKubernetes and report per-machine RUNNING + SUCCEEDED.
		upgResp, err := ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{
			ClusterId:        cID,
			TargetK8SVersion: "v1.34.0", Hold: true}))
		if err != nil {
			t.Fatalf("UpgradeKubernetes: %v", err)
		}
		upgOpID := upgResp.Msg.GetOperation().GetId()

		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId: upgOpID,
			MachineId:   mID,
			Status:      "RUNNING",
			Step:        "upgrade_k8s",
		})); err != nil {
			t.Fatalf("UpgradeKubernetes per-machine RUNNING failed: %v", err)
		}
		doneResp, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:        upgOpID,
			MachineId:          mID,
			Status:             "SUCCEEDED",
			Step:               "upgrade_k8s",
			ObservedK8SVersion: "v1.34.0",
		}))
		if err != nil {
			t.Fatalf("UpgradeKubernetes per-machine SUCCEEDED failed: %v", err)
		}
		if doneResp.Msg.GetOperation().GetStatus() != "SUCCEEDED" {
			t.Fatalf("UpgradeKubernetes status = %q, want SUCCEEDED", doneResp.Msg.GetOperation().GetStatus())
		}
		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ObservedK8sVersion != "v1.34.0" {
			t.Fatalf("observed_k8s_version = %q, want v1.34.0", after.ObservedK8sVersion)
		}
	})

	t.Run("stale observation-only callbacks are rejected and cannot overwrite newer observed versions", func(t *testing.T) {
		exec := &spyExecutor{status: "RUNNING"}
		st, _, srv, svcs := newTestControlPlane(t, exec)
		svcs.Operations.SetRemoteExecutor(true)
		clusters := sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL)
		machines := sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL)
		ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

		cResp, err := clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              "obs-fresh-c",
			Endpoint:          "https://obs-fresh-c.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"obs": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cID := cResp.Msg.GetCluster().GetId()
		mResp, err := machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              "obs-w1",
			ManagementAddress: "10.15.4.1",
			ManualLabels:      map[string]string{"obs": "1"},
		}))
		if err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		mID := mResp.Msg.GetMachine().GetId()

		op1Resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster op1: %v", err)
		}
		op2Resp, err := ops.ReconcileCluster(ctx, connect.NewRequest(&sigilsv1.ReconcileClusterRequest{
			ClusterId: cID,
			ApplyMode: "NO_REBOOT",
		}))
		if err != nil {
			t.Fatalf("ReconcileCluster op2: %v", err)
		}

		// Newer op2 completes with newer observed versions and schematic ID.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:          op2Resp.Msg.GetOperation().GetId(),
			MachineId:            mID,
			Status:               "SUCCEEDED",
			Step:                 "upgrade_talos",
			ObservedTalosVersion: "v1.15.0",
			ObservedK8SVersion:   "v1.34.0",
			ObservedSchematicId:  "schem-new",
		})); err != nil {
			t.Fatalf("op2 SUCCEEDED: %v", err)
		}

		// Stale observation-only callback (empty status, no applied hash) from older op1 MUST be rejected.
		_, err = ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:          op1Resp.Msg.GetOperation().GetId(),
			MachineId:            mID,
			Status:               "",
			Step:                 "observe",
			ObservedTalosVersion: "v1.13.0",
			ObservedK8SVersion:   "v1.32.0",
			ObservedSchematicId:  "schem-old",
		}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("stale observation-only callback code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}

		// Stale FAILED callback carrying old observations may finalize op1 but MUST NOT overwrite machine versions.
		if _, err := ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:          op1Resp.Msg.GetOperation().GetId(),
			MachineId:            mID,
			Status:               "FAILED",
			Step:                 "observe",
			ObservedTalosVersion: "v1.13.0",
			ObservedK8SVersion:   "v1.32.0",
			ObservedSchematicId:  "schem-old",
		})); err != nil {
			t.Fatalf("stale FAILED callback: %v", err)
		}

		after, err := st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.ObservedTalosVersion != "v1.15.0" || after.ObservedK8sVersion != "v1.34.0" || after.ObservedSchematicID != "schem-new" {
			t.Fatalf("stale callback overwrote observed versions: talos=%q k8s=%q schem=%q",
				after.ObservedTalosVersion, after.ObservedK8sVersion, after.ObservedSchematicID)
		}
	})
}

func TestCallbackOwnershipEndpointAndCompletionGuards(t *testing.T) {
	ctx := context.Background()

	type env struct {
		st       store.Store
		km       sigilscrypto.KeyManager
		clusters sigilsv1connect.ClusterServiceClient
		machines sigilsv1connect.MachineServiceClient
		ops      sigilsv1connect.OperationsServiceClient
	}
	newEnv := func(t *testing.T) *env {
		t.Helper()
		st, km, srv, svcs := newTestControlPlane(t, &spyExecutor{status: "RUNNING"})
		svcs.Operations.SetRemoteExecutor(true)
		return &env{
			st:       st,
			km:       km,
			clusters: sigilsv1connect.NewClusterServiceClient(srv.Client(), srv.URL),
			machines: sigilsv1connect.NewMachineServiceClient(srv.Client(), srv.URL),
			ops:      sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL),
		}
	}
	createCluster := func(t *testing.T, e *env, name string, sel map[string]string) string {
		t.Helper()
		resp, err := e.clusters.CreateCluster(ctx, connect.NewRequest(&sigilsv1.CreateClusterRequest{
			Name:              name,
			Endpoint:          "https://" + name + ".internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    sel,
		}))
		if err != nil {
			t.Fatalf("CreateCluster %s: %v", name, err)
		}
		return resp.Msg.GetCluster().GetId()
	}
	createMachine := func(t *testing.T, e *env, name, addr string, labels map[string]string) string {
		t.Helper()
		resp, err := e.machines.CreateMachine(ctx, connect.NewRequest(&sigilsv1.CreateMachineRequest{
			Name:              name,
			ManagementAddress: addr,
			ManualLabels:      labels,
		}))
		if err != nil {
			t.Fatalf("CreateMachine %s: %v", name, err)
		}
		return resp.Msg.GetMachine().GetId()
	}
	report := func(e *env, opID, mID, status, step, hash string) (*sigilsv1.Operation, error) {
		resp, err := e.ops.ReportOperationProgress(ctx, connect.NewRequest(&sigilsv1.ReportOperationProgressRequest{
			OperationId:       opID,
			MachineId:         mID,
			Status:            status,
			Step:              step,
			AppliedConfigHash: hash,
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetOperation(), nil
	}

	t.Run("apply completion rejects endpoint replaced between RUNNING and SUCCEEDED", func(t *testing.T) {
		e := newEnv(t)
		createCluster(t, e, "apply-ep-c", map[string]string{"aep": "1"})
		mID := createMachine(t, e, "aep-w1", "10.16.0.1", map[string]string{"aep": "1"})
		rendered, err := talos.NewEngine(e.st, e.km).RenderMachineConfig(ctx, mID)
		if err != nil {
			t.Fatalf("RenderMachineConfig: %v", err)
		}
		applyResp, err := e.ops.ApplyMachineConfig(ctx, connect.NewRequest(&sigilsv1.ApplyMachineConfigRequest{MachineId: mID, ApplyMode: "NO_REBOOT"}))
		if err != nil {
			t.Fatalf("ApplyMachineConfig: %v", err)
		}
		opID := applyResp.Msg.GetOperation().GetId()
		if _, err := report(e, opID, mID, "RUNNING", "apply_config", ""); err != nil {
			t.Fatalf("RUNNING claim: %v", err)
		}
		// Replacement node takes over the machine record; the rendered hash is unchanged.
		if _, err := e.machines.UpdateMachine(ctx, connect.NewRequest(&sigilsv1.UpdateMachineRequest{Id: mID, ManagementAddress: "10.16.0.99"})); err != nil {
			t.Fatalf("UpdateMachine addr: %v", err)
		}
		if _, err := report(e, opID, mID, "SUCCEEDED", "apply_config", rendered.DesiredConfigHash); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("SUCCEEDED after endpoint replacement code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		after, err := e.st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus == "in_sync" || after.AppliedConfigHash == rendered.DesiredConfigHash {
			t.Fatalf("replacement endpoint marked applied: sync=%q applied=%q", after.SyncStatus, after.AppliedConfigHash)
		}
	})

	t.Run("unforced decommission completion rejected after cluster_locked becomes true", func(t *testing.T) {
		e := newEnv(t)
		createCluster(t, e, "decomm-lock-c", map[string]string{"dlk": "1"})
		mID := createMachine(t, e, "dlk-w1", "10.16.1.1", map[string]string{"dlk": "1"})
		decommResp, err := e.ops.DecommissionMachine(ctx, connect.NewRequest(&sigilsv1.DecommissionMachineRequest{MachineId: mID}))
		if err != nil {
			t.Fatalf("DecommissionMachine: %v", err)
		}
		m, err := e.st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		m.ClusterLocked = true
		if err := e.st.UpdateMachine(ctx, m); err != nil {
			t.Fatalf("lock machine: %v", err)
		}
		opID := decommResp.Msg.GetOperation().GetId()
		if _, err := report(e, opID, mID, "RUNNING", "decommission", ""); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("unforced decommission RUNNING on locked machine code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		if _, err := report(e, opID, mID, "SUCCEEDED", "DECOMMISSION_MACHINE", ""); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("unforced decommission SUCCEEDED on locked machine code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		after, err := e.st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if after.SyncStatus == "in_sync" {
			t.Fatalf("locked machine marked in_sync by unforced decommission")
		}
	})

	t.Run("decommission claim rejected after ownership was released", func(t *testing.T) {
		e := newEnv(t)
		createCluster(t, e, "decomm-rel-c", map[string]string{"drl": "1"})
		mID := createMachine(t, e, "drl-w1", "10.16.2.1", map[string]string{"drl": "1"})
		decommResp, err := e.ops.DecommissionMachine(ctx, connect.NewRequest(&sigilsv1.DecommissionMachineRequest{MachineId: mID}))
		if err != nil {
			t.Fatalf("DecommissionMachine: %v", err)
		}
		m, err := e.st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		m.SyncStatus = "in_sync"
		m.ApplyingOwner = ""
		if err := e.st.UpdateMachine(ctx, m); err != nil {
			t.Fatalf("release machine: %v", err)
		}
		if _, err := report(e, decommResp.Msg.GetOperation().GetId(), mID, "RUNNING", "decommission", ""); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("decommission RUNNING without held ownership code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
	})

	t.Run("UpgradeKubernetes op-level SUCCEEDED waits for started machines and never strands ownership", func(t *testing.T) {
		e := newEnv(t)
		cID := createCluster(t, e, "k8s-strand-c", map[string]string{"kst": "1"})
		mID := createMachine(t, e, "kst-w1", "10.16.3.1", map[string]string{"kst": "1"})
		mIdle := createMachine(t, e, "kst-w2", "10.16.3.2", map[string]string{"kst": "1"})
		for _, id := range []string{mID, mIdle} {
			mRec, err := e.st.GetMachine(ctx, id)
			if err != nil {
				t.Fatalf("GetMachine %s: %v", id, err)
			}
			mRec.ObservedTalosVersion = "v1.14.9"
			if err := e.st.UpdateMachine(ctx, mRec); err != nil {
				t.Fatalf("UpdateMachine %s: %v", id, err)
			}
		}
		upgResp, err := e.ops.UpgradeKubernetes(ctx, connect.NewRequest(&sigilsv1.UpgradeKubernetesRequest{ClusterId: cID, TargetK8SVersion: "v1.34.0", Hold: true}))
		if err != nil {
			t.Fatalf("UpgradeKubernetes: %v", err)
		}
		opID := upgResp.Msg.GetOperation().GetId()
		if _, err := report(e, opID, mID, "RUNNING", "upgrade_k8s", ""); err != nil {
			t.Fatalf("per-machine RUNNING: %v", err)
		}
		op, err := report(e, opID, "", "SUCCEEDED", "upgrade_k8s", "")
		if err != nil {
			t.Fatalf("op-level SUCCEEDED: %v", err)
		}
		if op.GetStatus() == "SUCCEEDED" {
			t.Fatalf("operation SUCCEEDED while machine %s still applying under its ownership", mID)
		}
		m, err := e.st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if m.SyncStatus != "applying" || m.ApplyingOwner != store.ApplyOwnerOperation(opID) {
			t.Fatalf("machine ownership = (%q, %q), want applying by %s", m.SyncStatus, m.ApplyingOwner, opID)
		}
		// The started machine finishing completes the deferred operation and releases it; the
		// machine that never reported stays exempt.
		op, err = report(e, opID, mID, "SUCCEEDED", "upgrade_k8s", "")
		if err != nil {
			t.Fatalf("per-machine SUCCEEDED: %v", err)
		}
		if op.GetStatus() != "SUCCEEDED" {
			t.Fatalf("operation status = %q, want SUCCEEDED after started machine completed", op.GetStatus())
		}
		m, err = e.st.GetMachine(ctx, mID)
		if err != nil {
			t.Fatalf("GetMachine: %v", err)
		}
		if m.SyncStatus == "applying" || m.ApplyingOwner != "" {
			t.Fatalf("machine stranded: sync=%q owner=%q", m.SyncStatus, m.ApplyingOwner)
		}
		idle, err := e.st.GetMachine(ctx, mIdle)
		if err != nil {
			t.Fatalf("GetMachine idle: %v", err)
		}
		if idle.SyncStatus == "applying" {
			t.Fatalf("unreported machine left applying")
		}
	})

	t.Run("deleted machine cannot complete an uncommitted move", func(t *testing.T) {
		e := newEnv(t)
		createCluster(t, e, "del-move-src", map[string]string{"dm": "src"})
		dstID := createCluster(t, e, "del-move-dst", map[string]string{"dm": "dst"})
		mID := createMachine(t, e, "dm-w1", "10.16.4.1", map[string]string{"dm": "src"})
		moveResp, err := e.ops.MoveMachine(ctx, connect.NewRequest(&sigilsv1.MoveMachineRequest{MachineId: mID, TargetClusterId: dstID, TargetRole: "worker"}))
		if err != nil {
			t.Fatalf("MoveMachine: %v", err)
		}
		if err := e.st.DeleteMachine(ctx, mID); err != nil {
			t.Fatalf("DeleteMachine: %v", err)
		}
		opID := moveResp.Msg.GetOperation().GetId()
		if _, err := report(e, opID, mID, "SUCCEEDED", "MOVE_MACHINE", ""); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("SUCCEEDED for deleted machine code=%v (err=%v), want FailedPrecondition", connect.CodeOf(err), err)
		}
		op, err := e.st.GetOperation(ctx, opID)
		if err != nil {
			t.Fatalf("GetOperation: %v", err)
		}
		if op.Status == "SUCCEEDED" {
			t.Fatalf("uncommitted move for deleted machine reported SUCCEEDED")
		}
		// The executor can still fail the operation cleanly.
		if _, err := report(e, opID, mID, "FAILED", "MOVE_MACHINE", ""); err != nil {
			t.Fatalf("FAILED for deleted machine: %v", err)
		}
	})
}

// publishOnGetOpStore runs onGet once, right after the first GetOperation of the given operation.
type publishOnGetOpStore struct {
	store.Store
	opID  string
	once  sync.Once
	onGet func()
}

func (s *publishOnGetOpStore) GetOperation(ctx context.Context, id string) (*store.Operation, error) {
	op, err := s.Store.GetOperation(ctx, id)
	if err == nil && id == s.opID {
		s.once.Do(s.onGet)
	}
	return op, err
}

// Callbacks publish after their transactions commit, so a callback that committed before the
// terminal transition can publish after it. A watcher must end on the terminal event and never
// forward the stale event queued behind it.
func TestWatchOperationEndsAtTerminalEvent(t *testing.T) {
	ctx := context.Background()
	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = rawStore.Close() })
	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatal(err)
	}
	celEng, err := inventory.NewCELEngine()
	if err != nil {
		t.Fatal(err)
	}
	op := &store.Operation{Kind: "UPGRADE_TALOS", Status: "RUNNING", ExternalExecutionID: "ext-watch-order"}
	if err := rawStore.CreateOperation(ctx, op); err != nil {
		t.Fatal(err)
	}
	wrapped := &publishOnGetOpStore{Store: rawStore, opID: op.ID}
	svcs := api.NewServices(api.Dependencies{Store: wrapped, KeyManager: km, CELEngine: celEng})
	// Both events are queued before the watcher first drains its subscription.
	wrapped.onGet = func() {
		svcs.Operations.Broker().Publish(&sigilsv1.OperationEvent{OperationId: op.ID, Status: "FAILED", Step: "complete"}, true)
		svcs.Operations.Broker().Publish(&sigilsv1.OperationEvent{OperationId: op.ID, Status: "RUNNING", Step: "upgrade_talos"}, false)
	}
	srv := httptest.NewServer(api.NewMux(svcs))
	t.Cleanup(srv.Close)
	ops := sigilsv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	stream, err := ops.WatchOperation(ctx, connect.NewRequest(&sigilsv1.WatchOperationRequest{Id: op.ID}))
	if err != nil {
		t.Fatalf("WatchOperation: %v", err)
	}
	var statuses []string
	for stream.Receive() {
		statuses = append(statuses, stream.Msg().GetEvent().GetStatus())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if len(statuses) == 0 || statuses[len(statuses)-1] != "FAILED" {
		t.Fatalf("watch statuses = %v, want the stream to end at FAILED", statuses)
	}
}
