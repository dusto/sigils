package local

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

type fakeNodeClient struct {
	appliedAddrs            []string
	resetAddrs              []string
	resetTalosConfigs       [][]byte
	etcdLeaveConfigs        [][]byte
	waitReachableAddrs      []string
	waitMaintenanceAddrs    []string
	upgradedImages          []string
	precheckQuorumCalls     int
	verifiedTargets         []string
	verifiedEtcdFlags       []bool
	verifiedCPAddrs         [][]string
	verifiedRemainingCounts []int
	k8sUpgradeTargets       []string
	dryRunReboot            bool
	resetErr                error
	waitMaintenanceErr      error
	precheckQuorumErr       error
	verifyVersion           string
	verifyErr               error
	k8sUpgradeErr           error
}

func (f *fakeNodeClient) WaitReachable(_ context.Context, addr string, _ time.Duration) error {
	f.waitReachableAddrs = append(f.waitReachableAddrs, addr)
	return nil
}
func (f *fakeNodeClient) WaitMaintenanceReady(_ context.Context, addr string, _ time.Duration) error {
	f.waitMaintenanceAddrs = append(f.waitMaintenanceAddrs, addr)
	return f.waitMaintenanceErr
}
func (f *fakeNodeClient) ApplyConfiguration(_ context.Context, addr string, _ []byte, opts ApplyOptions) (*ApplyOutcome, error) {
	if opts.DryRun {
		return &ApplyOutcome{RebootRequired: f.dryRunReboot}, nil
	}
	f.appliedAddrs = append(f.appliedAddrs, addr)
	return &ApplyOutcome{Message: "applied"}, nil
}
func (f *fakeNodeClient) Bootstrap(context.Context, string, []byte) error { return nil }
func (f *fakeNodeClient) EtcdLeave(_ context.Context, _ string, tc []byte) error {
	f.etcdLeaveConfigs = append(f.etcdLeaveConfigs, append([]byte(nil), tc...))
	return nil
}
func (f *fakeNodeClient) Reset(_ context.Context, addr string, tc []byte, _ bool) error {
	f.resetAddrs = append(f.resetAddrs, addr)
	f.resetTalosConfigs = append(f.resetTalosConfigs, append([]byte(nil), tc...))
	return f.resetErr
}
func (f *fakeNodeClient) Upgrade(_ context.Context, _ string, _ []byte, img string) error {
	f.upgradedImages = append(f.upgradedImages, img)
	return nil
}
func (f *fakeNodeClient) HealthCheck(context.Context, string, []byte) error { return nil }
func (f *fakeNodeClient) VerifyEtcdQuorumForDisruption(context.Context, string, []byte, []string) error {
	f.precheckQuorumCalls++
	return f.precheckQuorumErr
}
func (f *fakeNodeClient) VerifyNodeUpgrade(_ context.Context, _ string, _ []byte, targetVersion string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (string, error) {
	f.verifiedTargets = append(f.verifiedTargets, targetVersion)
	f.verifiedEtcdFlags = append(f.verifiedEtcdFlags, checkEtcdQuorum)
	f.verifiedCPAddrs = append(f.verifiedCPAddrs, append([]string(nil), controlPlaneAddrs...))
	f.verifiedRemainingCounts = append(f.verifiedRemainingCounts, remainingCPUpgrades)
	if f.verifyErr != nil {
		return "", f.verifyErr
	}
	if f.verifyVersion != "" {
		return f.verifyVersion, nil
	}
	return targetVersion, nil
}
func (f *fakeNodeClient) UpgradeKubernetes(_ context.Context, _ string, _ []byte, targetVersion string, _ bool) error {
	f.k8sUpgradeTargets = append(f.k8sUpgradeTargets, targetVersion)
	return f.k8sUpgradeErr
}

func TestLocalExecutorMaintenancePushMoveAndReconcilePolicies(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	eng := talos.NewEngine(st, km)

	bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
	c := &store.Cluster{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		ReconcilePolicy:   "auto_post_bootstrap",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = st.CreateCluster(ctx, c)

	m := &store.Machine{
		Name:              "node-1",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.0.11",
		ProvisioningState: "enriched",
		SyncStatus:        "bootstrap_applied",
	}
	_ = st.CreateMachine(ctx, m)

	fake := &fakeNodeClient{}
	var updates []*ProgressUpdate
	exec := NewExecutor(st, km, nil, eng, fake, func(ctx context.Context, ev *ProgressUpdate) error {
		updates = append(updates, ev)
		if ev.MachineID != "" && ev.AppliedConfigHash != "" {
			cur, _ := st.GetMachine(ctx, ev.MachineID)
			cur.AppliedConfigHash = ev.AppliedConfigHash
			cur.SyncStatus = "in_sync"
			_ = st.UpdateMachine(ctx, cur)
		}
		return nil
	})
	exec.SetSyncMode(true)

	// 1. Outbound Maintenance Mode push.
	_, err = exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:             "op-1",
		Kind:                    "APPLY_CONFIG",
		ClusterId:               c.ID,
		MachineIds:              []string{m.ID},
		InsecureMaintenanceMode: true,
	})
	if err != nil || len(fake.appliedAddrs) != 1 {
		t.Fatalf("Maintenance Mode apply failed: err=%v applied=%v", err, fake.appliedAddrs)
	}

	// 2. Reconcile policy: auto_post_bootstrap pushes Stage-2 when bootstrap_applied + enriched.
	m.AppliedConfigHash = ""
	m.SyncStatus = "bootstrap_applied"
	_ = st.UpdateMachine(ctx, m)
	ctrl := NewReconcileController(st, eng, fake, exec)
	status, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil || status != "in_sync" {
		t.Fatalf("auto_post_bootstrap expected in_sync, got %q err=%v", status, err)
	}

	// 3. Reconcile policy: auto_no_reboot gates reboot-requiring diff.
	c.ReconcilePolicy = "auto_no_reboot"
	_ = st.UpdateCluster(ctx, c)
	m.AppliedConfigHash = "stale-hash"
	_ = st.UpdateMachine(ctx, m)
	fake.dryRunReboot = true
	status, err = ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil || status != "out_of_sync" {
		t.Fatalf("auto_no_reboot should gate reboot-requiring diff to out_of_sync, got %q err=%v", status, err)
	}

	// 4. Failure-domain rolling upgrade waves (pair-01 completes before pair-02).
	pair1, _ := inventory.EnsureTopologyPath(ctx, st, []store.TopologySegment{{Kind: "site", Name: "dc1"}, {Kind: "cab-pair", Name: "pair-01"}})
	pair2, _ := inventory.EnsureTopologyPath(ctx, st, []store.TopologySegment{{Kind: "site", Name: "dc1"}, {Kind: "cab-pair", Name: "pair-02"}})
	m.TopologyNodeID = &pair1.ID
	_ = st.UpdateMachine(ctx, m)
	m2 := &store.Machine{Name: "node-2", ClusterID: &c.ID, Role: "worker", ManagementAddress: "10.0.0.12", TopologyNodeID: &pair2.ID}
	_ = st.CreateMachine(ctx, m2)

	_, err = exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:       "op-upg",
		Kind:              "UPGRADE_TALOS",
		ClusterId:         c.ID,
		TargetVersion:     "v1.14.9",
		FailureDomainKind: "cab-pair",
	})
	if err != nil || len(fake.upgradedImages) != 2 {
		t.Fatalf("failure-domain upgrade failed: err=%v upgraded=%v", err, fake.upgradedImages)
	}
}

func TestCrossClusterMoveUsesSourceCredentialsAndAbortsOnResetFailure(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "move.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	eng := talos.NewEngine(st, km)

	mkCluster := func(name string) *store.Cluster {
		b, _ := talos.GenerateSecretsBundle("v1.14.9")
		enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
		c := &store.Cluster{
			Name:              name,
			Endpoint:          "https://" + name + ".k8s.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			SecretsBundleEnc:  enc,
			SecretsNonce:      nonce,
			SecretsKeyID:      keyID,
		}
		if err := st.CreateCluster(ctx, c); err != nil {
			t.Fatalf("CreateCluster %s: %v", name, err)
		}
		return c
	}
	srcCluster := mkCluster("source-cluster")
	dstCluster := mkCluster("dest-cluster")

	m := &store.Machine{
		Name:              "cp-move",
		ClusterID:         &srcCluster.ID,
		Role:              "controlplane",
		ManagementAddress: "10.0.1.10",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// 1. Reset failure must abort move, keep source cluster membership, and never apply destination config.
	failFake := &fakeNodeClient{resetErr: errors.New("reset denied")}
	failOp := &store.Operation{
		Kind:       "MOVE_MACHINE",
		ClusterID:  dstCluster.ID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
		Progress: map[string]any{
			"move": map[string]any{
				"source_cluster_id": srcCluster.ID,
				"source_role":       "controlplane",
				"target_cluster_id": dstCluster.ID,
				"target_role":       "worker",
			},
		},
	}
	_ = st.CreateOperation(ctx, failOp)

	execFail := NewExecutor(st, km, nil, eng, failFake, nil)
	execFail.SetSyncMode(true)
	_, _ = execFail.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId: failOp.ID,
		Kind:        "MOVE_MACHINE",
		ClusterId:   dstCluster.ID,
		MachineIds:  []string{m.ID},
	})
	stRes, _ := execFail.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: failOp.ID})
	if stRes.GetStatus() != "FAILED" {
		t.Fatalf("expected FAILED when reset fails, got %q", stRes.GetStatus())
	}
	if len(failFake.appliedAddrs) != 0 {
		t.Fatalf("destination config must NOT be applied after reset failure")
	}
	if len(failFake.etcdLeaveConfigs) != 1 || !strings.Contains(string(failFake.etcdLeaveConfigs[0]), "context: source-cluster") {
		t.Fatalf("expected EtcdLeave to use source-cluster credentials, got: %q", failFake.etcdLeaveConfigs)
	}
	if len(failFake.resetTalosConfigs) != 1 || !strings.Contains(string(failFake.resetTalosConfigs[0]), "context: source-cluster") {
		t.Fatalf("expected Reset to use source-cluster credentials, got: %q", failFake.resetTalosConfigs)
	}
	stillSrc, _ := st.GetMachine(ctx, m.ID)
	if stillSrc.ClusterID == nil || *stillSrc.ClusterID != srcCluster.ID {
		t.Fatalf("machine membership should remain in source-cluster on reset failure")
	}

	// 2. Maintenance-mode API verification failure must abort BEFORE changing membership or applying destination config.
	maintFailFake := &fakeNodeClient{waitMaintenanceErr: errors.New("still serving old mTLS apid")}
	maintFailOp := &store.Operation{
		Kind:       "MOVE_MACHINE",
		ClusterID:  dstCluster.ID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
		Progress: map[string]any{
			"move": map[string]any{
				"source_cluster_id": srcCluster.ID,
				"source_role":       "controlplane",
				"target_cluster_id": dstCluster.ID,
				"target_role":       "worker",
			},
		},
	}
	_ = st.CreateOperation(ctx, maintFailOp)
	execMaintFail := NewExecutor(st, km, nil, eng, maintFailFake, nil)
	execMaintFail.SetSyncMode(true)
	_, _ = execMaintFail.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId: maintFailOp.ID,
		Kind:        "MOVE_MACHINE",
		ClusterId:   dstCluster.ID,
		MachineIds:  []string{m.ID},
	})
	stMaintFail, _ := execMaintFail.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: maintFailOp.ID})
	if stMaintFail.GetStatus() != "FAILED" {
		t.Fatalf("expected FAILED when WaitMaintenanceReady fails, got %q", stMaintFail.GetStatus())
	}
	if len(maintFailFake.waitMaintenanceAddrs) != 1 || len(maintFailFake.appliedAddrs) != 0 {
		t.Fatalf("expected WaitMaintenanceReady attempted and zero ApplyConfiguration calls, got wait=%v apply=%v", maintFailFake.waitMaintenanceAddrs, maintFailFake.appliedAddrs)
	}
	stillSrcAfterMaintFail, _ := st.GetMachine(ctx, m.ID)
	if stillSrcAfterMaintFail.ClusterID == nil || *stillSrcAfterMaintFail.ClusterID != srcCluster.ID {
		t.Fatalf("machine membership MUST remain in source-cluster when WaitMaintenanceReady fails")
	}

	// 3. Successful reset + maintenance-mode API readiness transitions membership and applies destination config.
	okFake := &fakeNodeClient{}
	okOp := &store.Operation{
		Kind:       "MOVE_MACHINE",
		ClusterID:  dstCluster.ID,
		MachineIDs: []string{m.ID},
		Status:     "PENDING",
		Progress: map[string]any{
			"move": map[string]any{
				"source_cluster_id": srcCluster.ID,
				"source_role":       "controlplane",
				"target_cluster_id": dstCluster.ID,
				"target_role":       "worker",
			},
		},
	}
	_ = st.CreateOperation(ctx, okOp)
	execOK := NewExecutor(st, km, nil, eng, okFake, nil)
	execOK.SetSyncMode(true)
	_, _ = execOK.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId: okOp.ID,
		Kind:        "MOVE_MACHINE",
		ClusterId:   dstCluster.ID,
		MachineIds:  []string{m.ID},
	})
	stOK, _ := execOK.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: okOp.ID})
	if stOK.GetStatus() != "SUCCEEDED" {
		t.Fatalf("expected SUCCEEDED move, got %+v", stOK)
	}
	if len(okFake.waitMaintenanceAddrs) != 1 || len(okFake.appliedAddrs) != 1 {
		t.Fatalf("expected WaitMaintenanceReady + destination ApplyConfiguration, got wait=%v apply=%v", okFake.waitMaintenanceAddrs, okFake.appliedAddrs)
	}
	if len(okFake.waitReachableAddrs) != 0 {
		t.Fatalf("expected WaitMaintenanceReady instead of plain TCP WaitReachable, got %v", okFake.waitReachableAddrs)
	}
	moved, _ := st.GetMachine(ctx, m.ID)
	if moved.ClusterID == nil || *moved.ClusterID != dstCluster.ID || moved.Role != "worker" {
		t.Fatalf("expected machine transitioned to dest-cluster worker, got %+v", moved)
	}
}

func TestUpgradeHealthGateAndK8sBackendVerification(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "upg.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	eng := talos.NewEngine(st, km)

	b, _ := talos.GenerateSecretsBundle("v1.14.0")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
	c := &store.Cluster{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.0",
		KubernetesVersion: "v1.33.0",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = st.CreateCluster(ctx, c)
	cp1 := &store.Machine{Name: "cp-1", ClusterID: &c.ID, Role: "controlplane", ManagementAddress: "10.0.2.1"}
	cp2 := &store.Machine{Name: "cp-2", ClusterID: &c.ID, Role: "controlplane", ManagementAddress: "10.0.2.2"}
	_ = st.CreateMachine(ctx, cp1)
	_ = st.CreateMachine(ctx, cp2)

	// 0. Pre-upgrade quorum margin failure MUST abort BEFORE disrupting even the first control-plane node!
	precheckFailFake := &fakeNodeClient{precheckQuorumErr: errors.New("insufficient etcd quorum margin: 2/2 voters")}
	execPrecheckFail := NewExecutor(st, km, nil, eng, precheckFailFake, nil)
	execPrecheckFail.SetSyncMode(true)
	_, _ = execPrecheckFail.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-precheck-fail",
		Kind:          "UPGRADE_TALOS",
		ClusterId:     c.ID,
		TargetVersion: "v1.14.1",
	})
	stPreFail, _ := execPrecheckFail.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: "op-precheck-fail"})
	if stPreFail.GetStatus() != "FAILED" {
		t.Fatalf("expected FAILED when pre-upgrade etcd quorum margin fails, got %q", stPreFail.GetStatus())
	}
	if precheckFailFake.precheckQuorumCalls != 1 || len(precheckFailFake.upgradedImages) != 0 {
		t.Fatalf("expected precheck called once and ZERO nodes upgraded, got prechecks=%d upgraded=%d", precheckFailFake.precheckQuorumCalls, len(precheckFailFake.upgradedImages))
	}
	curCluster, _ := st.GetCluster(ctx, c.ID)
	if curCluster.TalosVersion != "v1.14.0" {
		t.Fatalf("expected cluster.TalosVersion rolled back to v1.14.0 on precheck failure, got %q", curCluster.TalosVersion)
	}

	// 1. Stale version reported by cp-1 must FAIL the upgrade and halt before touching cp-2!
	staleFake := &fakeNodeClient{verifyVersion: "v1.14.0"}
	execStale := NewExecutor(st, km, nil, eng, staleFake, nil)
	execStale.SetSyncMode(true)
	_, _ = execStale.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-stale-upg",
		Kind:          "UPGRADE_TALOS",
		ClusterId:     c.ID,
		TargetVersion: "v1.14.1",
	})
	stStale, _ := execStale.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: "op-stale-upg"})
	if stStale.GetStatus() != "FAILED" {
		t.Fatalf("expected FAILED when node still reports old version v1.14.0, got %q", stStale.GetStatus())
	}
	if len(staleFake.upgradedImages) != 1 {
		t.Fatalf("expected rollout to halt after cp-1 failed verification, but upgraded %d nodes", len(staleFake.upgradedImages))
	}
	if len(staleFake.verifiedEtcdFlags) != 1 || !staleFake.verifiedEtcdFlags[0] {
		t.Fatalf("expected etcd quorum check to be enabled for controlplane node")
	}
	if len(staleFake.verifiedCPAddrs) != 1 || len(staleFake.verifiedCPAddrs[0]) != 2 || staleFake.verifiedRemainingCounts[0] != 1 {
		t.Fatalf("expected all 2 CP addresses and remainingCPUpgrades=1 passed to VerifyNodeUpgrade, got addrs=%v remaining=%v", staleFake.verifiedCPAddrs, staleFake.verifiedRemainingCounts)
	}
	curCluster, _ = st.GetCluster(ctx, c.ID)
	if curCluster.TalosVersion != "v1.14.0" {
		t.Fatalf("expected cluster.TalosVersion rolled back to v1.14.0 on failure, got %q", curCluster.TalosVersion)
	}

	// 2. Failing UpgradeKubernetes backend must FAIL operation and NOT bump cluster.KubernetesVersion.
	k8sFailFake := &fakeNodeClient{k8sUpgradeErr: errors.New("upgrade-k8s preflight failed")}
	execK8sFail := NewExecutor(st, km, nil, eng, k8sFailFake, nil)
	execK8sFail.SetSyncMode(true)
	_, _ = execK8sFail.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-k8s-fail",
		Kind:          "UPGRADE_KUBERNETES",
		ClusterId:     c.ID,
		TargetVersion: "v1.33.1",
	})
	stK8sFail, _ := execK8sFail.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: "op-k8s-fail"})
	if stK8sFail.GetStatus() != "FAILED" {
		t.Fatalf("expected FAILED when UpgradeKubernetes backend fails, got %q", stK8sFail.GetStatus())
	}
	curCluster, _ = st.GetCluster(ctx, c.ID)
	if curCluster.KubernetesVersion != "v1.33.0" {
		t.Fatalf("expected cluster.KubernetesVersion unchanged on failed upgrade, got %q", curCluster.KubernetesVersion)
	}

	// 3. Dry-run UpgradeKubernetes must NOT persist target KubernetesVersion.
	k8sOKFake := &fakeNodeClient{}
	execK8sOK := NewExecutor(st, km, nil, eng, k8sOKFake, nil)
	execK8sOK.SetSyncMode(true)
	_, _ = execK8sOK.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-k8s-dry",
		Kind:          "UPGRADE_KUBERNETES",
		ClusterId:     c.ID,
		TargetVersion: "v1.33.1",
		DryRun:        true,
	})
	curCluster, _ = st.GetCluster(ctx, c.ID)
	if curCluster.KubernetesVersion != "v1.33.0" {
		t.Fatalf("expected dry-run UpgradeKubernetes not to persist version, got %q", curCluster.KubernetesVersion)
	}

	// 4. Verified UpgradeKubernetes succeeds and persists KubernetesVersion.
	_, _ = execK8sOK.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-k8s-ok",
		Kind:          "UPGRADE_KUBERNETES",
		ClusterId:     c.ID,
		TargetVersion: "v1.33.1",
	})
	curCluster, _ = st.GetCluster(ctx, c.ID)
	if curCluster.KubernetesVersion != "v1.33.1" {
		t.Fatalf("expected verified UpgradeKubernetes to update version to v1.33.1, got %q", curCluster.KubernetesVersion)
	}

	// 5. Two operations targeting the SAME target version (v1.14.1):
	// Op 1 starts first; while Op 1 is in flight, Op 2 completes and succeeds (recording v1.14.1),
	// and an unrelated cluster field (ReconcilePolicy) is updated. When Op 1 then FAILS, it MUST NOT
	// revert cluster.TalosVersion back to v1.14.0 or overwrite ReconcilePolicy!
	op1FailFake := &hookedUpgradeClient{
		fakeNodeClient: &fakeNodeClient{verifyErr: errors.New("op1 failed verification")},
		onUpgrade: func() {
			// While Op 1 is running, Op 2 targeting the same v1.14.1 succeeds!
			op2OK := NewExecutor(st, km, nil, eng, &fakeNodeClient{}, nil)
			op2OK.SetSyncMode(true)
			_, _ = op2OK.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId:   "op-same-target-2",
				Kind:          "UPGRADE_TALOS",
				ClusterId:     c.ID,
				TargetVersion: "v1.14.1",
			})
			cur, _ := st.GetCluster(ctx, c.ID)
			cur.ReconcilePolicy = "auto_no_reboot"
			_ = st.UpdateCluster(ctx, cur)
		},
	}
	execOp1 := NewExecutor(st, km, nil, eng, op1FailFake, nil)
	execOp1.SetSyncMode(true)
	_, _ = execOp1.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-same-target-1",
		Kind:          "UPGRADE_TALOS",
		ClusterId:     c.ID,
		TargetVersion: "v1.14.1",
	})
	afterFail, _ := st.GetCluster(ctx, c.ID)
	if afterFail.ReconcilePolicy != "auto_no_reboot" {
		t.Fatalf("failed upgrade clobbered unrelated cluster ReconcilePolicy: got %q", afterFail.ReconcilePolicy)
	}
	if afterFail.TalosVersion != "v1.14.1" {
		t.Fatalf("failed op1 reverted cluster.TalosVersion from successful op2's v1.14.1 to %q", afterFail.TalosVersion)
	}

	// 6. Cancelling an in-flight UpgradeTalos MUST NOT leave the target version recorded on the cluster.
	enteredVerify := make(chan struct{}, 1)
	cancelDone := make(chan struct{}, 1)
	cancelClient := &hookedUpgradeClient{
		fakeNodeClient: &fakeNodeClient{},
		onVerify: func(vCtx context.Context) error {
			select {
			case enteredVerify <- struct{}{}:
			default:
			}
			<-vCtx.Done()
			return vCtx.Err()
		},
	}
	execCancel := NewExecutor(st, km, nil, eng, cancelClient, func(_ context.Context, ev *ProgressUpdate) error {
		if ev.Step == "complete" {
			select {
			case cancelDone <- struct{}{}:
			default:
			}
		}
		return nil
	})
	if _, err := execCancel.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId:   "op-cancel-upg",
		Kind:          "UPGRADE_TALOS",
		ClusterId:     c.ID,
		TargetVersion: "v1.14.2",
	}); err != nil {
		t.Fatalf("StartOperation cancel test: %v", err)
	}
	<-enteredVerify
	if _, err := execCancel.CancelOperation(ctx, &pluginv1.CancelOperationRequest{OperationId: "op-cancel-upg"}); err != nil {
		t.Fatalf("CancelOperation: %v", err)
	}
	<-cancelDone
	afterCancel, _ := st.GetCluster(ctx, c.ID)
	if afterCancel.TalosVersion != "v1.14.1" {
		t.Fatalf("cancelled UpgradeTalos left target version recorded: expected v1.14.1, got %q", afterCancel.TalosVersion)
	}
}

type hookedUpgradeClient struct {
	*fakeNodeClient
	onUpgrade func()
	onVerify  func(ctx context.Context) error
}

func (h *hookedUpgradeClient) Upgrade(ctx context.Context, addr string, tc []byte, img string) error {
	if h.onUpgrade != nil {
		h.onUpgrade()
	}
	return h.fakeNodeClient.Upgrade(ctx, addr, tc, img)
}

func (h *hookedUpgradeClient) VerifyNodeUpgrade(ctx context.Context, addr string, tc []byte, targetVersion string, checkEtcdQuorum bool, controlPlaneAddrs []string, remainingCPUpgrades int) (string, error) {
	if h.onVerify != nil {
		if err := h.onVerify(ctx); err != nil {
			return "", err
		}
	}
	return h.fakeNodeClient.VerifyNodeUpgrade(ctx, addr, tc, targetVersion, checkEtcdQuorum, controlPlaneAddrs, remainingCPUpgrades)
}
