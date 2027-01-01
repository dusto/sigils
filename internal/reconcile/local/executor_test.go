package local

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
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

	tests := []struct {
		name               string
		resetErr           error
		waitMaintenanceErr error
		wantStatus         string
		wantCluster        string // "src" or "dst"
		wantRole           string
		wantWaitMaintCalls int
		wantAppliedCalls   int
	}{
		{
			name:               "reset failure aborts move and retains source cluster membership",
			resetErr:           errors.New("reset denied"),
			wantStatus:         "FAILED",
			wantCluster:        "src",
			wantRole:           "controlplane",
			wantWaitMaintCalls: 0,
			wantAppliedCalls:   0,
		},
		{
			name:               "WaitMaintenanceReady failure aborts before changing membership",
			waitMaintenanceErr: errors.New("still serving old mTLS apid"),
			wantStatus:         "FAILED",
			wantCluster:        "src",
			wantRole:           "controlplane",
			wantWaitMaintCalls: 1,
			wantAppliedCalls:   0,
		},
		{
			name:               "successful reset and maintenance readiness transitions to destination",
			wantStatus:         "SUCCEEDED",
			wantCluster:        "dst",
			wantRole:           "worker",
			wantWaitMaintCalls: 1,
			wantAppliedCalls:   1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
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

			op := &store.Operation{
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
			if err := st.CreateOperation(ctx, op); err != nil {
				t.Fatalf("CreateOperation: %v", err)
			}

			fake := &fakeNodeClient{
				resetErr:           tc.resetErr,
				waitMaintenanceErr: tc.waitMaintenanceErr,
			}
			exec := NewExecutor(st, km, nil, eng, fake, nil)
			exec.SetSyncMode(true)
			_, _ = exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId: op.ID,
				Kind:        "MOVE_MACHINE",
				ClusterId:   dstCluster.ID,
				MachineIds:  []string{m.ID},
			})

			stRes, _ := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: op.ID})
			if stRes.GetStatus() != tc.wantStatus {
				t.Fatalf("status = %q, want %q", stRes.GetStatus(), tc.wantStatus)
			}
			if len(fake.etcdLeaveConfigs) != 1 || !strings.Contains(string(fake.etcdLeaveConfigs[0]), "context: source-cluster") {
				t.Fatalf("expected EtcdLeave to use source-cluster credentials, got: %q", fake.etcdLeaveConfigs)
			}
			if len(fake.resetTalosConfigs) != 1 || !strings.Contains(string(fake.resetTalosConfigs[0]), "context: source-cluster") {
				t.Fatalf("expected Reset to use source-cluster credentials, got: %q", fake.resetTalosConfigs)
			}
			if len(fake.waitMaintenanceAddrs) != tc.wantWaitMaintCalls || len(fake.appliedAddrs) != tc.wantAppliedCalls {
				t.Fatalf("waitMaint=%d apply=%d, want waitMaint=%d apply=%d",
					len(fake.waitMaintenanceAddrs), len(fake.appliedAddrs), tc.wantWaitMaintCalls, tc.wantAppliedCalls)
			}
			if len(fake.waitReachableAddrs) != 0 {
				t.Fatalf("expected WaitMaintenanceReady instead of plain TCP WaitReachable, got %v", fake.waitReachableAddrs)
			}

			got, err := st.GetMachine(ctx, m.ID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			wantClusterID := srcCluster.ID
			if tc.wantCluster == "dst" {
				wantClusterID = dstCluster.ID
			}
			if got.ClusterID == nil || *got.ClusterID != wantClusterID || got.Role != tc.wantRole {
				t.Fatalf("machine = (cluster=%v role=%q), want (cluster=%q role=%q)",
					got.ClusterID, got.Role, wantClusterID, tc.wantRole)
			}
		})
	}
}

func TestUpgradeHealthGateAndK8sBackendVerification(t *testing.T) {
	ctx := context.Background()

	seedUpgradeFixture := func(t *testing.T) (store.Store, sigilscrypto.KeyManager, *talos.Engine, *store.Cluster) {
		t.Helper()
		st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "upg.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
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
		if err := st.CreateCluster(ctx, c); err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		cp1 := &store.Machine{Name: "cp-1", ClusterID: &c.ID, Role: "controlplane", ManagementAddress: "10.0.2.1"}
		cp2 := &store.Machine{Name: "cp-2", ClusterID: &c.ID, Role: "controlplane", ManagementAddress: "10.0.2.2"}
		if err := st.CreateMachine(ctx, cp1); err != nil {
			t.Fatalf("CreateMachine cp1: %v", err)
		}
		if err := st.CreateMachine(ctx, cp2); err != nil {
			t.Fatalf("CreateMachine cp2: %v", err)
		}
		return st, km, eng, c
	}

	tests := []struct {
		name              string
		opID              string
		kind              string
		targetVersion     string
		dryRun            bool
		fake              func() *fakeNodeClient
		wantStatus        string
		wantTalosVersion  string
		wantK8sVersion    string
		wantUpgradedCount int
		checkFake         func(t *testing.T, f *fakeNodeClient)
	}{
		{
			name:          "pre-upgrade etcd quorum failure aborts before disrupting first controlplane",
			opID:          "op-precheck-fail",
			kind:          "UPGRADE_TALOS",
			targetVersion: "v1.14.1",
			fake: func() *fakeNodeClient {
				return &fakeNodeClient{precheckQuorumErr: errors.New("insufficient etcd quorum margin: 2/2 voters")}
			},
			wantStatus:       "FAILED",
			wantTalosVersion: "v1.14.0",
			wantK8sVersion:   "v1.33.0",
			checkFake: func(t *testing.T, f *fakeNodeClient) {
				t.Helper()
				if f.precheckQuorumCalls != 1 {
					t.Fatalf("precheckQuorumCalls = %d, want 1", f.precheckQuorumCalls)
				}
			},
		},
		{
			name:              "stale node version halts rollout after cp-1 and rolls back cluster version",
			opID:              "op-stale-upg",
			kind:              "UPGRADE_TALOS",
			targetVersion:     "v1.14.1",
			fake:              func() *fakeNodeClient { return &fakeNodeClient{verifyVersion: "v1.14.0"} },
			wantStatus:        "FAILED",
			wantTalosVersion:  "v1.14.0",
			wantK8sVersion:    "v1.33.0",
			wantUpgradedCount: 1,
			checkFake: func(t *testing.T, f *fakeNodeClient) {
				t.Helper()
				if len(f.verifiedEtcdFlags) != 1 || !f.verifiedEtcdFlags[0] {
					t.Fatalf("expected etcd quorum check enabled for controlplane node")
				}
				if len(f.verifiedCPAddrs) != 1 || len(f.verifiedCPAddrs[0]) != 2 || f.verifiedRemainingCounts[0] != 1 {
					t.Fatalf("expected 2 CP addrs and remaining=1, got addrs=%v remaining=%v", f.verifiedCPAddrs, f.verifiedRemainingCounts)
				}
			},
		},
		{
			name:          "failing UpgradeKubernetes backend fails op without bumping version",
			opID:          "op-k8s-fail",
			kind:          "UPGRADE_KUBERNETES",
			targetVersion: "v1.33.1",
			fake: func() *fakeNodeClient {
				return &fakeNodeClient{k8sUpgradeErr: errors.New("upgrade-k8s preflight failed")}
			},
			wantStatus:       "FAILED",
			wantTalosVersion: "v1.14.0",
			wantK8sVersion:   "v1.33.0",
		},
		{
			name:             "dry-run UpgradeKubernetes does not persist target version",
			opID:             "op-k8s-dry",
			kind:             "UPGRADE_KUBERNETES",
			targetVersion:    "v1.33.1",
			dryRun:           true,
			fake:             func() *fakeNodeClient { return &fakeNodeClient{} },
			wantStatus:       "SUCCEEDED",
			wantTalosVersion: "v1.14.0",
			wantK8sVersion:   "v1.33.0",
		},
		{
			name:             "verified UpgradeKubernetes succeeds and persists target version",
			opID:             "op-k8s-ok",
			kind:             "UPGRADE_KUBERNETES",
			targetVersion:    "v1.33.1",
			fake:             func() *fakeNodeClient { return &fakeNodeClient{} },
			wantStatus:       "SUCCEEDED",
			wantTalosVersion: "v1.14.0",
			wantK8sVersion:   "v1.33.1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, km, eng, c := seedUpgradeFixture(t)
			fake := tc.fake()
			exec := NewExecutor(st, km, nil, eng, fake, nil)
			exec.SetSyncMode(true)
			_, _ = exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId:   tc.opID,
				Kind:          tc.kind,
				ClusterId:     c.ID,
				TargetVersion: tc.targetVersion,
				DryRun:        tc.dryRun,
			})
			stRes, _ := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: tc.opID})
			if stRes.GetStatus() != tc.wantStatus {
				t.Fatalf("status = %q, want %q", stRes.GetStatus(), tc.wantStatus)
			}
			if len(fake.upgradedImages) != tc.wantUpgradedCount {
				t.Fatalf("upgradedImages = %d, want %d", len(fake.upgradedImages), tc.wantUpgradedCount)
			}
			if tc.checkFake != nil {
				tc.checkFake(t, fake)
			}
			curCluster, err := st.GetCluster(ctx, c.ID)
			if err != nil {
				t.Fatalf("GetCluster: %v", err)
			}
			if curCluster.TalosVersion != tc.wantTalosVersion || curCluster.KubernetesVersion != tc.wantK8sVersion {
				t.Fatalf("cluster versions = (talos=%q k8s=%q), want (talos=%q k8s=%q)",
					curCluster.TalosVersion, curCluster.KubernetesVersion, tc.wantTalosVersion, tc.wantK8sVersion)
			}
		})
	}

	t.Run("overlapping upgrades never persist an unsupported pair", func(t *testing.T) {
		st, km, eng, c := seedUpgradeFixture(t)
		if ok, err := st.CompareAndSwapClusterVersions(ctx, c.ID,
			store.ClusterVersions{Talos: "v1.14.0", Kubernetes: "v1.33.0"}, store.ClusterVersions{Talos: "v1.14.0", Kubernetes: "v1.36.2"}); err != nil || !ok {
			t.Fatalf("set initial versions: %v, %v", ok, err)
		}
		// While upgrade-k8s to v1.37.1 runs, a Talos downgrade to v1.13.5 (supports Kubernetes
		// only through v1.36) completes on the real local executor.
		k8sClient := &hookedK8sUpgradeClient{fakeNodeClient: &fakeNodeClient{}, onUpgradeKubernetes: func() {
			talosExec := NewExecutor(st, km, nil, eng, &fakeNodeClient{}, nil)
			talosExec.SetSyncMode(true)
			_, _ = talosExec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId: "op-overlap-talos", Kind: "UPGRADE_TALOS", ClusterId: c.ID, TargetVersion: "v1.13.5",
			})
		}}
		k8sExec := NewExecutor(st, km, nil, eng, k8sClient, nil)
		k8sExec.SetSyncMode(true)
		_, _ = k8sExec.StartOperation(ctx, &pluginv1.StartOperationRequest{
			OperationId: "op-overlap-k8s", Kind: "UPGRADE_KUBERNETES", ClusterId: c.ID, TargetVersion: "v1.37.1",
		})
		got, err := st.GetCluster(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.TalosVersion != "v1.13.5" || got.KubernetesVersion != "v1.36.2" {
			t.Fatalf("cluster versions = %s/%s, want v1.13.5/v1.36.2", got.TalosVersion, got.KubernetesVersion)
		}
		k8sStatus, _ := k8sExec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: "op-overlap-k8s"})
		if k8sStatus.GetStatus() != "FAILED" || !strings.Contains(k8sStatus.GetErrorDetail(), "unsupported") {
			t.Fatalf("k8s op = %s (%q), want FAILED naming the unsupported pair", k8sStatus.GetStatus(), k8sStatus.GetErrorDetail())
		}
	})

	t.Run("failed op does not revert concurrent newer upgrade or clobber unrelated cluster fields", func(t *testing.T) {
		st, km, eng, c := seedUpgradeFixture(t)
		op1FailFake := &hookedUpgradeClient{
			fakeNodeClient: &fakeNodeClient{verifyErr: errors.New("op1 failed verification")},
			onUpgrade: func() {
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
	})

	t.Run("cancelling in-flight UpgradeTalos does not leave target version recorded", func(t *testing.T) {
		st, km, eng, c := seedUpgradeFixture(t)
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
		if afterCancel.TalosVersion != "v1.14.0" {
			t.Fatalf("cancelled UpgradeTalos left target version recorded: expected v1.14.0, got %q", afterCancel.TalosVersion)
		}
	})
}

type hookedK8sUpgradeClient struct {
	*fakeNodeClient
	onUpgradeKubernetes func()
}

func (h *hookedK8sUpgradeClient) UpgradeKubernetes(ctx context.Context, addr string, tc []byte, target string, dryRun bool) error {
	h.onUpgradeKubernetes()
	return h.fakeNodeClient.UpgradeKubernetes(ctx, addr, tc, target, dryRun)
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

func TestGetOperationStatusAndCancelAreRaceFree(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	eng := talos.NewEngine(st, km)

	bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
	cluster := &store.Cluster{
		Name:              "race",
		Endpoint:          "https://race.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	if err := st.CreateCluster(ctx, cluster); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	m := &store.Machine{
		Name:              "race-w1",
		ClusterID:         &cluster.ID,
		Role:              "worker",
		ManagementAddress: "10.0.0.99",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	doneCh := make(chan struct{}, 10)
	fake := &fakeNodeClient{}
	exec := NewExecutor(st, km, nil, eng, fake, func(_ context.Context, ev *ProgressUpdate) error {
		if ev.Step == "complete" {
			doneCh <- struct{}{}
		}
		return nil
	})

	for i := range 10 {
		opID := fmt.Sprintf("race-op-%d", i)
		req := &pluginv1.StartOperationRequest{
			OperationId: opID,
			Kind:        "APPLY_CONFIG",
			ClusterId:   cluster.ID,
			MachineIds:  []string{m.ID},
			ApplyMode:   "AUTO",
		}
		if _, err := exec.StartOperation(ctx, req); err != nil {
			t.Fatalf("StartOperation(%s): %v", opID, err)
		}
		deadline := time.Now().Add(5 * time.Second)
	poll:
		for time.Now().Before(deadline) {
			stResp, err := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: opID})
			if err != nil {
				t.Fatalf("GetOperationStatus(%s): %v", opID, err)
			}
			_ = stResp.GetStatus()
			_ = stResp.GetErrorDetail()
			if i%2 == 1 {
				cResp, err := exec.CancelOperation(ctx, &pluginv1.CancelOperationRequest{OperationId: opID})
				if err != nil {
					t.Fatalf("CancelOperation(%s): %v", opID, err)
				}
				_ = cResp.GetStatus()
			}
			select {
			case <-doneCh:
				break poll
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}
}

func TestLocalExecutorDecommissionFailsWhenPrerequisitesMissing(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		clusterID bool
		mgmtAddr  string
	}{
		{
			name:      "missing cluster_id fails explicitly instead of skipping",
			clusterID: false,
			mgmtAddr:  "10.0.0.55",
		},
		{
			name:      "missing management_address fails explicitly instead of skipping",
			clusterID: true,
			mgmtAddr:  "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "decomm.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = st.Close() }()
			km, err := sigilscrypto.NewEphemeralKeyManager()
			if err != nil {
				t.Fatalf("NewEphemeralKeyManager: %v", err)
			}
			eng := talos.NewEngine(st, km)

			var cID string
			var cIDPtr *string
			if tc.clusterID {
				bundle, err := talos.GenerateSecretsBundle("v1.14.9")
				if err != nil {
					t.Fatalf("GenerateSecretsBundle: %v", err)
				}
				enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, km, bundle)
				if err != nil {
					t.Fatalf("SealSecretsBundle: %v", err)
				}
				c := &store.Cluster{
					Name:              "decomm-c",
					Endpoint:          "https://decomm-c.internal:6443",
					TalosVersion:      "v1.14.9",
					KubernetesVersion: "v1.33.0",
					SecretsBundleEnc:  enc,
					SecretsNonce:      nonce,
					SecretsKeyID:      keyID,
				}
				if err := st.CreateCluster(ctx, c); err != nil {
					t.Fatalf("CreateCluster: %v", err)
				}
				cID = c.ID
				cIDPtr = &cID
			}

			m := &store.Machine{
				Name:              "decomm-w1",
				ClusterID:         cIDPtr,
				Role:              "worker",
				ManagementAddress: tc.mgmtAddr,
			}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}

			var updates []*ProgressUpdate
			exec := NewExecutor(st, km, nil, eng, &fakeNodeClient{}, func(_ context.Context, ev *ProgressUpdate) error {
				updates = append(updates, ev)
				return nil
			})
			exec.SetSyncMode(true)

			opID := "op-decomm-missing"
			if _, err := exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId: opID,
				Kind:        "DECOMMISSION_MACHINE",
				ClusterId:   cID,
				MachineIds:  []string{m.ID},
			}); err != nil {
				t.Fatalf("StartOperation: %v", err)
			}
			stResp, err := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: opID})
			if err != nil {
				t.Fatalf("GetOperationStatus: %v", err)
			}
			if stResp.GetStatus() != "FAILED" {
				t.Fatalf("executor status = %q, want FAILED (detail=%q)", stResp.GetStatus(), stResp.GetErrorDetail())
			}
			sawMachineFailed := false
			for _, u := range updates {
				if u.MachineID == m.ID && u.Status == "FAILED" {
					sawMachineFailed = true
				}
			}
			if !sawMachineFailed {
				t.Fatalf("expected per-machine FAILED progress report, got %+v", updates)
			}
		})
	}
}

func TestLocalExecutorDecommissionFailsClosedWithoutOperationMetadata(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name     string
		createOp bool
		progress map[string]any
	}{
		{
			name:     "missing operation record fails closed without resetting replacement address",
			createOp: false,
		},
		{
			name:     "operation without pinned management_address fails closed",
			createOp: true,
			progress: map[string]any{"force": false},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "decomm-closed.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = st.Close() }()
			km, err := sigilscrypto.NewEphemeralKeyManager()
			if err != nil {
				t.Fatalf("NewEphemeralKeyManager: %v", err)
			}
			eng := talos.NewEngine(st, km)

			bundle, err := talos.GenerateSecretsBundle("v1.14.9")
			if err != nil {
				t.Fatalf("GenerateSecretsBundle: %v", err)
			}
			enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, km, bundle)
			if err != nil {
				t.Fatalf("SealSecretsBundle: %v", err)
			}
			c := &store.Cluster{
				Name:              "decomm-closed-c",
				Endpoint:          "https://decomm-closed-c.internal:6443",
				TalosVersion:      "v1.14.9",
				KubernetesVersion: "v1.33.0",
				SecretsBundleEnc:  enc,
				SecretsNonce:      nonce,
				SecretsKeyID:      keyID,
			}
			if err := st.CreateCluster(ctx, c); err != nil {
				t.Fatalf("CreateCluster: %v", err)
			}
			m := &store.Machine{
				Name:              "decomm-replacement",
				ClusterID:         &c.ID,
				Role:              "worker",
				ManagementAddress: "10.9.9.2",
			}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}

			opID := "op-decomm-closed"
			if tc.createOp {
				if err := st.CreateOperation(ctx, &store.Operation{
					ID:         opID,
					Kind:       "DECOMMISSION_MACHINE",
					ClusterID:  c.ID,
					MachineIDs: []string{m.ID},
					Status:     "PENDING",
					Progress:   tc.progress,
				}); err != nil {
					t.Fatalf("CreateOperation: %v", err)
				}
			}

			fake := &fakeNodeClient{}
			exec := NewExecutor(st, km, nil, eng, fake, nil)
			exec.SetSyncMode(true)
			if _, err := exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId: opID,
				Kind:        "DECOMMISSION_MACHINE",
				ClusterId:   c.ID,
				MachineIds:  []string{m.ID},
			}); err != nil {
				t.Fatalf("StartOperation: %v", err)
			}
			stResp, err := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: opID})
			if err != nil {
				t.Fatalf("GetOperationStatus: %v", err)
			}
			if stResp.GetStatus() != "FAILED" {
				t.Fatalf("executor status = %q, want FAILED", stResp.GetStatus())
			}
			if len(fake.resetAddrs) != 0 {
				t.Fatalf("decommission reset replacement node (%v), want 0 resets", fake.resetAddrs)
			}
		})
	}
}

// opLookupFailingStore injects a transient failure into the first GetOperation call only.
type opLookupFailingStore struct {
	store.Store
	failed atomic.Bool
}

func (s *opLookupFailingStore) GetOperation(ctx context.Context, id string) (*store.Operation, error) {
	if s.failed.CompareAndSwap(false, true) {
		return nil, errors.New("transient operation lookup failure")
	}
	return s.Store.GetOperation(ctx, id)
}

func TestLocalExecutorMoveFailsClosedWithoutMoveMetadata(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name         string
		failLookup   bool
		withMoveMeta bool
	}{
		{name: "transient operation lookup failure fails closed before reset", failLookup: true, withMoveMeta: true},
		{name: "operation without move metadata fails closed before reset", withMoveMeta: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "move-closed.db"))
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			defer func() { _ = st.Close() }()
			km, err := sigilscrypto.NewEphemeralKeyManager()
			if err != nil {
				t.Fatalf("NewEphemeralKeyManager: %v", err)
			}
			newCluster := func(name string) *store.Cluster {
				bundle, err := talos.GenerateSecretsBundle("v1.14.9")
				if err != nil {
					t.Fatalf("GenerateSecretsBundle: %v", err)
				}
				enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, km, bundle)
				if err != nil {
					t.Fatalf("SealSecretsBundle: %v", err)
				}
				c := &store.Cluster{
					Name:              name,
					Endpoint:          "https://" + name + ".internal:6443",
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
			src := newCluster("move-closed-src")
			dst := newCluster("move-closed-dst")
			m := &store.Machine{
				Name:              "move-closed-w1",
				ClusterID:         &src.ID,
				Role:              "worker",
				ManagementAddress: "10.9.8.1",
				ManualLabels:      map[string]string{"site": "src"},
			}
			if err := st.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			opID := "op-move-closed"
			progress := map[string]any{}
			if tc.withMoveMeta {
				progress["move"] = map[string]any{
					"source_cluster_id":     src.ID,
					"source_role":           "worker",
					"target_cluster_id":     dst.ID,
					"management_address":    "10.9.8.1",
					"updated_manual_labels": map[string]any{"site": "dst"},
				}
			}
			if err := st.CreateOperation(ctx, &store.Operation{
				ID:         opID,
				Kind:       "MOVE_MACHINE",
				ClusterID:  dst.ID,
				MachineIDs: []string{m.ID},
				Status:     "PENDING",
				Progress:   progress,
			}); err != nil {
				t.Fatalf("CreateOperation: %v", err)
			}

			var execStore store.Store = st
			if tc.failLookup {
				execStore = &opLookupFailingStore{Store: st}
			}
			fake := &fakeNodeClient{}
			exec := NewExecutor(execStore, km, nil, talos.NewEngine(st, km), fake, nil)
			exec.SetSyncMode(true)
			if _, err := exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
				OperationId:             opID,
				Kind:                    "MOVE_MACHINE",
				ClusterId:               dst.ID,
				MachineIds:              []string{m.ID},
				InsecureMaintenanceMode: true,
			}); err != nil {
				t.Fatalf("StartOperation: %v", err)
			}
			stResp, err := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: opID})
			if err != nil {
				t.Fatalf("GetOperationStatus: %v", err)
			}
			if stResp.GetStatus() != "FAILED" {
				t.Fatalf("executor status = %q, want FAILED", stResp.GetStatus())
			}
			if len(fake.resetAddrs) != 0 || len(fake.appliedAddrs) != 0 {
				t.Fatalf("move without metadata touched the node: resets=%v applies=%v", fake.resetAddrs, fake.appliedAddrs)
			}
			after, err := st.GetMachine(ctx, m.ID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			if after.ClusterID == nil || *after.ClusterID != src.ID || after.ManualLabels["site"] != "src" {
				t.Fatalf("move without metadata changed membership: cluster=%v labels=%v", after.ClusterID, after.ManualLabels)
			}
		})
	}
}
