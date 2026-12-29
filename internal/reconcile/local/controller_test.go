package local

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	pluginv1 "github.com/dusto/sigils/gen/proto/sigils/plugin/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

func TestReconcileControllerAutomaticRunLoopAndPostBootstrapTransition(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "ctrl.db"))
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
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	// Machine enters bootstrap_applied BEFORE enrichment completes.
	m := &store.Machine{
		Name:              "auto-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.10.5",
		ProvisioningState: "discovered",
		SyncStatus:        "bootstrap_applied",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	fake := &fakeNodeClient{}
	exec := NewExecutor(st, km, nil, eng, fake, nil)
	ctrl := NewReconcileController(st, eng, fake, exec)

	// Before enrichment completes, ReconcileMachineOnce MUST preserve bootstrap_applied (not clobber to out_of_sync).
	stBefore, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil {
		t.Fatalf("ReconcileMachineOnce pre-enrich: %v", err)
	}
	if stBefore != "bootstrap_applied" {
		t.Fatalf("expected bootstrap_applied preserved while unenriched, got %q", stBefore)
	}

	// Start the background Run loop.
	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(ctx, 25*time.Millisecond)
	}()

	// Now finish enrichment; the background loop MUST automatically push Stage-2 and reach in_sync.
	cur, _ := st.GetMachine(ctx, m.ID)
	cur.ProvisioningState = "enriched"
	if err := st.UpdateMachine(ctx, cur); err != nil {
		t.Fatalf("UpdateMachine enriched: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, err := st.GetMachine(ctx, m.ID)
		if err == nil && got.SyncStatus == "in_sync" && got.AppliedConfigHash != "" {
			cancel()
			if runErr := <-done; runErr != nil {
				t.Fatalf("ctrl.Run returned error: %v", runErr)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	if runErr := <-done; runErr != nil {
		t.Fatalf("ctrl.Run returned error: %v", runErr)
	}
	got, _ := st.GetMachine(context.Background(), m.ID)
	t.Fatalf("automatic reconciliation loop did not converge bootstrap_applied machine to in_sync (got status=%q hash=%q)", got.SyncStatus, got.AppliedConfigHash)
}

func TestLocalExecutorRejectsMoveWithoutDestinationBeforeReset(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "move-guard.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	eng := talos.NewEngine(st, km)

	bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
	c := &store.Cluster{
		Name:              "src",
		Endpoint:          "https://src.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = st.CreateCluster(ctx, c)
	m := &store.Machine{Name: "cp-1", ClusterID: &c.ID, Role: "controlplane", ManagementAddress: "10.0.10.1"}
	_ = st.CreateMachine(ctx, m)
	op := &store.Operation{Kind: "MOVE_MACHINE", MachineIDs: []string{m.ID}, Status: "PENDING"}
	_ = st.CreateOperation(ctx, op)

	fake := &fakeNodeClient{}
	exec := NewExecutor(st, km, nil, eng, fake, nil)
	exec.SetSyncMode(true)
	_, _ = exec.StartOperation(ctx, &pluginv1.StartOperationRequest{
		OperationId: op.ID,
		Kind:        "MOVE_MACHINE",
		MachineIds:  []string{m.ID},
	})
	stRes, _ := exec.GetOperationStatus(ctx, &pluginv1.GetOperationStatusRequest{OperationId: op.ID})
	if stRes.GetStatus() != "FAILED" {
		t.Fatalf("expected FAILED for destinationless move, got %q", stRes.GetStatus())
	}
	if len(fake.etcdLeaveConfigs) != 0 || len(fake.resetAddrs) != 0 || len(fake.appliedAddrs) != 0 {
		t.Fatalf("destructive node calls executed on destinationless move: etcdLeave=%d reset=%d apply=%d",
			len(fake.etcdLeaveConfigs), len(fake.resetAddrs), len(fake.appliedAddrs))
	}
}

type flakyApplyClient struct {
	*fakeNodeClient
	failCount atomic.Int32
	attempts  atomic.Int32
	onApply   func()
}

func (f *flakyApplyClient) ApplyConfiguration(ctx context.Context, addr string, cfgYAML []byte, opts ApplyOptions) (*ApplyOutcome, error) {
	if f.onApply != nil {
		f.onApply()
	}
	if !opts.DryRun {
		n := f.attempts.Add(1)
		if n <= f.failCount.Load() {
			return nil, errors.New("apid unreachable (node still booting)")
		}
	}
	return f.fakeNodeClient.ApplyConfiguration(ctx, addr, cfgYAML, opts)
}

func TestReconcilePreservesPendingBootstrapRetriesTransientFailureAndNeverOverwritesEnrichment(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "reconcile-regressions.db"))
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
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	m := &store.Machine{
		Name:              "boot-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ProvisioningState: "discovered",
		SyncStatus:        "pending_bootstrap",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	flaky := &flakyApplyClient{fakeNodeClient: &fakeNodeClient{}}
	flaky.failCount.Store(2) // First 2 apply attempts fail transiently; 3rd succeeds!
	exec := NewExecutor(st, km, nil, eng, flaky, nil)
	ctrl := NewReconcileController(st, eng, flaky, exec)

	// 1. Initial sweep on pending_bootstrap MUST NOT overwrite pending_bootstrap -> out_of_sync.
	if err := ctrl.ReconcileAllOnce(ctx); err != nil {
		t.Fatalf("ReconcileAllOnce pending_bootstrap: %v", err)
	}
	afterSweep1, _ := st.GetMachine(ctx, m.ID)
	if afterSweep1.SyncStatus != "pending_bootstrap" {
		t.Fatalf("initial sweep broke pending_bootstrap: got %q", afterSweep1.SyncStatus)
	}

	// 2. Machine enters bootstrap_applied + enriched with management address; simulate 3 sweeps where
	// the node is unreachable for the first 2 sweeps and reachable on the 3rd!
	afterSweep1.SyncStatus = "bootstrap_applied"
	afterSweep1.ProvisioningState = "enriched"
	afterSweep1.ManagementAddress = "10.0.20.1"
	if err := st.UpdateMachine(ctx, afterSweep1); err != nil {
		t.Fatalf("UpdateMachine bootstrap_applied: %v", err)
	}

	// Simulate a concurrent enrichment update during ApplyConfiguration on attempt 3!
	flaky.onApply = func() {
		if flaky.attempts.Load() == 2 { // about to become attempt 3
			cur, gErr := st.GetMachine(ctx, m.ID)
			if gErr == nil {
				cur.ManagementAddress = "10.0.20.99"
				cur.Facts = map[string]any{"vendor": "supermicro"}
				cur.AutoLabels = map[string]string{"rack": "r42"}
				_ = st.UpdateMachine(ctx, cur)
			}
		}
	}

	// Sweep 1 (attempt 1 fails -> apply_failed)
	if _, err := ctrl.ReconcileMachineOnce(ctx, m.ID); err == nil {
		t.Fatalf("expected attempt 1 to fail")
	}
	s1, _ := st.GetMachine(ctx, m.ID)
	if s1.SyncStatus != "apply_failed" {
		t.Fatalf("expected apply_failed after attempt 1, got %q", s1.SyncStatus)
	}

	// Sweep 2 (attempt 2 MUST retry, NOT flip to out_of_sync!)
	if _, err := ctrl.ReconcileMachineOnce(ctx, m.ID); err == nil {
		t.Fatalf("expected attempt 2 to fail")
	}
	if flaky.attempts.Load() != 2 {
		t.Fatalf("transient failure stopped automatic retries: expected 2 attempts, got %d", flaky.attempts.Load())
	}

	// Sweep 3 (attempt 3 succeeds AND MUST preserve concurrent enrichment updates!)
	st3, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil || st3 != "in_sync" {
		t.Fatalf("expected attempt 3 to converge to in_sync, got status=%q err=%v", st3, err)
	}
	if flaky.attempts.Load() != 3 {
		t.Fatalf("expected 3 total apply attempts across 3 sweeps, got %d", flaky.attempts.Load())
	}

	finalM, _ := st.GetMachine(ctx, m.ID)
	if finalM.SyncStatus != "in_sync" || finalM.AppliedConfigHash == "" {
		t.Fatalf("expected final machine in_sync with applied hash, got %+v", finalM)
	}
	if finalM.ManagementAddress != "10.0.20.99" || finalM.Facts["vendor"] != "supermicro" || finalM.AutoLabels["rack"] != "r42" {
		t.Fatalf("reconciliation overwrote concurrent enrichment update: addr=%q facts=%v autoLabels=%v",
			finalM.ManagementAddress, finalM.Facts, finalM.AutoLabels)
	}
}
