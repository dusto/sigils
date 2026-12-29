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

	// Simulate a concurrent non-address enrichment update during ApplyConfiguration on attempt 3!
	flaky.onApply = func() {
		if flaky.attempts.Load() == 2 { // about to become attempt 3
			cur, gErr := st.GetMachine(ctx, m.ID)
			if gErr == nil {
				cur.Facts = map[string]any{"vendor": "supermicro"}
				cur.AutoLabels = map[string]string{"rack": "r42"}
				_ = st.UpdateMachine(ctx, cur)
			}
		}
	}

	// Sweep 1 (attempt 1 fails transiently -> restores bootstrap_applied for retry)
	if _, err := ctrl.ReconcileMachineOnce(ctx, m.ID); err == nil {
		t.Fatalf("expected attempt 1 to fail")
	}
	s1, _ := st.GetMachine(ctx, m.ID)
	if s1.SyncStatus != "bootstrap_applied" {
		t.Fatalf("expected bootstrap_applied preserved after transient Stage-2 failure, got %q", s1.SyncStatus)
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
	if finalM.Facts["vendor"] != "supermicro" || finalM.AutoLabels["rack"] != "r42" {
		t.Fatalf("reconciliation overwrote concurrent enrichment update: facts=%v autoLabels=%v",
			finalM.Facts, finalM.AutoLabels)
	}
}

type blockingApplyClient struct {
	*fakeNodeClient
	started    chan struct{}
	appliedCnt atomic.Int32
	onCall     func(ctx context.Context, addr string, opts ApplyOptions) error
}

func (b *blockingApplyClient) ApplyConfiguration(ctx context.Context, addr string, cfgYAML []byte, opts ApplyOptions) (*ApplyOutcome, error) {
	if !opts.DryRun {
		b.appliedCnt.Add(1)
	}
	if b.started != nil && !opts.DryRun {
		select {
		case b.started <- struct{}{}:
		default:
		}
	}
	if b.onCall != nil {
		if err := b.onCall(ctx, addr, opts); err != nil {
			return nil, err
		}
	}
	return b.fakeNodeClient.ApplyConfiguration(ctx, addr, cfgYAML, opts)
}

func TestReconcileCancellationAndRestartRecoverApplyingMachines(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "cancel-recover.db"))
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
		ReconcilePolicy:   "auto",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}

	m := &store.Machine{
		Name:              "node-cancel",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.40.1",
		ProvisioningState: "enriched",
		SyncStatus:        "out_of_sync",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	// Part A: Cancel context mid-apply; machine MUST NOT remain stuck in "applying".
	started := make(chan struct{}, 1)
	client := &blockingApplyClient{
		fakeNodeClient: &fakeNodeClient{},
		started:        started,
		onCall: func(callCtx context.Context, _ string, _ ApplyOptions) error {
			<-callCtx.Done()
			return callCtx.Err()
		},
	}
	exec := NewExecutor(st, km, nil, eng, client, nil)
	ctrl := NewReconcileController(st, eng, client, exec)

	applyCtx, applyCancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		_, rErr := ctrl.ReconcileMachineOnce(applyCtx, m.ID)
		done <- rErr
	}()
	<-started
	applyCancel()
	if err := <-done; err == nil {
		t.Fatalf("expected cancelled apply to return error")
	}

	afterCancel, err := st.GetMachine(ctx, m.ID)
	if err != nil {
		t.Fatalf("GetMachine after cancel: %v", err)
	}
	if afterCancel.SyncStatus == "applying" {
		t.Fatalf("cancelled apply left machine permanently stuck in applying")
	}
	if afterCancel.SyncStatus != "out_of_sync" {
		t.Fatalf("expected cancelled apply to restore out_of_sync, got %q", afterCancel.SyncStatus)
	}

	// Subsequent sweep succeeds cleanly once cancellation clears.
	client.onCall = nil
	if err := ctrl.ReconcileAllOnce(ctx); err != nil {
		t.Fatalf("ReconcileAllOnce after cancel: %v", err)
	}
	afterRetry, _ := st.GetMachine(ctx, m.ID)
	if afterRetry.SyncStatus != "in_sync" {
		t.Fatalf("expected subsequent sweep to converge to in_sync, got %q", afterRetry.SyncStatus)
	}

	// Part B: Simulate hard crash leaving machine stuck in "applying" in DB, plus another machine
	// legitimately owned by a RUNNING operation. On restart (new controller Run), the orphaned
	// machine MUST recover and converge while the active-op machine MUST stay "applying".
	crashedM := &store.Machine{
		Name:              "node-crashed",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.40.2",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
	}
	if err := st.CreateMachine(ctx, crashedM); err != nil {
		t.Fatalf("CreateMachine crashedM: %v", err)
	}
	activeOpM := &store.Machine{
		Name:              "node-active-op",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.40.3",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
	}
	if err := st.CreateMachine(ctx, activeOpM); err != nil {
		t.Fatalf("CreateMachine activeOpM: %v", err)
	}
	if err := st.CreateOperation(ctx, &store.Operation{
		Kind:                "UPGRADE_TALOS",
		ClusterID:           c.ID,
		MachineIDs:          []string{activeOpM.ID},
		Status:              "RUNNING",
		ExternalExecutionID: "sigils-active-remote-op",
	}); err != nil {
		t.Fatalf("CreateOperation: %v", err)
	}

	fakeAfterRestart := &fakeNodeClient{}
	exec2 := NewExecutor(st, km, nil, eng, fakeAfterRestart, nil)
	ctrl2 := NewReconcileController(st, eng, fakeAfterRestart, exec2)
	ctrl2.SetStaleApplyingTimeout(40 * time.Millisecond)
	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() {
		runDone <- ctrl2.Run(runCtx, 25*time.Millisecond)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, gErr := st.GetMachine(ctx, crashedM.ID)
		if gErr == nil && got.SyncStatus == "in_sync" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	runCancel()
	if err := <-runDone; err != nil {
		t.Fatalf("ctrl2.Run returned error: %v", err)
	}

	gotCrashed, _ := st.GetMachine(ctx, crashedM.ID)
	if gotCrashed.SyncStatus != "in_sync" {
		t.Fatalf("expected restart recovery to converge orphaned applying machine to in_sync, got %q", gotCrashed.SyncStatus)
	}
	gotActive, _ := st.GetMachine(ctx, activeOpM.ID)
	if gotActive.SyncStatus != "applying" {
		t.Fatalf("expected machine owned by active RUNNING operation to remain applying, got %q", gotActive.SyncStatus)
	}
}

func TestAutoPostBootstrapDoesNotAutoApplyUnbootstrappedApplyFailedMachine(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "no-unsolicited-apply.db"))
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

	// Simulate an unbootstrapped machine whose Talos upgrade failed, setting apply_failed
	// while AppliedConfigHash is still empty.
	m := &store.Machine{
		Name:              "unbootstrapped-failed-upgrade",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.50.1",
		ProvisioningState: "enriched",
		SyncStatus:        "apply_failed",
		AppliedConfigHash: "",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	fake := &fakeNodeClient{}
	exec := NewExecutor(st, km, nil, eng, fake, nil)
	ctrl := NewReconcileController(st, eng, fake, exec)

	gotStatus, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil {
		t.Fatalf("ReconcileMachineOnce: %v", err)
	}
	if len(fake.appliedAddrs) != 0 {
		t.Fatalf("unsolicited AUTO config apply fired on apply_failed unbootstrapped machine: applied=%v", fake.appliedAddrs)
	}
	if gotStatus != "apply_failed" {
		t.Fatalf("expected apply_failed preserved, got %q", gotStatus)
	}
}

// serializationRetryStore simulates PostgreSQL SQLSTATE 40001 where attempt 1 of WithTx
// executes fn (setting updated=true), fails commit, another writer wins the "applying" claim,
// and attempt 2 observes the winning writer's state.
type serializationRetryStore struct {
	store.Store
	targetMachineID string
	injected        atomic.Bool
}

func (s *serializationRetryStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if !s.injected.CompareAndSwap(false, true) {
		return s.Store.WithTx(ctx, fn)
	}
	// Attempt 1: execute fn inside a rolled-back transaction so fn sets updated=true, then abort.
	errSimConflict := errors.New("simulated 40001 serialization conflict")
	_ = s.Store.WithTx(ctx, func(tx store.Store) error {
		if err := fn(tx); err != nil {
			return err
		}
		return errSimConflict
	})
	// Another reconciler wins the claim before retry attempt 2 runs.
	m, err := s.GetMachine(ctx, s.targetMachineID)
	if err != nil {
		return err
	}
	m.SyncStatus = "applying"
	if err := s.UpdateMachine(ctx, m); err != nil {
		return err
	}
	// Attempt 2: retry fn against the real committed store where SyncStatus is already "applying".
	return s.Store.WithTx(ctx, fn)
}

func TestUpdateSyncFieldsDoesNotLeakUpdatedFlagAcrossSerializationRetries(t *testing.T) {
	ctx := context.Background()
	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "tx-retry.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawStore.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()

	bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
	c := &store.Cluster{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		ReconcilePolicy:   "auto",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	if err := rawStore.CreateCluster(ctx, c); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	m := &store.Machine{
		Name:              "contested-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.60.1",
		ProvisioningState: "enriched",
		SyncStatus:        "out_of_sync",
	}
	if err := rawStore.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	wrapped := &serializationRetryStore{Store: rawStore, targetMachineID: m.ID}
	eng := talos.NewEngine(wrapped, km)
	fake := &fakeNodeClient{}
	exec := NewExecutor(wrapped, km, nil, eng, fake, nil)
	ctrl := NewReconcileController(wrapped, eng, fake, exec)

	gotStatus, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil {
		t.Fatalf("ReconcileMachineOnce: %v", err)
	}
	if gotStatus != "applying" {
		t.Fatalf("expected status applying (held by winning reconciler), got %q", gotStatus)
	}
	if len(fake.appliedAddrs) != 0 {
		t.Fatalf("losing reconciler applied after serialization retry: applied=%v", fake.appliedAddrs)
	}
}

func TestAutoNoRebootAbortsApplyWhenManagementAddressChangesConcurrently(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "addr-drift.db"))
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
		ReconcilePolicy:   "auto_no_reboot",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	if err := st.CreateCluster(ctx, c); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	m := &store.Machine{
		Name:              "drift-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.70.1",
		ProvisioningState: "enriched",
		SyncStatus:        "out_of_sync",
	}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	var dryRunAddrs, liveApplyAddrs []string
	client := &blockingApplyClient{
		fakeNodeClient: &fakeNodeClient{},
		onCall: func(_ context.Context, addr string, opts ApplyOptions) error {
			if opts.DryRun {
				dryRunAddrs = append(dryRunAddrs, addr)
				if addr == "10.0.70.1" {
					// Simulate concurrent management_address update right during DryRun.
					cur, gErr := st.GetMachine(ctx, m.ID)
					if gErr != nil {
						return gErr
					}
					cur.ManagementAddress = "10.0.70.2"
					return st.UpdateMachine(ctx, cur)
				}
			} else {
				liveApplyAddrs = append(liveApplyAddrs, addr)
			}
			return nil
		},
	}
	exec := NewExecutor(st, km, nil, eng, client, nil)
	ctrl := NewReconcileController(st, eng, client, exec)

	// Sweep 1: DryRun targets 10.0.70.1, address concurrently changes to 10.0.70.2 -> MUST NOT live-apply!
	if _, err := ctrl.ReconcileMachineOnce(ctx, m.ID); err != nil {
		t.Fatalf("sweep 1 ReconcileMachineOnce: %v", err)
	}
	if len(dryRunAddrs) != 1 || dryRunAddrs[0] != "10.0.70.1" {
		t.Fatalf("expected DryRun on 10.0.70.1, got %v", dryRunAddrs)
	}
	if len(liveApplyAddrs) != 0 {
		t.Fatalf("live apply ran against mismatched address after DryRun: %v", liveApplyAddrs)
	}

	// Sweep 2: Both DryRun and live Apply target 10.0.70.2 consistently.
	st2, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil || st2 != "in_sync" {
		t.Fatalf("sweep 2 expected in_sync, got status=%q err=%v", st2, err)
	}
	if len(dryRunAddrs) != 2 || dryRunAddrs[1] != "10.0.70.2" || len(liveApplyAddrs) != 1 || liveApplyAddrs[0] != "10.0.70.2" {
		t.Fatalf("expected consistent DryRun + Apply on 10.0.70.2, got dryRun=%v live=%v", dryRunAddrs, liveApplyAddrs)
	}
}

func TestPartitionByFailureDomainUsesTopologyNodeIdentity(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "fd-identity.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	dc1 := &store.TopologyNode{Kind: "site", Name: "dc1"}
	dc2 := &store.TopologyNode{Kind: "site", Name: "dc2"}
	_ = st.CreateTopologyNode(ctx, dc1)
	_ = st.CreateTopologyNode(ctx, dc2)

	pair1 := &store.TopologyNode{Kind: "cab-pair", Name: "pair-01", ParentID: &dc1.ID}
	pair2 := &store.TopologyNode{Kind: "cab-pair", Name: "pair-01", ParentID: &dc2.ID}
	_ = st.CreateTopologyNode(ctx, pair1)
	_ = st.CreateTopologyNode(ctx, pair2)

	w1 := &store.Machine{Name: "w-dc1", TopologyNodeID: &pair1.ID}
	w2 := &store.Machine{Name: "w-dc2", TopologyNodeID: &pair2.ID}

	waves := partitionByFailureDomain(ctx, st, []*store.Machine{w1, w2}, "cab-pair")
	if len(waves) != 2 {
		t.Fatalf("expected 2 separate waves for identically named cab-pairs in dc1 and dc2, got %d (%+v)", len(waves), waves)
	}
	if waves[0].DomainID == waves[1].DomainID {
		t.Fatalf("expected distinct DomainIDs, got %q == %q", waves[0].DomainID, waves[1].DomainID)
	}
	if waves[0].DomainName != "site:dc1/cab-pair:pair-01" || waves[1].DomainName != "site:dc2/cab-pair:pair-01" {
		t.Fatalf("unexpected wave labels: %q, %q", waves[0].DomainName, waves[1].DomainName)
	}
}

func TestSecondControllerStartupDoesNotDuplicateLiveApply(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "two-controllers.db"))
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
		ReconcilePolicy:   "auto",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = st.CreateCluster(ctx, c)
	m := &store.Machine{
		Name:              "live-apply-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.80.1",
		ProvisioningState: "enriched",
		SyncStatus:        "out_of_sync",
	}
	_ = st.CreateMachine(ctx, m)

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	client1 := &blockingApplyClient{
		fakeNodeClient: &fakeNodeClient{},
		started:        started,
		onCall: func(_ context.Context, _ string, _ ApplyOptions) error {
			<-release
			return nil
		},
	}
	client2 := &blockingApplyClient{fakeNodeClient: &fakeNodeClient{}}

	exec1 := NewExecutor(st, km, nil, eng, client1, nil)
	ctrl1 := NewReconcileController(st, eng, client1, exec1)
	ctrl1.SetStaleApplyingTimeout(60 * time.Millisecond)

	exec2 := NewExecutor(st, km, nil, eng, client2, nil)
	ctrl2 := NewReconcileController(st, eng, client2, exec2)
	ctrl2.SetStaleApplyingTimeout(60 * time.Millisecond)

	// Start live apply on controller 1.
	done1 := make(chan error, 1)
	go func() {
		_, rErr := ctrl1.ReconcileMachineOnce(ctx, m.ID)
		done1 <- rErr
	}()
	<-started

	// Start controller 2's Run loop WHILE controller 1 is actively applying (even longer than
	// staleApplyingTimeout, verifying both startup age respect AND lease heartbeat renewal!).
	run2Ctx, cancel2 := context.WithCancel(ctx)
	done2 := make(chan error, 1)
	go func() {
		done2 <- ctrl2.Run(run2Ctx, 20*time.Millisecond)
	}()
	time.Sleep(150 * time.Millisecond)
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("ctrl2.Run error: %v", err)
	}

	close(release)
	if err := <-done1; err != nil {
		t.Fatalf("ctrl1.ReconcileMachineOnce error: %v", err)
	}

	if client1.appliedCnt.Load() != 1 || client2.appliedCnt.Load() != 0 {
		t.Fatalf("second controller caused duplicate configuration push: ctrl1=%d ctrl2=%d",
			client1.appliedCnt.Load(), client2.appliedCnt.Load())
	}
}

func TestCrashedLocalExecutorOperationAndApplyingMachineRecover(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "local-exec-crash.db"))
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
		ReconcilePolicy:   "auto",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = st.CreateCluster(ctx, c)

	// Case 1: Controller lease-aged recovery recovers an orphaned local-* RUNNING op whose restarted executor returns UNKNOWN.
	m1 := &store.Machine{
		Name:              "local-crash-1",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.81.1",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
	}
	_ = st.CreateMachine(ctx, m1)
	op1 := &store.Operation{
		Kind:                "APPLY_CONFIG",
		ClusterID:           c.ID,
		MachineIDs:          []string{m1.ID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-op-crashed-1",
	}
	_ = st.CreateOperation(ctx, op1)
	m1.ApplyingOwner = store.ApplyOwnerOperation(op1.ID)
	_ = st.UpdateMachine(ctx, m1)

	fake := &fakeNodeClient{}
	restartedExec := NewExecutor(st, km, nil, eng, fake, nil)
	ctrl := NewReconcileController(st, eng, fake, restartedExec)
	ctrl.SetStaleApplyingTimeout(30 * time.Millisecond)

	time.Sleep(50 * time.Millisecond)
	if err := ctrl.RecoverStaleApplying(ctx); err != nil {
		t.Fatalf("RecoverStaleApplying: %v", err)
	}
	gotOp1, _ := st.GetOperation(ctx, op1.ID)
	if gotOp1.Status != "FAILED" {
		t.Fatalf("expected crashed local-* operation to recover to FAILED, got %q", gotOp1.Status)
	}
	gotM1, _ := st.GetMachine(ctx, m1.ID)
	if gotM1.SyncStatus != "apply_failed" || gotM1.ApplyingOwner != "" {
		t.Fatalf("expected machine released from applying to apply_failed with empty owner, got status=%q owner=%q", gotM1.SyncStatus, gotM1.ApplyingOwner)
	}

	// Case 2: Second server startup calling RecoverOrphanedOperations MUST respect lease expiry
	// and NEVER fail another server's live local operation while its heartbeat is fresh.
	m2 := &store.Machine{
		Name:              "local-crash-2",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.81.2",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
	}
	_ = st.CreateMachine(ctx, m2)
	op2 := &store.Operation{
		Kind:                "UPGRADE_TALOS",
		ClusterID:           c.ID,
		MachineIDs:          []string{m2.ID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-op-crashed-2",
	}
	_ = st.CreateOperation(ctx, op2)
	m2.ApplyingOwner = store.ApplyOwnerOperation(op2.ID)
	_ = st.UpdateMachine(ctx, m2)

	// Fresh lease (default 10m): sibling server startup MUST NOT mark op2 FAILED!
	if err := restartedExec.RecoverOrphanedOperations(ctx); err != nil {
		t.Fatalf("RecoverOrphanedOperations fresh: %v", err)
	}
	gotOp2Fresh, _ := st.GetOperation(ctx, op2.ID)
	if gotOp2Fresh.Status != "RUNNING" {
		t.Fatalf("second server startup prematurely failed live local-* op with fresh heartbeat: got %q", gotOp2Fresh.Status)
	}
	gotM2Fresh, _ := st.GetMachine(ctx, m2.ID)
	if gotM2Fresh.SyncStatus != "applying" {
		t.Fatalf("second server startup disturbed live applying machine: got %q", gotM2Fresh.SyncStatus)
	}

	// Once lease expires, RecoverOrphanedOperations marks op2 FAILED and releases m2.
	restartedExec.SetStaleOpTimeout(30 * time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	if err := restartedExec.RecoverOrphanedOperations(ctx); err != nil {
		t.Fatalf("RecoverOrphanedOperations expired: %v", err)
	}
	gotOp2, _ := st.GetOperation(ctx, op2.ID)
	if gotOp2.Status != "FAILED" {
		t.Fatalf("expected RecoverOrphanedOperations to mark expired local-* op FAILED, got %q", gotOp2.Status)
	}
	gotM2, _ := st.GetMachine(ctx, m2.ID)
	if gotM2.SyncStatus != "apply_failed" || gotM2.ApplyingOwner != "" {
		t.Fatalf("expected RecoverOrphanedOperations to release applying machine to apply_failed, got status=%q owner=%q", gotM2.SyncStatus, gotM2.ApplyingOwner)
	}

	// Case 3: Interrupted operation with empty ExternalExecutionID (PENDING) and machine applying
	// recovers via RecoverStaleApplying once lease expires.
	m3 := &store.Machine{
		Name:              "unattached-crash-3",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.81.3",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
	}
	_ = st.CreateMachine(ctx, m3)
	op3 := &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  c.ID,
		MachineIDs: []string{m3.ID},
		Status:     "PENDING",
	}
	_ = st.CreateOperation(ctx, op3)
	m3.ApplyingOwner = store.ApplyOwnerOperation(op3.ID)
	_ = st.UpdateMachine(ctx, m3)

	time.Sleep(50 * time.Millisecond)
	if err := ctrl.RecoverStaleApplying(ctx); err != nil {
		t.Fatalf("RecoverStaleApplying unattached: %v", err)
	}
	gotOp3, _ := st.GetOperation(ctx, op3.ID)
	if gotOp3.Status != "FAILED" {
		t.Fatalf("expected expired unattached PENDING op to recover to FAILED, got %q", gotOp3.Status)
	}
	gotM3, _ := st.GetMachine(ctx, m3.ID)
	if gotM3.SyncStatus != "apply_failed" || gotM3.ApplyingOwner != "" {
		t.Fatalf("expected machine released from applying after unattached op recovery, got status=%q owner=%q", gotM3.SyncStatus, gotM3.ApplyingOwner)
	}

	// Case 4: Recovering an orphaned dry-run operation MUST leave a separate live apply's
	// "applying" machine state completely untouched!
	m4 := &store.Machine{
		Name:              "dryrun-live-apply-4",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.81.4",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
		ApplyingOwner:     store.ApplyOwnerReconcile("live-claim-4"),
	}
	_ = st.CreateMachine(ctx, m4)
	opDry := &store.Operation{
		Kind:                "APPLY_CONFIG",
		ClusterID:           c.ID,
		MachineIDs:          []string{m4.ID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-op-dryrun-4",
		Progress:            map[string]any{"dry_run": true},
	}
	_ = st.CreateOperation(ctx, opDry)
	time.Sleep(50 * time.Millisecond)
	if err := restartedExec.RecoverOrphanedOperations(ctx); err != nil {
		t.Fatalf("RecoverOrphanedOperations dryrun: %v", err)
	}
	gotOpDry, _ := st.GetOperation(ctx, opDry.ID)
	if gotOpDry.Status != "FAILED" {
		t.Fatalf("expected expired orphaned dry-run op marked FAILED, got %q", gotOpDry.Status)
	}
	gotM4, _ := st.GetMachine(ctx, m4.ID)
	if gotM4.SyncStatus != "applying" {
		t.Fatalf("dry-run recovery mutated separate live applying machine to %q", gotM4.SyncStatus)
	}
}

func TestReconcileDoesNotMarkNewManagementAddressInSyncWhenAddressChangesDuringApply(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "addr-change-mid-apply.db"))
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
		Name:              "readdressed-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.82.1",
		ProvisioningState: "enriched",
		SyncStatus:        "bootstrap_applied",
	}
	_ = st.CreateMachine(ctx, m)

	var appliedEndpoints []string
	client := &blockingApplyClient{
		fakeNodeClient: &fakeNodeClient{},
		onCall: func(_ context.Context, addr string, opts ApplyOptions) error {
			if !opts.DryRun {
				appliedEndpoints = append(appliedEndpoints, addr)
				if addr == "10.0.82.1" {
					// Concurrently change management_address WHILE applying to old endpoint 10.0.82.1.
					cur, gErr := st.GetMachine(ctx, m.ID)
					if gErr != nil {
						return gErr
					}
					cur.ManagementAddress = "10.0.82.2"
					return st.UpdateMachine(ctx, cur)
				}
			}
			return nil
		},
	}
	exec := NewExecutor(st, km, nil, eng, client, nil)
	ctrl := NewReconcileController(st, eng, client, exec)

	// Sweep 1 applied ONLY to 10.0.82.1 while address changed to 10.0.82.2 -> MUST NOT mark 10.0.82.2 in_sync!
	st1, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil {
		t.Fatalf("sweep 1 ReconcileMachineOnce: %v", err)
	}
	after1, _ := st.GetMachine(ctx, m.ID)
	if after1.ManagementAddress != "10.0.82.2" {
		t.Fatalf("expected new management_address 10.0.82.2 preserved, got %q", after1.ManagementAddress)
	}
	if st1 == "in_sync" || after1.SyncStatus == "in_sync" || after1.AppliedConfigHash != "" {
		t.Fatalf("new management endpoint was falsely marked in_sync without being applied: status=%q hash=%q",
			after1.SyncStatus, after1.AppliedConfigHash)
	}

	// Sweep 2 applies to the NEW endpoint 10.0.82.2 and only THEN marks in_sync!
	st2, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil || st2 != "in_sync" {
		t.Fatalf("sweep 2 expected in_sync after applying to new endpoint, got status=%q err=%v", st2, err)
	}
	if len(appliedEndpoints) != 2 || appliedEndpoints[0] != "10.0.82.1" || appliedEndpoints[1] != "10.0.82.2" {
		t.Fatalf("expected apply to old then new endpoint, got %v", appliedEndpoints)
	}
}

func TestEarlierDryRunDoesNotPreventStage2CrashRecovery(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "dryrun-stage2-recovery.db"))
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
		Name:              "stage2-after-dryrun",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.83.1",
		ProvisioningState: "enriched",
		SyncStatus:        "applying",
		AppliedConfigHash: "",
	}
	_ = st.CreateMachine(ctx, m)

	// Earlier successful dry-run operation targeting this machine.
	_ = st.CreateOperation(ctx, &store.Operation{
		Kind:       "APPLY_CONFIG",
		ClusterID:  c.ID,
		MachineIDs: []string{m.ID},
		Status:     "SUCCEEDED",
		Progress:   map[string]any{"dry_run": true},
	})

	fake := &fakeNodeClient{}
	exec := NewExecutor(st, km, nil, eng, fake, nil)
	ctrl := NewReconcileController(st, eng, fake, exec)
	ctrl.SetStaleApplyingTimeout(30 * time.Millisecond)

	time.Sleep(50 * time.Millisecond)
	if err := ctrl.ReconcileAllOnce(ctx); err != nil {
		t.Fatalf("ReconcileAllOnce: %v", err)
	}
	after, _ := st.GetMachine(ctx, m.ID)
	if after.SyncStatus != "in_sync" || after.AppliedConfigHash == "" {
		t.Fatalf("earlier dry run blocked automatic Stage-2 crash recovery: status=%q hash=%q", after.SyncStatus, after.AppliedConfigHash)
	}
}

func TestExpiredNonDryRunOperationRecoveryDoesNotCauseDuplicateAutoApply(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "durable-owner.db"))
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
		ReconcilePolicy:   "auto",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = st.CreateCluster(ctx, c)
	m := &store.Machine{
		Name:              "owned-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.84.1",
		ProvisioningState: "enriched",
		SyncStatus:        "out_of_sync",
	}
	_ = st.CreateMachine(ctx, m)

	// Older non-dry-run operation referencing m that will expire while a newer apply owns m.
	oldOp := &store.Operation{
		Kind:                "APPLY_CONFIG",
		ClusterID:           c.ID,
		MachineIDs:          []string{m.ID},
		Status:              "RUNNING",
		ExternalExecutionID: "local-old-expired-op",
	}
	_ = st.CreateOperation(ctx, oldOp)

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	client1 := &blockingApplyClient{
		fakeNodeClient: &fakeNodeClient{},
		started:        started,
		onCall: func(_ context.Context, _ string, _ ApplyOptions) error {
			<-release
			return nil
		},
	}
	client2 := &blockingApplyClient{fakeNodeClient: &fakeNodeClient{}}

	exec1 := NewExecutor(st, km, nil, eng, client1, nil)
	ctrl1 := NewReconcileController(st, eng, client1, exec1)
	ctrl1.SetStaleApplyingTimeout(60 * time.Millisecond)

	exec2 := NewExecutor(st, km, nil, eng, client2, nil)
	exec2.SetStaleOpTimeout(30 * time.Millisecond)
	ctrl2 := NewReconcileController(st, eng, client2, exec2)
	ctrl2.SetStaleApplyingTimeout(30 * time.Millisecond)

	// Start a live apply on controller 1 (claims ApplyingOwner = "reconcile:<uuid>").
	done1 := make(chan error, 1)
	go func() {
		_, rErr := ctrl1.ReconcileMachineOnce(ctx, m.ID)
		done1 <- rErr
	}()
	<-started

	// Wait for oldOp to expire, then run recovery + full auto sweep on controller 2 WHILE
	// controller 1 is still actively applying!
	time.Sleep(50 * time.Millisecond)
	if err := exec2.RecoverOrphanedOperations(ctx); err != nil {
		t.Fatalf("exec2.RecoverOrphanedOperations: %v", err)
	}
	if err := ctrl2.ReconcileAllOnce(ctx); err != nil {
		t.Fatalf("ctrl2.ReconcileAllOnce: %v", err)
	}

	gotOldOp, _ := st.GetOperation(ctx, oldOp.ID)
	if gotOldOp.Status != "FAILED" {
		t.Fatalf("expected expired oldOp marked FAILED, got %q", gotOldOp.Status)
	}
	midM, _ := st.GetMachine(ctx, m.ID)
	if midM.SyncStatus != "applying" {
		t.Fatalf("expired older op recovery cleared newer live apply claim! status=%q owner=%q", midM.SyncStatus, midM.ApplyingOwner)
	}

	close(release)
	if err := <-done1; err != nil {
		t.Fatalf("ctrl1.ReconcileMachineOnce: %v", err)
	}
	if client1.appliedCnt.Load() != 1 || client2.appliedCnt.Load() != 0 {
		t.Fatalf("expired operation recovery triggered duplicate auto push: ctrl1=%d ctrl2=%d",
			client1.appliedCnt.Load(), client2.appliedCnt.Load())
	}
	finalM, _ := st.GetMachine(ctx, m.ID)
	if finalM.SyncStatus != "in_sync" || finalM.ApplyingOwner != "" {
		t.Fatalf("expected final machine in_sync with cleared owner, got status=%q owner=%q", finalM.SyncStatus, finalM.ApplyingOwner)
	}
}

type claimOnTxStore struct {
	store.Store
	targetMachineID string
	claimOwner      string
	injected        atomic.Bool
}

func (s *claimOnTxStore) WithTx(ctx context.Context, fn func(tx store.Store) error) error {
	if s.injected.CompareAndSwap(false, true) {
		m, err := s.GetMachine(ctx, s.targetMachineID)
		if err != nil {
			return err
		}
		m.SyncStatus = "applying"
		m.ApplyingOwner = s.claimOwner
		if err := s.UpdateMachine(ctx, m); err != nil {
			return err
		}
	}
	return s.Store.WithTx(ctx, fn)
}

func TestReconcileInSyncPathDoesNotOverwriteConcurrentApplyClaim(t *testing.T) {
	ctx := context.Background()
	rawStore, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "insync-race.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = rawStore.Close() }()
	km, _ := sigilscrypto.NewEphemeralKeyManager()
	eng := talos.NewEngine(rawStore, km)

	bundle, _ := talos.GenerateSecretsBundle("v1.14.9")
	enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, bundle)
	c := &store.Cluster{
		Name:              "prod",
		Endpoint:          "https://prod.k8s.internal:6443",
		TalosVersion:      "v1.14.9",
		KubernetesVersion: "v1.33.0",
		ReconcilePolicy:   "auto",
		SecretsBundleEnc:  enc,
		SecretsNonce:      nonce,
		SecretsKeyID:      keyID,
	}
	_ = rawStore.CreateCluster(ctx, c)
	m := &store.Machine{
		Name:              "insync-race-node",
		ClusterID:         &c.ID,
		Role:              "worker",
		ManagementAddress: "10.0.85.1",
		ProvisioningState: "enriched",
		SyncStatus:        "out_of_sync",
	}
	_ = rawStore.CreateMachine(ctx, m)

	// Pre-populate AppliedConfigHash == rendered DesiredConfigHash so ReconcileMachineOnce
	// takes the matching-hash fast path while a concurrent ApplyMachineConfig claims "applying".
	rendered, err := eng.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		t.Fatalf("RenderMachineConfig: %v", err)
	}
	m.AppliedConfigHash = rendered.DesiredConfigHash
	m.DesiredConfigHash = rendered.DesiredConfigHash
	if err := rawStore.UpdateMachine(ctx, m); err != nil {
		t.Fatalf("UpdateMachine: %v", err)
	}

	wrapped := &claimOnTxStore{
		Store:           rawStore,
		targetMachineID: m.ID,
		claimOwner:      store.ApplyOwnerOperation("op-concurrent-live"),
	}
	wrappedEng := talos.NewEngine(wrapped, km)
	fake := &fakeNodeClient{}
	exec := NewExecutor(wrapped, km, nil, wrappedEng, fake, nil)
	ctrl := NewReconcileController(wrapped, wrappedEng, fake, exec)

	gotStatus, err := ctrl.ReconcileMachineOnce(ctx, m.ID)
	if err != nil {
		t.Fatalf("ReconcileMachineOnce: %v", err)
	}
	if gotStatus != "applying" {
		t.Fatalf("in-sync path overwrote concurrent applying status: got %q want applying", gotStatus)
	}
	after, _ := rawStore.GetMachine(ctx, m.ID)
	if after.SyncStatus != "applying" || after.ApplyingOwner != store.ApplyOwnerOperation("op-concurrent-live") {
		t.Fatalf("in-sync path clobbered concurrent apply claim! status=%q owner=%q", after.SyncStatus, after.ApplyingOwner)
	}
}
