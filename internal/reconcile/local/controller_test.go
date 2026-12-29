package local

import (
	"context"
	"path/filepath"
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
