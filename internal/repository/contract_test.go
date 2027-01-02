package repository_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/postgres"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func runStoreContractSuite(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("TopologyCRUDAndUniqueness", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()

		site := &store.TopologyNode{
			Kind:     "site",
			Name:     "dc1",
			Labels:   map[string]string{"region": "us-east"},
			Metadata: map[string]any{"bgp_asn": float64(65001)},
		}
		if err := s.CreateTopologyNode(ctx, site); err != nil {
			t.Fatalf("CreateTopologyNode site: %v", err)
		}
		cab := &store.TopologyNode{
			Kind:     "cabinet",
			Name:     "cab-01a",
			ParentID: &site.ID,
			Source:   "auto",
		}
		if err := s.CreateTopologyNode(ctx, cab); err != nil {
			t.Fatalf("CreateTopologyNode cabinet: %v", err)
		}
		got, err := s.FindTopologyNode(ctx, &site.ID, "cabinet", "cab-01a")
		if err != nil || got.ID != cab.ID {
			t.Fatalf("FindTopologyNode failed: got=%+v err=%v", got, err)
		}

		// Duplicate root node must fail with ErrAlreadyExists.
		dup := &store.TopologyNode{Kind: "site", Name: "dc1"}
		if err := s.CreateTopologyNode(ctx, dup); !errors.Is(err, store.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists for duplicate root topology node, got %v", err)
		}
	})

	t.Run("MachineMultiIdentifierNormalizationAndConflict", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()

		m1 := &store.Machine{
			Name:         "node-01",
			FQDN:         "node-01.dc1.internal",
			ProviderType: "baremetal",
			Identifiers: []store.MachineIdentifier{
				{Kind: "mac", Value: "AA-BB-CC-DD-EE-01"},
				{Kind: "mac", Value: "aa:bb:cc:dd:ee:02"},
				{Kind: "smbios_uuid", Value: "11111111-2222-3333-4444-555555555555"},
				{Kind: "instance_id", Value: "i-0abc123"},
			},
		}
		if err := s.CreateMachine(ctx, m1); err != nil {
			t.Fatalf("CreateMachine m1: %v", err)
		}

		for _, lookup := range [][2]string{
			{"mac", "aa:bb:cc:dd:ee:01"},
			{"mac", "AA:BB:CC:DD:EE:02"},
			{"smbios_uuid", "11111111-2222-3333-4444-555555555555"},
			{"instance_id", "i-0abc123"},
		} {
			got, err := s.FindMachineByIdentifier(ctx, lookup[0], lookup[1])
			if err != nil || got.ID != m1.ID {
				t.Fatalf("lookup %v failed: got=%+v err=%v", lookup, got, err)
			}
		}

		// Another machine claiming the same MAC must be rejected.
		m2 := &store.Machine{
			Name: "node-02",
			Identifiers: []store.MachineIdentifier{
				{Kind: "mac", Value: "aa:bb:cc:dd:ee:01"},
			},
		}
		if err := s.CreateMachine(ctx, m2); !errors.Is(err, store.ErrAlreadyExists) {
			t.Fatalf("expected ErrAlreadyExists for conflicting MAC, got %v", err)
		}
	})

	t.Run("TransactionalRollback", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()

		sentinel := errors.New("abort tx")
		err := s.WithTx(ctx, func(tx store.Store) error {
			if err := tx.CreatePatch(ctx, &store.Patch{
				Name:    "rollback-patch",
				Content: "machine: {}",
			}); err != nil {
				return err
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("expected sentinel error, got %v", err)
		}
		if _, err := s.GetPatchByName(ctx, "rollback-patch"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected rolled-back patch to not exist, got %v", err)
		}
	})

	t.Run("ClusterPoolPatchOperationAndAudit", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()

		c := &store.Cluster{
			Name:               "prod",
			Endpoint:           "https://prod.k8s.internal:6443",
			TalosVersion:       "v1.14.9",
			KubernetesVersion:  "v1.33.0",
			AutoHostnameConfig: true,
			KubeconfigAuth: store.KubeconfigAuthConfig{
				OIDC: &store.KubeconfigOIDCConfig{
					IssuerURL: "https://idp.example.com",
					ClientID:  "kubectl",
				},
			},
			SecretsBundleEnc: []byte("enc"),
			SecretsNonce:     []byte("0123456789ab"),
			SecretsKeyID:     "k1",
		}
		if err := s.CreateCluster(ctx, c); err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		gotC, err := s.GetClusterByName(ctx, "prod")
		if err != nil || gotC.KubeconfigAuth.OIDC == nil || gotC.KubeconfigAuth.OIDC.ClientID != "kubectl" {
			t.Fatalf("GetClusterByName mismatch: got=%+v err=%v", gotC, err)
		}

		baseAuditTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := s.InsertAuditEvent(ctx, &store.AuditEvent{
			Timestamp: baseAuditTime,
			Action:    "ClusterService.CreateCluster",
			Subject:   "alice",
			Outcome:   "success",
		}); err != nil {
			t.Fatalf("InsertAuditEvent: %v", err)
		}
		// Insert >100 newer unrelated audit events to verify SQL filters are applied BEFORE LIMIT.
		for i := 1; i <= 120; i++ {
			if err := s.InsertAuditEvent(ctx, &store.AuditEvent{
				Timestamp: baseAuditTime.Add(time.Duration(i) * time.Second),
				Action:    "InventoryService.ListMachines",
				Subject:   "bob",
				Outcome:   "denied",
			}); err != nil {
				t.Fatalf("InsertAuditEvent noise %d: %v", i, err)
			}
		}
		events, err := s.ListAuditEvents(ctx, store.AuditFilter{
			Action:  "ClusterService.CreateCluster",
			Subject: "alice",
			Outcome: "success",
			Limit:   10,
		})
		if err != nil || len(events) != 1 || events[0].Subject != "alice" || events[0].Action != "ClusterService.CreateCluster" {
			t.Fatalf("ListAuditEvents filter-before-LIMIT failed: len=%d events=%+v err=%v", len(events), events, err)
		}

		// Verify AttachOperationExecution atomically transitions PENDING -> RUNNING
		// and NEVER overwrites a terminal SUCCEEDED status or progress_json.
		op1 := &store.Operation{Kind: "APPLY_CONFIG", ClusterID: c.ID, Status: "PENDING"}
		if err := s.CreateOperation(ctx, op1); err != nil {
			t.Fatalf("CreateOperation op1: %v", err)
		}
		attached1, err := s.AttachOperationExecution(ctx, op1.ID, "exec-1", "run-1")
		if err != nil || attached1.Status != "RUNNING" || attached1.ExternalExecutionID != "exec-1" {
			t.Fatalf("AttachOperationExecution PENDING->RUNNING failed: got=%+v err=%v", attached1, err)
		}

		op2 := &store.Operation{
			Kind:      "APPLY_CONFIG",
			ClusterID: c.ID,
			Status:    "SUCCEEDED",
			Progress:  map[string]any{"m1": "SUCCEEDED"},
		}
		if err := s.CreateOperation(ctx, op2); err != nil {
			t.Fatalf("CreateOperation op2: %v", err)
		}
		attached2, err := s.AttachOperationExecution(ctx, op2.ID, "exec-2", "run-2")
		if err != nil {
			t.Fatalf("AttachOperationExecution SUCCEEDED: %v", err)
		}
		if attached2.Status != "SUCCEEDED" || attached2.ExternalExecutionID != "exec-2" || attached2.Progress["m1"] != "SUCCEEDED" {
			t.Fatalf("AttachOperationExecution clobbered terminal status or progress: %+v", attached2)
		}

		// Verify overlapping progress callbacks serialized via GetOperationForUpdate do not
		// clobber each other or erase execution IDs attached concurrently by dispatch.
		op3 := &store.Operation{
			Kind:       "APPLY_CONFIG",
			ClusterID:  c.ID,
			MachineIDs: []string{"m1", "m2"},
			Status:     "PENDING",
			Progress:   map[string]any{"machine_states": map[string]any{"m1": "PENDING", "m2": "PENDING"}},
		}
		if err := s.CreateOperation(ctx, op3); err != nil {
			t.Fatalf("CreateOperation op3: %v", err)
		}

		firstLocked := make(chan struct{})
		errs := make(chan error, 3)
		var wg sync.WaitGroup
		wg.Add(3)

		// Callback 1 acquires row lock first, holds it briefly while Callback 2 and Attach overlap.
		go func() {
			defer wg.Done()
			errs <- s.WithTx(ctx, func(tx store.Store) error {
				op, err := tx.GetOperationForUpdate(ctx, op3.ID)
				if err != nil {
					return err
				}
				close(firstLocked)
				time.Sleep(60 * time.Millisecond)
				if op.Progress == nil {
					op.Progress = map[string]any{}
				}
				op.Progress["m1"] = "SUCCEEDED"
				op.Status = "RUNNING"
				return tx.UpdateOperation(ctx, op)
			})
		}()

		// Callback 2 starts while Callback 1 holds the lock and updates m2.
		go func() {
			defer wg.Done()
			<-firstLocked
			errs <- s.WithTx(ctx, func(tx store.Store) error {
				op, err := tx.GetOperationForUpdate(ctx, op3.ID)
				if err != nil {
					return err
				}
				if op.Progress == nil {
					op.Progress = map[string]any{}
				}
				op.Progress["m2"] = "SUCCEEDED"
				op.Status = "SUCCEEDED"
				return tx.UpdateOperation(ctx, op)
			})
		}()

		// Concurrent dispatch attachment records external execution IDs.
		go func() {
			defer wg.Done()
			<-firstLocked
			_, err := s.AttachOperationExecution(ctx, op3.ID, "wf-concurrent", "run-concurrent")
			errs <- err
		}()

		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent operation update failed: %v", err)
			}
		}

		finalOp, err := s.GetOperation(ctx, op3.ID)
		if err != nil {
			t.Fatalf("GetOperation op3: %v", err)
		}
		if finalOp.Progress["m1"] != "SUCCEEDED" || finalOp.Progress["m2"] != "SUCCEEDED" {
			t.Fatalf("overlapping progress callbacks lost an update: %+v", finalOp.Progress)
		}
		if finalOp.ExternalExecutionID != "wf-concurrent" || finalOp.ExternalRunID != "run-concurrent" {
			t.Fatalf("overlapping callback cleared execution IDs: exec=%q run=%q", finalOp.ExternalExecutionID, finalOp.ExternalRunID)
		}

		// Verify concurrent CompareAndSwapClusterVersions allows EXACTLY ONE winner
		// when two upgrades race from the same previous_version, and preserves unrelated fields.
		startRace := make(chan struct{})
		type casOutcome struct {
			version string
			swapped bool
			err     error
		}
		casCh := make(chan casOutcome, 2)
		var casWG sync.WaitGroup
		casWG.Add(2)
		for _, target := range []string{"v1.14.10", "v1.15.0"} {
			go func(ver string) {
				defer casWG.Done()
				<-startRace
				swapped, err := s.CompareAndSwapClusterVersions(ctx, c.ID,
					store.ClusterVersions{Talos: "v1.14.9", Kubernetes: "v1.33.0"}, store.ClusterVersions{Talos: ver, Kubernetes: "v1.33.0"})
				casCh <- casOutcome{version: ver, swapped: swapped, err: err}
			}(target)
		}
		close(startRace)
		casWG.Wait()
		close(casCh)

		winners := 0
		winnerVer := ""
		for out := range casCh {
			if out.err != nil {
				t.Fatalf("CompareAndSwapClusterVersions(%s): %v", out.version, out.err)
			}
			if out.swapped {
				winners++
				winnerVer = out.version
			}
		}
		if winners != 1 {
			t.Fatalf("expected exactly 1 CAS winner from concurrent version transitions, got %d", winners)
		}
		afterCAS, err := s.GetCluster(ctx, c.ID)
		if err != nil {
			t.Fatalf("GetCluster after CAS: %v", err)
		}
		if afterCAS.TalosVersion != winnerVer || afterCAS.Endpoint != c.Endpoint || afterCAS.KubernetesVersion != "v1.33.0" {
			t.Fatalf("unexpected cluster state after CAS: got=%+v wantVersion=%s", afterCAS, winnerVer)
		}

		// Verify CompareAndSwapClusterVersions rejects a stale value in EITHER column and accepts a matching pair.
		for name, stale := range map[string]store.ClusterVersions{
			"stale kubernetes": {Talos: winnerVer, Kubernetes: "v1.32.0"},
			"stale talos":      {Talos: "v1.14.9", Kubernetes: "v1.33.0"},
		} {
			swapped, err := s.CompareAndSwapClusterVersions(ctx, c.ID, stale, store.ClusterVersions{Talos: winnerVer, Kubernetes: "v1.33.1"})
			if err != nil || swapped {
				t.Fatalf("%s: expected swapped=false, got swapped=%v err=%v", name, swapped, err)
			}
		}
		k8sOK, err := s.CompareAndSwapClusterVersions(ctx, c.ID,
			store.ClusterVersions{Talos: winnerVer, Kubernetes: "v1.33.0"}, store.ClusterVersions{Talos: winnerVer, Kubernetes: "v1.33.1"})
		if err != nil || !k8sOK {
			t.Fatalf("expected matching CAS to succeed, got swapped=%v err=%v", k8sOK, err)
		}
		afterK8s, _ := s.GetCluster(ctx, c.ID)
		if afterK8s.KubernetesVersion != "v1.33.1" || afterK8s.TalosVersion != winnerVer {
			t.Fatalf("unexpected cluster state after k8s CAS: %+v", afterK8s)
		}
	})

	t.Run("ConcurrentMembershipAndSelectorWriteSkewRejected", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()

		cA := &store.Cluster{
			Name:              "cluster-a",
			Endpoint:          "https://a.k8s.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"role": "worker", "zone": "a"},
			SecretsBundleEnc:  []byte("enc"),
			SecretsNonce:      []byte("nonce"),
			SecretsKeyID:      "k1",
		}
		cB := &store.Cluster{
			Name:              "cluster-b",
			Endpoint:          "https://b.k8s.internal:6443",
			TalosVersion:      "v1.14.9",
			KubernetesVersion: "v1.33.0",
			WorkerSelector:    map[string]string{"role": "worker", "zone": "b"},
			SecretsBundleEnc:  []byte("enc"),
			SecretsNonce:      []byte("nonce"),
			SecretsKeyID:      "k1",
		}
		if err := s.CreateCluster(ctx, cA); err != nil {
			t.Fatalf("CreateCluster A: %v", err)
		}
		if err := s.CreateCluster(ctx, cB); err != nil {
			t.Fatalf("CreateCluster B: %v", err)
		}
		m := &store.Machine{
			Name:         "skew-node",
			ManualLabels: map[string]string{"role": "worker"},
		}
		if err := s.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}

		// Two concurrent transactions that would both pass under READ COMMITTED:
		// Tx1 gives skew-node zone=a + tier=edge (matches only cluster-a before Tx2 commits).
		// Tx2 changes cluster-b's worker_selector to tier=edge (matches no machines before Tx1 commits).
		// Under serialized/SERIALIZABLE transactions, exactly one must win and the other must fail with ErrSelectorConflict.
		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			<-start
			errs <- s.WithTx(ctx, func(tx store.Store) error {
				cur, err := tx.GetMachine(ctx, m.ID)
				if err != nil {
					return err
				}
				if cur.ManualLabels == nil {
					cur.ManualLabels = map[string]string{}
				}
				cur.ManualLabels["zone"] = "a"
				cur.ManualLabels["tier"] = "edge"
				if err := tx.UpdateMachine(ctx, cur); err != nil {
					return err
				}
				return inventory.ReconcileMachineMembership(ctx, tx, cur, false)
			})
		}()

		go func() {
			defer wg.Done()
			<-start
			errs <- s.WithTx(ctx, func(tx store.Store) error {
				cur, err := tx.GetCluster(ctx, cB.ID)
				if err != nil {
					return err
				}
				cur.WorkerSelector = map[string]string{"tier": "edge"}
				if err := tx.UpdateCluster(ctx, cur); err != nil {
					return err
				}
				return inventory.ReconcileClusterSelectors(ctx, tx, false)
			})
		}()

		close(start)
		wg.Wait()
		close(errs)

		var okCount, conflictCount int
		for err := range errs {
			switch {
			case err == nil:
				okCount++
			case errors.Is(err, store.ErrSelectorConflict):
				conflictCount++
			default:
				t.Fatalf("unexpected concurrent error: %v", err)
			}
		}
		if okCount != 1 || conflictCount != 1 {
			t.Fatalf("expected 1 winner and 1 ErrSelectorConflict, got winners=%d conflicts=%d", okCount, conflictCount)
		}
		if err := s.WithTx(ctx, func(tx store.Store) error {
			return inventory.ReconcileClusterSelectors(ctx, tx, false)
		}); err != nil {
			t.Fatalf("post-race invariant broken: %v", err)
		}
	})

	runVersionInventoryContract(t, newStore)
	runRolloutContract(t, newStore)
}

func TestSQLiteStoreContract(t *testing.T) {
	runStoreContractSuite(t, func(t *testing.T) store.Store {
		dbPath := filepath.Join(t.TempDir(), "sigils.db")
		s, err := sqlite.Open(context.Background(), dbPath)
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		// Verify WAL mode and bounded 64 MiB cache_size (-64000) (S-0001 R3).
		var journalMode string
		if err := s.WriteDB().QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
			t.Fatalf("query journal_mode: %v", err)
		}
		if journalMode != "wal" {
			t.Fatalf("expected WAL journal_mode, got %q", journalMode)
		}
		var cacheSize int
		if err := s.WriteDB().QueryRow("PRAGMA cache_size;").Scan(&cacheSize); err != nil {
			t.Fatalf("query cache_size: %v", err)
		}
		if cacheSize != -64000 {
			t.Fatalf("expected cache_size=-64000, got %d", cacheSize)
		}
		return s
	})
}

func TestPostgresStoreContract(t *testing.T) {
	dsn := os.Getenv("SIGILS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SIGILS_TEST_POSTGRES_DSN not set")
	}
	runStoreContractSuite(t, func(t *testing.T) store.Store {
		ctx := context.Background()
		s, err := postgres.Open(ctx, postgres.OpenOptions{
			DSN:                    dsn,
			AllowInsecurePlaintext: strings.Contains(dsn, "sslmode=disable"),
		})
		if err != nil {
			t.Fatalf("postgres.Open: %v", err)
		}
		if _, err := s.Pool().Exec(ctx, `TRUNCATE TABLE rollout_suppressions, rollouts, rollout_policies, cluster_status, machine_status, version_sync_runs, version_defaults, talos_release_artifacts, talos_releases, kubernetes_releases, audit_events, operations, cluster_access_policies, service_tokens, patch_bindings, patches, schematic_rules, label_rules, machine_topology_links, machine_identifiers, machines, machine_pools, clusters, topology_nodes CASCADE`); err != nil {
			_ = s.Close()
			t.Fatalf("truncate postgres test tables: %v", err)
		}
		return s
	})
}
