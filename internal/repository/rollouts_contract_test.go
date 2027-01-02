package repository_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/dusto/sigils/internal/store"
)

// runRolloutContract exercises rollout persistence identically on both backends (S-0001 R2,
// S-0015 R2).
func runRolloutContract(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()
	ctx := context.Background()

	seedCluster := func(t *testing.T, s store.Store, name string) *store.Cluster {
		t.Helper()
		c := &store.Cluster{Name: name, Endpoint: "https://" + name + ":6443", TalosVersion: "v1.14.0", KubernetesVersion: "v1.33.0",
			SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1"}
		if err := s.CreateCluster(ctx, c); err != nil {
			t.Fatalf("CreateCluster: %v", err)
		}
		return c
	}

	t.Run("OneActiveRolloutPerCluster", func(t *testing.T) {
		tests := []struct {
			name       string
			firstState string
			wantSecond error
		}{
			{name: "progressing holds the lock", firstState: store.RolloutProgressing, wantSecond: store.ErrAlreadyExists},
			{name: "blocked holds the lock", firstState: store.RolloutBlocked, wantSecond: store.ErrAlreadyExists},
			{name: "paused holds the lock", firstState: store.RolloutPaused, wantSecond: store.ErrAlreadyExists},
			{name: "succeeded releases the lock", firstState: store.RolloutSucceeded},
			{name: "aborted releases the lock", firstState: store.RolloutAborted},
			{name: "superseded releases the lock", firstState: store.RolloutSuperseded},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				s := newStore(t)
				defer func() { _ = s.Close() }()
				c := seedCluster(t, s, "c1")
				first := &store.Rollout{ClusterID: c.ID, Kind: "talos", Trigger: store.RolloutTriggerDeclarative, State: store.RolloutPending, TargetTalosVersion: "v1.14.1"}
				if err := s.CreateRollout(ctx, first); err != nil {
					t.Fatalf("CreateRollout: %v", err)
				}
				first.State = tt.firstState
				if err := s.UpdateRollout(ctx, first); err != nil {
					t.Fatalf("UpdateRollout: %v", err)
				}
				second := &store.Rollout{ClusterID: c.ID, Kind: "kubernetes", Trigger: store.RolloutTriggerImperative, State: store.RolloutPending}
				err := s.CreateRollout(ctx, second)
				if tt.wantSecond == nil && err != nil {
					t.Fatalf("second CreateRollout = %v, want success", err)
				}
				if tt.wantSecond != nil && !errors.Is(err, tt.wantSecond) {
					t.Fatalf("second CreateRollout = %v, want %v", err, tt.wantSecond)
				}
				active, err := s.GetActiveRollout(ctx, c.ID)
				switch {
				case tt.wantSecond != nil && (err != nil || active.ID != first.ID):
					t.Fatalf("GetActiveRollout = %v, %v; want the first rollout", active, err)
				case tt.wantSecond == nil && (err != nil || active.ID != second.ID):
					t.Fatalf("GetActiveRollout = %v, %v; want the second rollout", active, err)
				}
			})
		}
	})

	t.Run("ConcurrentCreateAdmitsExactlyOne", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		c := seedCluster(t, s, "race")
		const n = 8
		var (
			wg      sync.WaitGroup
			mu      sync.Mutex
			ok, dup int
		)
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := s.CreateRollout(ctx, &store.Rollout{ClusterID: c.ID, Kind: "talos", Trigger: store.RolloutTriggerDeclarative, State: store.RolloutPending})
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					ok++
				case errors.Is(err, store.ErrAlreadyExists):
					dup++
				default:
					t.Errorf("CreateRollout: %v", err)
				}
			}()
		}
		wg.Wait()
		if ok != 1 || dup != n-1 {
			t.Fatalf("created %d, duplicates %d; want exactly one created", ok, dup)
		}
	})

	t.Run("UpdateRolloutDetectsConflicts", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		c := seedCluster(t, s, "cas")
		r := &store.Rollout{ClusterID: c.ID, Kind: "talos", Trigger: store.RolloutTriggerDeclarative, State: store.RolloutPending, PlanJSON: `{"waves":[]}`}
		if err := s.CreateRollout(ctx, r); err != nil {
			t.Fatal(err)
		}
		stale, _ := s.GetRollout(ctx, r.ID)
		r.State, r.StateReason = store.RolloutBlocked, "budget"
		if err := s.UpdateRollout(ctx, r); err != nil || r.Revision != 2 {
			t.Fatalf("UpdateRollout = %v (revision %d), want success at revision 2", err, r.Revision)
		}
		stale.State = store.RolloutPaused
		if err := s.UpdateRollout(ctx, stale); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("stale UpdateRollout = %v, want ErrConflict", err)
		}
		got, _ := s.GetRollout(ctx, r.ID)
		if got.State != store.RolloutBlocked || got.StateReason != "budget" || got.PlanJSON != `{"waves":[]}` {
			t.Fatalf("stored rollout = %+v", got)
		}
		if err := s.UpdateRollout(ctx, &store.Rollout{ID: "missing", Revision: 1}); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("UpdateRollout missing = %v, want ErrNotFound", err)
		}
	})

	t.Run("LeaseOwnership", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		c := seedCluster(t, s, "lease")
		r := &store.Rollout{ClusterID: c.ID, Kind: "talos", Trigger: store.RolloutTriggerDeclarative, State: store.RolloutProgressing}
		if err := s.CreateRollout(ctx, r); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		steps := []struct {
			owner string
			at    time.Time
			want  bool
		}{
			{owner: "a", at: now, want: true},                                                 // free
			{owner: "b", at: now.Add(10 * time.Second), want: false},                          // a holds it
			{owner: "a", at: now.Add(20 * time.Second), want: true},                           // renew
			{owner: "b", at: now.Add(20*time.Second + time.Minute + time.Second), want: true}, // expired → takeover
			{owner: "a", at: now.Add(90 * time.Second), want: false},
		}
		for i, st := range steps {
			got, err := s.ClaimRolloutLease(ctx, r.ID, st.owner, st.at, st.at.Add(time.Minute))
			if err != nil || got != st.want {
				t.Fatalf("step %d ClaimRolloutLease(%s) = %v, %v; want %v", i, st.owner, got, err, st.want)
			}
		}
		if err := s.ReleaseRolloutLease(ctx, r.ID, "b"); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ClaimRolloutLease(ctx, r.ID, "a", now.Add(91*time.Second), now.Add(3*time.Minute)); err != nil || !got {
			t.Fatalf("claim after release = %v, %v", got, err)
		}
		// Lease writes never bump the revision, so the owner can keep updating.
		got, _ := s.GetRollout(ctx, r.ID)
		if got.Owner != "a" || got.Revision != 1 {
			t.Fatalf("rollout after lease = owner %q revision %d", got.Owner, got.Revision)
		}
	})

	t.Run("StatusPoliciesAndSuppressions", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		c := seedCluster(t, s, "status")
		m := &store.Machine{Name: "w1", ClusterID: &c.ID, Role: "worker"}
		if err := s.CreateMachine(ctx, m); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetMachineStatus(ctx, m.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetMachineStatus before probe = %v, want ErrNotFound", err)
		}
		seen := time.Date(2027, 1, 1, 2, 3, 4, 0, time.UTC)
		if err := s.UpsertMachineStatus(ctx, &store.MachineStatus{MachineID: m.ID, ClusterID: c.ID, Health: store.HealthHealthy, LastSeenAt: &seen, CatchupK8sVersion: "v1.33.0"}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertMachineStatus(ctx, &store.MachineStatus{MachineID: m.ID, ClusterID: c.ID, Health: store.HealthUnreachable, LastSeenAt: &seen}); err != nil {
			t.Fatal(err)
		}
		sts, err := s.ListMachineStatuses(ctx, c.ID)
		if err != nil || len(sts) != 1 || sts[0].Health != store.HealthUnreachable || !sts[0].LastSeenAt.Equal(seen) || sts[0].CatchupK8sVersion != "" {
			t.Fatalf("ListMachineStatuses = %+v, %v", sts, err)
		}
		if other, _ := s.ListMachineStatuses(ctx, "other"); len(other) != 0 {
			t.Fatalf("statuses of another cluster = %v", other)
		}

		until := seen.Add(time.Hour)
		cs := &store.ClusterStatus{ClusterID: c.ID, DriftSince: map[string]time.Time{"talos": seen}, Hold: &store.RolloutHold{Reason: "freeze", By: "ops", Until: &until}}
		if err := s.UpsertClusterStatus(ctx, cs); err != nil {
			t.Fatal(err)
		}
		gotCS, err := s.GetClusterStatus(ctx, c.ID)
		if err != nil || !gotCS.DriftSince["talos"].Equal(seen) || gotCS.Hold == nil || gotCS.Hold.Reason != "freeze" || !gotCS.Hold.Active(seen) || gotCS.Hold.Active(until) {
			t.Fatalf("GetClusterStatus = %+v, %v", gotCS, err)
		}
		gotCS.Hold, gotCS.DriftSince = nil, nil
		if err := s.UpsertClusterStatus(ctx, gotCS); err != nil {
			t.Fatal(err)
		}
		if again, _ := s.GetClusterStatus(ctx, c.ID); again.Hold != nil || len(again.DriftSince) != 0 {
			t.Fatalf("cleared cluster status = %+v", again)
		}

		p := &store.RolloutPolicy{Name: "racks", SpecJSON: `{"trigger":"auto"}`}
		if err := s.CreateRolloutPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateRolloutPolicy(ctx, &store.RolloutPolicy{Name: "racks"}); !errors.Is(err, store.ErrAlreadyExists) {
			t.Fatalf("duplicate policy name = %v", err)
		}
		c.RolloutPolicyID = &p.ID
		if err := s.UpdateCluster(ctx, c); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.GetCluster(ctx, c.ID); got.RolloutPolicyID == nil || *got.RolloutPolicyID != p.ID {
			t.Fatalf("cluster rollout_policy_id = %v", got.RolloutPolicyID)
		}
		pool := &store.MachinePool{Name: "gpu", RolloutPolicyID: &p.ID}
		if err := s.CreateMachinePool(ctx, pool); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.GetMachinePool(ctx, pool.ID); got.RolloutPolicyID == nil || *got.RolloutPolicyID != p.ID {
			t.Fatalf("pool rollout_policy_id = %v", got.RolloutPolicyID)
		}
		p.SpecJSON = `{"trigger":"manual"}`
		if err := s.UpdateRolloutPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.GetRolloutPolicyByName(ctx, "racks"); got.SpecJSON != `{"trigger":"manual"}` {
			t.Fatalf("policy spec = %q", got.SpecJSON)
		}

		rule := &store.SchematicRule{Name: "gpu", ScopeKind: "cluster", ClusterID: &c.ID, SchematicID: "abc",
			Extensions: []string{"siderolabs/nvidia-container-toolkit"}, Overlay: "rpi_generic"}
		if err := s.CreateSchematicRule(ctx, rule); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.GetSchematicRule(ctx, rule.ID); len(got.Extensions) != 1 || got.Overlay != "rpi_generic" {
			t.Fatalf("schematic rule artifacts = %v / %q", got.Extensions, got.Overlay)
		}

		sp := &store.RolloutSuppression{ClusterID: c.ID, Kind: "talos", TargetKey: "v1.14.1", RolloutID: "r1", Reason: "canary_failed"}
		if err := s.UpsertRolloutSuppression(ctx, sp); err != nil {
			t.Fatal(err)
		}
		if got, err := s.GetRolloutSuppression(ctx, c.ID, "talos"); err != nil || got.TargetKey != "v1.14.1" {
			t.Fatalf("GetRolloutSuppression = %+v, %v", got, err)
		}
		if err := s.DeleteRolloutSuppression(ctx, c.ID, "talos"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetRolloutSuppression(ctx, c.ID, "talos"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("suppression after delete = %v", err)
		}
	})

	t.Run("ArtifactsSyncedMarker", func(t *testing.T) {
		s := newStore(t)
		defer func() { _ = s.Close() }()
		for _, v := range []string{"v1.14.9", "v1.14.8"} {
			if _, err := s.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: v, Minor: "1.14", Source: store.ReleaseSourceManual}); err != nil {
				t.Fatal(err)
			}
		}
		if got, _ := s.GetRelease(ctx, store.ReleaseKindTalos, "v1.14.9"); got.ArtifactsSyncedAt != nil {
			t.Fatalf("artifacts_synced_at before any data = %v", got.ArtifactsSyncedAt)
		}
		// An empty list still records that the release's data is known.
		if err := s.ReplaceTalosReleaseArtifacts(ctx, "v1.14.9", nil); err != nil {
			t.Fatal(err)
		}
		got, _ := s.GetRelease(ctx, store.ReleaseKindTalos, "v1.14.9")
		if got.ArtifactsSyncedAt == nil {
			t.Fatal("artifacts_synced_at not set for an empty artifact list")
		}
		have, err := s.ListTalosVersionsWithArtifacts(ctx)
		if err != nil || len(have) != 1 || have[0] != "v1.14.9" {
			t.Fatalf("ListTalosVersionsWithArtifacts = %v, %v", have, err)
		}
	})
}
