package state

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

func TestRolloutPolicyExportImport(t *testing.T) {
	tests := []struct {
		name         string
		targetPolicy string // a policy name already present on the target
		wantConflict string
	}{
		{name: "policies, attachments, holds, and manual artifacts are carried"},
		{name: "a policy name clash is a conflict", targetPolicy: "racks", wantConflict: `rollout policy "racks" already exists`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			km, err := sigilscrypto.LoadOrCreateKeyFile(filepath.Join(dir, "key"))
			if err != nil {
				t.Fatal(err)
			}
			open := func(name string) store.Store {
				s, err := sqlite.Open(ctx, filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			}
			src, dst := open("src.db"), open("dst.db")

			pol := &store.RolloutPolicy{Name: "racks", SpecJSON: `{"trigger":"auto"}`}
			if err := src.CreateRolloutPolicy(ctx, pol); err != nil {
				t.Fatal(err)
			}
			b, _ := talos.GenerateSecretsBundle("v1.14.0")
			enc, nonce, keyID, _ := talos.SealSecretsBundle(ctx, km, b)
			c := &store.Cluster{Name: "prod", Endpoint: "https://prod:6443", TalosVersion: "v1.14.0", KubernetesVersion: "v1.33.0",
				RolloutPolicyID: &pol.ID, SecretsBundleEnc: enc, SecretsNonce: nonce, SecretsKeyID: keyID}
			if err := src.CreateCluster(ctx, c); err != nil {
				t.Fatal(err)
			}
			m := &store.Machine{Name: "w1", ClusterID: &c.ID, Role: "worker"}
			if err := src.CreateMachine(ctx, m); err != nil {
				t.Fatal(err)
			}
			seen := time.Now().UTC()
			if err := src.UpsertMachineStatus(ctx, &store.MachineStatus{MachineID: m.ID, ClusterID: c.ID, Health: store.HealthHealthy, LastSeenAt: &seen}); err != nil {
				t.Fatal(err)
			}
			if err := src.UpsertClusterStatus(ctx, &store.ClusterStatus{ClusterID: c.ID,
				DriftSince: map[string]time.Time{"talos": seen}, Hold: &store.RolloutHold{Reason: "freeze", By: "ops"}}); err != nil {
				t.Fatal(err)
			}
			if err := src.CreateRollout(ctx, &store.Rollout{ClusterID: c.ID, Kind: "talos", Trigger: store.RolloutTriggerDeclarative, State: store.RolloutPaused}); err != nil {
				t.Fatal(err)
			}
			if _, err := src.InsertRelease(ctx, &store.Release{Kind: store.ReleaseKindTalos, Version: "v1.14.7", Minor: "1.14", Source: store.ReleaseSourceManual}); err != nil {
				t.Fatal(err)
			}
			if err := src.ReplaceTalosReleaseArtifacts(ctx, "v1.14.7", []store.ReleaseArtifact{{Kind: store.ArtifactKindExtension, Name: "siderolabs/iscsi-tools"}}); err != nil {
				t.Fatal(err)
			}
			if tt.targetPolicy != "" {
				if err := dst.CreateRolloutPolicy(ctx, &store.RolloutPolicy{Name: tt.targetPolicy}); err != nil {
					t.Fatal(err)
				}
			}

			exp, err := NewManager(src, km, nil).Export(ctx, ExportOptions{})
			if err != nil {
				t.Fatalf("Export: %v", err)
			}
			res, err := NewManager(dst, km, nil).Import(ctx, exp.SnapshotBytes, exp.Checksum, nil, nil, false)
			if err != nil {
				t.Fatalf("Import: %v", err)
			}
			if tt.wantConflict != "" {
				if res.Applied || len(res.Conflicts) != 1 || !strings.Contains(res.Conflicts[0], tt.wantConflict) {
					t.Fatalf("Import = %+v, want conflict %q", res, tt.wantConflict)
				}
				return
			}
			if !res.Applied {
				t.Fatalf("Import not applied: %+v", res)
			}
			gotPol, err := dst.GetRolloutPolicyByName(ctx, "racks")
			if err != nil || gotPol.ID != pol.ID || gotPol.SpecJSON != pol.SpecJSON {
				t.Fatalf("imported policy = %+v, %v", gotPol, err)
			}
			gotC, _ := dst.GetCluster(ctx, c.ID)
			if gotC.RolloutPolicyID == nil || *gotC.RolloutPolicyID != pol.ID {
				t.Fatalf("cluster policy attachment = %v", gotC.RolloutPolicyID)
			}
			st, err := dst.GetClusterStatus(ctx, c.ID)
			if err != nil || st.Hold == nil || st.Hold.Reason != "freeze" || len(st.DriftSince) != 0 {
				t.Fatalf("imported cluster status = %+v, %v; want the hold without drift", st, err)
			}
			if rs, _ := dst.ListRollouts(ctx, store.RolloutFilter{}); len(rs) != 0 {
				t.Fatalf("rollout history imported: %v", rs)
			}
			if ms, _ := dst.ListMachineStatuses(ctx, ""); len(ms) != 0 {
				t.Fatalf("machine health imported: %v", ms)
			}
			arts, _ := dst.ListTalosReleaseArtifacts(ctx, "v1.14.7")
			rel, _ := dst.GetRelease(ctx, store.ReleaseKindTalos, "v1.14.7")
			if len(arts) != 1 || rel.ArtifactsSyncedAt == nil {
				t.Fatalf("manual artifacts = %v (synced %v)", arts, rel.ArtifactsSyncedAt)
			}
		})
	}
}
