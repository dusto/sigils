package state

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func TestVersionPolicyExportImport(t *testing.T) {
	pinned := &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2", UpdatedBy: "alice"}
	otherPin := &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.13.5", KubernetesVersion: "v1.35.0", UpdatedBy: "bob"}
	latest := &store.VersionDefaults{Mode: store.VersionDefaultModeLatest, UpdatedBy: "system:seed"}

	tests := []struct {
		name          string
		sourceDefault *store.VersionDefaults
		targetDefault *store.VersionDefaults
		wantConflict  string
		wantMode      string
		wantTalos     string
	}{
		{name: "pin adopted by target in latest mode", sourceDefault: pinned, targetDefault: latest, wantMode: store.VersionDefaultModePinned, wantTalos: "v1.14.9"},
		{name: "pin adopted by uninitialized target", sourceDefault: pinned, wantMode: store.VersionDefaultModePinned, wantTalos: "v1.14.9"},
		{name: "latest source leaves target alone", sourceDefault: latest, targetDefault: otherPin, wantMode: store.VersionDefaultModePinned, wantTalos: "v1.13.5"},
		{name: "same pin is not a conflict", sourceDefault: pinned, targetDefault: pinned, wantMode: store.VersionDefaultModePinned, wantTalos: "v1.14.9"},
		{name: "different pins conflict", sourceDefault: pinned, targetDefault: otherPin, wantConflict: "already pinned"},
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

			for _, r := range []*store.Release{
				{Kind: store.ReleaseKindTalos, Version: "v1.14.7", Minor: "1.14", Source: store.ReleaseSourceManual},
				{Kind: store.ReleaseKindKubernetes, Version: "v1.36.2", Minor: "1.36", Source: store.ReleaseSourceManual},
				{Kind: store.ReleaseKindKubernetes, Version: "v1.37.1", Minor: "1.37", Source: store.ReleaseSourceSync},
			} {
				if _, err := src.InsertRelease(ctx, r); err != nil {
					t.Fatal(err)
				}
			}
			if err := src.SetVersionDefaults(ctx, tt.sourceDefault); err != nil {
				t.Fatal(err)
			}
			if tt.targetDefault != nil {
				if err := dst.SetVersionDefaults(ctx, tt.targetDefault); err != nil {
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
					t.Fatalf("Import result = %+v, want conflict %q", res, tt.wantConflict)
				}
				return
			}
			if !res.Applied {
				t.Fatalf("Import not applied: %+v", res)
			}
			k8s, err := dst.ListReleases(ctx, store.ReleaseKindKubernetes)
			if err != nil || len(k8s) != 1 || k8s[0].Version != "v1.36.2" || k8s[0].Source != store.ReleaseSourceManual {
				t.Fatalf("imported kubernetes releases = %+v, %v; want only the manual one", k8s, err)
			}
			if _, err := dst.GetRelease(ctx, store.ReleaseKindTalos, "v1.14.7"); err != nil {
				t.Fatalf("manual talos release not imported: %v", err)
			}
			d, err := dst.GetVersionDefaults(ctx)
			if err != nil || d.Mode != tt.wantMode || d.TalosVersion != tt.wantTalos {
				t.Fatalf("target defaults = %+v, %v; want %s %s", d, err, tt.wantMode, tt.wantTalos)
			}
		})
	}
}
