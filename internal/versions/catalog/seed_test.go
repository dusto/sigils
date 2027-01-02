package catalog

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/siderolabs/talos/pkg/machinery/constants"

	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

func openStore(t *testing.T) store.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func createCluster(t *testing.T, s store.Store, name, talos, k8s string) {
	t.Helper()
	if err := s.CreateCluster(context.Background(), &store.Cluster{
		Name: name, Endpoint: "https://" + name + ":6443",
		TalosVersion: talos, KubernetesVersion: k8s,
		SecretsBundleEnc: []byte("enc"), SecretsNonce: []byte("nonce"), SecretsKeyID: "k1",
	}); err != nil {
		t.Fatalf("CreateCluster %s: %v", name, err)
	}
}

func releaseSet(t *testing.T, s store.Store, kind string) map[string]string {
	t.Helper()
	rels, err := s.ListReleases(context.Background(), kind)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(rels))
	for _, r := range rels {
		out[r.Version] = r.Source
	}
	return out
}

func TestSeed(t *testing.T) {
	sdkTalos, _ := versions.Canonical(versions.SDKVersion())
	sdkK8s, _ := versions.Canonical(constants.DefaultKubernetesVersion)

	tests := []struct {
		name         string
		clusters     [][3]string // name, talos, k8s
		existing     *store.VersionDefaults
		wantTalos    []string
		wantK8s      []string
		wantDefaults string
		wantInit     bool
	}{
		{
			name:         "empty database",
			wantTalos:    []string{sdkTalos},
			wantK8s:      []string{sdkK8s},
			wantDefaults: store.VersionDefaultModeLatest,
			wantInit:     true,
		},
		{
			name:         "backfills existing clusters and normalizes versions",
			clusters:     [][3]string{{"a", "v1.13.5", "1.36.2"}, {"b", "v1.14.9", "v1.33.0"}},
			wantTalos:    []string{sdkTalos, "v1.13.5"},
			wantK8s:      []string{sdkK8s, "v1.36.2", "v1.33.0"},
			wantDefaults: store.VersionDefaultModeLatest,
			wantInit:     true,
		},
		{
			name:         "skips unparsable cluster versions",
			clusters:     [][3]string{{"legacy", "latest", ""}},
			wantTalos:    []string{sdkTalos},
			wantK8s:      []string{sdkK8s},
			wantDefaults: store.VersionDefaultModeLatest,
			wantInit:     true,
		},
		{
			name:         "keeps an existing pinned default",
			existing:     &store.VersionDefaults{Mode: store.VersionDefaultModePinned, TalosVersion: "v1.14.9", KubernetesVersion: "v1.36.2", UpdatedBy: "alice"},
			wantTalos:    []string{sdkTalos},
			wantK8s:      []string{sdkK8s},
			wantDefaults: store.VersionDefaultModePinned,
			wantInit:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s := openStore(t)
			for _, c := range tt.clusters {
				createCluster(t, s, c[0], c[1], c[2])
			}
			if tt.existing != nil {
				if err := s.SetVersionDefaults(ctx, tt.existing); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Seed(ctx, s, nil)
			if err != nil {
				t.Fatalf("Seed: %v", err)
			}
			if res.DefaultsInitialized != tt.wantInit {
				t.Errorf("DefaultsInitialized = %v, want %v", res.DefaultsInitialized, tt.wantInit)
			}
			talos, k8s := releaseSet(t, s, store.ReleaseKindTalos), releaseSet(t, s, store.ReleaseKindKubernetes)
			for _, v := range tt.wantTalos {
				if talos[v] != store.ReleaseSourceSeed {
					t.Errorf("talos %s source = %q, want seed (have %v)", v, talos[v], talos)
				}
			}
			for _, v := range tt.wantK8s {
				if k8s[v] != store.ReleaseSourceSeed {
					t.Errorf("kubernetes %s source = %q, want seed (have %v)", v, k8s[v], k8s)
				}
			}
			if len(talos) != len(tt.wantTalos) || len(k8s) != len(tt.wantK8s) {
				t.Errorf("inventory = talos %v, kubernetes %v; want %v / %v", talos, k8s, tt.wantTalos, tt.wantK8s)
			}
			d, err := s.GetVersionDefaults(ctx)
			if err != nil || d.Mode != tt.wantDefaults {
				t.Fatalf("defaults = %+v, %v; want mode %s", d, err, tt.wantDefaults)
			}

			// A second run is a no-op.
			again, err := Seed(ctx, s, nil)
			if err != nil || again.TalosAdded+again.KubernetesAdded != 0 || again.DefaultsInitialized {
				t.Fatalf("second Seed = %+v, %v; want no changes", again, err)
			}
		})
	}
}
