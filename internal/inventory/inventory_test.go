package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func newTestStore(t *testing.T) store.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestTopologyAutoVivifyAndPropagation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	site := &store.TopologyNode{
		Kind:     "site",
		Name:     "dc1",
		Labels:   map[string]string{"env": "staging", "site": "dc1"},
		Metadata: map[string]any{"ntp": "10.0.0.1"},
		Source:   "manual",
	}
	if err := s.CreateTopologyNode(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	pair := &store.TopologyNode{
		Kind:     "cab-pair",
		Name:     "pair-01",
		ParentID: &site.ID,
		Labels:   map[string]string{"failure-domain": "pair-01"},
		Metadata: map[string]any{"bgp_asn": float64(65100)},
		Source:   "manual",
	}
	if err := s.CreateTopologyNode(ctx, pair); err != nil {
		t.Fatalf("create cab-pair: %v", err)
	}

	segs, err := ParseTopologyPath("site:dc1 / cab-pair:pair-01 / cabinet:cab-01a")
	if err != nil {
		t.Fatalf("ParseTopologyPath: %v", err)
	}
	leaf, err := EnsureTopologyPath(ctx, s, segs)
	if err != nil {
		t.Fatalf("EnsureTopologyPath: %v", err)
	}
	if leaf.Kind != "cabinet" || leaf.Name != "cab-01a" || leaf.Source != "auto" {
		t.Fatalf("unexpected auto-vivified leaf: %+v", leaf)
	}
	if leaf.ParentID == nil || *leaf.ParentID != pair.ID {
		t.Fatalf("expected leaf parent %s, got %v", pair.ID, leaf.ParentID)
	}

	// Verify pre-existing cab-pair metadata was preserved and propagates downward.
	anc, err := Ancestors(ctx, s, leaf.ID)
	if err != nil || len(anc) != 3 {
		t.Fatalf("Ancestors failed: len=%d err=%v", len(anc), err)
	}
	meta := MergedMetadata(anc, nil)
	if meta["bgp_asn"] != float64(65100) || meta["ntp"] != "10.0.0.1" {
		t.Fatalf("unexpected merged metadata: %+v", meta)
	}

	// Update cab-pair metadata and ensure immediate downward propagation.
	pair.Metadata["bgp_asn"] = float64(65200)
	if err := s.UpdateTopologyNode(ctx, pair); err != nil {
		t.Fatalf("UpdateTopologyNode: %v", err)
	}
	anc2, _ := Ancestors(ctx, s, leaf.ID)
	if MergedMetadata(anc2, nil)["bgp_asn"] != float64(65200) {
		t.Fatalf("expected updated bgp_asn to propagate downward")
	}
}

func TestEffectiveLabelPrecedence(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name  string
		setup func(t *testing.T, s store.Store) *store.Machine
		want  map[string]string
	}{
		{
			name: "manual beats auto beats pool beats secondary beats primary topology",
			setup: func(t *testing.T, s store.Store) *store.Machine {
				t.Helper()
				site := &store.TopologyNode{Kind: "site", Name: "dc1", Labels: map[string]string{"env": "topo", "tier": "site", "site_only": "dc1"}}
				if err := s.CreateTopologyNode(ctx, site); err != nil {
					t.Fatalf("CreateTopologyNode site: %v", err)
				}
				rack := &store.TopologyNode{Kind: "rack", Name: "r1", ParentID: &site.ID, Labels: map[string]string{"tier": "rack", "rack_only": "r1"}}
				if err := s.CreateTopologyNode(ctx, rack); err != nil {
					t.Fatalf("CreateTopologyNode rack: %v", err)
				}
				secLow := &store.TopologyNode{Kind: "group", Name: "grp-low", Labels: map[string]string{"tier": "sec-low", "sec_order": "low", "gpu": "true"}}
				if err := s.CreateTopologyNode(ctx, secLow); err != nil {
					t.Fatalf("CreateTopologyNode secLow: %v", err)
				}
				secHigh := &store.TopologyNode{Kind: "group", Name: "grp-high", Labels: map[string]string{"sec_order": "high"}}
				if err := s.CreateTopologyNode(ctx, secHigh); err != nil {
					t.Fatalf("CreateTopologyNode secHigh: %v", err)
				}
				pool := &store.MachinePool{Name: "workers", Labels: map[string]string{"tier": "pool", "pool_only": "yes", "auto_vs_pool": "pool"}}
				if err := s.CreateMachinePool(ctx, pool); err != nil {
					t.Fatalf("CreateMachinePool: %v", err)
				}
				m := &store.Machine{
					Name:           "m1",
					TopologyNodeID: &rack.ID,
					PoolID:         &pool.ID,
					SecondaryLinks: []store.MachineTopologyLink{
						{TopologyNodeID: secHigh.ID, Priority: 20},
						{TopologyNodeID: secLow.ID, Priority: 10},
					},
					AutoLabels:   map[string]string{"env": "auto", "auto_key": "1", "auto_vs_pool": "auto"},
					ManualLabels: map[string]string{"env": "prod"},
				}
				if err := s.CreateMachine(ctx, m); err != nil {
					t.Fatalf("CreateMachine: %v", err)
				}
				return m
			},
			want: map[string]string{
				"env":          "prod",
				"tier":         "pool",
				"sec_order":    "high",
				"auto_vs_pool": "auto",
				"site_only":    "dc1",
				"rack_only":    "r1",
				"gpu":          "true",
				"pool_only":    "yes",
				"auto_key":     "1",
			},
		},
		{
			name: "leaf topology overrides parent ancestor without pool or manual labels",
			setup: func(t *testing.T, s store.Store) *store.Machine {
				t.Helper()
				site := &store.TopologyNode{Kind: "site", Name: "dc1", Labels: map[string]string{"zone": "dc1", "shared": "site"}}
				if err := s.CreateTopologyNode(ctx, site); err != nil {
					t.Fatalf("CreateTopologyNode site: %v", err)
				}
				cab := &store.TopologyNode{Kind: "cabinet", Name: "cab1", ParentID: &site.ID, Labels: map[string]string{"shared": "cab1"}}
				if err := s.CreateTopologyNode(ctx, cab); err != nil {
					t.Fatalf("CreateTopologyNode cab: %v", err)
				}
				m := &store.Machine{Name: "m2", TopologyNodeID: &cab.ID}
				if err := s.CreateMachine(ctx, m); err != nil {
					t.Fatalf("CreateMachine: %v", err)
				}
				return m
			},
			want: map[string]string{
				"zone":   "dc1",
				"shared": "cab1",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			m := tc.setup(t, s)

			eff, err := ComputeEffectiveLabels(ctx, s, m)
			if err != nil {
				t.Fatalf("ComputeEffectiveLabels: %v", err)
			}
			for k, wantV := range tc.want {
				if eff[k] != wantV {
					t.Fatalf("effective label %q = %q, want %q (all=%+v)", k, eff[k], wantV, eff)
				}
			}
		})
	}
}

type fakeEnricher struct {
	name string
	fn   func(req *EnrichRequest) *EnrichResponse
}

func (f fakeEnricher) Name() string { return f.name }
func (f fakeEnricher) Enrich(_ context.Context, req *EnrichRequest) (*EnrichResponse, error) {
	return f.fn(req), nil
}

func TestChainedEnrichmentCELAndManualLabelIsolation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	celEngine, err := NewCELEngine()
	if err != nil {
		t.Fatalf("NewCELEngine: %v", err)
	}

	if err := s.CreateLabelRule(ctx, &store.LabelRule{
		Name:       "gpu-detector",
		Expression: `facts.gpu_vendor == "nvidia" ? {"accelerator": "nvidia", "env": "auto-staging"} : {}`,
		Priority:   10,
		Enabled:    true,
	}); err != nil {
		t.Fatalf("CreateLabelRule: %v", err)
	}

	m := &store.Machine{
		Name:         "srv-01",
		FQDN:         "srv-01.dc1.internal",
		ProviderType: "cloud-baremetal",
		ManagedBy:    "terraform",
		OwnerRef:     "tf://prod/srv-01",
		ManualLabels: map[string]string{"env": "prod"},
		Identifiers:  []store.MachineIdentifier{{Kind: "instance_id", Value: "inst-123"}},
	}
	if err := s.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	cloudEnricher := fakeEnricher{
		name: "cloud-enricher",
		fn: func(req *EnrichRequest) *EnrichResponse {
			return &EnrichResponse{
				DiscoveredIdentifiers: []store.MachineIdentifier{
					{Kind: "provider_id", Value: "prov-999"},
					{Kind: "mac", Value: "AA:BB:CC:DD:EE:01"},
				},
				FactsPatch:        map[string]any{"gpu_vendor": "nvidia"},
				ManagementAddress: "10.10.0.5",
			}
		},
	}
	cmdbEnricher := fakeEnricher{
		name: "cmdb-enricher",
		fn: func(req *EnrichRequest) *EnrichResponse {
			// Must see facts and identifiers from cloud-enricher!
			if req.ExistingFacts["gpu_vendor"] != "nvidia" {
				t.Errorf("cmdb-enricher did not receive cloud-enricher facts")
			}
			return &EnrichResponse{
				DiscoveredIdentifiers: []store.MachineIdentifier{{Kind: "cmdb_device_id", Value: "dev-42"}},
				FactsPatch:            map[string]any{"rack_vlan": float64(100)},
				TopologyPath: []store.TopologySegment{
					{Kind: "site", Name: "dc1"},
					{Kind: "cab-pair", Name: "pair-01"},
					{Kind: "cabinet", Name: "cab-01a"},
				},
			}
		},
	}

	router := NewEnricherRouter(s, celEngine, cloudEnricher, cmdbEnricher)
	res, err := router.EnrichMachine(ctx, m.ID, false)
	if err != nil {
		t.Fatalf("EnrichMachine: %v", err)
	}

	got, _ := s.GetMachine(ctx, m.ID)
	if got.AutoLabels["accelerator"] != "nvidia" {
		t.Fatalf("expected CEL auto_label accelerator=nvidia, got %+v", got.AutoLabels)
	}
	if got.ManualLabels["env"] != "prod" || got.ManagedBy != "terraform" || got.OwnerRef != "tf://prod/srv-01" {
		t.Fatalf("enrichment clobbered declared IaC/manual fields: %+v", got)
	}
	if res.Machine.ManagementAddress != "10.10.0.5" || got.TopologyNodeID == nil {
		t.Fatalf("missing enriched topology or management_address: %+v", got)
	}
}

func TestSingleClusterInvariantAndOwnershipGuards(t *testing.T) {
	ctx := context.Background()

	seedClusterFixture := func(t *testing.T) (store.Store, *store.Cluster, *store.Cluster, *store.Machine) {
		t.Helper()
		s := newTestStore(t)
		c1 := &store.Cluster{
			Name:                 "c1",
			Endpoint:             "https://c1:6443",
			TalosVersion:         "v1.14.9",
			KubernetesVersion:    "v1.33.0",
			ControlPlaneSelector: map[string]string{"cluster": "c1", "role": "cp"},
			WorkerSelector:       map[string]string{"cluster": "c1", "role": "worker"},
			SecretsBundleEnc:     []byte("a"),
			SecretsNonce:         []byte("0123456789ab"),
			SecretsKeyID:         "k1",
		}
		c2 := &store.Cluster{
			Name:                 "c2",
			Endpoint:             "https://c2:6443",
			TalosVersion:         "v1.14.9",
			KubernetesVersion:    "v1.33.0",
			ControlPlaneSelector: map[string]string{"env": "prod"},
			SecretsBundleEnc:     []byte("b"),
			SecretsNonce:         []byte("0123456789ab"),
			SecretsKeyID:         "k1",
		}
		if err := s.CreateCluster(ctx, c1); err != nil {
			t.Fatalf("CreateCluster c1: %v", err)
		}
		if err := s.CreateCluster(ctx, c2); err != nil {
			t.Fatalf("CreateCluster c2: %v", err)
		}
		m := &store.Machine{
			Name:         "node-1",
			ManagedBy:    "terraform",
			ManualLabels: map[string]string{"cluster": "c1", "role": "cp"},
		}
		if err := s.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		if err := s.WithTx(ctx, func(tx store.Store) error {
			return ReconcileMachineMembership(ctx, tx, m, false)
		}); err != nil {
			t.Fatalf("initial assignment failed: %v", err)
		}
		return s, c1, c2, m
	}

	tests := []struct {
		name        string
		newLabels   map[string]string
		force       bool
		wantErr     error
		wantCluster string // "c1", "c2", or ""
		wantRole    string
	}{
		{
			name:        "retains assigned cluster and role on non-conflicting labels",
			newLabels:   map[string]string{"cluster": "c1", "role": "cp"},
			force:       false,
			wantErr:     nil,
			wantCluster: "c1",
			wantRole:    "controlplane",
		},
		{
			name:        "overlapping selector conflict rejects transaction",
			newLabels:   map[string]string{"cluster": "c1", "role": "cp", "env": "prod"},
			force:       true,
			wantErr:     store.ErrSelectorConflict,
			wantCluster: "c1",
			wantRole:    "controlplane",
		},
		{
			name:        "evicting externally owned machine without force fails",
			newLabels:   map[string]string{"cluster": "other"},
			force:       false,
			wantErr:     store.ErrOwnershipLocked,
			wantCluster: "c1",
			wantRole:    "controlplane",
		},
		{
			name:        "evicting externally owned machine with force unassigns machine",
			newLabels:   map[string]string{"cluster": "other"},
			force:       true,
			wantErr:     nil,
			wantCluster: "",
			wantRole:    "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, c1, c2, m := seedClusterFixture(t)
			err := s.WithTx(ctx, func(tx store.Store) error {
				cur, getErr := tx.GetMachine(ctx, m.ID)
				if getErr != nil {
					return getErr
				}
				cur.ManualLabels = tc.newLabels
				if updErr := tx.UpdateMachine(ctx, cur); updErr != nil {
					return updErr
				}
				return ReconcileMachineMembership(ctx, tx, cur, tc.force)
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReconcileMachineMembership err=%v, want %v", err, tc.wantErr)
			}

			got, err := s.GetMachine(ctx, m.ID)
			if err != nil {
				t.Fatalf("GetMachine: %v", err)
			}
			var wantClusterID string
			switch tc.wantCluster {
			case "c1":
				wantClusterID = c1.ID
			case "c2":
				wantClusterID = c2.ID
			}
			gotClusterID := ""
			if got.ClusterID != nil {
				gotClusterID = *got.ClusterID
			}
			if gotClusterID != wantClusterID || got.Role != tc.wantRole {
				t.Fatalf("got cluster=%q role=%q, want cluster=%q role=%q", gotClusterID, got.Role, wantClusterID, tc.wantRole)
			}
		})
	}

	t.Run("preview selector matches reports conflict without mutating state", func(t *testing.T) {
		s, _, c2, _ := seedClusterFixture(t)
		preview, err := PreviewSelectorMatches(ctx, s, c2.ID, map[string]string{"cluster": "c1"}, nil)
		if err != nil {
			t.Fatalf("PreviewSelectorMatches: %v", err)
		}
		if len(preview.Conflicts) != 1 {
			t.Fatalf("expected 1 conflict in preview, got %+v", preview)
		}
	})
}
