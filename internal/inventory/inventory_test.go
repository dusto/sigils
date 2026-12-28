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
	s := newTestStore(t)

	site := &store.TopologyNode{Kind: "site", Name: "dc1", Labels: map[string]string{"env": "topo", "tier": "site"}}
	_ = s.CreateTopologyNode(ctx, site)
	sec := &store.TopologyNode{Kind: "group", Name: "gpu-group", Labels: map[string]string{"tier": "secondary", "gpu": "true"}}
	_ = s.CreateTopologyNode(ctx, sec)
	pool := &store.MachinePool{Name: "workers", Labels: map[string]string{"tier": "pool", "pool_only": "yes"}}
	_ = s.CreateMachinePool(ctx, pool)

	m := &store.Machine{
		Name:           "m1",
		TopologyNodeID: &site.ID,
		PoolID:         &pool.ID,
		SecondaryLinks: []store.MachineTopologyLink{{TopologyNodeID: sec.ID, Priority: 10}},
		AutoLabels:     map[string]string{"env": "auto", "auto_key": "1"},
		ManualLabels:   map[string]string{"env": "prod"},
	}
	if err := s.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}

	eff, err := ComputeEffectiveLabels(ctx, s, m)
	if err != nil {
		t.Fatalf("ComputeEffectiveLabels: %v", err)
	}
	if eff["env"] != "prod" {
		t.Fatalf("expected manual label env=prod to win, got %q", eff["env"])
	}
	if eff["tier"] != "pool" {
		t.Fatalf("expected pool label tier=pool above secondary/site, got %q", eff["tier"])
	}
	if eff["gpu"] != "true" || eff["pool_only"] != "yes" || eff["auto_key"] != "1" {
		t.Fatalf("missing inherited labels: %+v", eff)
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
	_ = s.CreateCluster(ctx, c1)
	_ = s.CreateCluster(ctx, c2)

	m := &store.Machine{
		Name:         "node-1",
		ManagedBy:    "terraform",
		ManualLabels: map[string]string{"cluster": "c1", "role": "cp"},
	}
	_ = s.CreateMachine(ctx, m)

	// Assign to c1.
	if err := s.WithTx(ctx, func(tx store.Store) error {
		return ReconcileMachineMembership(ctx, tx, m, false)
	}); err != nil {
		t.Fatalf("initial assignment failed: %v", err)
	}
	if m.ClusterID == nil || *m.ClusterID != c1.ID || m.Role != "controlplane" {
		t.Fatalf("expected c1 controlplane, got cluster=%v role=%s", m.ClusterID, m.Role)
	}

	// Overlapping selector (matches both c1 and c2) must abort transaction with ErrSelectorConflict.
	err := s.WithTx(ctx, func(tx store.Store) error {
		cur, _ := tx.GetMachine(ctx, m.ID)
		cur.ManualLabels["env"] = "prod"
		_ = tx.UpdateMachine(ctx, cur)
		return ReconcileMachineMembership(ctx, tx, cur, true)
	})
	if !errors.Is(err, store.ErrSelectorConflict) {
		t.Fatalf("expected ErrSelectorConflict, got %v", err)
	}

	// Evicting a Terraform-owned machine without force=true must fail with ErrOwnershipLocked.
	err = s.WithTx(ctx, func(tx store.Store) error {
		cur, _ := tx.GetMachine(ctx, m.ID)
		cur.ManualLabels = map[string]string{"cluster": "other"}
		_ = tx.UpdateMachine(ctx, cur)
		return ReconcileMachineMembership(ctx, tx, cur, false)
	})
	if !errors.Is(err, store.ErrOwnershipLocked) {
		t.Fatalf("expected ErrOwnershipLocked, got %v", err)
	}

	// PreviewSelectorMatches reports conflict without writing state.
	preview, err := PreviewSelectorMatches(ctx, s, c2.ID, map[string]string{"cluster": "c1"}, nil)
	if err != nil {
		t.Fatalf("PreviewSelectorMatches: %v", err)
	}
	if len(preview.Conflicts) != 1 {
		t.Fatalf("expected 1 conflict in preview, got %+v", preview)
	}
}
