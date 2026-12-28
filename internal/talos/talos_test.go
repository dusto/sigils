package talos

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/repository/sqlite"
	"github.com/dusto/sigils/internal/store"
)

func setupTalosTestEnv(t *testing.T, talosVersion string) (store.Store, sigilscrypto.KeyManager, *Engine, *store.Cluster) {
	t.Helper()
	ctx := context.Background()
	s, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "sigils.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	km, err := sigilscrypto.NewEphemeralKeyManager()
	if err != nil {
		t.Fatalf("NewEphemeralKeyManager: %v", err)
	}
	bundle, err := GenerateSecretsBundle(talosVersion)
	if err != nil {
		t.Fatalf("GenerateSecretsBundle: %v", err)
	}
	enc, nonce, keyID, err := SealSecretsBundle(ctx, km, bundle)
	if err != nil {
		t.Fatalf("SealSecretsBundle: %v", err)
	}

	cluster := &store.Cluster{
		Name:               "prod",
		Endpoint:           "https://prod.k8s.internal:6443",
		TalosVersion:       talosVersion,
		KubernetesVersion:  "v1.33.0",
		InstallerRegistry:  "factory.talos.dev",
		DefaultSchematicID: "base-schematic-id",
		AutoHostnameConfig: true,
		K8sLabelSync: store.K8sLabelSyncConfig{
			Enabled: true,
		},
		SecretsBundleEnc: enc,
		SecretsNonce:     nonce,
		SecretsKeyID:     keyID,
	}
	if err := s.CreateCluster(ctx, cluster); err != nil {
		t.Fatalf("CreateCluster: %v", err)
	}
	return s, km, NewEngine(s, km), cluster
}

func TestSevenStagePipelineTemplatesProvenanceAndLabels(t *testing.T) {
	ctx := context.Background()
	s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")

	// Topology: site:dc1 / cab-pair:pair-01 / cabinet:cab-01a
	leaf, err := inventory.EnsureTopologyPath(ctx, s, []store.TopologySegment{
		{Kind: "site", Name: "dc1", Metadata: map[string]any{"ntp_server": "10.0.0.10"}},
		{Kind: "cab-pair", Name: "pair-01", Metadata: map[string]any{"bgp_asn": 65100}},
		{Kind: "cabinet", Name: "cab-01a", Labels: map[string]string{"topology.kubernetes.io/zone": "cab-01a"}},
	})
	if err != nil {
		t.Fatalf("EnsureTopologyPath: %v", err)
	}
	anc, _ := inventory.Ancestors(ctx, s, leaf.ID)
	siteID := anc[0].ID

	pool := &store.MachinePool{
		Name:      "gpu-pool",
		ClusterID: &cluster.ID,
		Role:      "worker",
		Labels:    map[string]string{"pool": "gpu"},
	}
	_ = s.CreateMachinePool(ctx, pool)

	m := &store.Machine{
		Name:           "gpu-01",
		FQDN:           "gpu-01.dc1.internal",
		ProviderType:   "baremetal",
		TopologyNodeID: &leaf.ID,
		PoolID:         &pool.ID,
		ClusterID:      &cluster.ID,
		Role:           "worker",
		Facts:          map[string]any{"rack_cidr": "10.20.0.0/24"},
		AutoLabels: map[string]string{
			"gpu":                            "nvidia",
			"sigils.io/internal":             "secret-do-not-sync",
			"node-role.kubernetes.io/worker": "",
		},
		ManualLabels: map[string]string{"env": "prod"},
	}
	_ = s.CreateMachine(ctx, m)

	// SchematicRule matching gpu=nvidia.
	_ = s.CreateSchematicRule(ctx, &store.SchematicRule{
		Name:        "nvidia-schematic",
		ScopeKind:   "label_selector",
		Selector:    map[string]string{"gpu": "nvidia"},
		SchematicID: "nvidia-schem-999",
		Priority:    10,
	})

	// Patches across stages, including bootstrap_only, post_enrich template, and static patch with literal braces.
	pGlobal := &store.Patch{
		Name:       "01-global-static",
		RenderMode: "static",
		Stage:      "all",
		Content:    "machine:\n  time:\n    servers:\n      - time.cloudflare.com\n",
	}
	pTopo := &store.Patch{
		Name:       "02-topo-template",
		RenderMode: "template",
		Stage:      "post_enrich",
		Content:    "machine:\n  time:\n    servers:\n      - {{ .Topology.Metadata.ntp_server }}\n  certSANs:\n    - {{ cidrHost .Machine.Facts.rack_cidr 1 }}\n",
	}
	pBootOnly := &store.Patch{
		Name:       "03-bootstrap-only",
		RenderMode: "static",
		Stage:      "bootstrap_only",
		Content:    "machine:\n  sysctls:\n    net.ipv4.ip_forward: \"1\"\n",
	}
	pMachine := &store.Patch{
		Name:       "04-machine-pinned",
		RenderMode: "static",
		Stage:      "all",
		Content:    "machine:\n  sysctls:\n    vm.swappiness: \"1\"\n",
	}
	for _, p := range []*store.Patch{pGlobal, pTopo, pBootOnly, pMachine} {
		if err := s.CreatePatch(ctx, p); err != nil {
			t.Fatalf("CreatePatch %s: %v", p.Name, err)
		}
	}

	_ = s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: pGlobal.ID, ScopeKind: "label_selector", Selector: map[string]string{"env": "prod"}, Priority: 10})
	_ = s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: pTopo.ID, ScopeKind: "topology_node", TopologyNodeID: &siteID, IncludeDescendants: true, Priority: 10})
	_ = s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: pBootOnly.ID, ScopeKind: "cluster", ClusterID: &cluster.ID, TargetRole: "all", Priority: 10})
	_ = s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: pMachine.ID, ScopeKind: "machine", MachineID: &m.ID, Priority: 10})

	// Stage-2 full render: applies global -> topo (post_enrich) -> machine; excludes bootstrap_only!
	res, err := eng.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		t.Fatalf("RenderMachineConfig: %v", err)
	}
	yamlStr := string(res.YAML)
	if !strings.Contains(yamlStr, "kind: HostnameConfig") || !strings.Contains(yamlStr, "gpu-01.dc1.internal") {
		t.Fatalf("expected synthesized HostnameConfig in rendered YAML:\n%s", yamlStr)
	}
	if !strings.Contains(yamlStr, "kind: KubeNodeConfig") || !strings.Contains(yamlStr, "topology.kubernetes.io/zone: cab-01a") {
		t.Fatalf("expected KubeNodeConfig with projected labels:\n%s", yamlStr)
	}
	if strings.Contains(yamlStr, "sigils.io/internal") {
		t.Fatalf("sigils.io/* label must be excluded from KubeNodeConfig")
	}
	if !strings.Contains(yamlStr, "10.0.0.10") || !strings.Contains(yamlStr, "10.20.0.1") {
		t.Fatalf("expected template-rendered ntp_server and cidrHost IP:\n%s", yamlStr)
	}
	if strings.Contains(yamlStr, "net.ipv4.ip_forward") {
		t.Fatalf("bootstrap_only patch must be excluded in Stage-2 full render")
	}
	if res.SchematicID != "nvidia-schem-999" || !strings.Contains(res.InstallerImage, "factory.talos.dev/installer/nvidia-schem-999:v1.14.9") {
		t.Fatalf("unexpected resolved schematic/image: %s / %s", res.SchematicID, res.InstallerImage)
	}
	if len(res.Provenance) != 3 || res.Provenance[0].Stage != 2 || res.Provenance[1].Stage != 3 || res.Provenance[2].Stage != 6 {
		t.Fatalf("unexpected provenance order: %+v", res.Provenance)
	}
	hasNodeRoleWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "node-role.kubernetes.io/") {
			hasNodeRoleWarn = true
		}
	}
	if !hasNodeRoleWarn {
		t.Fatalf("expected non-fatal warning for node-role.kubernetes.io/* label, got %v", res.Warnings)
	}

	// Stage-1 bootstrap render: excludes post_enrich template (even with missing facts!) and includes bootstrap_only.
	bootRes, err := eng.RenderBootstrapConfig(ctx, cluster.ID, "worker", map[string]string{"env": "prod"}, siteID)
	if err != nil {
		t.Fatalf("RenderBootstrapConfig: %v", err)
	}
	if !strings.Contains(string(bootRes.YAML), "net.ipv4.ip_forward") {
		t.Fatalf("expected bootstrap_only patch in Stage-1 bootstrap config")
	}
	if strings.Contains(string(bootRes.YAML), "10.20.0.1") {
		t.Fatalf("post_enrich patch must be skipped in Stage-1 bootstrap render")
	}
}

func TestTemplateMissingKeyFailsFastAndPreV114Fallback(t *testing.T) {
	ctx := context.Background()
	s, _, eng, cluster := setupTalosTestEnv(t, "v1.13.0")

	m := &store.Machine{
		Name:         "legacy-node",
		ClusterID:    &cluster.ID,
		Role:         "worker",
		ManualLabels: map[string]string{"rack": "r1"},
		Facts:        map[string]any{},
	}
	_ = s.CreateMachine(ctx, m)

	// On <v1.14, K8s labels fall back to machine.nodeLabels instead of KubeNodeConfig.
	res, err := eng.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		t.Fatalf("RenderMachineConfig v1.13: %v", err)
	}
	if strings.Contains(string(res.YAML), "kind: KubeNodeConfig") {
		t.Fatalf("did not expect KubeNodeConfig on Talos v1.13")
	}
	if !strings.Contains(string(res.YAML), "nodeLabels:") || !strings.Contains(string(res.YAML), "rack: r1") {
		t.Fatalf("expected machine.nodeLabels fallback on Talos v1.13:\n%s", string(res.YAML))
	}

	// Missing fact in template patch must fail fast with missingkey=error (S-0006 R2).
	badPatch := &store.Patch{
		Name:       "missing-fact-template",
		RenderMode: "template",
		Stage:      "all",
		Content:    "machine:\n  network:\n    nameservers:\n      - {{ .Machine.Facts.bgp_peer_ip }}\n",
	}
	_ = s.CreatePatch(ctx, badPatch)
	_ = s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: badPatch.ID, ScopeKind: "machine", MachineID: &m.ID, Priority: 1})
	if _, err := eng.RenderMachineConfig(ctx, m.ID); err == nil {
		t.Fatalf("expected missingkey=error failure when fact is absent")
	}
}

func TestCredentialsMintAndOIDCKubeconfig(t *testing.T) {
	ctx := context.Background()
	_, km, _, cluster := setupTalosTestEnv(t, "v1.14.9")
	bundle, err := OpenSecretsBundle(ctx, km, cluster)
	if err != nil {
		t.Fatalf("OpenSecretsBundle: %v", err)
	}
	signer := sigilscrypto.NewDefaultCertSigner()

	// 1. MintTalosConfig
	tc, err := MintTalosConfig(ctx, signer, bundle, "prod", []string{"10.0.0.1"}, "alice@example.com", []string{"os:reader"}, 15*time.Minute, time.Hour)
	if err != nil || !strings.Contains(string(tc.YAML), "context: prod") {
		t.Fatalf("MintTalosConfig failed: err=%v yaml=%s", err, string(tc.YAML))
	}

	// 2. MintKubeconfig ExecCredential JSON
	ec, err := MintKubeconfig(ctx, signer, bundle, cluster, "alice@example.com", []string{"system:masters"}, 10*time.Minute, time.Hour, KubeconfigFormatExecCredential)
	if err != nil {
		t.Fatalf("MintKubeconfig ExecCredential: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(ec.Data, &parsed); err != nil || parsed["kind"] != "ExecCredential" {
		t.Fatalf("unexpected ExecCredential JSON: %s", string(ec.Data))
	}

	// 3. BuildOIDCKubeconfig (server defaults + per-cluster client_id override, zero client cert/key).
	serverDefaults := &store.KubeconfigAuthConfig{
		OIDC: &store.KubeconfigOIDCConfig{
			IssuerURL:   "https://idp.example.com",
			ClientID:    "default-kubectl",
			ExtraScopes: []string{"groups", "email"},
		},
	}
	cluster.KubeconfigAuth = store.KubeconfigAuthConfig{
		OIDC: &store.KubeconfigOIDCConfig{ClientID: "prod-kubectl"},
	}
	oidcYAML, err := BuildOIDCKubeconfig(bundle.Certs.K8s.Crt, cluster, serverDefaults, "", "platform")
	if err != nil {
		t.Fatalf("BuildOIDCKubeconfig: %v", err)
	}
	oidcStr := string(oidcYAML)
	if !strings.Contains(oidcStr, "--oidc-issuer-url=https://idp.example.com") ||
		!strings.Contains(oidcStr, "--oidc-client-id=prod-kubectl") ||
		!strings.Contains(oidcStr, "namespace: platform") {
		t.Fatalf("unexpected OIDC kubeconfig:\n%s", oidcStr)
	}
	if strings.Contains(oidcStr, "client-key-data") {
		t.Fatalf("OIDC kubeconfig must not contain embedded client private key")
	}
}

func TestRedactSensitiveConfigYAML(t *testing.T) {
	ctx := context.Background()
	s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")

	cp := &store.Machine{
		Name:         "cp-01",
		FQDN:         "cp-01.dc1.internal",
		ProviderType: "baremetal",
		ClusterID:    &cluster.ID,
		Role:         "controlplane",
		ManualLabels: map[string]string{"env": "prod"},
	}
	if err := s.CreateMachine(ctx, cp); err != nil {
		t.Fatalf("CreateMachine cp: %v", err)
	}
	worker := &store.Machine{
		Name:         "worker-01",
		FQDN:         "worker-01.dc1.internal",
		ProviderType: "baremetal",
		ClusterID:    &cluster.ID,
		Role:         "worker",
		ManualLabels: map[string]string{"env": "prod"},
	}
	if err := s.CreateMachine(ctx, worker); err != nil {
		t.Fatalf("CreateMachine worker: %v", err)
	}

	cpRes, err := eng.RenderMachineConfig(ctx, cp.ID)
	if err != nil {
		t.Fatalf("RenderMachineConfig cp: %v", err)
	}
	if !ContainsIssuingPrivateKeys(cpRes.YAML) {
		t.Fatalf("expected raw control-plane Talos config to contain issuing CA private keys")
	}

	redacted, err := RedactSensitiveConfigYAML(cpRes.YAML)
	if err != nil {
		t.Fatalf("RedactSensitiveConfigYAML: %v", err)
	}
	if ContainsIssuingPrivateKeys(redacted) {
		t.Fatalf("redacted control-plane config must not contain issuing private keys:\n%s", string(redacted))
	}
	if !strings.Contains(string(redacted), "<REDACTED>") {
		t.Fatalf("expected <REDACTED> markers in redacted YAML")
	}
	if !strings.Contains(string(redacted), "cp-01.dc1.internal") {
		t.Fatalf("expected hostname to be preserved in redacted YAML")
	}

	workerRes, err := eng.RenderMachineConfig(ctx, worker.ID)
	if err != nil {
		t.Fatalf("RenderMachineConfig worker: %v", err)
	}
	if ContainsIssuingPrivateKeys(workerRes.YAML) {
		t.Fatalf("expected worker Talos config to contain no issuing CA private keys")
	}
}
