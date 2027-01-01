package talos

import (
	"context"
	"encoding/json"
	"errors"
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

	t.Run("stage-2 full render excludes bootstrap_only and applies template", func(t *testing.T) {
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
	})

	t.Run("stage-1 bootstrap render includes bootstrap_only and excludes post_enrich", func(t *testing.T) {
		bootRes, err := eng.RenderBootstrapConfig(ctx, cluster.ID, "worker", map[string]string{"env": "prod"}, siteID, "")
		if err != nil {
			t.Fatalf("RenderBootstrapConfig: %v", err)
		}
		if !strings.Contains(string(bootRes.YAML), "net.ipv4.ip_forward") {
			t.Fatalf("expected bootstrap_only patch in Stage-1 bootstrap config")
		}
		if strings.Contains(string(bootRes.YAML), "10.20.0.1") {
			t.Fatalf("post_enrich patch must be skipped in Stage-1 bootstrap render")
		}
	})
}

func TestLabelProjectionByTalosVersionAndTemplateMissingKey(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name              string
		talosVersion      string
		labels            map[string]string
		patch             *store.Patch
		wantErrContains   string
		wantYAMLContains  []string
		wantYAMLForbids   []string
		wantWarnSubstring string
	}{
		{
			name:         "talos v1.14 emits KubeNodeConfig and excludes sigils.io labels",
			talosVersion: "v1.14.9",
			labels: map[string]string{
				"rack":                           "r1",
				"sigils.io/internal":             "skip-me",
				"node-role.kubernetes.io/worker": "",
			},
			wantYAMLContains:  []string{"kind: KubeNodeConfig", "rack: r1"},
			wantYAMLForbids:   []string{"sigils.io/internal"},
			wantWarnSubstring: "node-role.kubernetes.io/",
		},
		{
			name:             "talos pre-v1.14 falls back to machine.nodeLabels",
			talosVersion:     "v1.13.0",
			labels:           map[string]string{"rack": "r1"},
			wantYAMLContains: []string{"nodeLabels:", "rack: r1"},
			wantYAMLForbids:  []string{"kind: KubeNodeConfig"},
		},
		{
			name:         "template patch with missing fact fails fast with missingkey=error",
			talosVersion: "v1.13.0",
			labels:       map[string]string{"rack": "r1"},
			patch: &store.Patch{
				Name:       "missing-fact-template",
				RenderMode: "template",
				Stage:      "all",
				Content:    "machine:\n  network:\n    nameservers:\n      - {{ .Machine.Facts.bgp_peer_ip }}\n",
			},
			wantErrContains: "map has no entry for key",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, eng, cluster := setupTalosTestEnv(t, tc.talosVersion)
			m := &store.Machine{
				Name:         "test-node",
				ClusterID:    &cluster.ID,
				Role:         "worker",
				ManualLabels: tc.labels,
				Facts:        map[string]any{},
			}
			if err := s.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			if tc.patch != nil {
				if err := s.CreatePatch(ctx, tc.patch); err != nil {
					t.Fatalf("CreatePatch: %v", err)
				}
				if err := s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: tc.patch.ID, ScopeKind: "machine", MachineID: &m.ID, Priority: 1}); err != nil {
					t.Fatalf("CreatePatchBinding: %v", err)
				}
			}

			res, err := eng.RenderMachineConfig(ctx, m.ID)
			if tc.wantErrContains != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErrContains)
				}
				if !strings.Contains(err.Error(), tc.wantErrContains) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErrContains, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("RenderMachineConfig: %v", err)
			}
			yamlStr := string(res.YAML)
			for _, sub := range tc.wantYAMLContains {
				if !strings.Contains(yamlStr, sub) {
					t.Fatalf("expected YAML to contain %q:\n%s", sub, yamlStr)
				}
			}
			for _, sub := range tc.wantYAMLForbids {
				if strings.Contains(yamlStr, sub) {
					t.Fatalf("did not expect YAML to contain %q:\n%s", sub, yamlStr)
				}
			}
			if tc.wantWarnSubstring != "" {
				found := false
				for _, w := range res.Warnings {
					if strings.Contains(w, tc.wantWarnSubstring) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected warning containing %q, got %v", tc.wantWarnSubstring, res.Warnings)
				}
			}
		})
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

	t.Run("mint talosconfig", func(t *testing.T) {
		tc, err := MintTalosConfig(ctx, signer, bundle, "prod", []string{"10.0.0.1"}, "alice@example.com", []string{"os:reader"}, 15*time.Minute, time.Hour)
		if err != nil || !strings.Contains(string(tc.YAML), "context: prod") {
			t.Fatalf("MintTalosConfig failed: err=%v yaml=%s", err, string(tc.YAML))
		}
	})

	t.Run("mint kubeconfig exec credential", func(t *testing.T) {
		ec, err := MintKubeconfig(ctx, signer, bundle, cluster, "alice@example.com", []string{"system:masters"}, 10*time.Minute, time.Hour, KubeconfigFormatExecCredential)
		if err != nil {
			t.Fatalf("MintKubeconfig ExecCredential: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(ec.Data, &parsed); err != nil || parsed["kind"] != "ExecCredential" {
			t.Fatalf("unexpected ExecCredential JSON: %s", string(ec.Data))
		}
	})

	t.Run("build OIDC kubeconfig merges cluster override without private key", func(t *testing.T) {
		serverDefaults := &store.KubeconfigAuthConfig{
			OIDC: &store.KubeconfigOIDCConfig{
				IssuerURL:   "https://idp.example.com",
				ClientID:    "default-kubectl",
				ExtraScopes: []string{"groups", "email"},
			},
		}
		clusterCopy := *cluster
		clusterCopy.KubeconfigAuth = store.KubeconfigAuthConfig{
			OIDC: &store.KubeconfigOIDCConfig{ClientID: "prod-kubectl"},
		}
		oidcYAML, err := BuildOIDCKubeconfig(bundle.Certs.K8s.Crt, &clusterCopy, serverDefaults, "", "platform")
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
	})
}

func TestRedactSensitiveConfigYAML(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name            string
		machineName     string
		fqdn            string
		role            string
		wantRawKeys     bool
		wantRedactedTag bool
	}{
		{
			name:            "controlplane strips issuing CA private keys and preserves hostname",
			machineName:     "cp-01",
			fqdn:            "cp-01.dc1.internal",
			role:            "controlplane",
			wantRawKeys:     true,
			wantRedactedTag: true,
		},
		{
			name:            "worker has no issuing CA private keys",
			machineName:     "worker-01",
			fqdn:            "worker-01.dc1.internal",
			role:            "worker",
			wantRawKeys:     false,
			wantRedactedTag: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")
			m := &store.Machine{
				Name:         tc.machineName,
				FQDN:         tc.fqdn,
				ProviderType: "baremetal",
				ClusterID:    &cluster.ID,
				Role:         tc.role,
				ManualLabels: map[string]string{"env": "prod"},
			}
			if err := s.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}

			res, err := eng.RenderMachineConfig(ctx, m.ID)
			if err != nil {
				t.Fatalf("RenderMachineConfig: %v", err)
			}
			if got := ContainsIssuingPrivateKeys(res.YAML); got != tc.wantRawKeys {
				t.Fatalf("ContainsIssuingPrivateKeys(raw) = %v, want %v", got, tc.wantRawKeys)
			}

			redacted, err := RedactSensitiveConfigYAML(res.YAML)
			if err != nil {
				t.Fatalf("RedactSensitiveConfigYAML: %v", err)
			}
			if ContainsIssuingPrivateKeys(redacted) {
				t.Fatalf("redacted config must not contain issuing private keys:\n%s", string(redacted))
			}
			if tc.wantRedactedTag && !strings.Contains(string(redacted), "<REDACTED>") {
				t.Fatalf("expected <REDACTED> markers in redacted YAML")
			}
			if !strings.Contains(string(redacted), tc.fqdn) {
				t.Fatalf("expected hostname %q to be preserved in redacted YAML", tc.fqdn)
			}
		})
	}
}

func TestRuntimeModeForProvider(t *testing.T) {
	tests := []struct {
		name            string
		providerType    string
		wantName        string
		wantInContainer bool
	}{
		{name: "empty provider defaults to metal", providerType: "", wantName: "metal"},
		{name: "baremetal is metal", providerType: "baremetal", wantName: "metal"},
		{name: "cloud provider is metal", providerType: "aws", wantName: "metal"},
		{name: "container is in-container", providerType: "container", wantName: "container", wantInContainer: true},
		{name: "docker is in-container", providerType: "docker", wantName: "container", wantInContainer: true},
		{name: "podman is case-insensitive and trimmed", providerType: " Podman ", wantName: "container", wantInContainer: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mode := runtimeModeForProvider(tc.providerType)
			if got := mode.String(); got != tc.wantName {
				t.Fatalf("String() = %q, want %q", got, tc.wantName)
			}
			if got := mode.InContainer(); got != tc.wantInContainer {
				t.Fatalf("InContainer() = %v, want %v", got, tc.wantInContainer)
			}
			if mode.RequiresInstall() {
				t.Fatal("RequiresInstall() = true, want false so configs render before an install disk is bound")
			}
		})
	}
}

func TestRenderValidatesContainerHostDNSByProviderType(t *testing.T) {
	ctx := context.Background()
	// Talos v1.14+ carries hostDNS in the standalone ResolverConfig document.
	const disableForwardPatch = "apiVersion: v1alpha1\nkind: ResolverConfig\nhostDNS:\n  forwardKubeDNSToHost: false\n"

	tests := []struct {
		name         string
		bootstrap    bool
		providerType string
		patch        string
		wantErrSub   string
	}{
		{name: "full container renders with default hostDNS forwarding", providerType: "container"},
		{name: "full metal accepts disabled kube DNS forwarding", providerType: "baremetal", patch: disableForwardPatch},
		{name: "full container rejects disabled kube DNS forwarding", providerType: "container", patch: disableForwardPatch, wantErrSub: "forwardKubeDNSToHost must be enabled in container mode"},
		{name: "bootstrap container renders with default hostDNS forwarding", bootstrap: true, providerType: "container"},
		{name: "bootstrap metal accepts disabled kube DNS forwarding", bootstrap: true, providerType: "baremetal", patch: disableForwardPatch},
		{name: "bootstrap container rejects disabled kube DNS forwarding", bootstrap: true, providerType: "container", patch: disableForwardPatch, wantErrSub: "forwardKubeDNSToHost must be enabled in container mode"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")
			m := &store.Machine{
				Name:         "node-01",
				ProviderType: tc.providerType,
				ClusterID:    &cluster.ID,
				Role:         "controlplane",
			}
			if err := s.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			if tc.patch != "" {
				p := &store.Patch{Name: "hostdns", RenderMode: "static", Stage: "all", Content: tc.patch}
				if err := s.CreatePatch(ctx, p); err != nil {
					t.Fatalf("CreatePatch: %v", err)
				}
				if err := s.CreatePatchBinding(ctx, &store.PatchBinding{PatchID: p.ID, ScopeKind: "cluster", ClusterID: &cluster.ID, TargetRole: "all", Priority: 10}); err != nil {
					t.Fatalf("CreatePatchBinding: %v", err)
				}
			}

			var err error
			if tc.bootstrap {
				_, err = eng.RenderBootstrapConfig(ctx, cluster.ID, m.Role, nil, "", m.ProviderType)
			} else {
				_, err = eng.RenderMachineConfig(ctx, m.ID)
			}
			if tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("unexpected render error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, store.ErrInvalidArgument) || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("render error = %v, want store.ErrInvalidArgument containing %q", err, tc.wantErrSub)
			}
		})
	}
}

func TestRenderKubernetesImageTagsNormalizeVersionPrefix(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name       string
		k8sVersion string
		wantTag    string
	}{
		{name: "v-prefixed cluster version", k8sVersion: "v1.33.0", wantTag: "ghcr.io/siderolabs/kubelet:v1.33.0"},
		{name: "bare semver cluster version", k8sVersion: "1.33.0", wantTag: "ghcr.io/siderolabs/kubelet:v1.33.0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")
			cluster.KubernetesVersion = tc.k8sVersion
			if err := s.UpdateCluster(ctx, cluster); err != nil {
				t.Fatalf("UpdateCluster: %v", err)
			}
			m := &store.Machine{Name: "node-01", ClusterID: &cluster.ID, Role: "controlplane"}
			if err := s.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			res, err := eng.RenderMachineConfig(ctx, m.ID)
			if err != nil {
				t.Fatalf("RenderMachineConfig: %v", err)
			}
			if !strings.Contains(string(res.YAML), tc.wantTag) {
				t.Fatalf("rendered config missing kubelet image %q", tc.wantTag)
			}
			if strings.Contains(string(res.YAML), ":vv") {
				t.Fatal("rendered config contains a double-v image tag")
			}
		})
	}
}

func TestKubeNodeConfigLabelProjectionPreservesBaseFields(t *testing.T) {
	ctx := context.Background()
	const cpTaint = "node-role.kubernetes.io/control-plane: NoSchedule"
	tests := []struct {
		name      string
		role      string
		labels    map[string]string
		wantTaint bool
	}{
		{name: "control plane without projected labels keeps taint", role: "controlplane", wantTaint: true},
		{name: "control plane with projected labels keeps taint", role: "controlplane", labels: map[string]string{"rack": "r1"}, wantTaint: true},
		{name: "worker with projected labels has no control-plane taint", role: "worker", labels: map[string]string{"rack": "r1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _, eng, cluster := setupTalosTestEnv(t, "v1.14.9")
			m := &store.Machine{Name: "node-01", ClusterID: &cluster.ID, Role: tc.role, ManualLabels: tc.labels}
			if err := s.CreateMachine(ctx, m); err != nil {
				t.Fatalf("CreateMachine: %v", err)
			}
			res, err := eng.RenderMachineConfig(ctx, m.ID)
			if err != nil {
				t.Fatalf("RenderMachineConfig: %v", err)
			}
			out := string(res.YAML)
			if got := strings.Contains(out, cpTaint); got != tc.wantTaint {
				t.Fatalf("control-plane taint present = %v, want %v", got, tc.wantTaint)
			}
			if got := strings.Count(out, "kind: KubeNodeConfig"); got != 1 {
				t.Fatalf("rendered %d KubeNodeConfig documents, want 1", got)
			}
			for k, v := range tc.labels {
				if !strings.Contains(out, k+": "+v) {
					t.Fatalf("projected label %s=%s missing from KubeNodeConfig", k, v)
				}
			}
		})
	}
}
