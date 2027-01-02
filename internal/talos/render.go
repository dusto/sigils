package talos

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/siderolabs/talos/pkg/machinery/config"
	taloscfg "github.com/siderolabs/talos/pkg/machinery/config/config"
	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/configpatcher"
	"github.com/siderolabs/talos/pkg/machinery/config/container"
	"github.com/siderolabs/talos/pkg/machinery/config/encoder"
	"github.com/siderolabs/talos/pkg/machinery/config/generate"
	"github.com/siderolabs/talos/pkg/machinery/config/machine"
	"github.com/siderolabs/talos/pkg/machinery/config/types/k8s"
	"github.com/siderolabs/talos/pkg/machinery/config/types/network"
	"github.com/siderolabs/talos/pkg/machinery/config/validation"
	"gopkg.in/yaml.v3"

	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
)

// RenderStage controls two-phase patch gating (S-0006 R3).
type RenderStage string

// Supported two-phase Talos configuration render stages (S-0006 R3).
const (
	RenderStageBootstrap RenderStage = "bootstrap" // Stage-1: excludes post_enrich
	RenderStageFull      RenderStage = "full"      // Stage-2: excludes bootstrap_only
)

// ProvenanceEntry records one applied patch in exact pipeline order.
type ProvenanceEntry struct {
	Stage     int    `json:"stage"`
	StageName string `json:"stage_name"`
	BindingID string `json:"binding_id"`
	PatchID   string `json:"patch_id"`
	PatchName string `json:"patch_name"`
	ScopeKind string `json:"scope_kind"`
	Priority  int    `json:"priority"`
}

// RenderResult is the deterministic output of the 7-stage Talos rendering pipeline.
type RenderResult struct {
	YAML              []byte
	DesiredConfigHash string
	ClusterID         string
	Role              string
	EffectiveLabels   map[string]string
	K8sLabels         map[string]string
	SchematicID       string
	InstallerImage    string
	Provenance        []ProvenanceEntry
	Warnings          []string
	// TalosVersion and KubernetesVersion are the versions Stage 0 rendered (observed, catch-up,
	// or the desired fallback), i.e. what a node runs once it applies this config.
	TalosVersion      string
	KubernetesVersion string
}

// Engine executes the deterministic 7-stage Talos v1.14+ multi-document render pipeline (S-0006 R1..R4).
type Engine struct {
	store         store.Store
	km            sigilscrypto.KeyManager
	renderMetrics *RenderMetrics
}

// NewEngine returns a Talos configuration rendering Engine.
func NewEngine(s store.Store, km sigilscrypto.KeyManager) *Engine {
	return &Engine{store: s, km: km}
}

// WithStore returns a copy of e that reads through s (for example an active transaction) so
// renders observe the same consistent snapshot as the caller's transactional checks.
func (e *Engine) WithStore(s store.Store) *Engine {
	if e == nil {
		return nil
	}
	return &Engine{store: s, km: e.km, renderMetrics: e.renderMetrics}
}

// SetRenderMetrics configures the render version fallback counter (nil disables it).
func (e *Engine) SetRenderMetrics(m *RenderMetrics) { e.renderMetrics = m }

// RenderBootstrapConfig executes Stage-1 rendering (excluding post_enrich patches) (S-0006 R3).
func (e *Engine) RenderBootstrapConfig(ctx context.Context, clusterID, role string, coarseLabels map[string]string, topologyNodeID, providerType string) (*RenderResult, error) {
	cluster, err := e.store.GetCluster(ctx, clusterID)
	if err != nil {
		return nil, err
	}
	synthetic := &store.Machine{
		Name:         "bootstrap-" + role,
		Role:         role,
		ProviderType: providerType,
		ClusterID:    &cluster.ID,
		ManualLabels: coarseLabels,
		Facts:        map[string]any{},
	}
	if topologyNodeID != "" {
		synthetic.TopologyNodeID = &topologyNodeID
	}
	return e.render(ctx, cluster, synthetic, nil, RenderStageBootstrap)
}

// RenderPoolConfig renders a Talos config for a MachinePool.
func (e *Engine) RenderPoolConfig(ctx context.Context, poolID string) (*RenderResult, error) {
	pool, err := e.store.GetMachinePool(ctx, poolID)
	if err != nil {
		return nil, err
	}
	if pool.ClusterID == nil || *pool.ClusterID == "" {
		return nil, fmt.Errorf("%w: machine pool %q is not assigned to a cluster", store.ErrInvalidArgument, pool.Name)
	}
	cluster, err := e.store.GetCluster(ctx, *pool.ClusterID)
	if err != nil {
		return nil, err
	}
	synthetic := &store.Machine{
		Name:           "pool-" + pool.Name,
		Role:           pool.Role,
		ProviderType:   pool.ProviderType,
		ClusterID:      pool.ClusterID,
		PoolID:         &pool.ID,
		TopologyNodeID: pool.TopologyNodeID,
		Facts:          map[string]any{},
		AutoLabels:     map[string]string{},
		ManualLabels:   map[string]string{},
	}
	return e.render(ctx, cluster, synthetic, pool, RenderStageFull)
}

// ResolveMachineUpgradeTarget resolves a machine's hardware-matched schematic and
// installer image for targetTalosVersion WITHOUT opening secrets.Bundle or rendering
// secret-bearing machine YAML (S-0006 R1, S-0008 R3).
func (e *Engine) ResolveMachineUpgradeTarget(ctx context.Context, machineID, targetTalosVersion string) (*ResolvedSchematic, error) {
	m, err := e.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return nil, fmt.Errorf("%w: machine %q is not assigned to any cluster", store.ErrInvalidArgument, m.Name)
	}
	cluster, err := e.store.GetCluster(ctx, *m.ClusterID)
	if err != nil {
		return nil, err
	}
	var pool *store.MachinePool
	if m.PoolID != nil && *m.PoolID != "" {
		pool, err = e.store.GetMachinePool(ctx, *m.PoolID)
		if err != nil {
			return nil, err
		}
	}

	ancestorIDSet := make(map[string]struct{})
	if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
		anc, err := inventory.Ancestors(ctx, e.store, *m.TopologyNodeID)
		if err != nil {
			return nil, err
		}
		for _, n := range anc {
			ancestorIDSet[n.ID] = struct{}{}
		}
	}
	for _, l := range m.SecondaryLinks {
		anc, err := inventory.Ancestors(ctx, e.store, l.TopologyNodeID)
		if err != nil {
			return nil, err
		}
		for _, n := range anc {
			ancestorIDSet[n.ID] = struct{}{}
		}
	}

	effectiveLabels, err := inventory.ComputeEffectiveLabels(ctx, e.store, m)
	if err != nil {
		return nil, err
	}
	schematicRules, err := e.store.ListSchematicRules(ctx)
	if err != nil {
		return nil, err
	}
	resolved := ResolveSchematic(cluster, m, pool, effectiveLabels, ancestorIDSet, schematicRules)
	ver := strings.TrimSpace(targetTalosVersion)
	if ver == "" {
		ver = cluster.TalosVersion
	}
	resolved.InstallerImage = BuildInstallerImage(cluster.InstallerRegistry, resolved.SchematicID, ver)
	return &resolved, nil
}

// RenderMachineConfig executes Stage-2 full 7-stage rendering for a persisted Machine (S-0006 R1..R4).
func (e *Engine) RenderMachineConfig(ctx context.Context, machineID string) (*RenderResult, error) {
	m, err := e.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return nil, fmt.Errorf("%w: machine %q is not assigned to any cluster", store.ErrInvalidArgument, m.Name)
	}
	cluster, err := e.store.GetCluster(ctx, *m.ClusterID)
	if err != nil {
		return nil, err
	}
	var pool *store.MachinePool
	if m.PoolID != nil && *m.PoolID != "" {
		pool, err = e.store.GetMachinePool(ctx, *m.PoolID)
		if err != nil {
			return nil, err
		}
	}
	return e.render(ctx, cluster, m, pool, RenderStageFull)
}

// RenderMachineConfigForInstall renders a persisted machine for a fresh install at
// talosVersion (a reprovision): Stage 0 uses talosVersion instead of the observed version,
// still checked against the SDK ceiling (S-0014 R3).
func (e *Engine) RenderMachineConfigForInstall(ctx context.Context, machineID, talosVersion string) (*RenderResult, error) {
	m, err := e.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, err
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return nil, fmt.Errorf("%w: machine %q is not assigned to any cluster", store.ErrInvalidArgument, m.Name)
	}
	cluster, err := e.store.GetCluster(ctx, *m.ClusterID)
	if err != nil {
		return nil, err
	}
	var pool *store.MachinePool
	if m.PoolID != nil && *m.PoolID != "" {
		if pool, err = e.store.GetMachinePool(ctx, *m.PoolID); err != nil {
			return nil, err
		}
	}
	install := *m
	install.ObservedTalosVersion = talosVersion
	return e.render(ctx, cluster, &install, pool, RenderStageFull)
}

func (e *Engine) render(ctx context.Context, cluster *store.Cluster, m *store.Machine, pool *store.MachinePool, stage RenderStage) (*RenderResult, error) {
	// Stage 0 renders the versions the machine actually runs (observed, or desired before
	// anything is observed); the rendered Talos version must stay within this SDK's ceiling,
	// including state restored from a newer build (S-0006 R1, S-0014 R3, S-0015 R1).
	rv, err := e.RenderVersions(ctx, cluster, m)
	if err != nil {
		return nil, err
	}
	rendered := *cluster
	rendered.TalosVersion, rendered.KubernetesVersion = rv.Talos, rv.Kubernetes
	cluster = &rendered
	bundle, err := OpenSecretsBundle(ctx, e.km, cluster)
	if err != nil {
		return nil, err
	}
	vc, err := parseVersionContract(cluster.TalosVersion)
	if err != nil {
		return nil, err
	}

	// Resolve topology hierarchy & effective labels.
	var primaryAncestors []*store.TopologyNode
	if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
		primaryAncestors, err = inventory.Ancestors(ctx, e.store, *m.TopologyNodeID)
		if err != nil {
			return nil, err
		}
	}

	var secondaryNodes []*store.TopologyNode
	secondaryNodeDepths := make(map[string]int)
	if len(m.SecondaryLinks) > 0 {
		links := append([]store.MachineTopologyLink(nil), m.SecondaryLinks...)
		sort.Slice(links, func(i, j int) bool { return links[i].Priority < links[j].Priority })
		for _, l := range links {
			anc, err := inventory.Ancestors(ctx, e.store, l.TopologyNodeID)
			if err != nil {
				return nil, err
			}
			for depth, n := range anc {
				secondaryNodes = append(secondaryNodes, n)
				if _, ok := secondaryNodeDepths[n.ID]; !ok {
					secondaryNodeDepths[n.ID] = len(primaryAncestors) + depth + 1
				}
			}
		}
	}

	ancestorDepth := make(map[string]int)
	ancestorIDSet := make(map[string]struct{})
	for depth, n := range primaryAncestors {
		ancestorDepth[n.ID] = depth
		ancestorIDSet[n.ID] = struct{}{}
	}
	for id, depth := range secondaryNodeDepths {
		if _, ok := ancestorDepth[id]; !ok {
			ancestorDepth[id] = depth
			ancestorIDSet[id] = struct{}{}
		}
	}

	effectiveLabels, err := inventory.ComputeEffectiveLabels(ctx, e.store, m)
	if err != nil {
		return nil, err
	}

	// Stage 0: Base Config + SchematicRule resolution.
	schematicRules, err := e.store.ListSchematicRules(ctx)
	if err != nil {
		return nil, err
	}
	resolvedSchematic := ResolveSchematic(cluster, m, pool, effectiveLabels, ancestorIDSet, schematicRules)

	genOpts := []generate.Option{
		generate.WithSecretsBundle(bundle),
		generate.WithVersionContract(vc),
		generate.WithInstallImage(resolvedSchematic.InstallerImage),
		generate.WithHostDNSForwardKubeDNSToHost(true),
	}
	// Talos generate expects a bare semver ("1.37.1") and prefixes "v" itself when building
	// image tags, while Sigils clusters conventionally store "v1.37.1".
	input, err := generate.NewInput(cluster.Name, cluster.Endpoint, talosKubernetesVersion(cluster.KubernetesVersion), genOpts...)
	if err != nil {
		return nil, fmt.Errorf("create talos generate input: %w", err)
	}

	machType := machine.TypeWorker
	if strings.EqualFold(m.Role, "controlplane") {
		machType = machine.TypeControlPlane
	}
	baseCfg, err := input.Config(machType)
	if err != nil {
		return nil, fmt.Errorf("generate base talos config: %w", err)
	}

	// Stage 1: Synthesized documents (HostnameConfig + KubeNodeConfig / <v1.14 nodeLabels fallback).
	var warnings []string
	var extraDocs []taloscfg.Document
	var fallbackNodeLabels map[string]string

	if cluster.AutoHostnameConfig && m.FQDN != "" {
		hc := network.NewHostnameConfigV1Alpha1()
		hc.ConfigHostname = m.FQDN
		extraDocs = append(extraDocs, hc)
	}

	k8sLabels, labelWarnings := ProjectK8sLabels(effectiveLabels, cluster.K8sLabelSync)
	warnings = append(warnings, labelWarnings...)
	if len(k8sLabels) > 0 {
		if isAtLeastV114(vc) {
			kn := k8s.NewKubeNodeConfigV1Alpha1()
			kn.LabelsConfig = k8sLabels
			extraDocs = append(extraDocs, kn)
		} else {
			fallbackNodeLabels = k8sLabels
		}
	}

	combined := baseCfg
	if len(extraDocs) > 0 {
		replaceHostname := cluster.AutoHostnameConfig && m.FQDN != ""
		replaceKubeNode := len(k8sLabels) > 0 && isAtLeastV114(vc)
		docs := make([]taloscfg.Document, 0, len(baseCfg.Documents())+len(extraDocs))
		for _, d := range baseCfg.Documents() {
			if replaceHostname && d.Kind() == network.HostnameKind {
				continue
			}
			if replaceKubeNode && d.Kind() == k8s.KubeNodeConfig {
				// Merge projected labels into a copy of the base KubeNodeConfig so base-generated
				// fields (control-plane NoSchedule taint, nodeIP, registration settings) survive.
				if existing, ok := d.(*k8s.KubeNodeConfigV1Alpha1); ok {
					for i, ed := range extraDocs {
						if target, ok := ed.(*k8s.KubeNodeConfigV1Alpha1); ok {
							mergedDoc := existing.DeepCopy()
							merged := make(map[string]string, len(existing.LabelsConfig)+len(target.LabelsConfig))
							maps.Copy(merged, existing.LabelsConfig)
							maps.Copy(merged, target.LabelsConfig)
							mergedDoc.LabelsConfig = merged
							extraDocs[i] = mergedDoc
						}
					}
				}
				continue
			}
			docs = append(docs, d)
		}
		docs = append(docs, extraDocs...)
		ctr, err := container.New(docs...)
		if err != nil {
			return nil, fmt.Errorf("assemble multi-doc config container: %w", err)
		}
		combined = ctr
	}

	// Build typed TemplateContext for opt-in templates (S-0006 R2).
	tmplCtx := buildTemplateContext(cluster, m, effectiveLabels, primaryAncestors, secondaryNodes, resolvedSchematic)

	// Load patches & bindings for Stages 2–6.
	patches, err := e.store.ListPatches(ctx)
	if err != nil {
		return nil, err
	}
	patchByID := make(map[string]*store.Patch, len(patches))
	for _, p := range patches {
		patchByID[p.ID] = p
	}
	bindings, err := e.store.ListPatchBindings(ctx)
	if err != nil {
		return nil, err
	}

	type scheduledPatch struct {
		stage     int
		stageName string
		subOrder  int
		depth     int
		priority  int
		patch     *store.Patch
		binding   *store.PatchBinding
	}

	var scheduled []scheduledPatch
	leafID := ""
	if m.TopologyNodeID != nil {
		leafID = *m.TopologyNodeID
	}

	for _, b := range bindings {
		p, ok := patchByID[b.PatchID]
		if !ok {
			continue
		}
		if !stageAllowsPatch(stage, p.Stage) {
			continue
		}
		if !roleMatches(b.TargetRole, m.Role) {
			continue
		}

		switch b.ScopeKind {
		case "label_selector":
			if !inventory.MatchesSelector(effectiveLabels, b.Selector) {
				continue
			}
			if b.ClusterID == nil || *b.ClusterID == "" {
				// Stage 2: Global label_selector bindings.
				scheduled = append(scheduled, scheduledPatch{
					stage: 2, stageName: "global_label_selector", priority: b.Priority, patch: p, binding: b,
				})
			} else if *b.ClusterID == cluster.ID {
				// Stage 5: Cluster-scoped label_selector bindings.
				scheduled = append(scheduled, scheduledPatch{
					stage: 5, stageName: "cluster_label_selector", priority: b.Priority, patch: p, binding: b,
				})
			}

		case "topology_node":
			if b.TopologyNodeID == nil || *b.TopologyNodeID == "" {
				continue
			}
			nodeID := *b.TopologyNodeID
			depth, isAnc := ancestorDepth[nodeID]
			if !isAnc {
				continue
			}
			if !b.IncludeDescendants && nodeID != leafID {
				// Check if directly attached as secondary link.
				directSecondary := false
				for _, l := range m.SecondaryLinks {
					if l.TopologyNodeID == nodeID {
						directSecondary = true
						break
					}
				}
				if !directSecondary {
					continue
				}
			}
			// Stage 3: topology_node bindings (root -> leaf + secondary groups, depth ASC).
			scheduled = append(scheduled, scheduledPatch{
				stage: 3, stageName: "topology_node", depth: depth, priority: b.Priority, patch: p, binding: b,
			})

		case "cluster":
			if b.ClusterID == nil || *b.ClusterID != cluster.ID {
				continue
			}
			// Stage 4: cluster bindings (target_role=all before role-specific).
			subOrder := 1
			if b.TargetRole == "" || b.TargetRole == "all" {
				subOrder = 0
			}
			scheduled = append(scheduled, scheduledPatch{
				stage: 4, stageName: "cluster", subOrder: subOrder, priority: b.Priority, patch: p, binding: b,
			})

		case "machine_pool":
			if b.PoolID == nil || m.PoolID == nil || *b.PoolID != *m.PoolID {
				continue
			}
			// Stage 6a: machine_pool bindings.
			scheduled = append(scheduled, scheduledPatch{
				stage: 6, stageName: "machine_pool", subOrder: 0, priority: b.Priority, patch: p, binding: b,
			})

		case "machine":
			if b.MachineID == nil || *b.MachineID != m.ID {
				continue
			}
			// Stage 6b: machine-pinned bindings.
			scheduled = append(scheduled, scheduledPatch{
				stage: 6, stageName: "machine", subOrder: 1, priority: b.Priority, patch: p, binding: b,
			})
		}
	}

	// Deterministic sort per S-0006 R1: stage ASC, subOrder ASC, depth ASC, priority ASC, patch.name ASC.
	sort.Slice(scheduled, func(i, j int) bool {
		a, b := scheduled[i], scheduled[j]
		if a.stage != b.stage {
			return a.stage < b.stage
		}
		if a.subOrder != b.subOrder {
			return a.subOrder < b.subOrder
		}
		if a.depth != b.depth {
			return a.depth < b.depth
		}
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		return a.patch.Name < b.patch.Name
	})

	var patchList []configpatcher.Patch
	var provenance []ProvenanceEntry

	// Apply <v1.14 nodeLabels fallback patch first if applicable.
	if len(fallbackNodeLabels) > 0 {
		fallbackDoc := map[string]any{
			"machine": map[string]any{
				"nodeLabels": fallbackNodeLabels,
			},
		}
		fbBytes, err := yaml.Marshal(fallbackDoc)
		if err != nil {
			return nil, fmt.Errorf("marshal fallback nodeLabels: %w", err)
		}
		fbPatch, err := configpatcher.LoadPatch(fbBytes)
		if err != nil {
			return nil, fmt.Errorf("load fallback nodeLabels patch: %w", err)
		}
		patchList = append(patchList, fbPatch)
	}

	for _, item := range scheduled {
		content := item.patch.Content
		if item.patch.RenderMode == "template" {
			content, err = RenderPatchTemplate(item.patch.Name, content, tmplCtx)
			if err != nil {
				return nil, err
			}
		}
		loaded, err := configpatcher.LoadPatch([]byte(content))
		if err != nil {
			return nil, fmt.Errorf("load patch %q: %w", item.patch.Name, err)
		}
		patchList = append(patchList, loaded)
		provenance = append(provenance, ProvenanceEntry{
			Stage:     item.stage,
			StageName: item.stageName,
			BindingID: item.binding.ID,
			PatchID:   item.patch.ID,
			PatchName: item.patch.Name,
			ScopeKind: item.binding.ScopeKind,
			Priority:  item.priority,
		})
	}

	finalCfg := combined
	if len(patchList) > 0 {
		out, err := configpatcher.Apply(configpatcher.WithConfig(combined), patchList)
		if err != nil {
			return nil, fmt.Errorf("apply patches: %w", err)
		}
		finalCfg, err = out.Config()
		if err != nil {
			return nil, fmt.Errorf("decode patched config: %w", err)
		}
	}

	// Validate rendered configuration with Talos machinery validator (S-0006 R2).
	valWarnings, err := finalCfg.ValidateAsClient(runtimeModeForProvider(m.ProviderType))
	if err != nil {
		return nil, fmt.Errorf("%w: validate rendered talos config: %w", store.ErrInvalidArgument, err)
	}
	warnings = append(warnings, valWarnings...)

	yamlBytes, err := finalCfg.EncodeBytes(encoder.WithComments(encoder.CommentsDisabled))
	if err != nil {
		return nil, fmt.Errorf("encode rendered talos config: %w", err)
	}

	// Round-trip sanity verify via configloader so multi-doc YAML is guaranteed loadable.
	if _, err := configloader.NewFromBytes(yamlBytes); err != nil {
		return nil, fmt.Errorf("reload rendered talos YAML: %w", err)
	}

	return &RenderResult{
		YAML:              yamlBytes,
		DesiredConfigHash: sigilscrypto.SHA384Hex(yamlBytes),
		ClusterID:         cluster.ID,
		Role:              m.Role,
		EffectiveLabels:   effectiveLabels,
		K8sLabels:         k8sLabels,
		SchematicID:       resolvedSchematic.SchematicID,
		InstallerImage:    resolvedSchematic.InstallerImage,
		Provenance:        provenance,
		Warnings:          warnings,
		TalosVersion:      cluster.TalosVersion,
		KubernetesVersion: cluster.KubernetesVersion,
	}, nil
}

// ProjectK8sLabels filters effective labels into Kubernetes node labels per S-0006 R4.
// Excludes sigils.io/* by default and emits a non-fatal warning for node-role.kubernetes.io/*.
func ProjectK8sLabels(effective map[string]string, cfg store.K8sLabelSyncConfig) (map[string]string, []string) {
	if !cfg.Enabled {
		return map[string]string{}, nil
	}
	excludePrefixes := append([]string{"sigils.io/"}, cfg.ExcludePrefixes...)
	includeKeySet := toSet(cfg.IncludeKeys)
	excludeKeySet := toSet(cfg.ExcludeKeys)

	projected := make(map[string]string)
	var warnings []string

	keys := make([]string, 0, len(effective))
	for k := range effective {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if _, ex := excludeKeySet[k]; ex {
			continue
		}
		excluded := false
		for _, pref := range excludePrefixes {
			if strings.HasPrefix(k, pref) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}

		included := len(cfg.IncludePrefixes) == 0 && len(cfg.IncludeKeys) == 0
		if !included {
			if _, ok := includeKeySet[k]; ok {
				included = true
			} else {
				for _, pref := range cfg.IncludePrefixes {
					if strings.HasPrefix(k, pref) {
						included = true
						break
					}
				}
			}
		}
		if !included {
			continue
		}

		projected[k] = effective[k]
		if strings.HasPrefix(k, "node-role.kubernetes.io/") {
			warnings = append(warnings, fmt.Sprintf("projected label %q matches node-role.kubernetes.io/*; Kubernetes NodeRestriction may prevent kubelet self-labeling on worker nodes", k))
		}
	}
	return projected, warnings
}

func stageAllowsPatch(renderStage RenderStage, patchStage string) bool {
	ps := patchStage
	if ps == "" {
		ps = "all"
	}
	switch renderStage {
	case RenderStageBootstrap:
		return ps != "post_enrich"
	case RenderStageFull:
		return ps != "bootstrap_only"
	default:
		return true
	}
}

func roleMatches(targetRole, machineRole string) bool {
	if targetRole == "" || targetRole == "all" {
		return true
	}
	return strings.EqualFold(targetRole, machineRole)
}

// talosKubernetesVersion normalizes a cluster Kubernetes version for Talos generate.NewInput.
func talosKubernetesVersion(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func isAtLeastV114(vc *config.VersionContract) bool {
	if vc == nil {
		return true
	}
	if vc.Major > 1 {
		return true
	}
	return vc.Major == 1 && vc.Minor >= 14
}

// simpleRuntimeMode is the client-side Talos validation.RuntimeMode used to validate rendered
// configs. In Talos machinery it only gates two checks: RequiresInstall (install disk required
// when .machine.install is present) and InContainer (hostDNS + forwardKubeDNSToHost required).
type simpleRuntimeMode struct {
	name            string
	requiresInstall bool
	inContainer     bool
}

func (m simpleRuntimeMode) String() string        { return m.name }
func (m simpleRuntimeMode) RequiresInstall() bool { return m.requiresInstall }
func (m simpleRuntimeMode) InContainer() bool     { return m.inContainer }

// containerProviderTypes are machine provider_type values that run Talos with PLATFORM=container.
var containerProviderTypes = map[string]struct{}{
	"container": {},
	"docker":    {},
	"podman":    {},
}

// runtimeModeForProvider derives the client-side validation mode from the machine's provider_type.
// requiresInstall is always false so configs can be rendered before a disk selector/patch is bound;
// container providers additionally enforce Talos's in-container hostDNS requirements at render time.
func runtimeModeForProvider(providerType string) validation.RuntimeMode {
	if _, ok := containerProviderTypes[strings.ToLower(strings.TrimSpace(providerType))]; ok {
		return simpleRuntimeMode{name: "container", inContainer: true}
	}
	return simpleRuntimeMode{name: "metal"}
}

func buildTemplateContext(
	cluster *store.Cluster,
	m *store.Machine,
	effectiveLabels map[string]string,
	primaryAncestors []*store.TopologyNode,
	secondaryNodes []*store.TopologyNode,
	sch ResolvedSchematic,
) TemplateContext {
	idMap := make(map[string][]string)
	for _, id := range m.Identifiers {
		idMap[id.Kind] = append(idMap[id.Kind], id.Value)
	}
	topoNodes := make(map[string]string)
	pathParts := make([]string, 0, len(primaryAncestors))
	for _, n := range primaryAncestors {
		topoNodes[n.Kind] = n.Name
		pathParts = append(pathParts, n.Kind+":"+n.Name)
	}
	facts := make(map[string]any, len(m.Facts))
	maps.Copy(facts, m.Facts)
	labels := make(map[string]string, len(effectiveLabels))
	maps.Copy(labels, effectiveLabels)

	return TemplateContext{
		Machine: TemplateMachineContext{
			ID:                m.ID,
			Name:              m.Name,
			FQDN:              m.FQDN,
			Role:              m.Role,
			ProviderType:      m.ProviderType,
			ManagementAddress: m.ManagementAddress,
			Facts:             facts,
			Labels:            labels,
			Identifiers:       idMap,
		},
		Cluster: TemplateClusterContext{
			ID:                cluster.ID,
			Name:              cluster.Name,
			Endpoint:          cluster.Endpoint,
			TalosVersion:      cluster.TalosVersion,
			KubernetesVersion: cluster.KubernetesVersion,
			InstallerImage:    sch.InstallerImage,
			SchematicID:       sch.SchematicID,
		},
		Topology: TemplateTopologyContext{
			Nodes:    topoNodes,
			Metadata: inventory.MergedMetadata(primaryAncestors, secondaryNodes),
			Path:     strings.Join(pathParts, " / "),
		},
	}
}

func toSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}
