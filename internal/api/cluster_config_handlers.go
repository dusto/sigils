package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/siderolabs/talos/pkg/machinery/config/generate/secrets"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/rollout"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
	"github.com/dusto/sigils/internal/versions/catalog"
)

// ClusterHandler implements sigilsv1connect.ClusterServiceHandler.
type ClusterHandler struct {
	store          store.Store
	km             sigilscrypto.KeyManager
	versions       *catalog.Catalog
	rolloutMetrics *rollout.Metrics
}

// NewClusterHandler constructs or executes NewClusterHandler.
func NewClusterHandler(s store.Store, km sigilscrypto.KeyManager) *ClusterHandler {
	return &ClusterHandler{store: s, km: km, versions: catalog.New(s, nil, nil)}
}

// SetRolloutMetrics configures the metrics recorded by the extension edit gate (nil disables them).
func (h *ClusterHandler) SetRolloutMetrics(m *rollout.Metrics) { h.rolloutMetrics = m }

// SetVersionCatalog sets the catalog used to resolve and check cluster versions (S-0014).
func (h *ClusterHandler) SetVersionCatalog(c *catalog.Catalog) {
	if c != nil {
		h.versions = c
	}
}

// CreateCluster handles the CreateCluster ConnectRPC method.
func (h *ClusterHandler) CreateCluster(ctx context.Context, req *connect.Request[sigilsv1.CreateClusterRequest]) (*connect.Response[sigilsv1.CreateClusterResponse], error) {
	// Missing versions come from the resolved default (or the newest release compatible with the
	// one given); the pair must pass the SDK check before anything is generated (S-0014 R1, R3, R4).
	pair, err := h.versions.ResolveClusterVersions(ctx, req.Msg.GetTalosVersion(), req.Msg.GetKubernetesVersion())
	if err != nil {
		return nil, toConnectErr(err)
	}
	talosVer, k8sVer := pair.Talos, pair.Kubernetes
	bundle, err := talos.GenerateSecretsBundle(talosVer)
	if err != nil {
		return nil, toConnectErr(err)
	}
	enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, h.km, bundle)
	if err != nil {
		return nil, toConnectErr(err)
	}
	genOpts, err := unmarshalJSONMap(req.Msg.GetGenOptionsJson())
	if err != nil {
		return nil, err
	}
	var kcAuth store.KubeconfigAuthConfig
	if req.Msg.GetKubeconfigAuthJson() != "" {
		if err := json.Unmarshal([]byte(req.Msg.GetKubeconfigAuthJson()), &kcAuth); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	c := &store.Cluster{
		Name:                 req.Msg.GetName(),
		Endpoint:             req.Msg.GetEndpoint(),
		TalosVersion:         talosVer,
		KubernetesVersion:    k8sVer,
		InstallerRegistry:    req.Msg.GetInstallerRegistry(),
		DefaultSchematicID:   req.Msg.GetDefaultSchematicId(),
		GenOptions:           genOpts,
		KubeconfigAuth:       kcAuth,
		ControlPlaneSelector: req.Msg.GetControlplaneSelector(),
		WorkerSelector:       req.Msg.GetWorkerSelector(),
		K8sLabelSync:         fromProtoLabelSync(req.Msg.GetK8SLabelSync()),
		AutoHostnameConfig:   req.Msg.GetAutoHostnameConfig(),
		ReconcilePolicy:      req.Msg.GetReconcilePolicy(),
		RolloutPolicyID:      ptrStr(req.Msg.GetRolloutPolicyId()),
		SecretsBundleEnc:     enc,
		SecretsNonce:         nonce,
		SecretsKeyID:         keyID,
	}
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if err := validatePolicyRef(ctx, tx, req.Msg.GetRolloutPolicyId()); err != nil {
			return err
		}
		if err := tx.CreateCluster(ctx, c); err != nil {
			return err
		}
		return inventory.ReconcileClusterSelectors(ctx, tx, req.Msg.GetForce())
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreateClusterResponse{Cluster: protoCluster(c)}), nil
}

// ImportCluster handles the ImportCluster ConnectRPC method.
func (h *ClusterHandler) ImportCluster(ctx context.Context, req *connect.Request[sigilsv1.ImportClusterRequest]) (*connect.Response[sigilsv1.ImportClusterResponse], error) {
	if len(req.Msg.GetSecretsBundleJson()) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("secrets_bundle_json is required"))
	}
	pair, err := h.versions.ResolveClusterVersions(ctx, req.Msg.GetTalosVersion(), req.Msg.GetKubernetesVersion())
	if err != nil {
		return nil, toConnectErr(err)
	}
	var bundle secrets.Bundle
	if err := json.Unmarshal(req.Msg.GetSecretsBundleJson(), &bundle); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid secrets_bundle_json: %w", err))
	}
	enc, nonce, keyID, err := talos.SealSecretsBundle(ctx, h.km, &bundle)
	if err != nil {
		return nil, toConnectErr(err)
	}
	var kcAuth store.KubeconfigAuthConfig
	if req.Msg.GetKubeconfigAuthJson() != "" {
		if err := json.Unmarshal([]byte(req.Msg.GetKubeconfigAuthJson()), &kcAuth); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	c := &store.Cluster{
		Name:                 req.Msg.GetName(),
		Endpoint:             req.Msg.GetEndpoint(),
		TalosVersion:         pair.Talos,
		KubernetesVersion:    pair.Kubernetes,
		InstallerRegistry:    req.Msg.GetInstallerRegistry(),
		DefaultSchematicID:   req.Msg.GetDefaultSchematicId(),
		KubeconfigAuth:       kcAuth,
		ControlPlaneSelector: req.Msg.GetControlplaneSelector(),
		WorkerSelector:       req.Msg.GetWorkerSelector(),
		AutoHostnameConfig:   req.Msg.GetAutoHostnameConfig(),
		SecretsBundleEnc:     enc,
		SecretsNonce:         nonce,
		SecretsKeyID:         keyID,
	}
	if err := store.FromContext(ctx, h.store).WithTx(ctx, func(tx store.Store) error {
		if err := tx.CreateCluster(ctx, c); err != nil {
			return err
		}
		return inventory.ReconcileClusterSelectors(ctx, tx, req.Msg.GetForce())
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.ImportClusterResponse{Cluster: protoCluster(c)}), nil
}

// GetCluster handles the GetCluster ConnectRPC method.
func (h *ClusterHandler) GetCluster(ctx context.Context, req *connect.Request[sigilsv1.GetClusterRequest]) (*connect.Response[sigilsv1.GetClusterResponse], error) {
	var c *store.Cluster
	var err error
	if req.Msg.GetId() != "" {
		c, err = h.store.GetCluster(ctx, req.Msg.GetId())
	} else {
		c, err = h.store.GetClusterByName(ctx, req.Msg.GetName())
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	pc := protoCluster(c)
	pc.RolloutStatus = clusterRolloutStatus(ctx, h.store, c)
	return connect.NewResponse(&sigilsv1.GetClusterResponse{Cluster: pc}), nil
}

// ListClusters handles the ListClusters ConnectRPC method.
func (h *ClusterHandler) ListClusters(ctx context.Context, _ *connect.Request[sigilsv1.ListClustersRequest]) (*connect.Response[sigilsv1.ListClustersResponse], error) {
	clusters, err := h.store.ListClusters(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListClustersResponse{}
	for _, c := range clusters {
		pc := protoCluster(c)
		pc.RolloutStatus = clusterRolloutStatus(ctx, h.store, c)
		resp.Clusters = append(resp.Clusters, pc)
	}
	return connect.NewResponse(resp), nil
}

// UpdateCluster handles the UpdateCluster ConnectRPC method.
func (h *ClusterHandler) UpdateCluster(ctx context.Context, req *connect.Request[sigilsv1.UpdateClusterRequest]) (*connect.Response[sigilsv1.UpdateClusterResponse], error) {
	var updated *store.Cluster
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		c, err := tx.GetCluster(ctx, req.Msg.GetId())
		if err != nil {
			return err
		}
		if req.Msg.GetName() != "" {
			c.Name = req.Msg.GetName()
		}
		if req.Msg.GetEndpoint() != "" {
			c.Endpoint = req.Msg.GetEndpoint()
		}
		if req.Msg.GetTalosVersion() != "" || req.Msg.GetKubernetesVersion() != "" {
			if err := h.updateVersions(ctx, tx, c, req.Msg); err != nil {
				return err
			}
		}
		if req.Msg.GetInstallerRegistry() != "" {
			c.InstallerRegistry = req.Msg.GetInstallerRegistry()
		}
		if req.Msg.GetDefaultSchematicId() != "" {
			c.DefaultSchematicID = req.Msg.GetDefaultSchematicId()
		}
		if req.Msg.GetGenOptionsJson() != "" {
			opts, err := unmarshalJSONMap(req.Msg.GetGenOptionsJson())
			if err != nil {
				return err
			}
			c.GenOptions = opts
		}
		if req.Msg.GetKubeconfigAuthJson() != "" {
			if err := json.Unmarshal([]byte(req.Msg.GetKubeconfigAuthJson()), &c.KubeconfigAuth); err != nil {
				return fmt.Errorf("%w: invalid kubeconfig_auth_json: %w", store.ErrInvalidArgument, err)
			}
		}
		if req.Msg.GetControlplaneSelector() != nil {
			c.ControlPlaneSelector = req.Msg.GetControlplaneSelector()
		}
		if req.Msg.GetWorkerSelector() != nil {
			c.WorkerSelector = req.Msg.GetWorkerSelector()
		}
		if req.Msg.GetK8SLabelSync() != nil {
			c.K8sLabelSync = fromProtoLabelSync(req.Msg.GetK8SLabelSync())
		}
		if req.Msg.AutoHostnameConfig != nil {
			c.AutoHostnameConfig = req.Msg.GetAutoHostnameConfig()
		}
		if req.Msg.GetReconcilePolicy() != "" {
			c.ReconcilePolicy = req.Msg.GetReconcilePolicy()
		}
		if req.Msg.RolloutPolicyId != nil {
			if err := validatePolicyRef(ctx, tx, req.Msg.GetRolloutPolicyId()); err != nil {
				return err
			}
			c.RolloutPolicyID = ptrStr(req.Msg.GetRolloutPolicyId())
		}
		if err := tx.UpdateCluster(ctx, c); err != nil {
			return err
		}
		if err := inventory.ReconcileClusterSelectors(ctx, tx, req.Msg.GetForce()); err != nil {
			return err
		}
		updated = c
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdateClusterResponse{Cluster: protoCluster(updated)}), nil
}

func (h *ClusterHandler) updateVersions(ctx context.Context, tx store.Store, c *store.Cluster, req *sigilsv1.UpdateClusterRequest) error {
	talosVersion, k8sVersion := c.TalosVersion, c.KubernetesVersion
	if req.GetTalosVersion() != "" {
		talosVersion = req.GetTalosVersion()
	}
	if req.GetKubernetesVersion() != "" {
		k8sVersion = req.GetKubernetesVersion()
	}
	pair, err := h.versions.ResolveClusterVersions(store.WithTxStore(ctx, tx), talosVersion, k8sVersion)
	if err != nil {
		return err
	}
	if pair.Talos == c.TalosVersion && pair.Kubernetes == c.KubernetesVersion {
		return nil
	}
	// An empty cluster can be retargeted. Once machines are assigned, the edit is path-checked
	// against what the machines observably run, not the stored desired versions (S-0014 R2,
	// S-0015 R6), and an SDK-valid Talos/Kubernetes order must exist. Edits are accepted while an
	// upgrade or rollout is running: render follows observed versions, and the rollout controller
	// supersedes the active rollout (S-0015 R1).
	machines, err := tx.ListMachines(ctx, store.MachineFilter{ClusterID: c.ID})
	if err != nil {
		return err
	}
	if len(machines) > 0 {
		base := observedBaseline(c, machines)
		if err := rollout.CheckDesiredEdit(h.versions.Checker(), base, rollout.Pair{Talos: pair.Talos, Kubernetes: pair.Kubernetes}); err != nil {
			return err
		}
		if pair.Talos != c.TalosVersion {
			gaps, err := clusterArtifactGaps(ctx, tx, c, pair.Talos, "")
			if err != nil {
				return err
			}
			if len(gaps) > 0 {
				countArtifactRejections(h.rolloutMetrics, gaps)
				return missingArtifactsError(gaps)
			}
		}
	}
	c.TalosVersion, c.KubernetesVersion = pair.Talos, pair.Kubernetes
	return nil
}

// DeleteCluster handles the DeleteCluster ConnectRPC method.
func (h *ClusterHandler) DeleteCluster(ctx context.Context, req *connect.Request[sigilsv1.DeleteClusterRequest]) (*connect.Response[sigilsv1.DeleteClusterResponse], error) {
	clusterID := req.Msg.GetId()
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		c, err := tx.GetCluster(ctx, clusterID)
		if err != nil {
			return err
		}
		affected, err := tx.ListMachines(ctx, store.MachineFilter{ClusterID: clusterID})
		if err != nil {
			return err
		}
		// Enforce S-0005 R3 ownership guards BEFORE deleting the cluster so locked or externally
		// managed machines are never silently unassigned by ON DELETE SET NULL.
		for _, m := range affected {
			if !req.Msg.GetForce() && (m.ClusterLocked || (m.ManagedBy != "" && m.ManagedBy != "sigils")) {
				return fmt.Errorf("%w: machine %q (locked=%v, managed_by=%q) belongs to cluster %q and cannot be unassigned without force=true",
					store.ErrOwnershipLocked, m.Name, m.ClusterLocked, m.ManagedBy, c.Name)
			}
		}
		if err := tx.DeleteCluster(ctx, clusterID); err != nil {
			return err
		}
		// Clear stale roles on unassigned machines and reconcile against any remaining clusters.
		for _, m := range affected {
			cur, err := tx.GetMachine(ctx, m.ID)
			if err != nil {
				return err
			}
			cur.ClusterID = nil
			cur.Role = ""
			if err := tx.UpdateMachine(ctx, cur); err != nil {
				return err
			}
			if err := inventory.ReconcileMachineMembership(ctx, tx, cur, req.Msg.GetForce()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeleteClusterResponse{}), nil
}

// ListClusterMachines handles the ListClusterMachines ConnectRPC method.
func (h *ClusterHandler) ListClusterMachines(ctx context.Context, req *connect.Request[sigilsv1.ListClusterMachinesRequest]) (*connect.Response[sigilsv1.ListClusterMachinesResponse], error) {
	machines, err := h.store.ListMachines(ctx, store.MachineFilter{ClusterID: req.Msg.GetClusterId()})
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListClusterMachinesResponse{}
	for _, m := range machines {
		eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, m)
		resp.Machines = append(resp.Machines, protoMachine(m, eff))
	}
	return connect.NewResponse(resp), nil
}

// PreviewSelectorMatches handles the PreviewSelectorMatches ConnectRPC method.
func (h *ClusterHandler) PreviewSelectorMatches(ctx context.Context, req *connect.Request[sigilsv1.PreviewSelectorMatchesRequest]) (*connect.Response[sigilsv1.PreviewSelectorMatchesResponse], error) {
	prev, err := inventory.PreviewSelectorMatches(ctx, h.store, req.Msg.GetClusterId(), req.Msg.GetControlplaneSelector(), req.Msg.GetWorkerSelector())
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.PreviewSelectorMatchesResponse{}
	for _, m := range prev.Matches {
		resp.Matches = append(resp.Matches, &sigilsv1.SelectorMatch{
			MachineId: m.MachineID, MachineName: m.MachineName, Role: m.Role,
		})
	}
	for _, c := range prev.Conflicts {
		resp.Conflicts = append(resp.Conflicts, &sigilsv1.SelectorConflict{
			MachineId: c.MachineID, MachineName: c.MachineName, Reason: c.Reason,
		})
	}
	return connect.NewResponse(resp), nil
}

func fromProtoLabelSync(pb *sigilsv1.K8SLabelSyncConfig) store.K8sLabelSyncConfig {
	if pb == nil {
		return store.K8sLabelSyncConfig{}
	}
	return store.K8sLabelSyncConfig{
		Enabled:         pb.GetEnabled(),
		IncludePrefixes: pb.GetIncludePrefixes(),
		ExcludePrefixes: pb.GetExcludePrefixes(),
		IncludeKeys:     pb.GetIncludeKeys(),
		ExcludeKeys:     pb.GetExcludeKeys(),
	}
}

// PatchHandler implements sigilsv1connect.PatchServiceHandler.
type PatchHandler struct {
	store store.Store
}

// NewPatchHandler constructs or executes NewPatchHandler.
func NewPatchHandler(s store.Store) *PatchHandler { return &PatchHandler{store: s} }

// CreatePatch handles the CreatePatch ConnectRPC method.
func (h *PatchHandler) CreatePatch(ctx context.Context, req *connect.Request[sigilsv1.CreatePatchRequest]) (*connect.Response[sigilsv1.CreatePatchResponse], error) {
	renderMode := req.Msg.GetRenderMode()
	if renderMode == "" || renderMode == "static" {
		if err := talos.ValidateStaticPatch(req.Msg.GetContent()); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	p := &store.Patch{
		Name:        req.Msg.GetName(),
		Description: req.Msg.GetDescription(),
		Format:      req.Msg.GetFormat(),
		RenderMode:  renderMode,
		Stage:       req.Msg.GetStage(),
		Content:     req.Msg.GetContent(),
	}
	if err := h.store.CreatePatch(ctx, p); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreatePatchResponse{Patch: protoPatch(p)}), nil
}

// GetPatch handles the GetPatch ConnectRPC method.
func (h *PatchHandler) GetPatch(ctx context.Context, req *connect.Request[sigilsv1.GetPatchRequest]) (*connect.Response[sigilsv1.GetPatchResponse], error) {
	var p *store.Patch
	var err error
	if req.Msg.GetId() != "" {
		p, err = h.store.GetPatch(ctx, req.Msg.GetId())
	} else {
		p, err = h.store.GetPatchByName(ctx, req.Msg.GetName())
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetPatchResponse{Patch: protoPatch(p)}), nil
}

// ListPatches handles the ListPatches ConnectRPC method.
func (h *PatchHandler) ListPatches(ctx context.Context, _ *connect.Request[sigilsv1.ListPatchesRequest]) (*connect.Response[sigilsv1.ListPatchesResponse], error) {
	patches, err := h.store.ListPatches(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListPatchesResponse{}
	for _, p := range patches {
		resp.Patches = append(resp.Patches, protoPatch(p))
	}
	return connect.NewResponse(resp), nil
}

// UpdatePatch handles the UpdatePatch ConnectRPC method.
func (h *PatchHandler) UpdatePatch(ctx context.Context, req *connect.Request[sigilsv1.UpdatePatchRequest]) (*connect.Response[sigilsv1.UpdatePatchResponse], error) {
	p, err := h.store.GetPatch(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetName() != "" {
		p.Name = req.Msg.GetName()
	}
	p.Description = req.Msg.GetDescription()
	if req.Msg.GetFormat() != "" {
		p.Format = req.Msg.GetFormat()
	}
	if req.Msg.GetRenderMode() != "" {
		p.RenderMode = req.Msg.GetRenderMode()
	}
	if req.Msg.GetStage() != "" {
		p.Stage = req.Msg.GetStage()
	}
	if req.Msg.GetContent() != "" {
		p.Content = req.Msg.GetContent()
	}
	if p.RenderMode == "" || p.RenderMode == "static" {
		if err := talos.ValidateStaticPatch(p.Content); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	if err := h.store.UpdatePatch(ctx, p); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdatePatchResponse{Patch: protoPatch(p)}), nil
}

// DeletePatch handles the DeletePatch ConnectRPC method.
func (h *PatchHandler) DeletePatch(ctx context.Context, req *connect.Request[sigilsv1.DeletePatchRequest]) (*connect.Response[sigilsv1.DeletePatchResponse], error) {
	if err := h.store.DeletePatch(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeletePatchResponse{}), nil
}

// ValidatePatch handles the ValidatePatch ConnectRPC method.
func (h *PatchHandler) ValidatePatch(_ context.Context, req *connect.Request[sigilsv1.ValidatePatchRequest]) (*connect.Response[sigilsv1.ValidatePatchResponse], error) {
	if req.Msg.GetRenderMode() == "template" {
		return connect.NewResponse(&sigilsv1.ValidatePatchResponse{Valid: true}), nil
	}
	if err := talos.ValidateStaticPatch(req.Msg.GetContent()); err != nil {
		//nolint:nilerr // Validation failures are returned as structured Valid=false responses.
		return connect.NewResponse(&sigilsv1.ValidatePatchResponse{Valid: false, Error: err.Error()}), nil
	}
	return connect.NewResponse(&sigilsv1.ValidatePatchResponse{Valid: true}), nil
}

// CreatePatchBinding handles the CreatePatchBinding ConnectRPC method.
func (h *PatchHandler) CreatePatchBinding(ctx context.Context, req *connect.Request[sigilsv1.CreatePatchBindingRequest]) (*connect.Response[sigilsv1.CreatePatchBindingResponse], error) {
	b := &store.PatchBinding{
		PatchID:            req.Msg.GetPatchId(),
		ScopeKind:          req.Msg.GetScopeKind(),
		ClusterID:          ptrStr(req.Msg.GetClusterId()),
		TopologyNodeID:     ptrStr(req.Msg.GetTopologyNodeId()),
		IncludeDescendants: req.Msg.GetIncludeDescendants(),
		Selector:           req.Msg.GetSelector(),
		PoolID:             ptrStr(req.Msg.GetPoolId()),
		MachineID:          ptrStr(req.Msg.GetMachineId()),
		TargetRole:         req.Msg.GetTargetRole(),
		Priority:           int(req.Msg.GetPriority()),
	}
	if err := h.store.CreatePatchBinding(ctx, b); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreatePatchBindingResponse{Binding: protoPatchBinding(b)}), nil
}

// UpdatePatchBinding handles the UpdatePatchBinding ConnectRPC method.
func (h *PatchHandler) UpdatePatchBinding(ctx context.Context, req *connect.Request[sigilsv1.UpdatePatchBindingRequest]) (*connect.Response[sigilsv1.UpdatePatchBindingResponse], error) {
	b, err := h.store.GetPatchBinding(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetPatchId() != "" {
		b.PatchID = req.Msg.GetPatchId()
	}
	if req.Msg.GetScopeKind() != "" {
		b.ScopeKind = req.Msg.GetScopeKind()
	}
	b.ClusterID = ptrStr(req.Msg.GetClusterId())
	b.TopologyNodeID = ptrStr(req.Msg.GetTopologyNodeId())
	b.IncludeDescendants = req.Msg.GetIncludeDescendants()
	b.Selector = req.Msg.GetSelector()
	b.PoolID = ptrStr(req.Msg.GetPoolId())
	b.MachineID = ptrStr(req.Msg.GetMachineId())
	if req.Msg.GetTargetRole() != "" {
		b.TargetRole = req.Msg.GetTargetRole()
	}
	b.Priority = int(req.Msg.GetPriority())
	if err := h.store.UpdatePatchBinding(ctx, b); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdatePatchBindingResponse{Binding: protoPatchBinding(b)}), nil
}

// ListPatchBindings handles the ListPatchBindings ConnectRPC method.
func (h *PatchHandler) ListPatchBindings(ctx context.Context, _ *connect.Request[sigilsv1.ListPatchBindingsRequest]) (*connect.Response[sigilsv1.ListPatchBindingsResponse], error) {
	bindings, err := h.store.ListPatchBindings(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListPatchBindingsResponse{}
	for _, b := range bindings {
		resp.Bindings = append(resp.Bindings, protoPatchBinding(b))
	}
	return connect.NewResponse(resp), nil
}

// DeletePatchBinding handles the DeletePatchBinding ConnectRPC method.
func (h *PatchHandler) DeletePatchBinding(ctx context.Context, req *connect.Request[sigilsv1.DeletePatchBindingRequest]) (*connect.Response[sigilsv1.DeletePatchBindingResponse], error) {
	if err := h.store.DeletePatchBinding(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeletePatchBindingResponse{}), nil
}

// SchematicHandler implements sigilsv1connect.SchematicServiceHandler.
type SchematicHandler struct {
	store          store.Store
	rolloutMetrics *rollout.Metrics
}

// SetRolloutMetrics configures the metrics recorded by the extension edit gate (nil disables them).
func (h *SchematicHandler) SetRolloutMetrics(m *rollout.Metrics) { h.rolloutMetrics = m }

// checkRuleArtifacts rejects a schematic rule write when recorded artifact data proves that a
// machine resolved by the rule would need an artifact absent for its cluster's desired Talos
// version (S-0015 R7).
func (h *SchematicHandler) checkRuleArtifacts(ctx context.Context, tx store.Store, r *store.SchematicRule) error {
	if len(r.Extensions) == 0 && strings.TrimSpace(r.Overlay) == "" {
		return nil
	}
	clusters, err := tx.ListClusters(ctx)
	if err != nil {
		return err
	}
	var gaps []machineArtifactGap
	for _, c := range clusters {
		if r.ClusterID != nil && *r.ClusterID != "" && *r.ClusterID != c.ID {
			continue
		}
		g, err := clusterArtifactGaps(ctx, tx, c, c.TalosVersion, r.ID)
		if err != nil {
			return err
		}
		gaps = append(gaps, g...)
	}
	if len(gaps) > 0 {
		countArtifactRejections(h.rolloutMetrics, gaps)
		return missingArtifactsError(gaps)
	}
	return nil
}

func cleanArtifactNames(in []string) []string {
	var out []string
	for _, n := range in {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// NewSchematicHandler constructs or executes NewSchematicHandler.
func NewSchematicHandler(s store.Store) *SchematicHandler { return &SchematicHandler{store: s} }

// CreateSchematicRule handles the CreateSchematicRule ConnectRPC method.
func (h *SchematicHandler) CreateSchematicRule(ctx context.Context, req *connect.Request[sigilsv1.CreateSchematicRuleRequest]) (*connect.Response[sigilsv1.CreateSchematicRuleResponse], error) {
	r := &store.SchematicRule{
		Name:           req.Msg.GetName(),
		Description:    req.Msg.GetDescription(),
		ScopeKind:      req.Msg.GetScopeKind(),
		ClusterID:      ptrStr(req.Msg.GetClusterId()),
		TopologyNodeID: ptrStr(req.Msg.GetTopologyNodeId()),
		Selector:       req.Msg.GetSelector(),
		PoolID:         ptrStr(req.Msg.GetPoolId()),
		MachineID:      ptrStr(req.Msg.GetMachineId()),
		SchematicID:    req.Msg.GetSchematicId(),
		Priority:       int(req.Msg.GetPriority()),
		Extensions:     cleanArtifactNames(req.Msg.GetExtensions()),
		Overlay:        strings.TrimSpace(req.Msg.GetOverlay()),
	}
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if err := tx.CreateSchematicRule(ctx, r); err != nil {
			return err
		}
		return h.checkRuleArtifacts(ctx, tx, r)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreateSchematicRuleResponse{Rule: protoSchematicRule(r)}), nil
}

// ListSchematicRules handles the ListSchematicRules ConnectRPC method.
func (h *SchematicHandler) ListSchematicRules(ctx context.Context, _ *connect.Request[sigilsv1.ListSchematicRulesRequest]) (*connect.Response[sigilsv1.ListSchematicRulesResponse], error) {
	rules, err := h.store.ListSchematicRules(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListSchematicRulesResponse{}
	for _, r := range rules {
		resp.Rules = append(resp.Rules, protoSchematicRule(r))
	}
	return connect.NewResponse(resp), nil
}

// UpdateSchematicRule handles the UpdateSchematicRule ConnectRPC method.
func (h *SchematicHandler) UpdateSchematicRule(ctx context.Context, req *connect.Request[sigilsv1.UpdateSchematicRuleRequest]) (*connect.Response[sigilsv1.UpdateSchematicRuleResponse], error) {
	r, err := h.store.GetSchematicRule(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetName() != "" {
		r.Name = req.Msg.GetName()
	}
	r.Description = req.Msg.GetDescription()
	if req.Msg.GetScopeKind() != "" {
		r.ScopeKind = req.Msg.GetScopeKind()
	}
	r.ClusterID = ptrStr(req.Msg.GetClusterId())
	r.TopologyNodeID = ptrStr(req.Msg.GetTopologyNodeId())
	r.Selector = req.Msg.GetSelector()
	r.PoolID = ptrStr(req.Msg.GetPoolId())
	r.MachineID = ptrStr(req.Msg.GetMachineId())
	if req.Msg.GetSchematicId() != "" {
		r.SchematicID = req.Msg.GetSchematicId()
	}
	r.Priority = int(req.Msg.GetPriority())
	prevExt, prevOverlay := r.Extensions, r.Overlay
	r.Extensions = cleanArtifactNames(req.Msg.GetExtensions())
	r.Overlay = strings.TrimSpace(req.Msg.GetOverlay())
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if err := tx.UpdateSchematicRule(ctx, r); err != nil {
			return err
		}
		// Only a changed requirement is gated, so unrelated edits of a rule still succeed.
		if slices.Equal(prevExt, r.Extensions) && prevOverlay == r.Overlay {
			return nil
		}
		return h.checkRuleArtifacts(ctx, tx, r)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdateSchematicRuleResponse{Rule: protoSchematicRule(r)}), nil
}

// DeleteSchematicRule handles the DeleteSchematicRule ConnectRPC method.
func (h *SchematicHandler) DeleteSchematicRule(ctx context.Context, req *connect.Request[sigilsv1.DeleteSchematicRuleRequest]) (*connect.Response[sigilsv1.DeleteSchematicRuleResponse], error) {
	if err := h.store.DeleteSchematicRule(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeleteSchematicRuleResponse{}), nil
}

// ResolveMachineSchematic handles the ResolveMachineSchematic ConnectRPC method.
func (h *SchematicHandler) ResolveMachineSchematic(ctx context.Context, req *connect.Request[sigilsv1.ResolveMachineSchematicRequest]) (*connect.Response[sigilsv1.ResolveMachineSchematicResponse], error) {
	m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if m.ClusterID == nil || *m.ClusterID == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("machine is not assigned to a cluster"))
	}
	cluster, err := h.store.GetCluster(ctx, *m.ClusterID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	var pool *store.MachinePool
	if m.PoolID != nil {
		pool, _ = h.store.GetMachinePool(ctx, *m.PoolID)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, m)
	ancIDs := map[string]struct{}{}
	if m.TopologyNodeID != nil {
		if anc, err := inventory.Ancestors(ctx, h.store, *m.TopologyNodeID); err == nil {
			for _, a := range anc {
				ancIDs[a.ID] = struct{}{}
			}
		}
	}
	rules, err := h.store.ListSchematicRules(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resolved := talos.ResolveSchematic(cluster, m, pool, eff, ancIDs, rules)
	return connect.NewResponse(&sigilsv1.ResolveMachineSchematicResponse{
		SchematicId:    resolved.SchematicID,
		InstallerImage: resolved.InstallerImage,
		MatchedRule:    resolved.MatchedRule,
		Extensions:     resolved.Extensions,
		Overlay:        resolved.Overlay,
	}), nil
}

// RenderAccessFunc evaluates whether the caller may retrieve rendered machine config YAML
// and whether sensitive secret material (CA private keys, cluster tokens) must be redacted (S-0008 R3).
type RenderAccessFunc func(ctx context.Context, clusterID, machineRole string) (redact bool, err error)

// ConfigHandler implements sigilsv1connect.ConfigServiceHandler.
type ConfigHandler struct {
	store        store.Store
	engine       *talos.Engine
	renderAccess RenderAccessFunc
}

// NewConfigHandler constructs or executes NewConfigHandler.
func NewConfigHandler(s store.Store, engine *talos.Engine) *ConfigHandler {
	return &ConfigHandler{store: s, engine: engine}
}

// SetRenderAccess configures the caller authorization/redaction policy for Render* RPCs.
func (h *ConfigHandler) SetRenderAccess(fn RenderAccessFunc) {
	h.renderAccess = fn
}

func applyRenderAccessPolicy(ctx context.Context, renderAccess RenderAccessFunc, clusterID, role string, rawYAML []byte) ([]byte, error) {
	redact := true // Fail safe: redact sensitive keys/secrets unless explicitly authorized.
	if renderAccess != nil {
		var err error
		redact, err = renderAccess(ctx, clusterID, role)
		if err != nil {
			return nil, err
		}
	}
	if redact {
		redacted, err := talos.RedactSensitiveConfigYAML(rawYAML)
		if err != nil {
			return nil, toConnectErr(err)
		}
		return redacted, nil
	}
	// Defense in depth: non-controlplane configs must never carry issuing CA private keys.
	if role != "controlplane" && talos.ContainsIssuingPrivateKeys(rawYAML) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("refusing to return config containing issuing CA private keys"))
	}
	return rawYAML, nil
}

func (h *ConfigHandler) applyRenderPolicy(ctx context.Context, clusterID, role string, rawYAML []byte) ([]byte, error) {
	return applyRenderAccessPolicy(ctx, h.renderAccess, clusterID, role, rawYAML)
}

// RenderBootstrapConfig handles the RenderBootstrapConfig ConnectRPC method.
func (h *ConfigHandler) RenderBootstrapConfig(ctx context.Context, req *connect.Request[sigilsv1.RenderBootstrapConfigRequest]) (*connect.Response[sigilsv1.RenderBootstrapConfigResponse], error) {
	if req.Msg.GetMarkBootstrapApplied() && strings.TrimSpace(req.Msg.GetMachineId()) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("machine_id is required when mark_bootstrap_applied is true"))
	}

	clusterID := req.Msg.GetClusterId()
	role := req.Msg.GetRole()
	topologyNodeID := req.Msg.GetTopologyNodeId()
	providerType := ""

	var targetMachine *store.Machine
	if req.Msg.GetMachineId() != "" {
		m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
		if err != nil {
			return nil, toConnectErr(err)
		}
		targetMachine = m
		providerType = m.ProviderType
		if m.ClusterID != nil && *m.ClusterID != "" {
			if clusterID == "" {
				clusterID = *m.ClusterID
			} else if clusterID != *m.ClusterID {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("machine %q belongs to cluster %q, which does not match requested cluster_id %q", m.Name, *m.ClusterID, clusterID))
			}
		}
		if m.Role != "" {
			if role == "" {
				role = m.Role
			} else if role != m.Role {
				return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("machine %q has role %q, which does not match requested bootstrap role %q", m.Name, m.Role, role))
			}
		}
		if req.Msg.GetMarkBootstrapApplied() {
			if m.ClusterID == nil || *m.ClusterID == "" {
				return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q is not assigned to a cluster and cannot be marked bootstrap_applied", m.Name))
			}
			if m.Role == "" {
				return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q has no assigned role and cannot be marked bootstrap_applied", m.Name))
			}
		}
		if topologyNodeID == "" && m.TopologyNodeID != nil {
			topologyNodeID = *m.TopologyNodeID
		}
	}

	res, err := h.engine.RenderBootstrapConfig(ctx, clusterID, role, req.Msg.GetCoarseLabels(), topologyNodeID, providerType)
	if err != nil {
		return nil, toConnectErr(err)
	}
	outYAML, err := h.applyRenderPolicy(ctx, clusterID, role, res.YAML)
	if err != nil {
		return nil, err
	}
	// Only transition pending_bootstrap -> bootstrap_applied when the caller explicitly
	// confirms bootstrap config application (mark_bootstrap_applied=true), revalidating
	// cluster, role, and provider_type inside the transaction so concurrent reassignment
	// cannot confirm a mismatched config.
	if req.Msg.GetMarkBootstrapApplied() && targetMachine != nil {
		if err := h.store.WithTx(ctx, func(tx store.Store) error {
			cur, gErr := tx.GetMachine(ctx, targetMachine.ID)
			if gErr != nil {
				return gErr
			}
			if cur.ClusterID == nil || *cur.ClusterID == "" {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q is not assigned to a cluster and cannot be marked bootstrap_applied", cur.Name))
			}
			if *cur.ClusterID != clusterID {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("machine %q cluster changed concurrently to %q, which does not match rendered cluster_id %q", cur.Name, *cur.ClusterID, clusterID))
			}
			if cur.Role == "" {
				return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("machine %q has no assigned role and cannot be marked bootstrap_applied", cur.Name))
			}
			if cur.Role != role {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("machine %q role changed concurrently to %q, which does not match rendered bootstrap role %q", cur.Name, cur.Role, role))
			}
			if !strings.EqualFold(strings.TrimSpace(cur.ProviderType), strings.TrimSpace(providerType)) {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("machine %q provider_type changed concurrently to %q, which does not match rendered provider_type %q", cur.Name, cur.ProviderType, providerType))
			}
			if cur.ApplyingOwner == "" && (cur.SyncStatus == "" || cur.SyncStatus == "pending_bootstrap") {
				cur.SyncStatus = "bootstrap_applied"
				cur.DesiredConfigHash = res.DesiredConfigHash
				cur.OperationGeneration++
				return tx.UpdateMachine(ctx, cur)
			}
			return nil
		}); err != nil {
			return nil, toConnectErr(err)
		}
	}
	return connect.NewResponse(&sigilsv1.RenderBootstrapConfigResponse{
		Yaml:              outYAML,
		DesiredConfigHash: res.DesiredConfigHash,
		SchematicId:       res.SchematicID,
		InstallerImage:    res.InstallerImage,
		Provenance:        toProtoProvenance(res.Provenance),
		Warnings:          res.Warnings,
	}), nil
}

// RenderMachineConfig handles the RenderMachineConfig ConnectRPC method.
func (h *ConfigHandler) RenderMachineConfig(ctx context.Context, req *connect.Request[sigilsv1.RenderMachineConfigRequest]) (*connect.Response[sigilsv1.RenderMachineConfigResponse], error) {
	m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	res, err := h.engine.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	outYAML, err := h.applyRenderPolicy(ctx, derefStr(m.ClusterID), m.Role, res.YAML)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.RenderMachineConfigResponse{
		Yaml:              outYAML,
		DesiredConfigHash: res.DesiredConfigHash,
		EffectiveLabels:   res.EffectiveLabels,
		K8SLabels:         res.K8sLabels,
		SchematicId:       res.SchematicID,
		InstallerImage:    res.InstallerImage,
		Provenance:        toProtoProvenance(res.Provenance),
		Warnings:          res.Warnings,
	}), nil
}

// DiffMachineConfig handles the DiffMachineConfig ConnectRPC method.
func (h *ConfigHandler) DiffMachineConfig(ctx context.Context, req *connect.Request[sigilsv1.DiffMachineConfigRequest]) (*connect.Response[sigilsv1.DiffMachineConfigResponse], error) {
	m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	res, err := h.engine.RenderMachineConfig(ctx, m.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	inSync := m.AppliedConfigHash != "" && m.AppliedConfigHash == res.DesiredConfigHash
	diff := ""
	if !inSync {
		diff = fmt.Sprintf("desired=%s applied=%s", res.DesiredConfigHash, m.AppliedConfigHash)
	}
	return connect.NewResponse(&sigilsv1.DiffMachineConfigResponse{
		DesiredConfigHash: res.DesiredConfigHash,
		AppliedConfigHash: m.AppliedConfigHash,
		InSync:            inSync,
		Diff:              diff,
	}), nil
}

func toProtoProvenance(entries []talos.ProvenanceEntry) []*sigilsv1.ProvenanceEntry {
	out := make([]*sigilsv1.ProvenanceEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, &sigilsv1.ProvenanceEntry{
			Stage:     int32(e.Stage),
			StageName: e.StageName,
			BindingId: e.BindingID,
			PatchId:   e.PatchID,
			PatchName: e.PatchName,
			ScopeKind: e.ScopeKind,
			Priority:  int32(e.Priority),
		})
	}
	return out
}
