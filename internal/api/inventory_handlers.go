package api

import (
	"context"
	"errors"
	"maps"

	"connectrpc.com/connect"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	sigilscrypto "github.com/dusto/sigils/internal/crypto"
	"github.com/dusto/sigils/internal/inventory"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/talos"
)

// TopologyHandler implements sigilsv1connect.TopologyServiceHandler.
type TopologyHandler struct {
	store store.Store
}

// NewTopologyHandler constructs or executes NewTopologyHandler.
func NewTopologyHandler(s store.Store) *TopologyHandler { return &TopologyHandler{store: s} }

// CreateTopologyNode handles the CreateTopologyNode ConnectRPC method.
func (h *TopologyHandler) CreateTopologyNode(ctx context.Context, req *connect.Request[sigilsv1.CreateTopologyNodeRequest]) (*connect.Response[sigilsv1.CreateTopologyNodeResponse], error) {
	meta, err := unmarshalJSONMap(req.Msg.GetMetadataJson())
	if err != nil {
		return nil, err
	}
	node := &store.TopologyNode{
		Kind:       req.Msg.GetKind(),
		Name:       req.Msg.GetName(),
		ParentID:   ptrStr(req.Msg.GetParentId()),
		Labels:     req.Msg.GetLabels(),
		Metadata:   meta,
		Source:     req.Msg.GetSource(),
		ExternalID: req.Msg.GetExternalId(),
	}
	if err := h.store.CreateTopologyNode(ctx, node); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreateTopologyNodeResponse{Node: protoTopologyNode(node)}), nil
}

// GetTopologyNode handles the GetTopologyNode ConnectRPC method.
func (h *TopologyHandler) GetTopologyNode(ctx context.Context, req *connect.Request[sigilsv1.GetTopologyNodeRequest]) (*connect.Response[sigilsv1.GetTopologyNodeResponse], error) {
	node, err := h.store.GetTopologyNode(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetTopologyNodeResponse{Node: protoTopologyNode(node)}), nil
}

// ListTopologyNodes handles the ListTopologyNodes ConnectRPC method.
func (h *TopologyHandler) ListTopologyNodes(ctx context.Context, _ *connect.Request[sigilsv1.ListTopologyNodesRequest]) (*connect.Response[sigilsv1.ListTopologyNodesResponse], error) {
	nodes, err := h.store.ListTopologyNodes(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListTopologyNodesResponse{}
	for _, n := range nodes {
		resp.Nodes = append(resp.Nodes, protoTopologyNode(n))
	}
	return connect.NewResponse(resp), nil
}

// UpdateTopologyNode handles the UpdateTopologyNode ConnectRPC method.
func (h *TopologyHandler) UpdateTopologyNode(ctx context.Context, req *connect.Request[sigilsv1.UpdateTopologyNodeRequest]) (*connect.Response[sigilsv1.UpdateTopologyNodeResponse], error) {
	var updated *store.TopologyNode
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		node, err := tx.GetTopologyNode(ctx, req.Msg.GetId())
		if err != nil {
			return err
		}
		if req.Msg.GetKind() != "" {
			node.Kind = req.Msg.GetKind()
		}
		if req.Msg.GetName() != "" {
			node.Name = req.Msg.GetName()
		}
		if req.Msg.GetParentId() != "" {
			node.ParentID = ptrStr(req.Msg.GetParentId())
		}
		if req.Msg.GetLabels() != nil {
			node.Labels = req.Msg.GetLabels()
		}
		if req.Msg.GetMetadataJson() != "" {
			meta, err := unmarshalJSONMap(req.Msg.GetMetadataJson())
			if err != nil {
				return err
			}
			node.Metadata = meta
		}
		if req.Msg.GetExternalId() != "" {
			node.ExternalID = req.Msg.GetExternalId()
		}
		if err := tx.UpdateTopologyNode(ctx, node); err != nil {
			return err
		}
		if err := inventory.ReconcileClusterSelectors(ctx, tx, false); err != nil {
			return err
		}
		updated = node
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdateTopologyNodeResponse{Node: protoTopologyNode(updated)}), nil
}

// DeleteTopologyNode handles the DeleteTopologyNode ConnectRPC method.
func (h *TopologyHandler) DeleteTopologyNode(ctx context.Context, req *connect.Request[sigilsv1.DeleteTopologyNodeRequest]) (*connect.Response[sigilsv1.DeleteTopologyNodeResponse], error) {
	nodeID := req.Msg.GetId()
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if _, err := tx.GetTopologyNode(ctx, nodeID); err != nil {
			return err
		}
		allMachines, err := tx.ListMachines(ctx, store.MachineFilter{})
		if err != nil {
			return err
		}
		var affectedIDs []string
		for _, m := range allMachines {
			affected := m.TopologyNodeID != nil && *m.TopologyNodeID == nodeID
			if !affected {
				for _, l := range m.SecondaryLinks {
					if l.TopologyNodeID == nodeID {
						affected = true
						break
					}
				}
			}
			if affected {
				affectedIDs = append(affectedIDs, m.ID)
			}
		}
		if err := tx.DeleteTopologyNode(ctx, nodeID); err != nil {
			return err
		}
		for _, mID := range affectedIDs {
			cur, err := tx.GetMachine(ctx, mID)
			if err != nil {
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
	return connect.NewResponse(&sigilsv1.DeleteTopologyNodeResponse{}), nil
}

// EnsureTopologyPath handles the EnsureTopologyPath ConnectRPC method.
func (h *TopologyHandler) EnsureTopologyPath(ctx context.Context, req *connect.Request[sigilsv1.EnsureTopologyPathRequest]) (*connect.Response[sigilsv1.EnsureTopologyPathResponse], error) {
	var segs []store.TopologySegment
	if len(req.Msg.GetSegments()) > 0 {
		for _, s := range req.Msg.GetSegments() {
			meta, err := unmarshalJSONMap(s.GetMetadataJson())
			if err != nil {
				return nil, err
			}
			segs = append(segs, store.TopologySegment{
				Kind:       s.GetKind(),
				Name:       s.GetName(),
				ExternalID: s.GetExternalId(),
				Labels:     s.GetLabels(),
				Metadata:   meta,
			})
		}
	} else if req.Msg.GetPath() != "" {
		var err error
		segs, err = inventory.ParseTopologyPath(req.Msg.GetPath())
		if err != nil {
			return nil, toConnectErr(err)
		}
	}
	leaf, err := inventory.EnsureTopologyPath(ctx, h.store, segs)
	if err != nil {
		return nil, toConnectErr(err)
	}
	anc, err := inventory.Ancestors(ctx, h.store, leaf.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.EnsureTopologyPathResponse{Leaf: protoTopologyNode(leaf)}
	for _, a := range anc {
		resp.Ancestors = append(resp.Ancestors, protoTopologyNode(a))
	}
	return connect.NewResponse(resp), nil
}

// GetTopologyTree handles the GetTopologyTree ConnectRPC method.
func (h *TopologyHandler) GetTopologyTree(ctx context.Context, req *connect.Request[sigilsv1.GetTopologyTreeRequest]) (*connect.Response[sigilsv1.GetTopologyTreeResponse], error) {
	nodes, err := h.store.ListTopologyNodes(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	byID := make(map[string]*sigilsv1.TopologyTreeNode, len(nodes))
	children := make(map[string][]*sigilsv1.TopologyTreeNode)
	var roots []*sigilsv1.TopologyTreeNode
	for _, n := range nodes {
		tn := &sigilsv1.TopologyTreeNode{Node: protoTopologyNode(n)}
		byID[n.ID] = tn
	}
	for _, n := range nodes {
		tn := byID[n.ID]
		if n.ParentID == nil || *n.ParentID == "" {
			roots = append(roots, tn)
		} else {
			children[*n.ParentID] = append(children[*n.ParentID], tn)
		}
	}
	for id, kids := range children {
		if parent, ok := byID[id]; ok {
			parent.Children = kids
		}
	}
	if req.Msg.GetRootId() != "" {
		root, ok := byID[req.Msg.GetRootId()]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, store.ErrNotFound)
		}
		return connect.NewResponse(&sigilsv1.GetTopologyTreeResponse{Roots: []*sigilsv1.TopologyTreeNode{root}}), nil
	}
	return connect.NewResponse(&sigilsv1.GetTopologyTreeResponse{Roots: roots}), nil
}

// ListNodeMachines handles the ListNodeMachines ConnectRPC method.
func (h *TopologyHandler) ListNodeMachines(ctx context.Context, req *connect.Request[sigilsv1.ListNodeMachinesRequest]) (*connect.Response[sigilsv1.ListNodeMachinesResponse], error) {
	nodeIDs := map[string]struct{}{req.Msg.GetTopologyNodeId(): {}}
	if req.Msg.GetIncludeDescendants() {
		var err error
		nodeIDs, err = inventory.DescendantIDs(ctx, h.store, req.Msg.GetTopologyNodeId())
		if err != nil {
			return nil, toConnectErr(err)
		}
	}
	machines, err := h.store.ListMachines(ctx, store.MachineFilter{})
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListNodeMachinesResponse{}
	for _, m := range machines {
		if m.TopologyNodeID != nil {
			if _, ok := nodeIDs[*m.TopologyNodeID]; ok {
				resp.MachineIds = append(resp.MachineIds, m.ID)
				continue
			}
		}
		for _, l := range m.SecondaryLinks {
			if _, ok := nodeIDs[l.TopologyNodeID]; ok {
				resp.MachineIds = append(resp.MachineIds, m.ID)
				break
			}
		}
	}
	return connect.NewResponse(resp), nil
}

// MachineHandler implements sigilsv1connect.MachineServiceHandler.
type MachineHandler struct {
	store  store.Store
	router *inventory.EnricherRouter
}

// NewMachineHandler constructs or executes NewMachineHandler.
func NewMachineHandler(s store.Store, router *inventory.EnricherRouter) *MachineHandler {
	return &MachineHandler{store: s, router: router}
}

func validateRequestedSyncStatus(status string) error {
	switch status {
	case "", "pending_bootstrap", "bootstrap_applied":
		return nil
	default:
		return errors.New("sync_status must be empty, pending_bootstrap, or bootstrap_applied")
	}
}

// CreateMachine handles the CreateMachine ConnectRPC method.
func (h *MachineHandler) CreateMachine(ctx context.Context, req *connect.Request[sigilsv1.CreateMachineRequest]) (*connect.Response[sigilsv1.CreateMachineResponse], error) {
	if err := validateRequestedSyncStatus(req.Msg.GetSyncStatus()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	facts, err := unmarshalJSONMap(req.Msg.GetFactsJson())
	if err != nil {
		return nil, err
	}
	m := &store.Machine{
		Name:              req.Msg.GetName(),
		FQDN:              req.Msg.GetFqdn(),
		ProviderType:      req.Msg.GetProviderType(),
		TopologyNodeID:    ptrStr(req.Msg.GetTopologyNodeId()),
		PoolID:            ptrStr(req.Msg.GetPoolId()),
		ManagementAddress: req.Msg.GetManagementAddress(),
		Facts:             facts,
		ManualLabels:      req.Msg.GetManualLabels(),
		ManagedBy:         req.Msg.GetManagedBy(),
		OwnerRef:          req.Msg.GetOwnerRef(),
		ClusterLocked:     req.Msg.GetClusterLocked(),
		SyncStatus:        req.Msg.GetSyncStatus(),
	}
	for _, id := range req.Msg.GetIdentifiers() {
		m.Identifiers = append(m.Identifiers, store.MachineIdentifier{Kind: id.GetKind(), Value: id.GetValue()})
	}
	for _, l := range req.Msg.GetSecondaryLinks() {
		m.SecondaryLinks = append(m.SecondaryLinks, store.MachineTopologyLink{TopologyNodeID: l.GetTopologyNodeId(), Priority: int(l.GetPriority())})
	}
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if req.Msg.GetTopologyPath() != "" && m.TopologyNodeID == nil {
			segs, err := inventory.ParseTopologyPath(req.Msg.GetTopologyPath())
			if err != nil {
				return err
			}
			leaf, err := inventory.EnsureTopologyPath(ctx, tx, segs)
			if err != nil {
				return err
			}
			id := leaf.ID
			m.TopologyNodeID = &id
		}
		if err := tx.CreateMachine(ctx, m); err != nil {
			return err
		}
		return inventory.ReconcileMachineMembership(ctx, tx, m, req.Msg.GetForce())
	}); err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetEnrich() && h.router != nil {
		res, err := h.router.EnrichMachine(ctx, m.ID, req.Msg.GetForce())
		if err != nil {
			return nil, toConnectErr(err)
		}
		m = res.Machine
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, m)
	return connect.NewResponse(&sigilsv1.CreateMachineResponse{Machine: protoMachine(m, eff)}), nil
}

// UpsertMachine handles the UpsertMachine ConnectRPC method.
func (h *MachineHandler) UpsertMachine(ctx context.Context, req *connect.Request[sigilsv1.UpsertMachineRequest]) (*connect.Response[sigilsv1.UpsertMachineResponse], error) {
	var existing *store.Machine
	if req.Msg.GetId() != "" {
		existing, _ = h.store.GetMachine(ctx, req.Msg.GetId())
	}
	if existing == nil && req.Msg.GetName() != "" {
		existing, _ = h.store.GetMachineByName(ctx, req.Msg.GetName())
	}
	if existing == nil {
		for _, id := range req.Msg.GetIdentifiers() {
			if found, err := h.store.FindMachineByIdentifier(ctx, id.GetKind(), id.GetValue()); err == nil {
				existing = found
				break
			}
		}
	}

	if err := validateRequestedSyncStatus(req.Msg.GetSyncStatus()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	facts, err := unmarshalJSONMap(req.Msg.GetFactsJson())
	if err != nil {
		return nil, err
	}

	var machineID string
	err = h.store.WithTx(ctx, func(tx store.Store) error {
		var topoID *string
		switch {
		case req.Msg.GetTopologyNodeId() != "":
			topoID = ptrStr(req.Msg.GetTopologyNodeId())
		case len(req.Msg.GetTopologySegments()) > 0:
			var segs []store.TopologySegment
			for _, s := range req.Msg.GetTopologySegments() {
				meta, err := unmarshalJSONMap(s.GetMetadataJson())
				if err != nil {
					return err
				}
				segs = append(segs, store.TopologySegment{
					Kind: s.GetKind(), Name: s.GetName(), ExternalID: s.GetExternalId(), Labels: s.GetLabels(), Metadata: meta,
				})
			}
			leaf, err := inventory.EnsureTopologyPath(ctx, tx, segs)
			if err != nil {
				return err
			}
			id := leaf.ID
			topoID = &id
		case req.Msg.GetTopologyPath() != "":
			segs, err := inventory.ParseTopologyPath(req.Msg.GetTopologyPath())
			if err != nil {
				return err
			}
			leaf, err := inventory.EnsureTopologyPath(ctx, tx, segs)
			if err != nil {
				return err
			}
			id := leaf.ID
			topoID = &id
		}

		if existing == nil {
			m := &store.Machine{
				Name:              req.Msg.GetName(),
				FQDN:              req.Msg.GetFqdn(),
				ProviderType:      req.Msg.GetProviderType(),
				TopologyNodeID:    topoID,
				PoolID:            ptrStr(req.Msg.GetPoolId()),
				ManagementAddress: req.Msg.GetManagementAddress(),
				Facts:             facts,
				ManualLabels:      req.Msg.GetManualLabels(),
				ManagedBy:         req.Msg.GetManagedBy(),
				OwnerRef:          req.Msg.GetOwnerRef(),
				ClusterLocked:     req.Msg.GetClusterLocked(),
				SyncStatus:        req.Msg.GetSyncStatus(),
			}
			for _, id := range req.Msg.GetIdentifiers() {
				m.Identifiers = append(m.Identifiers, store.MachineIdentifier{Kind: id.GetKind(), Value: id.GetValue()})
			}
			for _, l := range req.Msg.GetSecondaryLinks() {
				m.SecondaryLinks = append(m.SecondaryLinks, store.MachineTopologyLink{TopologyNodeID: l.GetTopologyNodeId(), Priority: int(l.GetPriority())})
			}
			if err := tx.CreateMachine(ctx, m); err != nil {
				return err
			}
			if err := inventory.ReconcileMachineMembership(ctx, tx, m, req.Msg.GetForce()); err != nil {
				return err
			}
			machineID = m.ID
			return nil
		}

		cur, err := tx.GetMachine(ctx, existing.ID)
		if err != nil {
			return err
		}
		persistedClusterID := derefStr(cur.ClusterID)
		persistedProtected := cur.ClusterLocked || (persistedClusterID != "" && cur.ManagedBy != "" && cur.ManagedBy != "sigils")

		if req.Msg.GetName() != "" {
			cur.Name = req.Msg.GetName()
		}
		if req.Msg.GetFqdn() != "" {
			cur.FQDN = req.Msg.GetFqdn()
		}
		if req.Msg.GetProviderType() != "" {
			cur.ProviderType = req.Msg.GetProviderType()
		}
		if topoID != nil {
			cur.TopologyNodeID = topoID
		}
		if req.Msg.GetPoolId() != "" {
			cur.PoolID = ptrStr(req.Msg.GetPoolId())
		}
		if req.Msg.GetManagementAddress() != "" {
			cur.ManagementAddress = req.Msg.GetManagementAddress()
		}
		if len(facts) > 0 {
			if cur.Facts == nil {
				cur.Facts = map[string]any{}
			}
			maps.Copy(cur.Facts, facts)
		}
		if len(req.Msg.GetManualLabels()) > 0 {
			if cur.ManualLabels == nil {
				cur.ManualLabels = map[string]string{}
			}
			maps.Copy(cur.ManualLabels, req.Msg.GetManualLabels())
		}
		if req.Msg.GetManagedBy() != "" {
			cur.ManagedBy = req.Msg.GetManagedBy()
		}
		if req.Msg.GetOwnerRef() != "" {
			cur.OwnerRef = req.Msg.GetOwnerRef()
		}
		if req.Msg.ClusterLocked != nil {
			cur.ClusterLocked = req.Msg.GetClusterLocked()
		}
		if req.Msg.GetSyncStatus() != "" && (cur.SyncStatus == "" || cur.SyncStatus == "pending_bootstrap") {
			cur.SyncStatus = req.Msg.GetSyncStatus()
		}
		if len(req.Msg.GetIdentifiers()) > 0 {
			var ids []store.MachineIdentifier
			for _, id := range req.Msg.GetIdentifiers() {
				ids = append(ids, store.MachineIdentifier{Kind: id.GetKind(), Value: id.GetValue()})
			}
			if err := tx.AddMachineIdentifiers(ctx, cur.ID, ids); err != nil {
				return err
			}
		}
		if len(req.Msg.GetSecondaryLinks()) > 0 {
			var links []store.MachineTopologyLink
			for _, l := range req.Msg.GetSecondaryLinks() {
				links = append(links, store.MachineTopologyLink{TopologyNodeID: l.GetTopologyNodeId(), Priority: int(l.GetPriority())})
			}
			if err := tx.SetMachineTopologyLinks(ctx, cur.ID, links); err != nil {
				return err
			}
			cur.SecondaryLinks = links
		}
		if err := tx.UpdateMachine(ctx, cur); err != nil {
			return err
		}
		if err := inventory.ReconcileMachineMembership(ctx, tx, cur, req.Msg.GetForce()); err != nil {
			return err
		}
		// Enforce S-0005 R3 against the persisted ownership state so a request cannot
		// simultaneously clear cluster_locked/managed_by and reassign the machine without force=true.
		if !req.Msg.GetForce() && persistedProtected && derefStr(cur.ClusterID) != persistedClusterID {
			return store.ErrOwnershipLocked
		}
		machineID = cur.ID
		return nil
	})
	if err != nil {
		return nil, toConnectErr(err)
	}

	var asyncOpID string
	if req.Msg.GetEnrich() && h.router != nil {
		res, err := h.router.EnrichMachine(ctx, machineID, req.Msg.GetForce())
		if err != nil {
			return nil, toConnectErr(err)
		}
		asyncOpID = res.AsyncOperationID
	}
	finalM, err := h.store.GetMachine(ctx, machineID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, finalM)
	return connect.NewResponse(&sigilsv1.UpsertMachineResponse{
		Machine:          protoMachine(finalM, eff),
		AsyncOperationId: asyncOpID,
	}), nil
}

// GetMachine handles the GetMachine ConnectRPC method.
func (h *MachineHandler) GetMachine(ctx context.Context, req *connect.Request[sigilsv1.GetMachineRequest]) (*connect.Response[sigilsv1.GetMachineResponse], error) {
	var m *store.Machine
	var err error
	switch {
	case req.Msg.GetId() != "":
		m, err = h.store.GetMachine(ctx, req.Msg.GetId())
	case req.Msg.GetName() != "":
		m, err = h.store.GetMachineByName(ctx, req.Msg.GetName())
	case req.Msg.GetIdentifierKind() != "" && req.Msg.GetIdentifierValue() != "":
		m, err = h.store.FindMachineByIdentifier(ctx, req.Msg.GetIdentifierKind(), req.Msg.GetIdentifierValue())
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("id, name, or identifier is required"))
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, m)
	return connect.NewResponse(&sigilsv1.GetMachineResponse{Machine: protoMachine(m, eff)}), nil
}

// ListMachines handles the ListMachines ConnectRPC method.
func (h *MachineHandler) ListMachines(ctx context.Context, req *connect.Request[sigilsv1.ListMachinesRequest]) (*connect.Response[sigilsv1.ListMachinesResponse], error) {
	machines, err := h.store.ListMachines(ctx, store.MachineFilter{
		ClusterID:         req.Msg.GetClusterId(),
		TopologyNodeID:    req.Msg.GetTopologyNodeId(),
		PoolID:            req.Msg.GetPoolId(),
		ProviderType:      req.Msg.GetProviderType(),
		ProvisioningState: req.Msg.GetProvisioningState(),
		SyncStatus:        req.Msg.GetSyncStatus(),
		Search:            req.Msg.GetSearch(),
	})
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListMachinesResponse{}
	for _, m := range machines {
		eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, m)
		if len(req.Msg.GetLabelSelector()) > 0 && !inventory.MatchesSelector(eff, req.Msg.GetLabelSelector()) {
			continue
		}
		resp.Machines = append(resp.Machines, protoMachine(m, eff))
	}
	return connect.NewResponse(resp), nil
}

// UpdateMachine handles the UpdateMachine ConnectRPC method.
func (h *MachineHandler) UpdateMachine(ctx context.Context, req *connect.Request[sigilsv1.UpdateMachineRequest]) (*connect.Response[sigilsv1.UpdateMachineResponse], error) {
	var updated *store.Machine
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		m, err := tx.GetMachine(ctx, req.Msg.GetId())
		if err != nil {
			return err
		}
		persistedClusterID := derefStr(m.ClusterID)
		persistedProtected := m.ClusterLocked || (persistedClusterID != "" && m.ManagedBy != "" && m.ManagedBy != "sigils")

		if req.Msg.GetName() != "" {
			m.Name = req.Msg.GetName()
		}
		if req.Msg.GetFqdn() != "" {
			m.FQDN = req.Msg.GetFqdn()
		}
		if req.Msg.GetProviderType() != "" {
			m.ProviderType = req.Msg.GetProviderType()
		}
		if req.Msg.GetPoolId() != "" {
			m.PoolID = ptrStr(req.Msg.GetPoolId())
		}
		if req.Msg.GetManagementAddress() != "" {
			m.ManagementAddress = req.Msg.GetManagementAddress()
		}
		if req.Msg.GetManagedBy() != "" {
			m.ManagedBy = req.Msg.GetManagedBy()
		}
		if req.Msg.GetOwnerRef() != "" {
			m.OwnerRef = req.Msg.GetOwnerRef()
		}
		// Only mutate ClusterLocked when explicitly present on the wire (S-0005 R3).
		if req.Msg.ClusterLocked != nil {
			m.ClusterLocked = req.Msg.GetClusterLocked()
		}
		if len(req.Msg.GetIdentifiers()) > 0 {
			var ids []store.MachineIdentifier
			for _, id := range req.Msg.GetIdentifiers() {
				ids = append(ids, store.MachineIdentifier{Kind: id.GetKind(), Value: id.GetValue()})
			}
			if err := tx.SetMachineIdentifiers(ctx, m.ID, ids); err != nil {
				return err
			}
			m.Identifiers = ids
		}
		if err := tx.UpdateMachine(ctx, m); err != nil {
			return err
		}
		if err := inventory.ReconcileMachineMembership(ctx, tx, m, req.Msg.GetForce()); err != nil {
			return err
		}
		// Enforce ownership against persisted state so a single update cannot clear
		// cluster_locked/managed_by and reassign cluster membership without force=true (S-0005 R3).
		if !req.Msg.GetForce() && persistedProtected && derefStr(m.ClusterID) != persistedClusterID {
			return store.ErrOwnershipLocked
		}
		updated = m
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, updated)
	return connect.NewResponse(&sigilsv1.UpdateMachineResponse{Machine: protoMachine(updated, eff)}), nil
}

// DeleteMachine handles the DeleteMachine ConnectRPC method.
func (h *MachineHandler) DeleteMachine(ctx context.Context, req *connect.Request[sigilsv1.DeleteMachineRequest]) (*connect.Response[sigilsv1.DeleteMachineResponse], error) {
	if err := h.store.DeleteMachine(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeleteMachineResponse{}), nil
}

// SetMachineLabels handles the SetMachineLabels ConnectRPC method.
func (h *MachineHandler) SetMachineLabels(ctx context.Context, req *connect.Request[sigilsv1.SetMachineLabelsRequest]) (*connect.Response[sigilsv1.SetMachineLabelsResponse], error) {
	var updated *store.Machine
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		m, err := tx.GetMachine(ctx, req.Msg.GetMachineId())
		if err != nil {
			return err
		}
		if req.Msg.GetReplace() || m.ManualLabels == nil {
			m.ManualLabels = make(map[string]string)
		}
		maps.Copy(m.ManualLabels, req.Msg.GetManualLabels())
		if err := tx.UpdateMachine(ctx, m); err != nil {
			return err
		}
		if err := inventory.ReconcileMachineMembership(ctx, tx, m, req.Msg.GetForce()); err != nil {
			return err
		}
		updated = m
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, updated)
	return connect.NewResponse(&sigilsv1.SetMachineLabelsResponse{Machine: protoMachine(updated, eff)}), nil
}

// SetMachineTopology handles the SetMachineTopology ConnectRPC method.
func (h *MachineHandler) SetMachineTopology(ctx context.Context, req *connect.Request[sigilsv1.SetMachineTopologyRequest]) (*connect.Response[sigilsv1.SetMachineTopologyResponse], error) {
	var updated *store.Machine
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		m, err := tx.GetMachine(ctx, req.Msg.GetMachineId())
		if err != nil {
			return err
		}
		if req.Msg.GetTopologyNodeId() != "" {
			m.TopologyNodeID = ptrStr(req.Msg.GetTopologyNodeId())
		} else if req.Msg.GetTopologyPath() != "" {
			segs, err := inventory.ParseTopologyPath(req.Msg.GetTopologyPath())
			if err != nil {
				return err
			}
			leaf, err := inventory.EnsureTopologyPath(ctx, tx, segs)
			if err != nil {
				return err
			}
			id := leaf.ID
			m.TopologyNodeID = &id
		}
		if req.Msg.GetSecondaryLinks() != nil {
			var links []store.MachineTopologyLink
			for _, l := range req.Msg.GetSecondaryLinks() {
				links = append(links, store.MachineTopologyLink{TopologyNodeID: l.GetTopologyNodeId(), Priority: int(l.GetPriority())})
			}
			if err := tx.SetMachineTopologyLinks(ctx, m.ID, links); err != nil {
				return err
			}
			m.SecondaryLinks = links
		}
		if err := tx.UpdateMachine(ctx, m); err != nil {
			return err
		}
		if err := inventory.ReconcileMachineMembership(ctx, tx, m, req.Msg.GetForce()); err != nil {
			return err
		}
		updated = m
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, updated)
	return connect.NewResponse(&sigilsv1.SetMachineTopologyResponse{Machine: protoMachine(updated, eff)}), nil
}

// EnrichMachine handles the EnrichMachine ConnectRPC method.
func (h *MachineHandler) EnrichMachine(ctx context.Context, req *connect.Request[sigilsv1.EnrichMachineRequest]) (*connect.Response[sigilsv1.EnrichMachineResponse], error) {
	if h.router == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("enricher router not configured"))
	}
	res, err := h.router.EnrichMachine(ctx, req.Msg.GetMachineId(), req.Msg.GetForce())
	if err != nil {
		return nil, toConnectErr(err)
	}
	eff, _ := inventory.ComputeEffectiveLabels(ctx, h.store, res.Machine)
	return connect.NewResponse(&sigilsv1.EnrichMachineResponse{
		Machine:          protoMachine(res.Machine, eff),
		AsyncOperationId: res.AsyncOperationID,
	}), nil
}

// MachinePoolHandler implements sigilsv1connect.MachinePoolServiceHandler.
type MachinePoolHandler struct {
	store        store.Store
	engine       *talos.Engine
	renderAccess RenderAccessFunc
}

// NewMachinePoolHandler constructs or executes NewMachinePoolHandler.
func NewMachinePoolHandler(s store.Store, engine *talos.Engine) *MachinePoolHandler {
	return &MachinePoolHandler{store: s, engine: engine}
}

// SetRenderAccess configures the caller authorization/redaction policy for RenderPoolConfig.
func (h *MachinePoolHandler) SetRenderAccess(fn RenderAccessFunc) {
	h.renderAccess = fn
}

// CreatePool handles the CreatePool ConnectRPC method.
func (h *MachinePoolHandler) CreatePool(ctx context.Context, req *connect.Request[sigilsv1.CreatePoolRequest]) (*connect.Response[sigilsv1.CreatePoolResponse], error) {
	var tokenHash string
	if req.Msg.GetBootstrapToken() != "" {
		tokenHash = sigilscrypto.SHA384Hex([]byte(req.Msg.GetBootstrapToken()))
	}
	p := &store.MachinePool{
		Name:               req.Msg.GetName(),
		ClusterID:          ptrStr(req.Msg.GetClusterId()),
		Role:               req.Msg.GetRole(),
		ProviderType:       req.Msg.GetProviderType(),
		TopologyNodeID:     ptrStr(req.Msg.GetTopologyNodeId()),
		Labels:             req.Msg.GetLabels(),
		SchematicID:        req.Msg.GetSchematicId(),
		RolloutPolicyID:    ptrStr(req.Msg.GetRolloutPolicyId()),
		BootstrapTokenHash: tokenHash,
	}
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if err := validatePolicyRef(ctx, tx, req.Msg.GetRolloutPolicyId()); err != nil {
			return err
		}
		return tx.CreateMachinePool(ctx, p)
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreatePoolResponse{Pool: protoPool(p)}), nil
}

// GetPool handles the GetPool ConnectRPC method.
func (h *MachinePoolHandler) GetPool(ctx context.Context, req *connect.Request[sigilsv1.GetPoolRequest]) (*connect.Response[sigilsv1.GetPoolResponse], error) {
	var p *store.MachinePool
	var err error
	if req.Msg.GetId() != "" {
		p, err = h.store.GetMachinePool(ctx, req.Msg.GetId())
	} else {
		p, err = h.store.GetMachinePoolByName(ctx, req.Msg.GetName())
	}
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetPoolResponse{Pool: protoPool(p)}), nil
}

// ListPools handles the ListPools ConnectRPC method.
func (h *MachinePoolHandler) ListPools(ctx context.Context, _ *connect.Request[sigilsv1.ListPoolsRequest]) (*connect.Response[sigilsv1.ListPoolsResponse], error) {
	pools, err := h.store.ListMachinePools(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListPoolsResponse{}
	for _, p := range pools {
		resp.Pools = append(resp.Pools, protoPool(p))
	}
	return connect.NewResponse(resp), nil
}

// UpdatePool handles the UpdatePool ConnectRPC method.
func (h *MachinePoolHandler) UpdatePool(ctx context.Context, req *connect.Request[sigilsv1.UpdatePoolRequest]) (*connect.Response[sigilsv1.UpdatePoolResponse], error) {
	var updated *store.MachinePool
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		p, err := tx.GetMachinePool(ctx, req.Msg.GetId())
		if err != nil {
			return err
		}
		if req.Msg.GetName() != "" {
			p.Name = req.Msg.GetName()
		}
		if req.Msg.GetClusterId() != "" {
			p.ClusterID = ptrStr(req.Msg.GetClusterId())
		}
		if req.Msg.GetRole() != "" {
			p.Role = req.Msg.GetRole()
		}
		if req.Msg.GetProviderType() != "" {
			p.ProviderType = req.Msg.GetProviderType()
		}
		if req.Msg.GetTopologyNodeId() != "" {
			p.TopologyNodeID = ptrStr(req.Msg.GetTopologyNodeId())
		}
		if req.Msg.GetLabels() != nil {
			p.Labels = req.Msg.GetLabels()
		}
		if req.Msg.GetSchematicId() != "" {
			p.SchematicID = req.Msg.GetSchematicId()
		}
		if req.Msg.GetBootstrapToken() != "" {
			p.BootstrapTokenHash = sigilscrypto.SHA384Hex([]byte(req.Msg.GetBootstrapToken()))
		}
		if req.Msg.RolloutPolicyId != nil {
			if err := validatePolicyRef(ctx, tx, req.Msg.GetRolloutPolicyId()); err != nil {
				return err
			}
			p.RolloutPolicyID = ptrStr(req.Msg.GetRolloutPolicyId())
		}
		if err := tx.UpdateMachinePool(ctx, p); err != nil {
			return err
		}
		if err := inventory.ReconcileClusterSelectors(ctx, tx, false); err != nil {
			return err
		}
		updated = p
		return nil
	}); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdatePoolResponse{Pool: protoPool(updated)}), nil
}

// DeletePool handles the DeletePool ConnectRPC method.
func (h *MachinePoolHandler) DeletePool(ctx context.Context, req *connect.Request[sigilsv1.DeletePoolRequest]) (*connect.Response[sigilsv1.DeletePoolResponse], error) {
	poolID := req.Msg.GetId()
	if err := h.store.WithTx(ctx, func(tx store.Store) error {
		if _, err := tx.GetMachinePool(ctx, poolID); err != nil {
			return err
		}
		affected, err := tx.ListMachines(ctx, store.MachineFilter{PoolID: poolID})
		if err != nil {
			return err
		}
		if err := tx.DeleteMachinePool(ctx, poolID); err != nil {
			return err
		}
		// Re-evaluate membership for all machines whose effective labels depended on the deleted pool (S-0005 R2, R3).
		for _, m := range affected {
			cur, err := tx.GetMachine(ctx, m.ID)
			if err != nil {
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
	return connect.NewResponse(&sigilsv1.DeletePoolResponse{}), nil
}

// RenderPoolConfig handles the RenderPoolConfig ConnectRPC method.
func (h *MachinePoolHandler) RenderPoolConfig(ctx context.Context, req *connect.Request[sigilsv1.RenderPoolConfigRequest]) (*connect.Response[sigilsv1.RenderPoolConfigResponse], error) {
	pool, err := h.store.GetMachinePool(ctx, req.Msg.GetPoolId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	res, err := h.engine.RenderPoolConfig(ctx, pool.ID)
	if err != nil {
		return nil, toConnectErr(err)
	}
	outYAML, err := applyRenderAccessPolicy(ctx, h.renderAccess, derefStr(pool.ClusterID), pool.Role, res.YAML)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&sigilsv1.RenderPoolConfigResponse{
		Yaml:              outYAML,
		DesiredConfigHash: res.DesiredConfigHash,
		SchematicId:       res.SchematicID,
		InstallerImage:    res.InstallerImage,
		Warnings:          res.Warnings,
	}), nil
}

// LabelRuleHandler implements sigilsv1connect.LabelRuleServiceHandler.
type LabelRuleHandler struct {
	store store.Store
	cel   *inventory.CELEngine
}

// NewLabelRuleHandler constructs or executes NewLabelRuleHandler.
func NewLabelRuleHandler(s store.Store, cel *inventory.CELEngine) *LabelRuleHandler {
	return &LabelRuleHandler{store: s, cel: cel}
}

// CreateLabelRule handles the CreateLabelRule ConnectRPC method.
func (h *LabelRuleHandler) CreateLabelRule(ctx context.Context, req *connect.Request[sigilsv1.CreateLabelRuleRequest]) (*connect.Response[sigilsv1.CreateLabelRuleResponse], error) {
	if h.cel != nil {
		if _, err := h.cel.EvaluateExpression(req.Msg.GetExpression(), inventory.CELInput{}); err != nil {
			// Only fail on compile errors, not runtime key-missing against empty sample.
			if errors.Is(err, store.ErrInvalidArgument) {
				return nil, toConnectErr(err)
			}
		}
	}
	r := &store.LabelRule{
		Name:        req.Msg.GetName(),
		Description: req.Msg.GetDescription(),
		Expression:  req.Msg.GetExpression(),
		Priority:    int(req.Msg.GetPriority()),
		Enabled:     req.Msg.GetEnabled(),
	}
	if err := h.store.CreateLabelRule(ctx, r); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.CreateLabelRuleResponse{Rule: protoLabelRule(r)}), nil
}

// GetLabelRule handles the GetLabelRule ConnectRPC method.
func (h *LabelRuleHandler) GetLabelRule(ctx context.Context, req *connect.Request[sigilsv1.GetLabelRuleRequest]) (*connect.Response[sigilsv1.GetLabelRuleResponse], error) {
	r, err := h.store.GetLabelRule(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.GetLabelRuleResponse{Rule: protoLabelRule(r)}), nil
}

// ListLabelRules handles the ListLabelRules ConnectRPC method.
func (h *LabelRuleHandler) ListLabelRules(ctx context.Context, _ *connect.Request[sigilsv1.ListLabelRulesRequest]) (*connect.Response[sigilsv1.ListLabelRulesResponse], error) {
	rules, err := h.store.ListLabelRules(ctx)
	if err != nil {
		return nil, toConnectErr(err)
	}
	resp := &sigilsv1.ListLabelRulesResponse{}
	for _, r := range rules {
		resp.Rules = append(resp.Rules, protoLabelRule(r))
	}
	return connect.NewResponse(resp), nil
}

// UpdateLabelRule handles the UpdateLabelRule ConnectRPC method.
func (h *LabelRuleHandler) UpdateLabelRule(ctx context.Context, req *connect.Request[sigilsv1.UpdateLabelRuleRequest]) (*connect.Response[sigilsv1.UpdateLabelRuleResponse], error) {
	r, err := h.store.GetLabelRule(ctx, req.Msg.GetId())
	if err != nil {
		return nil, toConnectErr(err)
	}
	if req.Msg.GetName() != "" {
		r.Name = req.Msg.GetName()
	}
	r.Description = req.Msg.GetDescription()
	if req.Msg.GetExpression() != "" {
		r.Expression = req.Msg.GetExpression()
	}
	r.Priority = int(req.Msg.GetPriority())
	r.Enabled = req.Msg.GetEnabled()
	if err := h.store.UpdateLabelRule(ctx, r); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.UpdateLabelRuleResponse{Rule: protoLabelRule(r)}), nil
}

// DeleteLabelRule handles the DeleteLabelRule ConnectRPC method.
func (h *LabelRuleHandler) DeleteLabelRule(ctx context.Context, req *connect.Request[sigilsv1.DeleteLabelRuleRequest]) (*connect.Response[sigilsv1.DeleteLabelRuleResponse], error) {
	if err := h.store.DeleteLabelRule(ctx, req.Msg.GetId()); err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.DeleteLabelRuleResponse{}), nil
}

// TestLabelRule handles the TestLabelRule ConnectRPC method.
func (h *LabelRuleHandler) TestLabelRule(ctx context.Context, req *connect.Request[sigilsv1.TestLabelRuleRequest]) (*connect.Response[sigilsv1.TestLabelRuleResponse], error) {
	var input inventory.CELInput
	if req.Msg.GetMachineId() != "" {
		m, err := h.store.GetMachine(ctx, req.Msg.GetMachineId())
		if err != nil {
			return nil, toConnectErr(err)
		}
		var anc []*store.TopologyNode
		if m.TopologyNodeID != nil && *m.TopologyNodeID != "" {
			anc, _ = inventory.Ancestors(ctx, h.store, *m.TopologyNodeID)
		}
		input = inventory.BuildCELInput(m, anc)
	}
	if req.Msg.GetSampleFactsJson() != "" {
		facts, err := unmarshalJSONMap(req.Msg.GetSampleFactsJson())
		if err != nil {
			return nil, err
		}
		input.Facts = facts
	}
	derived, err := h.cel.EvaluateExpression(req.Msg.GetExpression(), input)
	if err != nil {
		return nil, toConnectErr(err)
	}
	return connect.NewResponse(&sigilsv1.TestLabelRuleResponse{DerivedLabels: derived}), nil
}
