package api

import (
	"encoding/json"
	"errors"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	sigilsv1 "github.com/dusto/sigils/gen/proto/sigils/v1"
	"github.com/dusto/sigils/internal/store"
	"github.com/dusto/sigils/internal/versions"
)

func toConnectErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}
	if ce, ok := errors.AsType[*versions.CheckError](err); ok {
		return connect.NewError(ce.Code(), err)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, store.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, store.ErrSelectorConflict), errors.Is(err, store.ErrOwnershipLocked):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, store.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

func ptrStr(s string) *string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	v := strings.TrimSpace(s)
	return &v
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func marshalJSONStr(v any) string {
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "{}"
	}
	return string(b)
}

func unmarshalJSONMap(s string) (map[string]any, error) {
	out := make(map[string]any)
	if strings.TrimSpace(s) == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return out, nil
}

func protoTopologyNode(n *store.TopologyNode) *sigilsv1.TopologyNode {
	if n == nil {
		return nil
	}
	return &sigilsv1.TopologyNode{
		Id:           n.ID,
		Kind:         n.Kind,
		Name:         n.Name,
		ParentId:     derefStr(n.ParentID),
		Labels:       n.Labels,
		MetadataJson: marshalJSONStr(n.Metadata),
		Source:       n.Source,
		ExternalId:   n.ExternalID,
		CreatedAt:    timestamppb.New(n.CreatedAt),
		UpdatedAt:    timestamppb.New(n.UpdatedAt),
	}
}

func protoMachine(m *store.Machine, effective map[string]string) *sigilsv1.Machine {
	if m == nil {
		return nil
	}
	pb := &sigilsv1.Machine{
		Id:                   m.ID,
		Name:                 m.Name,
		Fqdn:                 m.FQDN,
		ProviderType:         m.ProviderType,
		TopologyNodeId:       derefStr(m.TopologyNodeID),
		PoolId:               derefStr(m.PoolID),
		ClusterId:            derefStr(m.ClusterID),
		Role:                 m.Role,
		ManagementAddress:    m.ManagementAddress,
		FactsJson:            marshalJSONStr(m.Facts),
		AutoLabels:           m.AutoLabels,
		ManualLabels:         m.ManualLabels,
		EffectiveLabels:      effective,
		ManagedBy:            m.ManagedBy,
		OwnerRef:             m.OwnerRef,
		ClusterLocked:        m.ClusterLocked,
		ProvisioningState:    m.ProvisioningState,
		SyncStatus:           m.SyncStatus,
		DesiredConfigHash:    m.DesiredConfigHash,
		AppliedConfigHash:    m.AppliedConfigHash,
		ObservedTalosVersion: m.ObservedTalosVersion,
		ObservedK8SVersion:   m.ObservedK8sVersion,
		ObservedSchematicId:  m.ObservedSchematicID,
		CreatedAt:            timestamppb.New(m.CreatedAt),
		UpdatedAt:            timestamppb.New(m.UpdatedAt),
	}
	if m.LastEnrichedAt != nil {
		pb.LastEnrichedAt = timestamppb.New(*m.LastEnrichedAt)
	}
	for _, id := range m.Identifiers {
		pb.Identifiers = append(pb.Identifiers, &sigilsv1.MachineIdentifier{
			Kind:  id.Kind,
			Value: id.Value,
		})
	}
	for _, l := range m.SecondaryLinks {
		pb.SecondaryLinks = append(pb.SecondaryLinks, &sigilsv1.MachineTopologyLink{
			TopologyNodeId: l.TopologyNodeID,
			Priority:       int32(l.Priority),
		})
	}
	return pb
}

func protoPool(p *store.MachinePool) *sigilsv1.MachinePool {
	if p == nil {
		return nil
	}
	return &sigilsv1.MachinePool{
		Id:              p.ID,
		Name:            p.Name,
		ClusterId:       derefStr(p.ClusterID),
		Role:            p.Role,
		ProviderType:    p.ProviderType,
		TopologyNodeId:  derefStr(p.TopologyNodeID),
		Labels:          p.Labels,
		SchematicId:     p.SchematicID,
		RolloutPolicyId: derefStr(p.RolloutPolicyID),
		CreatedAt:       timestamppb.New(p.CreatedAt),
		UpdatedAt:       timestamppb.New(p.UpdatedAt),
	}
}

func protoCluster(c *store.Cluster) *sigilsv1.Cluster {
	if c == nil {
		return nil
	}
	return &sigilsv1.Cluster{
		Id:                   c.ID,
		Name:                 c.Name,
		Endpoint:             c.Endpoint,
		TalosVersion:         c.TalosVersion,
		KubernetesVersion:    c.KubernetesVersion,
		InstallerRegistry:    c.InstallerRegistry,
		DefaultSchematicId:   c.DefaultSchematicID,
		RolloutPolicyId:      derefStr(c.RolloutPolicyID),
		GenOptionsJson:       marshalJSONStr(c.GenOptions),
		KubeconfigAuthJson:   marshalJSONStr(c.KubeconfigAuth),
		ControlplaneSelector: c.ControlPlaneSelector,
		WorkerSelector:       c.WorkerSelector,
		K8SLabelSync: &sigilsv1.K8SLabelSyncConfig{
			Enabled:         c.K8sLabelSync.Enabled,
			IncludePrefixes: c.K8sLabelSync.IncludePrefixes,
			ExcludePrefixes: c.K8sLabelSync.ExcludePrefixes,
			IncludeKeys:     c.K8sLabelSync.IncludeKeys,
			ExcludeKeys:     c.K8sLabelSync.ExcludeKeys,
		},
		AutoHostnameConfig: c.AutoHostnameConfig,
		ReconcilePolicy:    c.ReconcilePolicy,
		Revision:           c.Revision,
		CreatedAt:          timestamppb.New(c.CreatedAt),
		UpdatedAt:          timestamppb.New(c.UpdatedAt),
	}
}

func protoPatch(p *store.Patch) *sigilsv1.Patch {
	if p == nil {
		return nil
	}
	return &sigilsv1.Patch{
		Id:          p.ID,
		Name:        p.Name,
		Description: p.Description,
		Format:      p.Format,
		RenderMode:  p.RenderMode,
		Stage:       p.Stage,
		Content:     p.Content,
		CreatedAt:   timestamppb.New(p.CreatedAt),
		UpdatedAt:   timestamppb.New(p.UpdatedAt),
	}
}

func protoPatchBinding(b *store.PatchBinding) *sigilsv1.PatchBinding {
	if b == nil {
		return nil
	}
	return &sigilsv1.PatchBinding{
		Id:                 b.ID,
		PatchId:            b.PatchID,
		ScopeKind:          b.ScopeKind,
		ClusterId:          derefStr(b.ClusterID),
		TopologyNodeId:     derefStr(b.TopologyNodeID),
		IncludeDescendants: b.IncludeDescendants,
		Selector:           b.Selector,
		PoolId:             derefStr(b.PoolID),
		MachineId:          derefStr(b.MachineID),
		TargetRole:         b.TargetRole,
		Priority:           int32(b.Priority),
		CreatedAt:          timestamppb.New(b.CreatedAt),
		UpdatedAt:          timestamppb.New(b.UpdatedAt),
	}
}

func protoSchematicRule(r *store.SchematicRule) *sigilsv1.SchematicRule {
	if r == nil {
		return nil
	}
	return &sigilsv1.SchematicRule{
		Id:             r.ID,
		Name:           r.Name,
		Description:    r.Description,
		ScopeKind:      r.ScopeKind,
		ClusterId:      derefStr(r.ClusterID),
		TopologyNodeId: derefStr(r.TopologyNodeID),
		Selector:       r.Selector,
		PoolId:         derefStr(r.PoolID),
		MachineId:      derefStr(r.MachineID),
		SchematicId:    r.SchematicID,
		Priority:       int32(r.Priority),
		CreatedAt:      timestamppb.New(r.CreatedAt),
		UpdatedAt:      timestamppb.New(r.UpdatedAt),
		Extensions:     r.Extensions,
		Overlay:        r.Overlay,
	}
}

func protoLabelRule(r *store.LabelRule) *sigilsv1.LabelRule {
	if r == nil {
		return nil
	}
	return &sigilsv1.LabelRule{
		Id:          r.ID,
		Name:        r.Name,
		Description: r.Description,
		Expression:  r.Expression,
		Priority:    int32(r.Priority),
		Enabled:     r.Enabled,
		CreatedAt:   timestamppb.New(r.CreatedAt),
		UpdatedAt:   timestamppb.New(r.UpdatedAt),
	}
}

func protoOperation(op *store.Operation) *sigilsv1.Operation {
	if op == nil {
		return nil
	}
	return &sigilsv1.Operation{
		Id:                  op.ID,
		Kind:                op.Kind,
		ClusterId:           op.ClusterID,
		MachineIds:          op.MachineIDs,
		DesiredConfigHash:   op.DesiredConfigHash,
		ApplyMode:           op.ApplyMode,
		Status:              op.Status,
		ExternalExecutionId: op.ExternalExecutionID,
		ExternalRunId:       op.ExternalRunID,
		TargetVersion:       op.TargetVersion,
		FailureDomainKind:   op.FailureDomainKind,
		ProgressJson:        marshalJSONStr(op.Progress),
		ErrorMessage:        op.ErrorMessage,
		CreatedBy:           op.CreatedBy,
		CreatedAt:           timestamppb.New(op.CreatedAt),
		UpdatedAt:           timestamppb.New(op.UpdatedAt),
	}
}
