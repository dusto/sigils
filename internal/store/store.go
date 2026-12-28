package store

import "context"

// Store is the unified persistence boundary implemented by both pure-Go SQLite and PostgreSQL backends (S-0001 R1, R2).
type Store interface {
	WithTx(ctx context.Context, fn func(tx Store) error) error
	Ping(ctx context.Context) error
	Close() error

	// Topology
	CreateTopologyNode(ctx context.Context, node *TopologyNode) error
	GetTopologyNode(ctx context.Context, id string) (*TopologyNode, error)
	FindTopologyNode(ctx context.Context, parentID *string, kind, name string) (*TopologyNode, error)
	ListTopologyNodes(ctx context.Context) ([]*TopologyNode, error)
	UpdateTopologyNode(ctx context.Context, node *TopologyNode) error
	DeleteTopologyNode(ctx context.Context, id string) error

	// Clusters
	CreateCluster(ctx context.Context, c *Cluster) error
	GetCluster(ctx context.Context, id string) (*Cluster, error)
	GetClusterByName(ctx context.Context, name string) (*Cluster, error)
	ListClusters(ctx context.Context) ([]*Cluster, error)
	UpdateCluster(ctx context.Context, c *Cluster) error
	// CompareAndSwapClusterTalosVersion atomically updates clusters.talos_version ONLY when
	// it currently equals expectedCurrent, without touching unrelated cluster fields.
	CompareAndSwapClusterTalosVersion(ctx context.Context, clusterID, expectedCurrent, newVersion string) (bool, error)
	// CompareAndSwapClusterKubernetesVersion atomically updates clusters.kubernetes_version ONLY when
	// it currently equals expectedCurrent, without touching unrelated cluster fields.
	CompareAndSwapClusterKubernetesVersion(ctx context.Context, clusterID, expectedCurrent, newVersion string) (bool, error)
	DeleteCluster(ctx context.Context, id string) error

	// Machine Pools
	CreateMachinePool(ctx context.Context, p *MachinePool) error
	GetMachinePool(ctx context.Context, id string) (*MachinePool, error)
	GetMachinePoolByName(ctx context.Context, name string) (*MachinePool, error)
	ListMachinePools(ctx context.Context) ([]*MachinePool, error)
	UpdateMachinePool(ctx context.Context, p *MachinePool) error
	DeleteMachinePool(ctx context.Context, id string) error

	// Machines, Identifiers & Secondary Topology Links
	CreateMachine(ctx context.Context, m *Machine) error
	GetMachine(ctx context.Context, id string) (*Machine, error)
	GetMachineByName(ctx context.Context, name string) (*Machine, error)
	FindMachineByIdentifier(ctx context.Context, kind, value string) (*Machine, error)
	ListMachines(ctx context.Context, filter MachineFilter) ([]*Machine, error)
	UpdateMachine(ctx context.Context, m *Machine) error
	DeleteMachine(ctx context.Context, id string) error
	SetMachineIdentifiers(ctx context.Context, machineID string, ids []MachineIdentifier) error
	AddMachineIdentifiers(ctx context.Context, machineID string, ids []MachineIdentifier) error
	SetMachineTopologyLinks(ctx context.Context, machineID string, links []MachineTopologyLink) error

	// Label Rules
	CreateLabelRule(ctx context.Context, r *LabelRule) error
	GetLabelRule(ctx context.Context, id string) (*LabelRule, error)
	ListLabelRules(ctx context.Context) ([]*LabelRule, error)
	UpdateLabelRule(ctx context.Context, r *LabelRule) error
	DeleteLabelRule(ctx context.Context, id string) error

	// Patches & Bindings
	CreatePatch(ctx context.Context, p *Patch) error
	GetPatch(ctx context.Context, id string) (*Patch, error)
	GetPatchByName(ctx context.Context, name string) (*Patch, error)
	ListPatches(ctx context.Context) ([]*Patch, error)
	UpdatePatch(ctx context.Context, p *Patch) error
	DeletePatch(ctx context.Context, id string) error

	CreatePatchBinding(ctx context.Context, b *PatchBinding) error
	GetPatchBinding(ctx context.Context, id string) (*PatchBinding, error)
	ListPatchBindings(ctx context.Context) ([]*PatchBinding, error)
	UpdatePatchBinding(ctx context.Context, b *PatchBinding) error
	DeletePatchBinding(ctx context.Context, id string) error

	// Schematic Rules
	CreateSchematicRule(ctx context.Context, r *SchematicRule) error
	GetSchematicRule(ctx context.Context, id string) (*SchematicRule, error)
	ListSchematicRules(ctx context.Context) ([]*SchematicRule, error)
	UpdateSchematicRule(ctx context.Context, r *SchematicRule) error
	DeleteSchematicRule(ctx context.Context, id string) error

	// Operations
	CreateOperation(ctx context.Context, op *Operation) error
	GetOperation(ctx context.Context, id string) (*Operation, error)
	// GetOperationForUpdate reads an operation while holding an exclusive row lock inside
	// an active transaction (SELECT ... FOR UPDATE on PostgreSQL; serialized tx on SQLite)
	// so overlapping progress callbacks cannot overwrite each other.
	GetOperationForUpdate(ctx context.Context, id string) (*Operation, error)
	ListOperations(ctx context.Context, clusterID string) ([]*Operation, error)
	UpdateOperation(ctx context.Context, op *Operation) error
	// AttachOperationExecution atomically records external execution IDs and transitions
	// status from PENDING to RUNNING without overwriting terminal status or progress.
	AttachOperationExecution(ctx context.Context, id, externalExecutionID, externalRunID string) (*Operation, error)

	// Auth: Service Tokens, Cluster Access Policies & Audit Events
	CreateServiceToken(ctx context.Context, tok *ServiceToken) error
	GetServiceToken(ctx context.Context, id string) (*ServiceToken, error)
	ListServiceTokensByPrefix(ctx context.Context, prefix string) ([]*ServiceToken, error)
	ListServiceTokens(ctx context.Context) ([]*ServiceToken, error)
	RevokeServiceToken(ctx context.Context, id string) error

	UpsertClusterAccessPolicy(ctx context.Context, pol *ClusterAccessPolicy) error
	GetClusterAccessPolicy(ctx context.Context, id string) (*ClusterAccessPolicy, error)
	ListClusterAccessPolicies(ctx context.Context) ([]*ClusterAccessPolicy, error)
	DeleteClusterAccessPolicy(ctx context.Context, id string) error

	InsertAuditEvent(ctx context.Context, ev *AuditEvent) error
	ListAuditEvents(ctx context.Context, filter AuditFilter) ([]*AuditEvent, error)
}
