package store

import (
	"context"
	"time"
)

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
	// CompareAndSwapClusterVersions atomically sets clusters.talos_version and
	// clusters.kubernetes_version ONLY when both currently equal expected, without touching
	// unrelated cluster fields. Guarding both columns lets a caller validate the resulting
	// pair first and know it was not combined with a concurrent change (S-0014 R1).
	CompareAndSwapClusterVersions(ctx context.Context, clusterID string, expected, next ClusterVersions) (bool, error)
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

	// Version inventory, defaults, and sync history (S-0014). The inventory records which
	// releases exist; support is always computed from the compiled Talos SDK (S-0014 R1).

	// InsertRelease records a release if its version is not yet known, reporting whether it
	// was inserted. An existing row keeps its source; a missing released_at is filled in.
	InsertRelease(ctx context.Context, r *Release) (bool, error)
	GetRelease(ctx context.Context, kind, version string) (*Release, error)
	ListReleases(ctx context.Context, kind string) ([]*Release, error)
	// ReplaceTalosReleaseArtifacts atomically replaces the Image Factory artifacts of a known Talos
	// release and sets its artifacts_synced_at, even when artifacts is empty (S-0015 R7).
	ReplaceTalosReleaseArtifacts(ctx context.Context, talosVersion string, artifacts []ReleaseArtifact) error
	ListTalosReleaseArtifacts(ctx context.Context, talosVersion string) ([]ReleaseArtifact, error)
	// ListTalosVersionsWithArtifacts lists releases whose artifact data has been recorded
	// (artifacts_synced_at set), including releases recorded with no artifacts.
	ListTalosVersionsWithArtifacts(ctx context.Context) ([]string, error)

	// GetVersionDefaults returns ErrNotFound until defaults are initialized.
	GetVersionDefaults(ctx context.Context) (*VersionDefaults, error)
	SetVersionDefaults(ctx context.Context, d *VersionDefaults) error
	// InitVersionDefaults stores d only when no defaults exist yet, reporting whether it did.
	InitVersionDefaults(ctx context.Context, d *VersionDefaults) (bool, error)

	InsertVersionSyncRun(ctx context.Context, r *VersionSyncRun) error
	// ListVersionSyncRuns lists runs newest first, optionally filtered by source.
	ListVersionSyncRuns(ctx context.Context, source string, limit int) ([]*VersionSyncRun, error)
	// ListLatestVersionSyncRuns returns the newest run per source, optionally only runs with the given result.
	ListLatestVersionSyncRuns(ctx context.Context, result string) ([]*VersionSyncRun, error)
	// PruneVersionSyncRuns keeps only the newest keep runs for source.
	PruneVersionSyncRuns(ctx context.Context, source string, keep int) (int64, error)
	// TryVersionSyncLock takes the cluster-wide version sync lock without waiting (a PostgreSQL
	// advisory lock, or an in-process lock for SQLite). When acquired is true the caller must
	// call release exactly once; release is always non-nil.
	TryVersionSyncLock(ctx context.Context) (release func(), acquired bool, err error)

	// Rollouts (S-0015). Desired fields stay on IaC-owned rows; everything below is Sigils-owned
	// observed state and rollout progress (S-0015 R1).

	// GetMachineStatus returns ErrNotFound until the health observer records the machine.
	GetMachineStatus(ctx context.Context, machineID string) (*MachineStatus, error)
	// ListMachineStatuses lists statuses, optionally only those of clusterID.
	ListMachineStatuses(ctx context.Context, clusterID string) ([]*MachineStatus, error)
	UpsertMachineStatus(ctx context.Context, st *MachineStatus) error

	// GetClusterStatus returns ErrNotFound until drift or a hold is recorded for the cluster.
	GetClusterStatus(ctx context.Context, clusterID string) (*ClusterStatus, error)
	ListClusterStatuses(ctx context.Context) ([]*ClusterStatus, error)
	UpsertClusterStatus(ctx context.Context, st *ClusterStatus) error

	CreateRolloutPolicy(ctx context.Context, p *RolloutPolicy) error
	GetRolloutPolicy(ctx context.Context, id string) (*RolloutPolicy, error)
	GetRolloutPolicyByName(ctx context.Context, name string) (*RolloutPolicy, error)
	ListRolloutPolicies(ctx context.Context) ([]*RolloutPolicy, error)
	UpdateRolloutPolicy(ctx context.Context, p *RolloutPolicy) error
	DeleteRolloutPolicy(ctx context.Context, id string) error

	// CreateRollout returns ErrAlreadyExists when the cluster already has a non-terminal
	// rollout: the partial unique index is the overlap guard (S-0015 R2).
	CreateRollout(ctx context.Context, r *Rollout) error
	GetRollout(ctx context.Context, id string) (*Rollout, error)
	// GetActiveRollout returns the cluster's non-terminal rollout or ErrNotFound.
	GetActiveRollout(ctx context.Context, clusterID string) (*Rollout, error)
	// ListRollouts lists rollouts newest first.
	ListRollouts(ctx context.Context, filter RolloutFilter) ([]*Rollout, error)
	// UpdateRollout writes r only when the stored revision still equals r.Revision (ErrConflict
	// otherwise) and increments r.Revision. It never changes the lease columns.
	UpdateRollout(ctx context.Context, r *Rollout) error
	// ClaimRolloutLease takes or renews the rollout's lease for owner until expiresAt when the
	// lease is free, already owner's, or expired at now. It reports whether owner holds it.
	ClaimRolloutLease(ctx context.Context, id, owner string, now, expiresAt time.Time) (bool, error)
	// ReleaseRolloutLease clears the lease when owner holds it.
	ReleaseRolloutLease(ctx context.Context, id, owner string) error

	UpsertRolloutSuppression(ctx context.Context, s *RolloutSuppression) error
	// GetRolloutSuppression returns ErrNotFound when the (cluster, kind) target is not suppressed.
	GetRolloutSuppression(ctx context.Context, clusterID, kind string) (*RolloutSuppression, error)
	ListRolloutSuppressions(ctx context.Context) ([]*RolloutSuppression, error)
	DeleteRolloutSuppression(ctx context.Context, clusterID, kind string) error
}
