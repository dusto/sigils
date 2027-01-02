package store

import (
	"errors"
	"strings"
	"time"
)

// Sentinel errors returned by Store implementations.
var (
	ErrNotFound         = errors.New("resource not found")
	ErrAlreadyExists    = errors.New("resource already exists")
	ErrSelectorConflict = errors.New("selector conflict: machine matches multiple clusters or roles")
	ErrOwnershipLocked  = errors.New("machine cluster assignment is locked or managed externally")
	ErrInvalidArgument  = errors.New("invalid argument")
)

// TopologyNode represents a sparse, composable infrastructure placement node (S-0004 R1).
type TopologyNode struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	ParentID   *string           `json:"parent_id,omitempty"`
	Labels     map[string]string `json:"labels"`
	Metadata   map[string]any    `json:"metadata"`
	Source     string            `json:"source"` // "manual" | "auto"
	ExternalID string            `json:"external_id"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
}

// TopologySegment identifies one hop in an EnsureTopologyPath call.
type TopologySegment struct {
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	ExternalID string            `json:"external_id,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Metadata   map[string]any    `json:"metadata,omitempty"`
}

// KubeconfigExecEnv represents an environment variable for a Kubernetes exec auth plugin.
type KubeconfigExecEnv struct {
	Name  string `json:"name" yaml:"name"`
	Value string `json:"value" yaml:"value"`
}

// KubeconfigExecConfig represents a full Kubernetes user.exec auth plugin block.
type KubeconfigExecConfig struct {
	APIVersion         string              `json:"apiVersion" yaml:"apiVersion"`
	Command            string              `json:"command" yaml:"command"`
	Args               []string            `json:"args,omitempty" yaml:"args,omitempty"`
	Env                []KubeconfigExecEnv `json:"env,omitempty" yaml:"env,omitempty"`
	InteractiveMode    string              `json:"interactiveMode,omitempty" yaml:"interactiveMode,omitempty"`
	ProvideClusterInfo bool                `json:"provideClusterInfo,omitempty" yaml:"provideClusterInfo,omitempty"`
}

// KubeconfigOIDCConfig provides structured OIDC helper options rendered into a kubeconfig exec block.
type KubeconfigOIDCConfig struct {
	IssuerURL    string   `json:"issuer_url" yaml:"issuer_url"`
	ClientID     string   `json:"client_id" yaml:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	ExtraScopes  []string `json:"extra_scopes,omitempty" yaml:"extra_scopes,omitempty"`
	ExtraArgs    []string `json:"extra_args,omitempty" yaml:"extra_args,omitempty"`
	ExecCommand  string   `json:"exec_command,omitempty" yaml:"exec_command,omitempty"`
}

// KubeconfigAuthConfig defines cluster-level (or server-default) OIDC/exec kubeconfig options.
type KubeconfigAuthConfig struct {
	ServerURL        string                `json:"server_url,omitempty" yaml:"server_url,omitempty"`
	ContextName      string                `json:"context_name,omitempty" yaml:"context_name,omitempty"`
	DefaultNamespace string                `json:"default_namespace,omitempty" yaml:"default_namespace,omitempty"`
	OIDC             *KubeconfigOIDCConfig `json:"oidc,omitempty" yaml:"oidc,omitempty"`
	Exec             *KubeconfigExecConfig `json:"exec,omitempty" yaml:"exec,omitempty"`
}

// K8sLabelSyncConfig controls projection of effective machine labels to Kubernetes node labels (S-0006 R4).
type K8sLabelSyncConfig struct {
	Enabled         bool     `json:"enabled"`
	IncludePrefixes []string `json:"include_prefixes,omitempty"`
	ExcludePrefixes []string `json:"exclude_prefixes,omitempty"`
	IncludeKeys     []string `json:"include_keys,omitempty"`
	ExcludeKeys     []string `json:"exclude_keys,omitempty"`
}

// Cluster represents a managed Talos Kubernetes cluster with an envelope-encrypted secrets.Bundle.
type Cluster struct {
	ID                   string               `json:"id"`
	Name                 string               `json:"name"`
	Endpoint             string               `json:"endpoint"`
	TalosVersion         string               `json:"talos_version"`
	KubernetesVersion    string               `json:"kubernetes_version"`
	InstallerRegistry    string               `json:"installer_registry"`
	DefaultSchematicID   string               `json:"default_schematic_id"`
	GenOptions           map[string]any       `json:"gen_options"`
	KubeconfigAuth       KubeconfigAuthConfig `json:"kubeconfig_auth"`
	ControlPlaneSelector map[string]string    `json:"controlplane_selector"`
	WorkerSelector       map[string]string    `json:"worker_selector"`
	K8sLabelSync         K8sLabelSyncConfig   `json:"k8s_label_sync"`
	AutoHostnameConfig   bool                 `json:"auto_hostname_config"`
	ReconcilePolicy      string               `json:"reconcile_policy"`
	RolloutPolicyID      *string              `json:"rollout_policy_id,omitempty"`
	SecretsBundleEnc     []byte               `json:"secrets_bundle_enc"`
	SecretsNonce         []byte               `json:"secrets_nonce"`
	SecretsKeyID         string               `json:"secrets_key_id"`
	Revision             int64                `json:"revision"`
	CreatedAt            time.Time            `json:"created_at"`
	UpdatedAt            time.Time            `json:"updated_at"`
}

// MachinePool defines shared configuration and labels for pooled/ephemeral machines.
type MachinePool struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	ClusterID          *string           `json:"cluster_id,omitempty"`
	Role               string            `json:"role"`
	ProviderType       string            `json:"provider_type"`
	TopologyNodeID     *string           `json:"topology_node_id,omitempty"`
	Labels             map[string]string `json:"labels"`
	SchematicID        string            `json:"schematic_id"`
	RolloutPolicyID    *string           `json:"rollout_policy_id,omitempty"`
	BootstrapTokenHash string            `json:"bootstrap_token_hash"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// MachineIdentifier maps an external lookup key (mac, smbios_uuid, instance_id, cmdb_device_id, etc.) to a Machine.
type MachineIdentifier struct {
	MachineID string `json:"machine_id"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
}

// NormalizeIdentifier canonicalizes MAC addresses and trims whitespace (S-0004 R2).
func NormalizeIdentifier(kind, value string) (string, string) {
	k := strings.ToLower(strings.TrimSpace(kind))
	v := strings.TrimSpace(value)
	if k == "mac" {
		v = strings.ToLower(strings.ReplaceAll(v, "-", ":"))
	}
	return k, v
}

// MachineTopologyLink associates a machine with a secondary TopologyNode group.
type MachineTopologyLink struct {
	MachineID      string `json:"machine_id"`
	TopologyNodeID string `json:"topology_node_id"`
	Priority       int    `json:"priority"`
}

// Machine represents a provider-agnostic managed host or cloud instance (S-0004 R2, R3).
type Machine struct {
	ID                   string                `json:"id"`
	Name                 string                `json:"name"`
	FQDN                 string                `json:"fqdn"`
	ProviderType         string                `json:"provider_type"`
	TopologyNodeID       *string               `json:"topology_node_id,omitempty"`
	PoolID               *string               `json:"pool_id,omitempty"`
	ClusterID            *string               `json:"cluster_id,omitempty"`
	Role                 string                `json:"role"`
	ManagementAddress    string                `json:"management_address"`
	Facts                map[string]any        `json:"facts"`
	AutoLabels           map[string]string     `json:"auto_labels"`
	ManualLabels         map[string]string     `json:"manual_labels"`
	ManagedBy            string                `json:"managed_by"`
	OwnerRef             string                `json:"owner_ref"`
	ClusterLocked        bool                  `json:"cluster_locked"`
	ProvisioningState    string                `json:"provisioning_state"`
	SyncStatus           string                `json:"sync_status"`
	ApplyingOwner        string                `json:"applying_owner,omitempty"`
	OperationGeneration  int64                 `json:"operation_generation,omitempty"`
	DesiredConfigHash    string                `json:"desired_config_hash"`
	AppliedConfigHash    string                `json:"applied_config_hash"`
	ObservedTalosVersion string                `json:"observed_talos_version"`
	ObservedK8sVersion   string                `json:"observed_k8s_version"`
	ObservedSchematicID  string                `json:"observed_schematic_id"`
	LastEnrichedAt       *time.Time            `json:"last_enriched_at,omitempty"`
	Identifiers          []MachineIdentifier   `json:"identifiers,omitempty"`
	SecondaryLinks       []MachineTopologyLink `json:"secondary_links,omitempty"`
	CreatedAt            time.Time             `json:"created_at"`
	UpdatedAt            time.Time             `json:"updated_at"`
}

// ApplyOwnerOperation formats the durable Machine.ApplyingOwner token for an Operation claim.
func ApplyOwnerOperation(opID string) string {
	if opID == "" {
		return ""
	}
	return "op:" + opID
}

// ApplyOwnerReconcile formats the durable Machine.ApplyingOwner token for a ReconcileController claim.
func ApplyOwnerReconcile(claimID string) string {
	if claimID == "" {
		return ""
	}
	return "reconcile:" + claimID
}

// LabelRule is a CEL expression that derives Machine.AutoLabels from facts/identifiers/topology.
type LabelRule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Expression  string    `json:"expression"`
	Priority    int       `json:"priority"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Patch is a reusable Talos strategic-merge or JSON6902 patch (S-0006 R1..R3).
type Patch struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Format      string    `json:"format"`      // "strategic" | "json6902"
	RenderMode  string    `json:"render_mode"` // "static" | "template"
	Stage       string    `json:"stage"`       // "all" | "bootstrap_only" | "post_enrich"
	Content     string    `json:"content"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// PatchBinding binds a Patch to one of 5 scopes (cluster, topology_node, label_selector, machine_pool, machine).
type PatchBinding struct {
	ID                 string            `json:"id"`
	PatchID            string            `json:"patch_id"`
	ScopeKind          string            `json:"scope_kind"`
	ClusterID          *string           `json:"cluster_id,omitempty"`
	TopologyNodeID     *string           `json:"topology_node_id,omitempty"`
	IncludeDescendants bool              `json:"include_descendants"`
	Selector           map[string]string `json:"selector"`
	PoolID             *string           `json:"pool_id,omitempty"`
	MachineID          *string           `json:"machine_id,omitempty"`
	TargetRole         string            `json:"target_role"` // "all" | "controlplane" | "worker"
	Priority           int               `json:"priority"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// SchematicRule selects an Image Factory schematic ID across cluster, topology, selector, pool, or machine scope.
type SchematicRule struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Description    string            `json:"description"`
	ScopeKind      string            `json:"scope_kind"`
	ClusterID      *string           `json:"cluster_id,omitempty"`
	TopologyNodeID *string           `json:"topology_node_id,omitempty"`
	Selector       map[string]string `json:"selector"`
	PoolID         *string           `json:"pool_id,omitempty"`
	MachineID      *string           `json:"machine_id,omitempty"`
	SchematicID    string            `json:"schematic_id"`
	// Extensions and Overlay are the Image Factory system extensions and overlay the schematic
	// requires; rollouts check they are published for each target release (S-0015 R7).
	Extensions []string  `json:"extensions,omitempty"`
	Overlay    string    `json:"overlay,omitempty"`
	Priority   int       `json:"priority"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Operation records a persistent node/cluster lifecycle operation.
type Operation struct {
	ID                  string         `json:"id"`
	Kind                string         `json:"kind"`
	ClusterID           string         `json:"cluster_id"`
	MachineIDs          []string       `json:"machine_ids"`
	DesiredConfigHash   string         `json:"desired_config_hash"`
	ApplyMode           string         `json:"apply_mode"`
	Status              string         `json:"status"`
	ExternalExecutionID string         `json:"external_execution_id"`
	ExternalRunID       string         `json:"external_run_id"`
	TargetVersion       string         `json:"target_version"`
	FailureDomainKind   string         `json:"failure_domain_kind"`
	Payload             map[string]any `json:"payload"`
	Progress            map[string]any `json:"progress"`
	ErrorMessage        string         `json:"error_message"`
	CreatedBy           string         `json:"created_by"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

// ServiceToken represents a hashed service/static bearer token.
type ServiceToken struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	TokenHash string     `json:"token_hash"`
	Subject   string     `json:"subject"`
	Groups    []string   `json:"groups"`
	Roles     []string   `json:"roles"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
}

// ClusterAccessPolicy defines RBAC and credential minting limits per principal/group and cluster pattern.
type ClusterAccessPolicy struct {
	ID                 string    `json:"id" yaml:"id,omitempty"`
	Name               string    `json:"name" yaml:"name"`
	Issuer             string    `json:"issuer" yaml:"issuer,omitempty"`
	Subject            string    `json:"subject" yaml:"subject,omitempty"`
	GroupName          string    `json:"group_name" yaml:"group_name,omitempty"`
	ClusterIDPattern   string    `json:"cluster_id_pattern" yaml:"cluster_id_pattern,omitempty"`
	ManagementRoles    []string  `json:"management_roles" yaml:"management_roles,omitempty"`
	AllowedTalosRoles  []string  `json:"allowed_talos_roles" yaml:"allowed_talos_roles,omitempty"`
	AllowedK8sGroups   []string  `json:"allowed_k8s_groups" yaml:"allowed_k8s_groups,omitempty"`
	MaxTalosTTLSeconds int64     `json:"max_talos_ttl_seconds" yaml:"max_talos_ttl_seconds,omitempty"`
	MaxK8sTTLSeconds   int64     `json:"max_k8s_ttl_seconds" yaml:"max_k8s_ttl_seconds,omitempty"`
	CreatedAt          time.Time `json:"created_at" yaml:"created_at,omitempty"`
	UpdatedAt          time.Time `json:"updated_at" yaml:"updated_at,omitempty"`
}

// AuditEvent is an immutable audit log record persisted in audit_events (S-0009 R3).
type AuditEvent struct {
	ID           string         `json:"id"`
	Timestamp    time.Time      `json:"timestamp"`
	Issuer       string         `json:"issuer"`
	Subject      string         `json:"subject"`
	AuthMethod   string         `json:"auth_method"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	Outcome      string         `json:"outcome"`
	Detail       map[string]any `json:"detail"`
	RemoteAddr   string         `json:"remote_addr"`
}

// MachineFilter filters ListMachines queries.
type MachineFilter struct {
	ClusterID         string
	TopologyNodeID    string
	PoolID            string
	ProviderType      string
	ProvisioningState string
	SyncStatus        string
	Search            string
}

// AuditFilter filters ListAuditEvents queries.
type AuditFilter struct {
	Action  string
	Subject string
	Outcome string
	Limit   int
}

// Release kinds stored in the version inventory (S-0014).
const (
	ReleaseKindTalos      = "talos"
	ReleaseKindKubernetes = "kubernetes"
)

// Release sources recorded in the version inventory.
const (
	ReleaseSourceSeed   = "seed"
	ReleaseSourceSync   = "sync"
	ReleaseSourceManual = "manual"
)

// Release is a known Talos or Kubernetes patch release. The inventory records which releases
// exist; it never decides whether a release is supported (S-0014 R1).
type Release struct {
	Kind         string     `json:"kind"`
	Version      string     `json:"version"` // canonical "v1.14.9"
	Minor        string     `json:"minor"`   // "1.14"
	Source       string     `json:"source"`
	ReleasedAt   *time.Time `json:"released_at,omitempty"`
	DiscoveredAt time.Time  `json:"discovered_at"`
	// ArtifactsSyncedAt is set when the release's Image Factory artifact list was recorded (Talos only).
	ArtifactsSyncedAt *time.Time `json:"artifacts_synced_at,omitempty"`
}

// Image Factory artifact kinds stored per Talos release.
const (
	ArtifactKindExtension = "extension"
	ArtifactKindOverlay   = "overlay"
)

// ReleaseArtifact is an Image Factory system extension or overlay available for a Talos release.
type ReleaseArtifact struct {
	TalosVersion string `json:"talos_version"`
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	Ref          string `json:"ref,omitempty"`
	Digest       string `json:"digest,omitempty"`
	Description  string `json:"description,omitempty"`
}

// Version default modes.
const (
	VersionDefaultModeLatest = "latest"
	VersionDefaultModePinned = "pinned"
)

// VersionDefaults is the singleton global default version policy. In "latest" mode the pair
// is resolved from the inventory on use; in "pinned" mode the stored pair is used after being
// re-checked against the SDK (S-0014 R4).
type VersionDefaults struct {
	Mode              string    `json:"mode"`
	TalosVersion      string    `json:"talos_version,omitempty"`
	KubernetesVersion string    `json:"kubernetes_version,omitempty"`
	UpdatedBy         string    `json:"updated_by,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Version sync run results persisted in version_sync_runs.
const (
	SyncResultSuccess = "success"
	SyncResultPartial = "partial"
	SyncResultFailed  = "failed"
)

// VersionSyncRun records one attempt to sync releases from one upstream source.
type VersionSyncRun struct {
	ID                string     `json:"id"`
	Source            string     `json:"source"`
	Trigger           string     `json:"trigger"`
	StartedAt         time.Time  `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
	Result            string     `json:"result"`
	Error             string     `json:"error,omitempty"`
	AddedCount        int        `json:"added_count"`
	AboveCeilingCount int        `json:"above_ceiling_count"`
}

// ClusterVersions is a cluster's Talos/Kubernetes version pair.
type ClusterVersions struct {
	Talos      string
	Kubernetes string
}
