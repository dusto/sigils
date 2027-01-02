# Specification: clusters

## Requirements

### Requirement: Cluster generation and import
The system SHALL generate or import Talos `v1.14+` clusters by persisting the full
`secrets.Bundle` encrypted at rest via `KeyManager` (`secrets_bundle_enc`, `secrets_nonce`,
`secrets_key_id`) alongside `talos_version`, `kubernetes_version`, `installer_registry`,
`default_schematic_id`, `gen_options`, `kubeconfig_auth` (optional OIDC/`exec` auth
options, server URL override, and default context/namespace for kubeconfig generation),
`controlplane_selector`, `worker_selector`, `k8s_label_sync`, `auto_hostname_config`,
and `revision`, rather than storing plaintext static YAML configs. When `talos_version` and
`kubernetes_version` are both omitted the resolved global default is used; when only one is given the
other is the newest known release supported with it. The resulting pair (and any pair produced by
`UpdateCluster`) SHALL pass the SDK compatibility check before anything is persisted, and the stored
cluster versions are the IaC-owned desired versions and the per-cluster override of the global default;
the global default applies only when a cluster is created. When a cluster has assigned machines,
`UpdateCluster` SHALL path-check the edit against the lowest observed version of the cluster's machines
(machines more than one minor behind the current desired Talos version, which are being caught up, are
excluded; the stored desired version is used only when nothing has been observed), SHALL require that an
SDK-valid Talos/Kubernetes order exists when both change, and SHALL reject with `CodeFailedPrecondition`
(`missing_extension`) a Talos target for which recorded artifact data proves that an extension or overlay
required by a machine's `SchematicRule` is absent. Version edits SHALL be accepted while an upgrade or
rollout on the cluster is in progress. Empty clusters may select any supported pair.
(Constrained by: `S-0002 R2`, `S-0005 R1`, `S-0006 R1`, `S-0014 R1`, `S-0014 R2`, `S-0014 R3`, `S-0014 R4`, `S-0015 R1`, `S-0015 R6`, `S-0015 R7`)

#### Scenario: Generate v2 cluster with encrypted secrets bundle
- **WHEN** a new cluster is created
- **THEN** a Talos `secrets.Bundle` is generated, encrypted with the active PQC `KeyManager`, and persisted with zero plaintext private keys in the database

#### Scenario: Create without versions uses the default
- **WHEN** `CreateCluster` is called without `talos_version` or `kubernetes_version`
- **THEN** the cluster is created with the resolved default pair

#### Scenario: Reject an unsupported pair
- **WHEN** `CreateCluster`, `ImportCluster`, or `UpdateCluster` would store Talos `v1.14.9` with Kubernetes `v1.31.0`
- **THEN** the call fails with `CodeInvalidArgument` and nothing is persisted

#### Scenario: Version edits cannot skip minors through reconciliation
- **WHEN** a cluster with an assigned machine on Talos `v1.12.4` and Kubernetes `v1.33.0` is edited to use Talos `v1.14.9` or Kubernetes `v1.35.2`
- **THEN** the edit fails with `CodeInvalidArgument` and the machine still renders the original versions

#### Scenario: The lowest observed machine bounds the edit
- **WHEN** a cluster's desired Talos is `v1.13.5`, one worker still observes `v1.12.4`, and `UpdateCluster` sets `v1.14.9`
- **THEN** the edit fails with `CodeInvalidArgument` (`minor_skip`), while a worker two minors behind (being caught up) does not lower the baseline

#### Scenario: Version edits are accepted mid-upgrade
- **WHEN** `UpdateCluster` changes `talos_version` while an `UpgradeKubernetes` operation on the cluster is still running
- **THEN** the edit succeeds; machines keep rendering their observed versions until they are upgraded

#### Scenario: Edit rejected when a required extension is absent
- **WHEN** `UpdateCluster` raises `talos_version` to `v1.14.9`, a machine's `SchematicRule` requires `siderolabs/nvidia-container-toolkit`, and the synced artifacts for `v1.14.9` do not list it
- **THEN** the edit fails with `CodeFailedPrecondition` (`missing_extension`) naming the machine, the extension, and the release, and nothing is persisted; with no artifact data for `v1.14.9` the edit is accepted

### Requirement: Transactional single-cluster membership invariant
The system SHALL dynamically match machines to clusters via `controlplane_selector`
and `worker_selector` while transactionally enforcing that every machine belongs to at
most one cluster and at most one role.
(Constrained by: `S-0005 R1`, `S-0005 R2`)

#### Scenario: Reject overlapping cluster selectors
- **WHEN** updating a cluster's selectors or a machine's effective labels causes any machine to match two clusters (or both `controlplane_selector` and `worker_selector`)
- **THEN** the entire transaction is rolled back and fails with `ErrSelectorConflict`

#### Scenario: Preview selector matches without mutating state
- **WHEN** `PreviewSelectorMatches` is invoked with candidate selectors
- **THEN** it reports matching machines, role assignments, and any conflicts without writing to storage

### Requirement: Cluster lock and IaC ownership protection
The system SHALL reject moving or unassigning a machine whose `cluster_locked` is
`true` or whose `managed_by` is not `sigils` unless `force = true` is explicitly set.
(Constrained by: `S-0005 R3`)

#### Scenario: Prevent accidental eviction of Terraform-owned machine
- **WHEN** a cluster selector change would move a machine with `managed_by = "terraform"` and `force = false`
- **THEN** the transaction is rejected with `ErrOwnershipLocked`

### Requirement: Kubernetes node label projection (KubeNodeConfig)
The system SHALL project effective machine labels matched by `cluster.k8s_label_sync`
into standalone `apiVersion: v1alpha1 / kind: KubeNodeConfig` on Talos `v1.14+` and
`machine.nodeLabels` on `<v1.14`, excluding `sigils.io/*` by default and emitting a
warning for `node-role.kubernetes.io/*`. On Talos `v1.14+` the projected labels SHALL be
merged into the single Talos-generated `KubeNodeConfig`, preserving its other fields
(taints, `nodeIP`, registration settings).
(Constrained by: `S-0006 R4`)

#### Scenario: Control-plane taint preserved when labels are projected
- **WHEN** a control-plane machine on Talos `v1.14+` has projected labels
- **THEN** the rendered config contains exactly one `KubeNodeConfig` with both the projected labels and the `node-role.kubernetes.io/control-plane: NoSchedule` taint

#### Scenario: Talos v1.14+ label projection
- **WHEN** rendering a machine for a cluster on Talos `v1.14.0` with `topology.kubernetes.io/zone=cab-01a` and `sigils.io/internal=true`
- **THEN** the rendered YAML includes a `KubeNodeConfig` document containing `topology.kubernetes.io/zone: cab-01a` and omitting `sigils.io/internal`

#### Scenario: NodeRestriction warning
- **WHEN** a projected label uses the `node-role.kubernetes.io/` prefix
- **THEN** rendering succeeds and includes a warning explaining Kubernetes `NodeRestriction` kubelet self-labeling limits

### Requirement: Image Factory SchematicRules
The system SHALL resolve each machine's Talos installer image by combining
the Talos version being installed or rendered and `cluster.installer_registry` with the highest-precedence
matching `SchematicRule` (`cluster`, `topology_node`, `label_selector`, `machine_pool`,
or `machine`). A rule MAY declare the system `extensions` and `overlay` its schematic requires;
creating a rule, or changing a rule's requirements, SHALL fail with `CodeFailedPrecondition`
(`missing_extension`) when recorded artifact data for the desired Talos version of a cluster with a
machine the rule resolves proves a required artifact absent.
(Constrained by: `S-0006 R1`, `S-0015 R7`)

#### Scenario: Cluster version bump preserves hardware schematic
- **WHEN** `cluster.talos_version` is updated from `v1.14.0` to `v1.14.1`
- **THEN** a GPU worker matched to an NVIDIA `SchematicRule` resolves to `<installer_registry>/installer/<nvidia-schematic-id>:v1.14.1` as its upgrade target

#### Scenario: Rule requiring an unpublished extension
- **WHEN** a rule requiring `siderolabs/nvidia-container-toolkit` is created for a GPU worker whose cluster desires Talos `v1.14.9` and the synced artifacts of `v1.14.9` do not list it
- **THEN** the call fails with `CodeFailedPrecondition` naming the machine and the extension, and the rule is not stored
