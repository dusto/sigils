## ADDED Requirements

### Requirement: Sparse auto-vivifying TopologyNode hierarchy
The system SHALL manage infrastructure placement as a self-referencing `TopologyNode`
tree (`kind`, `name`, `parent_id`, `labels`, `metadata`, `source`, `external_id`) plus
many-to-many `machine_topology_links`, and SHALL provide `EnsureTopologyPath` to reuse
existing parent nodes and auto-create missing intermediate or leaf nodes.
(Constrained by: `S-0004 R1`)

#### Scenario: Auto-vivify missing cabinet under pre-configured cab-pair
- **WHEN** `site:dc1` and `cab-pair:pair-01` already exist with BGP ASN metadata and `EnsureTopologyPath("site:dc1 / cab-pair:pair-01 / cabinet:cab-01a")` is called
- **THEN** `site:dc1` and `cab-pair:pair-01` are preserved unchanged and `cabinet:cab-01a` is created with `source = "auto"`

#### Scenario: Downward metadata and label propagation
- **WHEN** a label or metadata property (e.g., `bgp_asn`) is updated on `cab-pair:pair-01`
- **THEN** all descendant machines under `cab-01a` and `cab-01b` immediately inherit the updated value

### Requirement: Provider-agnostic Machine and multi-identifier resolution
The system SHALL store provider-agnostic `Machine` records (`baremetal`,
`cloud-baremetal`, `cloud-vm`, `proxmox`, `cloud`, `generic`) with structured
`facts`, separated `auto_labels` and `manual_labels`, `managed_by`/`owner_ref`,
`provisioning_state`, and a `machine_identifiers` table enforcing `UNIQUE(kind, value)`.
(Constrained by: `S-0004 R2`, `S-0004 R3`)

#### Scenario: Resolve multi-NIC server by any MAC or cloud ID
- **WHEN** a machine registers two NIC MACs (`aa:bb:cc:dd:ee:01`, `aa:bb:cc:dd:ee:02`), an `smbios_uuid`, and an `instance_id`
- **THEN** looking up the machine by any of those identifiers returns the same `Machine` record

#### Scenario: Duplicate identifier rejected
- **WHEN** a caller attempts to register an identifier `(kind, value)` already owned by another machine
- **THEN** the write fails with a conflict error

#### Scenario: Enrichment does not overwrite IaC/manual labels
- **WHEN** an enrichment run updates `facts` and `auto_labels` on a machine with existing `manual_labels`
- **THEN** `manual_labels`, `managed_by`, and `owner_ref` remain completely unchanged

### Requirement: Deterministic effective label precedence
The system SHALL compute a machine's effective labels in fixed lowest-to-highest
precedence order: primary topology ancestors (`root → leaf`), secondary topology links
(`priority ASC`), `MachinePool` labels, `Machine.auto_labels`, and `Machine.manual_labels`.
(Constrained by: `S-0004 R4`)

#### Scenario: Manual label overrides auto and topology labels
- **WHEN** `site:dc1` sets `env=staging`, a CEL rule sets `env=auto`, and `manual_labels` sets `env=prod`
- **THEN** the machine's effective label `env` resolves to `prod`

### Requirement: CEL LabelRule engine and Enricher router
The system SHALL evaluate ordered CEL `LabelRule` expressions against machine facts,
identifiers, and topology to populate `auto_labels`, and SHALL orchestrate an ordered
chain of enrichers via the `Enricher` router.
(Constrained by: `S-0004 R3`, `S-0008 R1`)

#### Scenario: Dry-run CEL LabelRule
- **WHEN** `TestLabelRule` runs a CEL expression against sample machine facts
- **THEN** it returns the derived `auto_labels` without modifying stored state

### Requirement: MachinePool definitions
The system SHALL support `MachinePool` records (`cluster_id`, `role`, `provider_type`,
`topology_node_id`, `labels`, `schematic_id`, `bootstrap_token_hash`) for rendering
shared user-data and tracking optional ephemeral machines.
(Constrained by: `S-0004 R4`)

#### Scenario: Machine inherits pool labels
- **WHEN** an ephemeral machine belongs to a `MachinePool`
- **THEN** its effective labels include the pool's labels above topology labels and below `auto_labels`

## REMOVED Requirements

### Requirement: Host CRUD via REST API
**Reason**: Replaced by provider-agnostic `Machine` domain model (`S-0004 R2`) and ConnectRPC `MachineService` in Phase 2 (`S-0003 R1`). · **Migration**: Use `Machine` and `machine_identifiers` domain model / `MachineService`.

### Requirement: Attach profile to host
**Reason**: Profiles are replaced by unified `Patch` and `PatchBinding` scopes (`S-0006 R1`). · **Migration**: Bind patches via `PatchBinding` (`machine`, `topology_node`, `label_selector`, `cluster`, or `machine_pool`).
