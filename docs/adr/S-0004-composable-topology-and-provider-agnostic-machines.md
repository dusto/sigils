# S-0004: Composable topology tree and provider-agnostic multi-identifier machines

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils v1 models infrastructure with a bare-metal-only `hosts` table storing a single `mac` (`BLOB`) and `fqdn`, which cannot represent multi-NIC LACP bare metal, cloud instances (VM or bare-metal), or datacenter/cloud hierarchies (`site → cab-pair → cabinet`, `region → availability-zone`). Moreover, in cloud-instance + CMDB workflows, physical placement and hardware facts are discovered *after* compute allocation, and Terraform/Pulumi must not suffer state drift when enrichers update discovered metadata.

## Decision

- **R1** Infrastructure placement MUST be modeled as a sparse, auto-vivifying self-referencing `TopologyNode` tree plus optional many-to-many secondary `machine_topology_links` — never hardcoded datacenter or cloud hierarchy tables — and `EnsureTopologyPath` MUST reuse existing ancestor nodes while auto-creating missing nodes (`source="auto"`) so full upfront topology definition is never required.
- **R2** Every `Machine` MUST have a stable internal UUID primary key and resolve external lookups exclusively through `machine_identifiers` (`UNIQUE(kind, value)` supporting `smbios_uuid`, multiple `mac` addresses, `fqdn`, `instance_id`, `cmdb_device_id`, `serial`, `asset_tag`, and `provider_id`).
- **R3** Machine fields owned by enrichers and CEL `LabelRule`s (`facts_json`, `auto_labels_json`) MUST remain strictly separated from operator or IaC-declared fields (`manual_labels_json`, `managed_by`, `owner_ref`) so enrichment never overwrites declared fields or causes Terraform/Pulumi plan drift.
- **R4** Effective label resolution MUST follow a fixed lowest-to-highest precedence order: (1) primary `TopologyNode` ancestors (`root → leaf`), (2) secondary `machine_topology_links` (`priority ASC`), (3) `MachinePool` labels, (4) `Machine.auto_labels`, (5) `Machine.manual_labels`.

## Consequences

- Shared rack/AZ metadata (BGP ASN, rack subnet, NTP servers) updates once on a parent `TopologyNode` and propagates downward immediately to every descendant machine.
- Multi-NIC bare-metal servers and cloud instances resolve deterministically from any registered identifier on `GET /machineconfig`.
- Operators can target machines purely by label selectors with zero topology nodes, or pre-define only high-level nodes (`site`, `cab-pair`) and let enrichers auto-vivify leaves (`cabinet`).
