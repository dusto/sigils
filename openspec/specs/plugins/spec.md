# Specification: plugins

## Requirements

### Requirement: EnricherPluginService built-in and external plugin contract
The system SHALL invoke configured enricher plugins in order — supporting zero-SDK
built-in enrichers (HTTP/webhook, static file, DNS) as well as external plugin
binaries (spawned locally over a Unix domain socket or connected remotely via
ConnectRPC/gRPC) implementing `sigils.plugin.v1.EnricherPluginService.Enrich` without
importing external provider SDKs into Sigils core — applying returned
`discovered_identifiers`, `facts_patch_json`, `topology_path` (via
`EnsureTopologyPath`), and `suggested_auto_labels` (followed by CEL `LabelRule`s)
without overwriting `manual_labels`. (Constrained by: `S-0004 R1`, `S-0004 R3`, `S-0008 R1`, `S-0008 R2`)

#### Scenario: Chained enricher execution
- **WHEN** `EnrichMachine` runs with `cloud-enricher` followed by `cmdb-enricher`
- **THEN** `cmdb-enricher` receives identifiers and facts discovered by `cloud-enricher` and the final merged facts and auto-vivified topology are persisted transactionally

#### Scenario: Async enricher handoff
- **WHEN** an enricher plugin returns an `async_operation_id`
- **THEN** Sigils records the pending enrichment operation and leaves the machine in `pending_enrichment` until completion

### Requirement: ExecutorPluginService remote contract and progress callback
The system SHALL dispatch live node operations through
`sigils.plugin.v1.ExecutorPluginService` (`StartOperation`, `GetOperationStatus`,
`CancelOperation`, `WatchOperation`) passing only IDs and intent — never
`secrets.Bundle` or CA private keys — and SHALL accept progress updates via
`OperationsService.ReportOperationProgress`.
(Constrained by: `S-0008 R1`, `S-0008 R3`)

#### Scenario: Zero root-secret payload verification
- **WHEN** Sigils calls `ExecutorPluginService.StartOperation` for an `APPLY_CONFIG` or `MOVE_MACHINE` operation
- **THEN** the request contains `operation_id`, `cluster_id`, `machine_ids`, `desired_config_hash`, and `apply_mode`, and contains zero private keys or `secrets.Bundle` bytes

#### Scenario: Remote worker reports completion
- **WHEN** a remote executor reports step completion via `OperationsService.ReportOperationProgress`
- **THEN** Sigils updates `operations` state and the machine's `applied_config_hash`, `observed_talos_version`, `observed_k8s_version`, and `sync_status`, and streams the event to active `WatchOperation` subscribers

### Requirement: Reference Temporal Executor Bridge with zero root-secret leakage
The reference Temporal executor plugin SHALL implement
`sigils.plugin.v1.ExecutorPluginService` outside Sigils core's module graph, run
durable workflows for node reconciliation, moves, decommissioning, and rolling
upgrades, authenticate back to Sigils via mTLS or scoped service token, mint 5-minute
ephemeral certs in activity memory only, and NEVER store `secrets.Bundle`, CA keys, or
client private keys in Temporal workflow inputs or event history.
(Constrained by: `S-0002 R1`, `S-0002 R4`, `S-0008 R1`, `S-0008 R3`)

#### Scenario: Workflow history contains zero secret material
- **WHEN** a Temporal `ApplyMachineConfig` or `UpgradeTalos` workflow completes
- **THEN** inspecting the Temporal workflow history shows only opaque IDs, config hashes, and step states — zero private keys or `secrets.Bundle` bytes

#### Scenario: Activity re-mints expired ephemeral cert after retry
- **WHEN** a bare-metal reboot wait exceeds 5 minutes and a follow-up activity runs
- **THEN** the activity mints a fresh 5-minute ephemeral cert from `CredentialService` in memory without failing on an expired cert

#### Scenario: Remote executor refuses control-plane move destination before reset
- **WHEN** `MoveMachine` targets a `controlplane` destination while a remote executor is configured
- **THEN** Sigils core and the Temporal executor reject the move before issuing `EtcdLeave` or `Reset` so control-plane issuing CA private keys never leave the trusted core boundary (`S-0008 R3`) and the node is never stranded in Maintenance Mode

### Requirement: Reference Cloud Instance and CMDB Enricher plugins
The reference cloud instance and CMDB enricher plugins SHALL ship as standalone
plugin binaries implementing `sigils.plugin.v1.EnricherPluginService` outside Sigils
core's module graph (runnable locally over a Unix domain socket or remotely over
gRPC), resolving allocated bare-metal/VM identifiers, multi-NIC MACs,
hardware/network facts, and `site → cab-pair → cabinet` or
`region → availability-zone` topology paths.
(Constrained by: `S-0004 R1`, `S-0004 R2`, `S-0004 R3`, `S-0008 R1`)

#### Scenario: Chained cloud instance to CMDB enrichment
- **WHEN** a newly allocated cloud instance is enriched through `cloud-enricher` followed by `cmdb-enricher`
- **THEN** `provider_id`, multi-NIC `mac` addresses, `cmdb_device_id`, bond/VLAN/BGP `facts`, and `site → cab-pair → cabinet` placement are populated while `manual_labels` remain untouched
