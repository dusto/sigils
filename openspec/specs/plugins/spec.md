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
