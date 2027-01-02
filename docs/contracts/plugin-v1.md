# Contract: External Plugin Services (`sigils.plugin.v1`)

- Package: `proto/sigils/plugin/v1/enricher.proto`, `proto/sigils/plugin/v1/executor.proto`
- Execution modes:
  - **Built-in (in-process):** zero-SDK implementations shipped in the `sigils` binary (the `local` executor per `S-0008 R2`, plus stdlib-only enrichers such as generic HTTP/webhook, static YAML/file, and DNS).
  - **Local plugin binary (subprocess):** standalone executable spawned by Sigils speaking `sigils.plugin.v1` ConnectRPC/gRPC over a local Unix domain socket.
  - **Remote service:** ConnectRPC / gRPC over TLS 1.3 + hybrid PQC (`S-0002 R1`) with mTLS or scoped Bearer token authentication.
- Governing rules: `S-0002 R1`, `S-0002 R4`, `S-0003 R3`, `S-0008 R1`, `S-0008 R2`, `S-0008 R3`

> Living contract. Additive changes only within `sigils.plugin.v1` (`S-0003 R3`).
> Sigils core MUST NOT import external provider SDKs (cloud providers, CMDBs, Temporal) (`S-0008 R1`).

## 1. `EnricherPluginService` (`enricher.proto`)

Invoked by the Sigils `Enricher` router in configured order across built-in lightweight enrichers, local plugin binaries, and remote services (e.g., `cloud-enricher` → `cmdb-enricher`, or a Temporal workflow chaining both).

### `Enrich(EnrichRequest) returns (EnrichResponse)`

- **Request:**
  - `machine_id`, `name`, `fqdn`, `provider_type`
  - `identifiers[]` (`kind`, `value`)
  - `existing_facts_json` (prior enricher output in the chain)
  - `existing_topology_path[]`
- **Response:**
  - Either synchronous enrichment payload:
    - `discovered_identifiers[]` (e.g., `instance_id`, `provider_id`, multi-NIC `mac`, `cmdb_device_id`, `serial`)
    - `facts_patch_json` (merged into `Machine.facts_json` — never touches `manual_labels` — `S-0004 R3`)
    - `topology_path[]` (ordered `(kind, name, external_id, metadata_json)` passed to `EnsureTopologyPath` — `S-0004 R1`)
    - `secondary_topology_refs[]`
    - `suggested_auto_labels` (merged before CEL `LabelRule` evaluation)
    - `management_address` (if discovered)
  - Or async handoff:
    - `async_operation_id` (when backed by a durable Temporal workflow that will call `MachineService.UpsertMachine` / `OperationsService.ReportOperationProgress` on completion)

## 2. `ExecutorPluginService` (`executor.proto`)

Implemented in-process (`local` executor inside Sigils core — `S-0008 R2`), as a standalone local plugin binary (Unix domain socket), or remotely over ConnectRPC/gRPC (e.g., Temporal workflow bridge).

### Zero Root-Secret Leakage Boundary (`S-0008 R3`)

- `StartOperationRequest` carries **ONLY IDs and operational intent** — **NEVER** `secrets.Bundle`, raw CA private keys, or cluster secrets.
- Remote workers authenticate back to Sigils Control Plane (`:9090`) using mTLS or a tightly scoped service token to:
  1. Fetch rendered machine config via `ConfigService.RenderMachineConfig`.
  2. Mint short-lived (default 5m) ephemeral Talos/K8s client certs in memory only via `CredentialService.MintTalosConfig` / `MintKubeconfig` (`S-0002 R4`).
  3. Report step transitions, `applied_config_hash`, `observed_talos_version`, `observed_k8s_version`, and `observed_schematic_id` via `OperationsService.ReportOperationProgress`.

### RPCs

- **`StartOperation(StartOperationRequest) returns (StartOperationResponse)`**
  - Request fields: `operation_id`, `kind` (`APPLY_CONFIG` | `BOOTSTRAP_CLUSTER` | `DECOMMISSION_MACHINE` | `MOVE_MACHINE` | `UPGRADE_TALOS` | `UPGRADE_KUBERNETES` | `REPROVISION`), `cluster_id`, `machine_ids[]`, `desired_config_hash`, `apply_mode` (`NO_REBOOT` | `AUTO` | `STAGED` | `REBOOT` | `TRY`), `try_timeout_seconds`, `insecure_maintenance_mode`, `dry_run`, `failure_domain_kind`, `target_version`, `callback_endpoint`, `max_concurrency_per_domain`, `wipe_system_labels` (`REPROVISION` only: the Talos system partitions to wipe, never user volumes or non-system disks, `S-0015 R8`; executors that do not implement `REPROVISION` fail it and the rollout pauses). Rollout waves arrive as ordinary `UPGRADE_TALOS` / `UPGRADE_KUBERNETES` operations whose `machine_ids` are exactly the wave and whose `progress.upgrade_targets` carry the resolved per-machine installer for the current hop; executors must upgrade exactly those machines and never compute topology, version, hop, or artifact policy (`S-0015 R3`).
  - Response fields: `external_execution_id` (e.g., Temporal `workflow_id`), `external_run_id`, `accepted_at`.
- **`GetOperationStatus(GetOperationStatusRequest) returns (OperationStatus)`**
  - Returns current state (`PENDING` | `RUNNING` | `WAITING_APPROVAL` | `SUCCEEDED` | `FAILED` | `CANCELLED`), per-machine step statuses, and error detail.
- **`CancelOperation(CancelOperationRequest) returns (OperationStatus)`**
  - Requests graceful cancellation of the in-flight execution.
- **`WatchOperation(WatchOperationRequest) returns (stream OperationEvent)`**
  - Server-streaming progress events (step start, DryRun result, apply status, etcd/node health check, completion).

## Changelog

| Date | Change |
|------|--------|
| 2026-12-26 | Initial `sigils.plugin.v1` contract |
