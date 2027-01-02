# Specification: state-migration

## Requirements

### Requirement: Logical state export and import
The system SHALL expose `StateService.ExportState` and `StateService.ImportState` to
serialize and transactionally restore all clusters (with PQC envelope-encrypted
`secrets.Bundle`), topology, machines, identifiers, pools, patches, bindings, label
rules, schematic rules (with their required extensions and overlay), access policies, manual releases and
their recorded artifacts, any pinned version default, rollout policies (and their cluster and pool
attachments), and rollout holds across storage backends. The target keeps its local seed, sync history and
discovered releases, and rebuilds rollout history, machine health, drift, and suppressed targets. Importing a
different pin over an existing pin, or a rollout policy whose name already exists, SHALL report a conflict.
(Constrained by: `S-0001 R4`, `S-0002 R2`, `S-0002 R3`, `S-0007 R3`, `S-0014 R3`, `S-0014 R4`, `S-0015 R1`)

#### Scenario: Import a version policy
- **WHEN** the snapshot contains a manual release and a pinned default and the target uses `latest`
- **THEN** the target adopts the pin and reports its validity against the target SDK after commit, without changing existing cluster versions

#### Scenario: Import rollout policies and holds
- **WHEN** a snapshot with a rollout policy attached to a cluster, an active hold, a paused rollout, and machine health is imported
- **THEN** the target has the policy, the attachment, and the hold, and no rollout rows, machine health, or drift

#### Scenario: Cross-key state migration import
- **WHEN** Server A exports state and Server B (using a different `KeyManager` master key) runs `ImportState`
- **THEN** every cluster's `secrets.Bundle` is re-encrypted under Server B's `KeyManager` inside a single transaction and renders identical `desired_config_hash` values for all machines

#### Scenario: Dry-run conflict detection
- **WHEN** `ImportState` is called with `dry_run = true` against a target containing conflicting names or identifiers
- **THEN** a conflict report is returned and zero rows are written to the target database

### Requirement: Master key rotation RPC
The system SHALL expose `StateService.RotateMasterKey` to re-wrap stored cluster DEKs
under a newly activated `KeyManager` key ID without downtime.
(Constrained by: `S-0002 R2`)

#### Scenario: Rotate key via RPC
- **WHEN** an authorized operator calls `StateService.RotateMasterKey`
- **THEN** all persisted cluster envelopes are updated to the new `key_id` and subsequent renders succeed without accessing the retired key
