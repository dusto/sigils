# Specification: reconciliation

## Requirements

### Requirement: Built-in local ExecutorPluginService implementation
The system SHALL ship an in-process `local` executor implementing
`ExecutorPluginService` (`ApplyMachineConfig`, `BootstrapCluster`,
`DecommissionMachine`, `MoveMachine`) so Day-0 bootstrap and homelab deployments
operate without an external orchestrator.
(Constrained by: `S-0007 R2`, `S-0008 R2`, `S-0008 R3`)

#### Scenario: Outbound Maintenance Mode provisioning
- **WHEN** `ApplyMachineConfig` is invoked with `insecure_maintenance_mode = true` against a node booted in Talos Maintenance Mode
- **THEN** the local executor connects outbound to `management_address:50000`, pushes the rendered multi-doc config, and updates `applied_config_hash` and `sync_status = "in_sync"`

#### Scenario: Successful apply records the applied hash as desired
- **WHEN** an executor reports a non-dry-run per-machine `SUCCEEDED` with `applied_config_hash` (for example from `ReconcileCluster` after label edits)
- **THEN** the machine's `desired_config_hash` is set to the applied hash only when it still matches the configuration rendered from current inputs inside the completion transaction (otherwise the machine is marked `out_of_sync` with the current desired hash rather than restoring an obsolete hash as `in_sync`); dry runs record neither hash, a persistent monotonic per-machine `operation_generation` counter (checked in O(1) without scanning operation history, captured across `ReconcileCluster`, `UpgradeTalos`, and `UpgradeKubernetes`, treating pre-migration operations without recorded generations as generation `0`, and advancing across claims, terminal releases, and cluster reassignments) plus cluster-membership validation, pinned management-endpoint validation (pinned at dispatch for `MoveMachine` and `DecommissionMachine`, and when an operation first claims the machine for every other operation), committed-destination checks for `MoveMachine` completions, rejection of claims or completions for deleted machines, and durable `applying_owner` guards prevent any stale or duplicate callback (including observation-only reports, configuration reverts, selector-driven reassignments, reconciliations dispatched mid-move, and terminal failures such as failed moves) from mutating `applied_config_hash`, `desired_config_hash`, `sync_status`, or observed versions/schematics; boot HTTP config delivery verifies membership and updates `bootstrap_applied` transactionally, rerendering or aborting delivery rather than serving obsolete cluster YAML when membership changes concurrently and never rolling back concurrent ownership claims or generation advances; destructive operations (`MoveMachine`, `DecommissionMachine`) validate prerequisites and require exclusive ownership before beginning (and `DecommissionMachine` rejects unassigned or unaddressable machines before claiming ownership, fails closed if dispatch metadata or pinned `management_address` cannot be retrieved, and revalidates ownership, generation, cluster membership, `S-0005 R3` lock restrictions, and pinned `management_address` before reset, after reset, and inside the completion callback transaction so stale endpoints are never reset or marked `in_sync`); core accepts `RUNNING` claims and `SUCCEEDED` completions for `MoveMachine` and `DecommissionMachine` only while the operation still owns the machine and the `S-0005 R3` restrictions still hold under the force flag recorded at dispatch, and Temporal move and decommission activities refuse terminal operations and obtain that fresh claim before any destructive reset; `UpgradeKubernetes` completes only after every machine that reported per-machine progress finishes (machines that never reported are exempt), so no machine is left `applying` under a terminal operation; local `MoveMachine` fails closed before reset when its dispatch metadata (destination, requested labels, force flag, pinned endpoint) cannot be retrieved, and synchronizes the operation's `operation_generation` and `membership_committed` state transactionally during membership transition (including label-based moves) and Temporal `MoveMachine` validates both the pinned endpoint and planned destination cluster/role before pushing destination YAML; the local executor acquires ownership (`RUNNING`) before rendering, revalidates ownership, generation, cluster membership, and management endpoint before and after apply (failing cleanly without panicking on concurrent deletion, reassignment, endpoint drift, or post-apply render/validation failures); and routine background drift sweeps or subsequent label edits do not interrupt an active cluster reconciliation that freshly renders and applies the latest configuration

#### Scenario: Apply records the rendered versions, not desired
- **WHEN** a config is applied (by the local executor or the reconcile controller) after the cluster's desired Talos and Kubernetes versions were raised but before any upgrade
- **THEN** the machine's `observed_k8s_version` is the Kubernetes version the config was rendered with, and its `observed_talos_version` is kept (it is seeded from the rendered version only when nothing was observed yet); the cluster's desired versions are never reported as observed (`S-0015 R1`)

#### Scenario: In-place MoveMachine without compute reprovisioning
- **WHEN** `MoveMachine` targets an unlocked `managed_by = "sigils"` machine
- **THEN** the executor pins the verified `management_address` throughout reset, maintenance verification, membership commit, and destination apply (aborting if the endpoint drifts), revalidates `S-0005 R3` ownership restrictions (`cluster_locked` / `managed_by`) before destructive execution and inside the membership commit transaction, verifies that label-based membership reconciliation resolves to the exact destination cluster and role planned by the operation (rolling back if secondary labels drifted), and pushes the destination cluster's config outbound to the pinned endpoint

#### Scenario: Reject MoveMachine on Terraform-owned machine without force
- **WHEN** `MoveMachine` targets a machine with `managed_by = "terraform"` and `force = false` (or `cluster_locked = true` is set before destructive execution or membership commitment)
- **THEN** the operation is rejected with `CodeFailedPrecondition` (`S-0005 R3`) and no destructive reset or membership transition occurs

### Requirement: Machine sync state machine and reconcile policies
The system SHALL track per-machine `sync_status` (`pending_bootstrap`,
`bootstrap_applied`, `out_of_sync`, `applying`, `in_sync`, `apply_failed`) and enforce
configurable `reconcile_policy` (`manual`, `auto_post_bootstrap`, `auto_no_reboot`,
`auto`), using Talos `DryRun` pre-checks and `TRY` rollback timeouts when requested.
(Constrained by: `S-0008 R2`)

#### Scenario: Auto post-bootstrap Stage-2 apply
- **WHEN** a cluster uses `reconcile_policy = "auto_post_bootstrap"` and a `bootstrap_applied` machine finishes enrichment and becomes reachable on `apid:50000`
- **THEN** the reconciler automatically pushes the Stage-2 full config and transitions the machine to `in_sync`; transient Stage-2 failures preserve `bootstrap_applied` for automatic retry, while unrelated `apply_failed` machines (e.g. failed upgrades) are never auto-applied

#### Scenario: Auto no-reboot gates reboot-requiring changes and address drift
- **WHEN** a cluster uses `reconcile_policy = "auto_no_reboot"` and Talos `DryRun` reports that a config diff requires a reboot, or `management_address` changes concurrently before or during apply
- **THEN** the reconciler leaves the machine `out_of_sync` without rebooting or marking a different management endpoint `in_sync`

#### Scenario: Auto no-reboot applies live-applicable changes
- **WHEN** a cluster uses `reconcile_policy = "auto_no_reboot"` and Talos `DryRun` reports `Applied configuration without a reboot` (Talos `v1.14+` resolves `AUTO` to `NO_REBOOT`)
- **THEN** the reconciler applies the config with `NO_REBOOT` and transitions the machine to `in_sync`; only `STAGED`/`REBOOT` modes or details that explicitly require a reboot gate the apply

#### Scenario: Lease-based applying recovery and crashed local executor cleanup
- **WHEN** an in-flight reconciliation is cancelled, a controller crashes mid-apply, an operation is interrupted before execution ID attachment (`PENDING` with empty `external_execution_id`), or a local executor crashes leaving a `RUNNING` `local-*` operation
- **THEN** every `applying` claim records durable `applying_owner` ownership (`op:<id>` or `reconcile:<claim-id>`) so only the owning operation or claim can release it (preventing expired or unrelated failed operations from clearing a newer live apply); cancellation immediately restores the pre-apply status; lease-aged recovery (`staleApplyingTimeout`, with in-flight heartbeats preventing a second server or controller from disturbing active applies or live `local-*` operations) recovers orphaned `applying` machines without being blocked by earlier dry runs; expired orphaned `local-*` or confirmed-missing (`CodeNotFound`) unattached `PENDING` operations transition to `FAILED` while transient remote polling errors leave live operations running and dry-run recovery leaves machine state untouched

### Requirement: Talos-only health observer
The system SHALL periodically probe every assigned machine with a management address over apid, in every executor
mode, with short-lived read-only credentials, and record `health` (`healthy` when apid, machined, etcd on control
planes, and kubelet when present are running and healthy; `degraded` when reachable but not; `unreachable` when the
probe fails; `unknown` before the first probe), `last_seen_at` (the last reachable probe), and
`observed_talos_version`, without any Kubernetes API dependency. It SHALL export `sigils_health_probes_total{result}`,
`sigils_health_probe_duration_seconds`, and scrape-time gauges `sigils_machine_health_machines{cluster,state}`,
`sigils_machine_health_oldest_observation_seconds{cluster}`, and `sigils_etcd_quorum_margin{cluster}` that read the
store through a 15s cache so every replica reports the same values.
(Constrained by: `S-0008 R1`, `S-0015 R1`, `S-0015 R4`, `S-0003 R2`)

#### Scenario: Unreachable machine
- **WHEN** a machine's apid does not answer within the probe timeout
- **THEN** its health becomes `unreachable` and `last_seen_at` keeps the last successful probe time

#### Scenario: Degraded but reachable
- **WHEN** a worker answers apid but its kubelet service is unhealthy
- **THEN** its health becomes `degraded`, `last_seen_at` is the probe time, and its observed Talos version is still recorded
