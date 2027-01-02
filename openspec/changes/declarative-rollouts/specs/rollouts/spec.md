## ADDED Requirements

### Requirement: Desired and observed state are separate
The system SHALL treat `Cluster.talos_version`, `Cluster.kubernetes_version`, `Cluster.rollout_policy_id`,
`MachinePool.rollout_policy_id`, and `SchematicRule` fields as desired state written only through the API, and SHALL
record observed state (`observed_talos_version`, `observed_k8s_version`, `observed_schematic_id`, `health`,
`last_seen_at`), drift, holds, and rollout progress in Sigils-owned fields. Finished upgrades SHALL change only
observed fields. A moving global default SHALL NOT change an existing cluster's desired versions.
(Constrained by: `S-0015 R1`, `S-0014 R4`)

#### Scenario: A finished upgrade records observed state only
- **WHEN** an upgrade of every machine to Talos `v1.14.9` succeeds
- **THEN** each machine's `observed_talos_version` is `v1.14.9` and `cluster.talos_version` keeps the value last applied through the API

#### Scenario: A latest-mode default moves after sync
- **WHEN** the default is `latest` and a sync adds a newer supported Talos release
- **THEN** existing clusters keep their desired versions and no rollout is created

### Requirement: One active rollout per cluster
The system SHALL allow at most one non-terminal rollout per cluster, enforced by a partial unique index shared by
declarative and imperative paths. `blocked` and `paused` rollouts SHALL keep holding the lock.
(Constrained by: `S-0015 R2`, `S-0001 R2`)

#### Scenario: Concurrent create
- **WHEN** two replicas try to create a rollout for the same cluster at the same time
- **THEN** exactly one succeeds and the other observes `ErrAlreadyExists`

### Requirement: Rollout controller
The system SHALL run a rollout controller inside the reconcile loop that detects drift, creates rollouts when the
effective trigger is not `manual` (or after `ApproveRollout`), waits for maintenance windows before starting a new
wave or hop chain, re-plans from fresh observed state before every wave, dispatches each wave as `UPGRADE_TALOS` or
`UPGRADE_KUBERNETES` operations with explicit `machine_ids` and per-machine targets, verifies health, soaks, and
advances. It SHALL enter `blocked(reason)` when no valid wave exists and resume automatically; enter
`aborted(canary_failed)` only when every failed canary is verified back on its previous version and schematic and
healthy; otherwise enter `paused(canary_unrecovered)`; and enter `paused(wave_failed)` when a later wave fails. An
aborted target SHALL be suppressed until desired changes or `RetryRollout`. A desired change SHALL supersede the
active rollout after its in-flight wave. Each rollout SHALL be driven by one lease holder, and the controller SHALL
re-check budgets and the etcd margin against observed state while a wave is in flight, pausing with
`safety_violation` on a breach.
(Constrained by: `S-0015 R2`, `S-0015 R3`, `S-0015 R4`, `S-0015 R5`, `S-0008 R2`, `S-0008 R3`, `S-0013 R1`)

#### Scenario: Automatic rollout after an IaC apply
- **WHEN** a cluster with an `auto` policy has its desired Talos version raised by `UpdateCluster`
- **THEN** a rollout is created on the next tick and its first wave is dispatched without any imperative command

#### Scenario: Canary falls back
- **WHEN** the canary's upgrade fails after all retries and the machine reports its previous version and schematic and is healthy
- **THEN** the rollout is `aborted(canary_failed)` and the target is suppressed

#### Scenario: Blocked then resumed
- **WHEN** a rollout is `blocked(budget)` because a rack already has an unreachable machine and that machine recovers
- **THEN** the next tick plans a wave and the rollout returns to `progressing`

### Requirement: Rollout metrics
The system SHALL export the rollout, drift, health, and controller metrics listed in the design on the metrics
listener, never using machine, topology node, rollout, operation, or extension identifiers as labels, and
`sigils_rollout_safety_violations_total` SHALL stay `0` in correct operation.
(Constrained by: `S-0015 R4`, `S-0003 R2`)

#### Scenario: Metric cardinality
- **WHEN** a rollout upgrades 100 machines
- **THEN** no rollout metric series carries a machine or rollout identifier label
