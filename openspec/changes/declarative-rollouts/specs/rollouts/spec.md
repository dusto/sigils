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

### Requirement: Rollout policies
The system SHALL expose `RolloutPolicy` resources (`trigger` = `manual` | `auto` | `maintenance_window`, maintenance
windows, control-plane limits, worker budget and nested topology levels, `unplaced` handling, canary, soaks, health
timeout, retry limits, and `catchup`) that can be attached to a cluster and overridden per `MachinePool`. Policies
SHALL carry no version fields. A cluster without a policy SHALL use the built-in default policy (`trigger = manual`).
(Constrained by: `S-0004 R1`, `S-0014 R1`, `S-0012 R1`, `S-0009 R3`)

#### Scenario: Policy with a version field is rejected
- **WHEN** `CreateRolloutPolicy` is called with a spec that contains `talos_version`
- **THEN** the call fails with `CodeInvalidArgument` and nothing is stored

### Requirement: Deterministic rollout planning
The system SHALL compute rollout plans with a pure planner shared by dry runs, the controller, and imperative
upgrades. A plan SHALL contain ordered waves (`canary`, `control_plane`, `workers`), per-machine hop chains, skipped
machines with reasons, and violations (`blocking` | `warning`) returned as data. Control-plane machines SHALL be
planned one per wave and never share a wave with workers. Worker waves SHALL respect the cluster-wide
`max_unavailable`, every level's `max_concurrent`, `max_concurrent_per_parent`, and `max_unavailable_per_node`, with
machines that are already unhealthy or unreachable counting against each budget. Failure domains SHALL come from a
machine's primary topology ancestry, grouped by `TopologyNode.id`. `RolloutService.PlanRollout` SHALL return the
plan without changing state and accept hypothetical targets or policies.
(Constrained by: `S-0015 R3`, `S-0015 R4`, `S-0015 R6`, `S-0015 R7`, `S-0004 R1`, `S-0011 R1`)

#### Scenario: Nested limits
- **WHEN** a policy allows one site at a time, two racks per site, and one machine per rack, and the cluster has workers in 2 sites × 3 racks × 2 machines
- **THEN** the first worker wave contains exactly two machines from two different racks of the first site

#### Scenario: Pre-existing unavailability consumes the budget
- **WHEN** rack `r07` allows one unavailable machine and already has one unreachable machine
- **THEN** no other machine of `r07` is planned and a blocking `budget` violation names rack `r07`

#### Scenario: Unplaced machine with `unplaced: block`
- **WHEN** a worker has no ancestor of a listed level kind and the policy sets `unplaced: block`
- **THEN** the plan has a blocking `unplaced` violation naming the machine

#### Scenario: Legacy failure-domain request
- **WHEN** `UpgradeTalos` sets `failure_domain_kind = "cab-pair"` without a policy
- **THEN** the plan uses a single level `{kind: cab-pair, max_concurrent: 1, max_unavailable_per_node: max(1, max_concurrency_per_domain)}` and produces one wave per cab-pair, in the same order as before

### Requirement: Per-machine path checks and catch-up hops
The system SHALL check every Talos upgrade step against `S-0014 R2` from the machine's own observed version. A
machine more than one minor behind the target SHALL be planned as a hop chain through the newest known release of
each intermediate minor, each hop passing the SDK upgrade and pair checks, and SHALL hold one budget slot for the
whole chain. Mid-chain workers SHALL render the newest known Kubernetes version that is supported with the hop's Talos
and not newer than the cluster's observed Kubernetes version. A control-plane hop that cannot run the cluster's
Kubernetes version SHALL pause the rollout (`cp_catchup_incompatible`). A machine ahead of the target by more than one
minor SHALL be skipped (`version_check:downgrade`).
(Constrained by: `S-0015 R6`, `S-0014 R1`, `S-0014 R2`)

#### Scenario: Worker two minors behind
- **WHEN** a worker observes Talos `v1.12.4`, the target is `v1.14.9`, and the inventory knows `v1.13.5`
- **THEN** the plan lists the chain `v1.13.5 → v1.14.9` for that worker in a single wave slot

#### Scenario: No intermediate release known
- **WHEN** the inventory knows no `v1.13` release
- **THEN** the plan has a blocking `no_intermediate_release` violation for that worker

### Requirement: Extension and overlay availability gate
The system SHALL block a Talos upgrade step unless every extension and overlay required by the machine's resolved
`SchematicRule` is recorded for that step's release. A release with `artifacts_synced_at` and a missing artifact
SHALL produce a blocking `missing_extension` violation; a release without artifact data SHALL produce a blocking
`extension_data_missing` violation and trigger a targeted artifact fetch. Machines whose rule requires nothing SHALL
skip the gate. The gate SHALL NOT change version support.
(Constrained by: `S-0015 R7`, `S-0014 R1`)

#### Scenario: Extension not published for the target
- **WHEN** a worker's rule requires `siderolabs/nvidia-container-toolkit` and the synced artifacts for `v1.14.9` do not list it
- **THEN** the plan has a blocking `missing_extension` violation naming the machine, the extension, and `v1.14.9`, and no wave is dispatched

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
