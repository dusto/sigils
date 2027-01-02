# Specification: rollouts

## Requirements

### Requirement: Rollout policies
The system SHALL expose `RolloutPolicy` resources (`trigger` = `manual` | `auto` | `maintenance_window`, maintenance
windows, control-plane limits, worker budget and nested topology levels, `unplaced` handling, canary, soaks, health
timeout, retry limits, and `catchup`) in JSON or YAML, validated strictly (unknown fields rejected), that can be attached
to a cluster and overridden per `MachinePool` for machine-level knobs (`catchup`). Policies SHALL carry no version
fields. A cluster without a policy SHALL use the built-in default policy (`trigger = manual`, one control plane and one
worker at a time). A policy attached to a cluster or pool SHALL NOT be deletable.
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
machine's primary topology ancestry, grouped by `TopologyNode.id`; a level node that has started stays active until its
machines finish, so "one site at a time" completes a site first. When both versions change, the SDK-derived order
decides which rollout runs first. `RolloutService.PlanRollout` SHALL return the plan without changing state and accept
hypothetical targets, an existing or inline policy, or the legacy `failure_domain_kind` mapping, and
`sigils_rollout_planner_duration_seconds` SHALL record planner cost.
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
