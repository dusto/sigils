# Declarative, topology-aware rollouts (living design)

How Sigils reconciles observed state toward the desired versions that GitOps, Terraform, or Pulumi
apply through the API (`S-0015 R1`–`R8`), on top of the SDK-derived version matrix
([`version-matrix.md`](version-matrix.md), `S-0014 R1`–`R4`). Operator guide:
[`../operations/rollouts.md`](../operations/rollouts.md).

## Desired vs observed

| State | Owner | Where |
|---|---|---|
| `Cluster.talos_version`, `kubernetes_version`, `rollout_policy_id`; `MachinePool.rollout_policy_id`; `SchematicRule` (including required `extensions` / `overlay`) | API caller (IaC) | IaC-owned rows |
| `observed_talos_version`, `observed_k8s_version`, `observed_schematic_id` | Sigils | `machines` |
| `health`, `last_seen_at`, `probed_at`, `catchup_k8s_version` | Sigils | `machine_status` |
| `drift_since` per kind, rollout `hold` | Sigils / operator | `cluster_status` |
| Rollouts, suppressed targets | Sigils | `rollouts`, `rollout_suppressions` |

- Sigils never writes desired fields (`S-0015 R1`). Finished upgrades record observed versions only:
  per-machine reports for Talos, and `observed_k8s_version` on every covered machine after
  `upgrade-k8s`. Applying a config records the versions it was rendered with (Kubernetes always,
  Talos only before anything was observed).
- The global default version pair is used only when a cluster is created.
- `GetCluster` exposes a read-only `rollout_status`: observed versions, drift kinds and
  `drift_since`, `target_suppressed:<rollout_id>`, the active rollout, and any hold.

## Render contract

Stage 0 (`S-0006 R1`) renders each persisted machine against its own observed Talos version and the
cluster's observed Kubernetes version (the lowest `observed_k8s_version` across control planes), or
the machine's `catchup_k8s_version` while it is mid-chain. It falls back to desired only when nothing
has been observed (bootstrap, pool, and never-observed machines). The rendered Talos version must parse
and stay within the SDK ceiling (`S-0014 R3`); it is never silently replaced by desired. A desired edit
therefore never changes a node's render contract or kubelet image before the node is upgraded.

## Edit gates (`UpdateCluster`, `SchematicRule` writes)

- The pair is resolved and SDK-checked as before (`S-0014 R1`, `R3`).
- With machines assigned, each changed component is path-checked from the **lowest observed** version
  (machines more than one minor behind the current desired Talos are being caught up and are
  excluded), and when both change an SDK-valid order must exist (`S-0014 R2`, `S-0015 R6`).
- Edits are accepted while a rollout or upgrade runs; the controller supersedes the active rollout.
- A Talos target (or a changed rule requirement) is rejected with `FailedPrecondition`
  (`missing_extension`) when recorded artifact data proves a required extension or overlay absent.
  Releases with no artifact data are accepted here and block at plan time (`S-0015 R7`).

## Rollout policies

`RolloutPolicy` specs (JSON or YAML, strictly validated, never containing version fields) carry:
`trigger` (`manual` | `auto` | `maintenance_window` with RRULE `FREQ=DAILY|WEEKLY;BYDAY=…` windows),
`control_plane` (`max_unavailable` capped at 1, `soak`), `workers` (`max_unavailable` count or
percentage, nested `levels` of `{kind, max_concurrent, max_concurrent_per_parent,
max_unavailable_per_node}` matched against `TopologyNode.kind`, `unplaced: serial | block |
default-domain`), `canary` (`selector.topology_path`, `labels`, `count`; `soak`), `soak_between_waves`,
`health` (Talos-only), `failure` (`max_attempts_per_machine`, `backoff`), and `catchup`
(`reprovision`, `reprovision_mode`, `require_approval`). Clusters without a policy use the default
(`manual`, one control plane and one worker at a time). A pool's policy overrides machine-level knobs
(`catchup`) for its machines; wave and budget limits always come from the cluster's policy.

The legacy `UpgradeTalos` `failure_domain_kind` / `max_concurrency_per_domain` map to
`workers.levels: [{kind, max_concurrent: 1, max_unavailable_per_node: max(1, n)}]`,
`unplaced: default-domain`, one attempt, no canary or soak.

## Planner (`internal/rollout/plan.go`, pure)

Inputs: machines with observed versions, health, primary topology ancestry, labels, resolved desired
schematic and artifact requirements; the policy; targets; progress (done, in flight, skipped, canary
done); known releases; artifact data per release; an SDK checker. Output: waves (`canary`,
`control_plane`, `workers`, or one `cluster` step for Kubernetes), per-machine hop chains, skipped
machines, and violations (`blocking` | `warning` | `info`) as data.

1. Machines already at the target (and on their desired schematic) are dropped; over-ahead machines
   are skipped (`version_check:downgrade`).
2. Hop chains: one-minor hops through the newest known release of each intermediate minor, each
   checked by the SDK with the pair it renders. Intermediate worker hops that cannot run the
   cluster's Kubernetes render the newest known older Kubernetes they support (kubelets may lag the
   apiserver); control planes must always run the cluster's version (`cp_catchup_incompatible`).
3. The extension/overlay gate runs for every hop. `version_check`, `above_ceiling`,
   `no_intermediate_release`, `missing_extension`, and `extension_data_missing` block the whole plan
   before the canary.
4. Canary first (one-hop machines preferred), then control planes one per wave behind the etcd
   margin, then workers.
5. Workers fill waves greedily under the cluster budget and every level's limits. Pre-existing
   unavailability (down or in flight) counts against each budget; an already-down machine costs no
   extra budget. A level node that has started stays active until its machines finish, so "one site
   at a time" completes a site first.
6. Deterministic order: primary topology path, then name.

## Controller (`internal/rollout/controller.go`)

Runs after every local reconcile sweep (sharing its interval and `reconcile.disabled`), or in its own
loop at the same interval with a remote executor. Per cluster and tick:

1. Detect drift (Talos, schematic, Kubernetes) and maintain `drift_since`; expire holds whose desired
   state changed.
2. Without an active rollout, create one when the trigger is not `manual` (manual rollouts wait for
   `ApproveRollout`), no hold is active, and the target is not suppressed. The SDK order picks the
   kind when both versions drift (`upgrade_other_first` semantics).
3. Under a per-rollout lease (`ClaimRolloutLease`, TTL 2m), collect finished operations, supersede on
   desired change once nothing is in flight, gate on maintenance windows (no new wave or chain starts
   outside one), re-plan from fresh state, and dispatch the next wave as ordinary `UPGRADE_TALOS` /
   `UPGRADE_KUBERNETES` operations with explicit `machine_ids` and per-hop targets (`S-0015 R3`).
4. A catch-up machine keeps its slot for its whole chain and gets its next hop only once healthy on
   the previous one and `in_sync` with its re-rendered config.
5. Failures retry with backoff. After retries: a canary verified (by a health probe taken after the
   failure) back on its previous version and
   schematic and healthy aborts the rollout (`aborted(canary_failed)`) and suppresses the target;
   otherwise `paused(canary_unrecovered)`. Later-wave failures pause (`wave_failed`). `blocked`
   resumes on its own; `paused` needs an operator (`S-0015 R5`). `succeeded_with_skips` also
   suppresses the target.
6. The safety self-check pauses (`safety_violation`) if in-flight work ever exceeds the policy's
   budgets or control-plane limit (`S-0015 R4`).
7. A finished rollout operation nudges its cluster, so the next wave does not wait for a tick.

Reprovisioning (`catchup.reprovision: on_failure | prefer`, workers only, `S-0015 R8`) switches a
lagging machine to a `REPROVISION` operation: a disk-layout check over apid (Talos `VolumeStatus`),
a reset wiping only `STATE` (and `EPHEMERAL` with `wipe_ephemeral`), maintenance mode, and the config
rendered for the target. Guards: control planes, the `sigils.io/reprovision=never` label, and pool
policies with `reprovision: never` always refuse. With `require_approval` the machine waits in
`awaiting_reprovision`, holding its slot while later waves continue.

One non-terminal rollout per cluster is enforced by a partial unique index on `rollouts(cluster_id)`
(`S-0015 R2`). Imperative `UpgradeTalos` / `UpgradeKubernetes` create rollouts
(`trigger = imperative`) in the same table; targets other than desired require `hold`.

## Metrics reference

State gauges come from a scrape-time collector (15s cache; aggregate with `max by`); events are
counters and histograms (aggregate with `sum`). Labels never carry machine, topology node, rollout,
operation, or extension identifiers; `version` appears only on
`sigils_cluster_observed_talos_version_machines`. Duration histograms use buckets 30s–8h.

| Metric | Type | Labels |
|---|---|---|
| `sigils_cluster_drift_machines` | gauge | cluster, kind |
| `sigils_cluster_drift_age_seconds` | gauge | cluster, kind |
| `sigils_cluster_lagging_machines` | gauge | cluster, status |
| `sigils_cluster_observed_talos_version_machines` | gauge | cluster, version |
| `sigils_cluster_target_suppressed` | gauge | cluster, kind |
| `sigils_cluster_rollout_hold` | gauge | cluster |
| `sigils_cluster_rollout_trigger` | gauge | cluster, trigger |
| `sigils_render_version_fallback_total` | counter | reason |
| `sigils_extension_check_rejections_total` | counter | stage, reason |
| `sigils_machine_health_machines` | gauge | cluster, state |
| `sigils_machine_health_oldest_observation_seconds` | gauge | cluster |
| `sigils_health_probes_total` | counter | result |
| `sigils_health_probe_duration_seconds` | histogram | — |
| `sigils_etcd_quorum_margin` | gauge | cluster |
| `sigils_rollouts_active` | gauge | cluster, kind, state |
| `sigils_rollout_state_age_seconds` | gauge | cluster, kind, state |
| `sigils_rollout_progress_ratio` | gauge | cluster, kind |
| `sigils_rollout_machines` | gauge | cluster, kind, status |
| `sigils_rollout_transitions_total` | counter | kind, from, to, reason |
| `sigils_rollouts_completed_total` | counter | kind, outcome, trigger |
| `sigils_rollout_duration_seconds` | histogram | kind, outcome |
| `sigils_rollout_wave_duration_seconds` | histogram | kind, phase |
| `sigils_rollout_machine_upgrade_duration_seconds` | histogram | kind, role, hops |
| `sigils_rollout_machine_attempts_total` | counter | kind, step, result |
| `sigils_rollout_catchup_hops_total` | counter | kind, result |
| `sigils_rollout_reprovisions_total` | counter | mode, trigger, result |
| `sigils_rollout_canary_outcomes_total` | counter | kind, outcome |
| `sigils_rollout_blocked_violations` | gauge | cluster, constraint |
| `sigils_rollout_budget_utilization_ratio` | gauge | cluster, level |
| `sigils_rollout_preexisting_unavailable_machines` | gauge | cluster |
| `sigils_rollout_safety_violations_total` | counter | cluster, constraint |
| `sigils_reconcile_ticks_total` | counter | result |
| `sigils_reconcile_tick_duration_seconds` | histogram | — |
| `sigils_reconcile_last_success_timestamp_seconds` | gauge | — |
| `sigils_rollout_planner_duration_seconds` | histogram | — |
| `sigils_rollout_dispatches_total` | counter | executor, result |
| `sigils_rollout_lease_events_total` | counter | event |
| `sigils_rollout_rejections_total` | counter | trigger, reason |

A rollout block caused by an SDK check increments `sigils_version_check_rejections_total{check,reason}`
once per transition; rollout metrics only carry the coarse constraint `version_check`.

## Rejected alternatives

- **Reusing the version-sync advisory lock for rollout ownership.** It is a single global leader on a
  dedicated session; rollouts need per-rollout ownership that survives in the database and shows up
  in the API.
- **Writing desired versions on completion (the former compare-and-swap).** It made desired state
  double as render input, leaked Kubernetes images through reconcile, and fought IaC.
- **Kubernetes API health checks in core.** Health is Talos-only (apid service state), keeping
  `S-0008 R1` clear-cut.
