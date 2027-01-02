# Operating declarative rollouts

Apply desired versions through the API (GitOps, Terraform, Pulumi, or `sigils cluster update`) and
Sigils rolls them out on its own, inside the limits of the cluster's rollout policy (`S-0015`).
Version support still comes only from the compiled Talos SDK (`S-0014`); see
[`version-matrix.md`](version-matrix.md). Mechanism: [`../design/rollouts.md`](../design/rollouts.md).

## The loop in one picture

```text
IaC apply ──► desired (cluster.talos_version / kubernetes_version / SchematicRule)
                 │            ▲ never written by Sigils
                 ▼            │
health observer ─► observed (machine versions, health) ─► drift ─► rollout ─► waves ─► executor
```

- Machines keep rendering the versions they run (observed), so editing desired never changes a
  node's config or kubelet image before that node is upgraded.
- `sigils cluster get <id>` shows `rollout_status`: observed versions, drift and `drift_since`, the
  active rollout, holds, and `target_suppressed:<rollout_id>`.

## Policies

```yaml
# racks.yaml
trigger: maintenance_window        # manual | auto | maintenance_window
windows:
  - rrule: "FREQ=WEEKLY;BYDAY=TU,TH"
    start: "02:00"
    duration: 4h
    timezone: America/Chicago
control_plane: {max_unavailable: 1, soak: 5m}
workers:
  max_unavailable: 10%
  levels:
    - {kind: site, max_concurrent: 1}                                   # one site at a time
    - {kind: rack, max_concurrent_per_parent: 2, max_unavailable_per_node: 1}   # two racks per site, one machine per rack
  unplaced: serial                 # serial | block | default-domain
canary: {selector: {topology_path: "site:dc1/rack:r01"}, soak: 30m}
soak_between_waves: 10m
failure: {max_attempts_per_machine: 2, backoff: 2m}
catchup: {reprovision: never}
```

```sh
sigils rollout-policy create --name racks --file racks.yaml
# Attach it with UpdateCluster(rollout_policy_id = <policy-id>) from IaC or the API.
```

- `manual` (the default) reports drift and creates a pending rollout; nothing runs until
  `sigils rollout approve <id>`.
- In a maintenance window, a wave or catch-up chain already in flight finishes after the window
  closes; no new one starts outside it.
- Policies have no version fields. Pools may carry their own policy to override `catchup` for their
  machines.

## Preview before applying

```sh
sigils rollout plan --cluster prod --talos v1.14.9            # waves, domains, hop chains, budget, violations
sigils rollout plan --cluster prod --kubernetes v1.37.1 -o json
sigils rollout plan --cluster prod --talos v1.14.9 --policy-file racks.yaml
```

`PlanRollout` never changes state. A `terraform plan` hook can call it to show "m3 catches up via
v1.13.5" or "`missing_extension` on m4" before apply.

## Watching and operating

```sh
sigils rollout list --cluster prod --active
sigils rollout get <rollout-id>          # state, reason, per-machine hops and attempts, blocking violations
sigils rollout watch <rollout-id>
sigils rollout pause|resume|abort <rollout-id> [--reason ...]
sigils rollout retry <rollout-id> --machine <machine-id>   # retry a failed machine
sigils rollout skip <rollout-id> --machine <machine-id>
sigils rollout retry --cluster prod [--kind talos]         # clear a suppressed target
```

| State | Meaning | What to do |
|---|---|---|
| `pending` | Waiting for approval (manual trigger) | `sigils rollout approve` |
| `waiting_for_window` | Outside the policy's maintenance windows | Nothing |
| `progressing` / `soaking` | Dispatching waves / soaking after a wave | Nothing |
| `blocked(reason)` | Constraints cannot be met right now; resumes on its own | Usually nothing; see below |
| `paused(reason)` | A failure Sigils cannot prove safe, or an operator pause | Inspect, then resume, retry, skip, or abort |
| `aborted` | Canary fell back (verified), or an operator aborted; target suppressed | Fix, then change desired or `retry --cluster` |
| `succeeded_with_skips` | Some machines were skipped; target suppressed | Handle the skipped machines |
| `superseded` | Desired changed; a new rollout takes over | Nothing |

Blocked reasons: `budget` (a rack or the cluster is already at its unavailability budget, including
machines that were down before the rollout), `etcd_margin`, `unplaced`, `version_check` (the other
component is mid-change), `above_ceiling`, `no_intermediate_release`, `missing_extension`,
`extension_data_missing`. Paused reasons: `wave_failed`, `canary_unrecovered`, `safety_violation`,
`cp_catchup_incompatible`, `operator`.

## Imperative upgrades

`sigils upgrade talos|kubernetes` starts a rollout with `trigger = imperative`, using the same lock,
planner, and gates. It targets the desired version; to target another one, pass `--hold`, which also
holds declarative rollouts until released or desired changes:

```sh
sigils upgrade talos --cluster prod --version v1.14.9                     # desired already v1.14.9
sigils upgrade talos --cluster prod --version v1.14.10 --hold --hold-reason "hotfix canary"
sigils upgrade talos --cluster prod --version v1.14.9 --max-unavailable 20% --ignore-window
sigils upgrade talos --cluster prod --version v1.14.9 --failure-domain cab-pair   # legacy mapping
sigils cluster hold --cluster prod --reason "change freeze" --until 72h
sigils cluster release --cluster prod
```

Quorum, version, and extension checks are never bypassed. A second upgrade while a rollout is active
fails with `AlreadyExists`.

## Lagging machines (catch-up)

A machine more than one minor behind the target is advanced automatically through one-minor hops, for
example `v1.12.4 → v1.13.5 → v1.14.9`, holding one budget slot for the whole chain. Between hops it
waits until it is healthy and its re-rendered config is `in_sync`. While a worker is mid-chain it
renders an older Kubernetes version its hop supports (the kubelet may lag the apiserver).

- `blocked(no_intermediate_release)`: no release of an intermediate minor is known (seed-only or
  air-gapped inventory). Run `sigils versions sync` or `sigils versions add-release --kind talos
  --version v1.13.5`; the rollout resumes on its own.
- `paused(cp_catchup_incompatible)`: a control plane two or more minors behind the cluster's
  Kubernetes support cannot hop; it needs a human (etcd membership).
- A machine ahead of the target by more than one minor is skipped, never downgraded in hops.

## Missing extensions and overlays

A `SchematicRule` may list the system `extensions` and `overlay` its schematic needs. Rollouts only
install a Talos release on such a machine when each is recorded as published for that release
(`S-0015 R7`).

- `UpdateCluster` / `SchematicRule` writes fail with `FailedPrecondition` (`missing_extension`) when
  synced data proves an artifact absent: fix the rule or choose another release.
- `blocked(extension_data_missing)`: the release has no artifact data yet. The controller fetches it
  on demand; air-gapped installs provide it through the mirror document's `talos_artifacts` or
  `sigils versions import-artifacts --version v1.14.9 --extension siderolabs/iscsi-tools ...`.

## Reprovisioning incompatible nodes

Reprovisioning is an opt-in fallback: `catchup.reprovision: never` (the default) only ever hops.
`on_failure` reinstalls a worker at the target after the hop path fails; `prefer` reinstalls workers
more than one minor behind instead of hopping. Only Talos system partitions are wiped
(`wipe_ephemeral` wipes `STATE` and `EPHEMERAL`; `keep_ephemeral`, which would keep `/var`, is rejected
until it has been validated across a multi-minor reinstall); user volumes and non-system disks are
never touched, the disk layout is checked over apid first (unexpected layouts are refused), control planes are never reprovisioned, and the `sigils.io/reprovision=never` label or
a pool policy with `reprovision: never` always opts a machine out (`S-0015 R8`). With
`require_approval` (the default) the machine waits in `awaiting_reprovision` for
`sigils rollout approve <rollout-id> --machine <id>` while the rest of the rollout continues.

The reinstall wipes the partitions, waits for the node in maintenance mode, and applies the config
rendered for the target. The node must boot the target Talos from its platform boot source (PXE/iPXE,
ISO, or image); if it comes back on the old version the step fails and the rollout pauses. Only the
built-in local executor implements `REPROVISION`.

## Metrics and alerts

Metric names and labels: [`../design/rollouts.md#metrics-reference`](../design/rollouts.md#metrics-reference).
Example alerts: [`prometheus/rollout-rules.yaml`](prometheus/rollout-rules.yaml). Example dashboard:
[`prometheus/rollouts-dashboard.json`](prometheus/rollouts-dashboard.json). The ones to page on:
`SigilsRolloutPaused`, `SigilsRolloutSafetyViolation` (must never fire), and
`SigilsReconcileLoopStalled`.

| Signal | Metric |
|---|---|
| Is drift being acted on? | `sigils_cluster_drift_age_seconds` with no `sigils_rollouts_active` |
| Is a rollout stuck? | `sigils_rollout_state_age_seconds`, `sigils_rollout_progress_ratio` |
| Why is it blocked? | `sigils_rollout_blocked_violations{constraint}` |
| Are limits respected? | `sigils_rollout_budget_utilization_ratio{level}` ≤ 1, `sigils_rollout_safety_violations_total` = 0 |
| Is observed state fresh? | `sigils_machine_health_oldest_observation_seconds`, `sigils_health_probes_total{result}` |
| Which version check failed? | `sigils_version_check_rejections_total{check,reason}` |
