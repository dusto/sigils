# Design: declarative-rollouts

This design implements `S-0015 R1`–`R8` on top of the version matrix (`S-0014 R1`–`R4`, `internal/versions`,
`internal/versions/catalog`). Section numbers (§) are referenced from code comments, specs, and tasks.

## §1 Where the code was before this change
- `Cluster.talos_version` / `kubernetes_version` still mean two things at once. `UpdateCluster` (`updateVersions`) validates and then overwrites them. The executor CAS-writes them after a successful upgrade (`finalizeClusterUpgradeVersion`, which now has the `CheckPair` guard). An IaC apply that bumps `talos_version` on a cluster with machines passes the path check and then changes the Stage-0 render input (`S-0006 R1`) without upgrading any node. That is silent drift today.
- **Kubernetes has the same leak, and it is worse.** The desired `kubernetes_version` flows into the rendered kubelet/control-plane image refs. A reconcile re-apply can therefore roll kubelet images outside the `upgrade-k8s` flow, with no ordering or quorum gate.
- Observed state is already per machine (`Machine.observed_talos_version`, `OperationEvent.observed_schematic_id`). Nothing compares it to desired.
- `UpgradeTalos` (`internal/api/state_ops_handlers.go`, now with `catalog.CheckTalosUpgrade(ctx, c, target)` up front) computes waves into `progress_json`. The local executor ignores them: `runUpgradeTalos` re-lists **every** cluster machine instead of using `req.machine_ids`, re-partitions on its own, and runs serially. `max_concurrency_per_domain` is accepted on the wire but never used.
- The version check runs **once, against the cluster's stored version**. It never runs per machine. A machine that was offline during a previous rollout and is two minors behind is silently upgraded across a skipped minor (`S-0014 R2` gap).
- Nothing checks that the extensions/overlays in a machine's resolved schematic exist for the target Talos release. The upgrade fails at install time, after the node is already disrupted.
- Failure domains are a single level (`failure_domain_kind`). There are no nested limits, no budget, no canary, no soak.
- Two `UPGRADE_TALOS` operations on the same cluster can still run at once. The new in-progress scan in `updateVersions` only blocks *version edits*, not ops, and it is a read-then-write check, not a store constraint.
- `ReconcileController` (`internal/reconcile/local/controller.go`) already has the loop, `RunDynamic` settings hot-reload, `applying_owner` leases, and stale recovery. Rollouts should extend it, not add a second controller.
- Reconciliation and upgrades have no metrics. Existing metrics are the config/TLS reload ones (`cmd/reload.go`) and, after the stack, `sigils_version_*` (`internal/versions/metrics.go`, `internal/versions/catalog/metrics.go`).

## §2 Model: desired vs observed
- Desired (IaC-owned, never written by Sigils): `Cluster.talos_version`, `Cluster.kubernetes_version`, the resolved `SchematicRule` per machine, and `Cluster.rollout_policy_id`. Desired versions are always concrete values applied through the API. **The global default is for new clusters only (decided).** A `latest`-mode default that moves after a sync (`sigils_version_default_changes_total{cause="sync"}`) never changes an existing cluster's desired state and never triggers a rollout.
- Observed (Sigils-owned, read-only to IaC): per-machine `observed_talos_version`, `observed_schematic_id`, `observed_k8s_version`, and `health` (`healthy | degraded | unreachable | unknown` with `last_seen_at`). Per-cluster rollups: `observed_talos_versions{version:count}`, `observed_k8s_version` (the lowest across CP nodes), `version_drift` (bool plus counts, plus `drift_since`), and `active_rollout_id`.
- The executor stops CAS-writing `cluster.talos_version` / `kubernetes_version` and writes only observed fields. `finalizeClusterUpgradeVersion`'s CAS and `version_rejected` path are deleted, not kept. Fields stay additive per `S-0003 R3`. Keeping IaC fields separate from Sigils-owned fields follows the same reasoning as `S-0004 R3`: Terraform/Pulumi plans never show Sigils status churn.
- Drift has three kinds: `talos_version` (observed ≠ desired), `schematic` (observed schematic ≠ resolved `SchematicRule`, since hardware extension changes also need a reinstall), and `kubernetes_version`. Talos drift is per machine. K8s drift is cluster-wide (`upgrade-k8s`).
- **Ordering when both versions change is decided by the SDK, not fixed (decided).** Either component may have to go first. Sometimes K8s must move before Talos can (the new Talos drops the old K8s minor), and sometimes the reverse. The controller picks the order in which every intermediate pair passes `versions.CheckPair`, the same logic as the stack's `upgrade_other_first` errors:
  - Talos first if `CheckPair(newTalos, oldK8s)` passes.
  - Otherwise K8s first if `CheckPair(oldTalos, newK8s)` passes.
  - If neither works, `UpdateCluster` has already rejected the edit (§2a).
  - During a Talos rollout the cluster runs mixed Talos versions, and `CheckPair` must pass for **both** `(oldTalos, k8s)` and `(newTalos, k8s)`. The same holds during K8s rollouts for every observed Talos version.
- **Render version contract (decided: observed; extended to K8s).** Stage 0 renders each machine against **its own `observed_talos_version`** and the cluster's **`observed_k8s_version`**, never the desired values. A not-yet-upgraded node keeps getting a config it can load, and desired K8s edits can't leak kubelet image changes through reconcile. Once a machine upgrades and reports the new observed version, its `desired_config_hash` changes, the machine goes `out_of_sync`, and the existing reconcile policy re-applies the config with the new contract. Fallbacks:
  - A machine with no observed version (new machine, `pending_bootstrap`) renders against the cluster's desired versions. The same applies to a cluster with no observed K8s version.
  - **Catch-up kubelet contract.** While a lagging worker is mid-chain (§2a), it renders against its hop's Talos version and the newest K8s version that both passes `CheckPair` with that Talos and is ≤ the cluster's observed K8s. That version is stored per machine for the chain as `catchup_k8s_version`. Every rendered pair is SDK-supported (`S-0014 R1`), and the kubelet is only ever *older* than the control plane, which is what the Kubernetes version-skew policy allows (kubelet up to 3 minors behind kube-apiserver). After the final hop the machine renders at the cluster K8s again.
  - The rendered Talos version must pass `versions.CheckTalosCeiling` (`S-0014 R3`; this replaces the stack's cluster-level call in `render()`) and must parse. Anything else fails the render and is never silently swapped for desired.
  - `S-0006 R1` only says Stage 0 takes the "Talos/K8s versions", so this needs no new ADR. It is a behavior change, so `openspec/specs/patching` and `boot-config` are updated in the same PR (`S-0010 R4`).

## §2a Where S-0014 gates run in the declarative flow

| Gate | When | Check | On failure |
|---|---|---|---|
| Desired edit | `UpdateCluster` / `CreateCluster` / `ImportCluster` (existing `ResolveClusterVersions`) | Pair via SDK (`R1`, `R3`), `unknown_release` existence | Reject the IaC apply (unchanged) |
| Desired edit, path | `UpdateCluster` with assigned machines | **Changed:** `CheckTalosUpgrade(minObservedTalos, newTalos, …)` and `CheckKubernetesUpgrade(…, observedK8s, newK8s)` against the **lowest observed** version (decided). Lagging machines being caught up (below) are excluded from the minimum. Also requires that a valid Talos/K8s ordering exists (§2). | Reject with the stack's reason codes (`minor_skip`, `upgrade_other_first`, …) |
| Desired edit, artifacts | `UpdateCluster`, and `SchematicRule` create/update | §2b extension/overlay check for the new target | Reject with `CodeFailedPrecondition` (`missing_extension`) when artifact data proves the artifact is absent |
| Mid-upgrade edit | `UpdateCluster` while a rollout is active | **Changed (decided):** no longer refused once render reads observed versions. The edit is accepted and the active rollout is `superseded` (§5). | — |
| Rollout creation | controller / imperative | Target pair valid, a valid ordering exists | `failed(version_check)`. Desired itself is invalid, which should be unreachable after the edit gate; hitting it means an SDK downgrade or a state import. |
| Per machine, at plan time | planner, before every wave | Build the machine's **hop chain** from its observed version to the target (below). Each hop must pass `Checker.CheckTalosUpgrade(from, to, k8s)` and `CheckPair(to, k8s)`, where `k8s` is the cluster K8s, or the hop's catch-up kubelet version for workers (§2). | See the catch-up rules below |
| Per wave, pre-dispatch | controller | `CheckPair` for every machine's rendered pair (observed or hop Talos + rendered K8s, §2) (`R1`), plus the §2b artifact check for every hop version. This replaces the finalize-time re-check. | `blocked(version_check)` if the other component is mid-change; `blocked(missing_extension)` / `blocked(extension_data_missing)` |
| Observed above ceiling | planner | `CheckTalosCeiling` on observed (state restored into an older Sigils) | `blocked(above_ceiling)`; clears after a Sigils upgrade |

- All version checks go through `internal/versions` / `catalog`, so rejections are counted once in `sigils_version_check_rejections_total{check,reason}`. Rollout code never re-implements minor arithmetic (`S-0014 R1`).
- **Lagging machines catch up automatically (decided).** A machine more than one minor behind the target is already out of service (cordoned/degraded), so stepping it forward costs nothing extra. It just takes longer.
  - **Hop chain.** For observed `v1.12.4` and target `v1.14.9`, the chain is `v1.13.<newest> → v1.14.9`. Each intermediate hop is the **newest known release** of the next minor that is ≤ the ceiling and passes both checks above. The stack's `minor_skip` error already points at exactly this release. The inventory only chooses *which published patch exists*; whether a hop is allowed is still decided by the SDK and `S-0014 R2`, so `S-0014 R1` holds.
  - **One budget slot for the whole chain.** The machine takes a single unavailability slot in its domain from the first hop until the final health check. Between hops, the controller waits for Talos health and for the re-rendered config (observed version changed → `out_of_sync` → apply → `in_sync`) before dispatching the next hop. There is no soak between hops; the policy soak applies after the final hop.
  - **Scheduling.** Catch-up machines go into ordinary worker/CP waves under the same constraints. A lagging machine outside any rollout (desired already matches the rest of the cluster) still shows as per-machine drift and produces a small rollout containing just that machine.
  - **Control-plane catch-up** is still one at a time, with the etcd check before every hop. CP static pods must run the cluster's K8s version, so the catch-up kubelet contract doesn't apply to them: every CP hop must pass `CheckPair(hop, clusterK8s)`. If a hop can't, the node goes to `paused(cp_catchup_incompatible)`. A CP node two or more minors behind the cluster's K8s support is an unusual etcd situation, and it's the one catch-up case that needs a human.
  - **Failure modes.**
    - No known release exists for an intermediate minor (seed-only or air-gapped inventory): `blocked(no_intermediate_release)`. Fix with `sigils versions sync` or `sigils versions add-release`; the rollout resumes on its own.
    - The worker is so far behind that no intermediate Talos supports the cluster's current K8s. This is **not** a special case. The catch-up kubelet contract (§2) renders each hop with an older, SDK-supported kubelet, so the normal hop path still runs automatically. If a hop's kubelet is more than 3 minors behind the apiserver, it won't register; that is harmless because the node is out of service. Intermediate hops are verified with Talos-only health (apid/machined/installer), and the full check, including kubelet, runs after the final hop. The node isn't skipped and no decision is needed.
    - A hop fails (retries exhausted), or the SDK denies a hop outright (`sdk_upgrade_path`, for example a denied host version). With `catchup.reprovision: on_failure` (§2c), Sigils reinstalls the machine directly at the target. Otherwise the normal §5 failure rules apply to the machine (`paused(wave_failed)`).
  - Machines *ahead* of desired by more than one minor are never auto-downgraded in hops. They go to `skipped(version_check:downgrade)` for an operator.
- `--hold` plus a per-machine imperative upgrade remains available as a manual override (§6), but routine catch-up doesn't need it.

## §2b Extension / overlay availability is a hard gate (decided)
- **What is checked.** Resolving a machine's `SchematicRule` produces the set of Talos system extensions (and, for SBCs, the overlay) its schematic needs. For **every Talos version the machine will install** (each hop and the final target), each required artifact must appear in `talos_release_artifacts` for that release.
- **Outcomes:**
  - All present → pass.
  - **Artifact data exists for that release, and a required artifact is missing** → a blocking `missing_extension` violation naming the machine(s), the artifact, and the release. The rollout is checked before the canary, so a rollout that can't complete never disrupts anything: it sits in `blocked(missing_extension)` and resumes when the `SchematicRule` or desired version changes. `UpdateCluster` / `SchematicRule` edits fail fast with `CodeFailedPrecondition` in this case, so the IaC apply errors instead of leaving a stuck rollout.
  - **No artifact data for that release yet** → `blocked(extension_data_missing)`. The desired edit is *accepted*, because the data can't prove the artifact is absent. The controller asks the catalog to fetch that release's artifacts outside the planner (the planner stays pure), and the rollout resumes once they arrive. Air-gapped installs get the data from the mirror document's `talos_artifacts`. Slice 3 adds `sigils versions import-artifacts` for manual releases.
  - Machines whose schematic needs no extensions or overlays skip the check.
- **Schema gap.** `talos_release_artifacts` can't distinguish "fetched, none exist" from "never fetched". Slice 3 adds `talos_releases.artifacts_synced_at` (set by sync or the mirror import, even when the list is empty). Only releases with that marker count as "data exists".
- **Relationship to `S-0014 R1`.** R1 forbids persisted data from granting or revoking *version-pair or upgrade-path support*. This gate decides something different: whether a specific schematic can be built for a release. It never makes an SDK-rejected pair usable or an SDK-supported pair unsupported for machines without those extensions. S-0015 R7 states this explicitly so a future reader doesn't mistake it for a compatibility table.

## §2c Reprovision is an optional fallback, never a substitute for upgrading (decided)
- **The default is always the automated hop path** (§2a). `catchup.reprovision: never` means *never wipe*. It does not mean "skip" or "operator decides": the machine still upgrades hop by hop, and only a genuine failure falls through to the §5 rules.
- **Why wiping is opt-in.** Reset + reinstall can destroy node-local data, such as `local-path`/hostPath PVs under `/var` (EPHEMERAL) or LVM/local-disk volumes used by storage operators. Sigils never decides that on its own (`S-0015 R8`).
- **`catchup.reprovision`** (policy, overridable per `MachinePool`):
  - `never` (default): hops only. Hop failures follow §5.
  - `on_failure`: hops first. If the hop path fails (retries exhausted, or the SDK denies a hop), reinstall directly at the target.
  - `prefer`: for workers more than one minor behind, reinstall straight at the target instead of hopping. Faster for large gaps on stateless nodes.
- **`catchup.reprovision_mode`**: `keep_ephemeral` (wipe STATE only and keep `/var`; must be proven safe across a multi-minor jump in the harness before it ships) or `wipe_ephemeral` (wipe STATE + EPHEMERAL; loses `/var`). In every mode **only Talos system partitions are touched**. Non-system disks and Talos user volumes (`UserVolumeConfig`, raw/LVM disks) are never listed for wiping.
- A fresh install at the target isn't an upgrade, so it doesn't conflict with `S-0014 R2`. The installed pair still has to pass `CheckPair` and the §2b artifact check.
- **Guards** (any one refuses with `result="refused"`; the machine then follows the `never` behavior):
  - Machine label `sigils.io/reprovision=never`, or a pool override set to `never`. Opt-out always beats the cluster policy.
  - Control-plane machines are refused in v1: reprovisioning needs etcd member removal and re-join.
  - The pre-reset disk discovery over apid (Talos volume status) finds system partitions that don't match the expected layout. If we're unsure, we refuse.
- **Approval.** `require_approval: true` (the default) puts the machine in `awaiting_reprovision`. Only that machine is held; the rest of the rollout proceeds. `ApproveRolloutMachine` (new RPC, `S-0012 R1`) or `sigils rollout approve --machine <id>` releases it. `PlanRollout` shows which machines would hop, which would be reprovisioned, in which mode, and which guard would refuse them.
- **Execution.**
  - The core controller dispatches a `REPROVISION` step with the machine ID, the wipe list (system partition labels only), and the resolved target installer. The executor never receives secrets; the node re-joins with its existing rendered config (`S-0008 R3`).
  - The machine keeps its single budget slot throughout. After the reinstall, the normal health check and the `in_sync` wait apply.
  - Every reprovision is audited, with the approver or `system:rollout-controller` as principal, the mode, and the wiped partitions (`S-0009 R3`).

## §3 RolloutPolicy resource (new `proto/sigils/v1/rollout.proto`; attachable to a cluster, optionally overridden per `MachinePool`)
```yaml
trigger: manual | auto | maintenance_window
windows:                       # used when trigger = maintenance_window
  - rrule: "FREQ=WEEKLY;BYDAY=TU,TH"
    start: "02:00"
    duration: 4h
    timezone: America/Chicago
# A wave in flight may finish after the window closes; no NEW wave starts outside it.
# A catch-up hop chain in flight also finishes; no new chain starts outside the window.
control_plane:
  max_unavailable: 1           # hard cap 1; etcd quorum check is always on
  soak: 5m
workers:
  max_unavailable: 10%         # cluster-wide budget (int or %)
  levels:                      # outer → inner, matched against TopologyNode.kind
    - kind: site
      max_concurrent: 1        # one site at a time
    - kind: rack
      max_concurrent_per_parent: 2   # two racks per site
      max_unavailable_per_node: 1    # one machine per rack
  unplaced: serial | block | default-domain   # machines with no node of a listed kind (sparse tree, S-0004 R1)
canary:
  selector: {topology_path: "site:dc1/rack:r01"}   # or label selector, or count: 1
  soak: 30m
soak_between_waves: 10m
health:                        # Talos-only for v1 (decided)
  talos_services: true         # apid/machined/etcd/kubelet service state via the existing VerifyNodeUpgrade
  timeout: 15m                 # per hop for catch-up chains
  # k8s_node_ready: reserved, not implemented. Later, possibly via a plugin.
failure:
  max_attempts_per_machine: 2  # per hop
  backoff: 2m
catchup:
  reprovision: never | on_failure | prefer   # default never = hop path only, never wipe (§2c)
  reprovision_mode: keep_ephemeral | wipe_ephemeral
  require_approval: true       # per-machine approval before any reset; default true
```
- Failure domains come from the **primary** topology ancestry only, so planning is deterministic. Secondary `machine_topology_links` are ignored for grouping. Group by `TopologyNode.id`, not by name (keeps the existing scenario in `openspec/specs/upgrades`).
- Health is **Talos-only** (decided). Sigils core takes no Kubernetes API dependency for health. Kubelet health comes from Talos service state over apid, and `S-0008 R1` stays clear-cut.
- Failure handling is not configurable per policy. It follows the fixed `aborted` / `paused` / `blocked` rules in §5.
- Policies carry **no version fields**. Targets come only from desired cluster state, so a policy can never become a second, drifting source of "allowed versions" (`S-0014 R1`).

## §4 Planner (pure function, `internal/rollout/plan.go`, no I/O)
- Inputs: cluster, machines + observed versions + observed health, topology ancestry, policy, target versions, the rollout's in-flight set, a `versions.Checker` (pure, no DB), and a snapshot of the known releases per minor plus the artifacts for the relevant releases (loaded by the controller, so the planner stays I/O-free).
- Output: `RolloutPlan{waves[]{index, phase: canary|control_plane|workers, machines[]{id, hops[]}, domains, budget_used}, skipped[]{machine_id, reason}, violations[]{constraint, severity: blocking|warning, message}}`.
- Algorithm:
  1. Drop machines already at the desired version.
  2. Build each remaining machine's hop chain and run the per-hop `S-0014` checks (§2a). Machines that can't get a legal chain go to `skipped` or produce a blocking violation, as §2a describes.
  3. Run the §2b artifact check for every hop version. Any `missing_extension` or `extension_data_missing` is blocking for the whole plan.
  4. Canary wave first.
  5. Control plane one at a time, never in the same wave as workers.
  6. Workers: walk the level tree and greedily fill each wave under every `max_concurrent*` and `max_unavailable*`. A catch-up machine takes one slot for its whole chain. The budget is first reduced by machines that are already unhealthy or unreachable, counted per level as well as cluster-wide. A lagging machine that is already down counts as pre-existing unavailability, so catching it up doesn't increase disruption.
  7. Order deterministically: topology path, then name.
- Violations are returned as data, never as errors. Examples:
  - "rack r07 already has 1 unreachable machine, so budget 0, cannot proceed"
  - "3 CP nodes with 1 unhealthy, so the etcd margin is insufficient"
  - "machine m12 has no `rack` ancestor and `unplaced: block`"
  - "machine m3 observed v1.12.4 → target v1.14.9: catch-up via v1.13.5" (informational)
  - "no known v1.13 release for catch-up of m3" (`no_intermediate_release`)
  - "m4, m5: extension `siderolabs/nvidia-container-toolkit` not published for v1.14.9" (`missing_extension`)
  - "Talos v1.14.9 does not support Kubernetes v1.31.4: upgrade Kubernetes first" (from the ordering step)
- The same planner serves dry run, the controller, and imperative `UpgradeTalos`, so they can't diverge. Table-driven tests are mandatory (`S-0011 R1`). They reuse the stack's version fixtures (`v1.12.4`/`v1.13.x`/`v1.14.9`, K8s `v1.31`–`v1.37`).

## §5 Rollout controller (extends `ReconcileController`)
- A durable `rollouts` table: `id, cluster_id, kind (talos|kubernetes), target_versions, policy_snapshot, plan_json, current_wave, state, state_reason, state_entered_at, attempts_json (per machine, per hop), skipped_json, trigger (declarative|imperative), owner_lease, created_by`.
- States: `pending → waiting_for_window → progressing ⇄ soaking → succeeded | succeeded_with_skips`, plus:
  - **`blocked(reason)`**: constraints can't be satisfied right now. Reasons: `budget`, `etcd_margin`, `unplaced`, `version_check` (the other component is mid-change), `above_ceiling`, `no_intermediate_release`, `missing_extension`, `extension_data_missing`. This state is automatic and **resumes on its own** as soon as a re-plan finds a valid wave, whether because health recovered, a sync added releases or artifacts, or desired / `SchematicRule` changed. Nothing has been disrupted, so no human is needed. This is how the requirement "pause automatically when constraints cannot be satisfied" is met.
  - **`paused(reason)`**: entered **only** when (a) an operator explicitly pauses, or (b) a failure left the cluster in a state Sigils can't automatically show is safe. Leaving `paused` always takes an explicit `ResumeRollout` / `RetryRolloutMachine` / `SkipRolloutMachine` / `AbortRollout`.
  - **`aborted(reason)`**: terminal. Used when a failure has been **verified to be back in the previous good state** (decided for canary, see below), or when an operator aborts.
  - `failed` (terminal: planner or store error, or `version_check` on the target pair itself) and `superseded`.
  - `succeeded_with_skips` now only happens with operator `SkipRolloutMachine` or over-ahead machines. Lagging machines, however far behind, are caught up by hops, or by reprovision when the policy allows it. A machine waiting for reprovision approval holds the rollout open without pausing it: other waves keep going and the rollout stays `progressing` until that machine is approved or skipped.
- Each tick, per cluster:
  1. Detect drift.
  2. If there is no active rollout, `trigger != manual`, the target isn't suppressed, and there is no hold, create one (kind chosen by the §2 ordering).
  3. Gate on the maintenance window.
  4. **Re-plan the remaining machines from fresh observed health, versions, releases, and artifacts before every wave.** Budget, `S-0014`, and §2b checks all run live, never trusted from the original plan. If no valid wave exists, go to `blocked`. If the block is `extension_data_missing`, request an artifact fetch for the affected releases.
  5. Dispatch the wave as an ordinary `UPGRADE_TALOS` `Operation` with **explicit `machine_ids`** and the resolved per-machine installer target for the *current hop* (`ResolveMachineUpgradeTarget(machine, hopVersion)`). A catch-up machine's next hop is dispatched as a follow-up operation once the previous hop is healthy and `in_sync`; it keeps its slot in the meantime. Executors (local or Temporal) receive only IDs and intent (`S-0008 R3`). No policy, version, or hop logic lives in plugins.
  6. On success, record observed versions only (no cluster CAS), verify health, then soak (after the final hop), then advance.
  7. On failure, retry the hop with backoff up to `max_attempts_per_machine`, then apply the failure rules below.
- **Failure rules (decided):**
  - **Canary wave failure.** After retries run out, check each failed canary machine: `observed_talos_version` and `observed_schematic_id` must be back to their pre-rollout values (Talos A/B boot fallback, or an upgrade that never started), and Talos health must be `healthy`.
    - If every failed canary passes that check, the rollout auto-transitions to **`aborted(canary_failed)`**. No human is needed.
    - If any canary is unreachable, degraded, or on a mixed or unknown version, go to **`paused(canary_unrecovered)`** instead.
    - Canary selection prefers machines with a one-hop chain, so a catch-up failure can't be mistaken for a target-release problem.
  - **Failure in a later wave.** The cluster now has mixed versions by design, so the rollout goes to `paused(wave_failed)` for an operator decision. Auto-aborting a half-rolled cluster could hide a real problem. A catch-up machine that fails mid-chain (for example, stuck on the intermediate version) also goes to `paused(wave_failed)`. Its observed version is legal (one minor behind), so the rest of the cluster stays safe.
  - **Avoiding a retry loop.** An `aborted` rollout records `(cluster_id, kind, target_versions, schematic set)` as a **suppressed target**. Without that, the reconciler would see the same drift and immediately create a new rollout toward the same failing target. The suppression clears when desired changes (a new target, or desired reverted), or when an operator calls `RetryRollout`. While it is active, the cluster reports `version_drift` with reason `target_suppressed:<rollout_id>`, so IaC and dashboards can see it.
- **Overlap prevention:** a partial unique index on `rollouts(cluster_id) WHERE state NOT IN (terminal)`. It works in both SQLite and Postgres and gets a contract test (`S-0001 R2`). `blocked` and `paused` count as non-terminal, so they still hold the lock. This **replaces** the stack's read-then-check scan of non-terminal upgrade ops in `updateVersions`. Wave operations reuse the existing `applying_owner`-style lease, so multi-replica servers (`S-0013`) never double-drive a rollout: one lease row per rollout, with a heartbeat. We deliberately don't reuse the stack's `pg_try_advisory_lock` pattern from version sync. That lock is a single global leader on a dedicated session with an in-process mutex on SQLite. Rollouts need per-rollout ownership that survives in the DB and shows up in the API.
- **If desired changes mid-rollout**, the edit is accepted (it no longer hits `CodeFailedPrecondition`; decided). The controller finishes the in-flight wave, including any in-flight hop but not the rest of a chain, marks the rollout `superseded`, and starts a new one toward the new target. The new target is path-checked against the lowest observed version, which now includes the machines the old rollout already upgraded. A `paused` rollout is also superseded by a desired change, since that is the IaC-side way to intervene. Downgrades are just another rollout, bounded by `S-0014 R2` (one minor, SDK downgrade bounds; no K8s cross-minor downgrade).
- `manual` trigger: drift is reported and a plan is computed, but nothing runs until `ApproveRollout`.
- **Safety invariant self-check.** After every dispatch, and on every tick while a wave is in flight, the controller recomputes actual unavailability per level and the etcd margin from observed health, and compares them with the policy. A breach should be impossible if the planner is correct, so it counts as a bug signal: increment `sigils_rollout_safety_violations_total`, log at error level with an audit event, and go to `paused(safety_violation)`.

## §6 Imperative coexistence
- `sigils upgrade talos|kubernetes` and `UpgradeTalos`/`UpgradeKubernetes` create a rollout with `trigger=imperative`, using the same table, lock, planner, and §2a/§2b gates. The stack's up-front `catalog.CheckTalosUpgrade(ctx, c, target)` stays as a fast reject. The per-machine hop check in the planner is the authoritative one. Flags can override policy (`--max-unavailable`, `--ignore-window`), but quorum, `S-0014`, and extension checks are never bypassed.
- **`failure_domain_kind` compatibility (decided: map it).** `UpgradeTalosRequest` stays wire-compatible (`S-0003 R3`).
  - If the request sets `failure_domain_kind` and/or `max_concurrency_per_domain` without a policy, Sigils builds a single-level ephemeral policy: `workers.levels: [{kind: <failure_domain_kind>, max_concurrent: 1, max_unavailable_per_node: max(1, max_concurrency_per_domain)}]`, with default CP settings, no canary, and no soak. That reproduces today's "one failure domain at a time" behavior exactly.
  - New additive fields `rollout_policy_id` and an inline `rollout_policy` are added. Combining either of them with `failure_domain_kind` / `max_concurrency_per_domain` returns `CodeInvalidArgument`.
  - The ephemeral policy is stored in `rollouts.policy_snapshot`, so dry-run and status output show the same levels the planner used.
- Targeting a version ≠ desired is rejected unless `--hold`; without it, the reconciler would immediately roll the change back. `--hold` sets `cluster.rollout_hold = {reason, by, until}`, which suppresses declarative rollouts until it is cleared or the desired version changes. The `--hold` target still passes every gate. It is an operator override, not something routine catch-up needs.
- `sigils rollout pause|resume|abort|retry [--machine]|skip --machine <id>` is the operator's way in.

## §7 API (new `RolloutService`; every RPC annotated per `S-0012 R1`, mutations audited per `S-0009 R3`)
- `PlanRollout` (read-only dry run; accepts hypothetical target versions or policy so IaC can preview). It returns the same `S-0014` reason codes as `VersionService`, the per-machine hop chains, and §2b violations, so a `terraform plan` hook can show "m3 catches up via v1.13.5" or "`missing_extension` on m4" before apply. Also `GetRollout`, `ListRollouts`, and `WatchRollout` (stream; the server closes it on drain per `S-0013 R1`).
- `ApproveRollout`, `PauseRollout`, `ResumeRollout`, `AbortRollout`, `RetryRollout` (clears a suppressed target), `RetryRolloutMachine`, `SkipRolloutMachine`, `ApproveRolloutMachine` (releases a machine in `awaiting_reprovision`, §2c).
- `CreateRolloutPolicy`, `GetRolloutPolicy`, `ListRolloutPolicies`, `UpdateRolloutPolicy`, `DeleteRolloutPolicy`, plus `SetClusterRolloutHold`.
- `Rollout` exposes `state`, `state_reason`, per-machine hops with per-hop attempts and last error, `skipped[]` (with reasons), `blocked_violations[]` (live planner output), and `suppressed_target`.
- `Cluster` gains observed rollup fields and `active_rollout_id`. IaC providers can offer an optional `wait_for_rollout` that polls `GetRollout`; by default apply returns immediately. In wait mode, `aborted`, `paused`, and `failed` surface as apply errors, `succeeded_with_skips` surfaces as a warning, and `blocked` keeps waiting until a timeout. `blocked(missing_extension)` should be rare, because the edit gate rejects it up front.
- `VersionService` (from the stack) gains `ImportTalosArtifacts` (for air-gapped/manual releases) and exposes `artifacts_synced_at` on `GetTalosRelease`.

## §8 Metrics & alerts
- **Where they live.** Metrics are defined in `internal/rollout/metrics.go` and registered on the server's `prometheus.Registry`, served on the metrics/probe listener (`:9001`, `S-0003 R2`) under the `sigils` namespace. This is the same pattern as `cmd/reload.go` and the stack's `internal/versions/metrics.go`. Prefixes: `sigils_cluster_*`, `sigils_machine_*`, `sigils_health_*`, `sigils_etcd_*`, `sigils_rollout_*`, `sigils_reconcile_*`, `sigils_render_*`, and `sigils_extension_*`. None of these collide with the stack's `sigils_version_*`.
- **No duplication with version checks.** A rollout block caused by `S-0014` increments the stack's `sigils_version_check_rejections_total{check,reason}` (through `internal/versions`). The rollout metrics carry only the coarse constraint `version_check`. Dashboards join the two series rather than re-labeling the reason.
- **Cardinality rules.**
  - Allowed labels: `cluster` (cluster name; bounded by the number of clusters), `kind` (`talos|schematic|kubernetes`), `state`, `phase`, `reason`, `outcome`, `trigger`, `level` (the `TopologyNode.kind` string from the policy, such as `site` or `rack`), `executor`, `step`, `result`, `stage`, and `version`.
  - `version` appears only on `sigils_cluster_observed_talos_version_machines`. It is bounded by releases actually observed, which matches the stack's rule that version strings appear only on a few explicit gauges.
  - **Never** use `machine_id`, machine name, `TopologyNode.id`, `rollout_id`, `operation_id`, or extension names as labels. Per-machine, per-domain, and per-extension detail comes from `GetRollout` / `WatchRollout` / `PlanRollout`.
  - Durations are histograms with explicit buckets sized for upgrade timescales: `30s, 1m, 2m, 5m, 10m, 15m, 30m, 1h, 2h, 4h, 8h`.
- **Multi-replica export model.** State gauges (drift, rollout state, budget, health) come from a custom `prometheus.Collector`. It reads the store at scrape time through a 15s cache, so DB load stays bounded. Every replica reports the same values, so dashboards and alerts aggregate with `max by (cluster, …)`, the same convention as the stack's sync-timestamp alerts. Counters and histograms are emitted by whichever replica observed the event and aggregated with `sum`. This avoids tying metrics to the lease holder: a rollout lease moving to another replica doesn't make the gauges vanish.

*Desired vs observed (is drift being detected?)*

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `sigils_cluster_drift_machines` | gauge | cluster, kind | Machines whose observed state ≠ desired |
| `sigils_cluster_drift_age_seconds` | gauge | cluster, kind | Time since drift was first detected and still unresolved (from `drift_since`). **The main "is reconciliation working" signal.** |
| `sigils_cluster_lagging_machines` | gauge | cluster, status (`catching_up|awaiting_reprovision|reprovisioning`) | Machines more than one minor behind desired. `catching_up`/`reprovisioning` should drain on their own; `awaiting_reprovision` needs approval (§2a, §2c). |
| `sigils_cluster_observed_talos_version_machines` | gauge | cluster, version | Distribution of observed versions (shows mixed-version clusters) |
| `sigils_cluster_target_suppressed` | gauge (0/1) | cluster, kind | An aborted target is suppressing auto-rollout |
| `sigils_cluster_rollout_hold` | gauge (0/1) | cluster | Operator `--hold` is active |
| `sigils_cluster_rollout_trigger` | gauge (0/1) | cluster, trigger | Effective policy trigger (`manual|auto|maintenance_window`). Lets alerts exclude manual clusters. |
| `sigils_render_version_fallback_total` | counter | reason (`no_observed|above_ceiling|invalid_version`) | Stage-0 render fell back to desired (`no_observed`), or refused an observed version (§2). These reason names match the stack's `CheckError` reasons. |
| `sigils_extension_check_rejections_total` | counter | stage (`edit|plan`), reason (`missing_extension|missing_overlay|data_missing`) | §2b gate outcomes. `edit` means an IaC apply was rejected; `plan` means a rollout was blocked. |

*Health observer (is observed state fresh?)*

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `sigils_machine_health_machines` | gauge | cluster, state | Count per `healthy|degraded|unreachable|unknown` |
| `sigils_machine_health_oldest_observation_seconds` | gauge | cluster | Age of the stalest `last_seen_at`. A growing value means the observer has stalled. |
| `sigils_health_probes_total` | counter | result (`ok|timeout|tls_error|error`) | Talos apid probe outcomes |
| `sigils_health_probe_duration_seconds` | histogram | — | Probe latency |
| `sigils_etcd_quorum_margin` | gauge | cluster | Healthy etcd voters minus quorum. 0 means no CP disruption is allowed. |

*Rollout lifecycle (is it progressing, and how does it end?)*

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `sigils_rollouts_active` | gauge | cluster, kind, state | 1 for the active rollout's current state (`pending|waiting_for_window|progressing|soaking|blocked|paused`) |
| `sigils_rollout_state_age_seconds` | gauge | cluster, kind, state | Time in the current state (from `state_entered_at`) |
| `sigils_rollout_progress_ratio` | gauge | cluster, kind | Machines done / machines targeted (skipped machines excluded from the denominator; a catch-up machine counts as done only after its final hop) |
| `sigils_rollout_machines` | gauge | cluster, kind, status (`pending|in_progress|succeeded|failed|skipped`) | Per-status counts in the active rollout |
| `sigils_rollout_transitions_total` | counter | kind, from, to, reason | Every state transition (`reason` is a fixed enum: `canary_failed`, `canary_unrecovered`, `wave_failed`, `safety_violation`, `budget`, `etcd_margin`, `unplaced`, `version_check`, `above_ceiling`, `no_intermediate_release`, `missing_extension`, `extension_data_missing`, `superseded`, `operator`, …) |
| `sigils_rollouts_completed_total` | counter | kind, outcome (`succeeded|succeeded_with_skips|aborted|failed|superseded`), trigger | Terminal outcomes |
| `sigils_rollout_duration_seconds` | histogram | kind, outcome | From creation to terminal state |
| `sigils_rollout_wave_duration_seconds` | histogram | kind, phase (`canary|control_plane|workers`) | From dispatch to wave healthy, excluding soak |
| `sigils_rollout_machine_upgrade_duration_seconds` | histogram | kind, role, hops (`1|2|3+`) | Per machine: first precheck → final verify, across the whole chain |
| `sigils_rollout_machine_attempts_total` | counter | kind, step (`precheck_etcd_quorum|upgrade|verify`), result (`success|retry|exhausted`) | Retry behavior (per hop) |
| `sigils_rollout_catchup_hops_total` | counter | kind, result (`success|failed`) | Intermediate hops dispatched for lagging machines |
| `sigils_rollout_reprovisions_total` | counter | mode (`keep_ephemeral|wipe_ephemeral`), trigger (`on_failure|prefer`), result (`success|failed|refused`) | §2c reprovisions. `refused` = a guard tripped (opt-out, CP node, unrecognized disk layout). |
| `sigils_rollout_canary_outcomes_total` | counter | kind, outcome (`passed|aborted|unrecovered`) | Canary effectiveness |

*Safety & budgets (is it staying inside the constraints?)*

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `sigils_rollout_blocked_violations` | gauge | cluster, constraint (`budget|etcd_margin|unplaced|version_check|above_ceiling|no_intermediate_release|missing_extension|extension_data_missing`) | Why the rollout is `blocked` right now (live planner output) |
| `sigils_rollout_budget_utilization_ratio` | gauge | cluster, level | Max over the nodes of that level of (unavailable / allowed). Should be ≤ 1. |
| `sigils_rollout_preexisting_unavailable_machines` | gauge | cluster | Machines unavailable for reasons other than the rollout, consuming budget |
| `sigils_rollout_safety_violations_total` | counter | cluster, constraint | §5 self-check breaches. **Must always be 0.** Any increment is a bug. |

*Controller & dispatch (is the machinery itself healthy?)*

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `sigils_reconcile_ticks_total` | counter | result (`ok|error`) | Reconcile loop iterations |
| `sigils_reconcile_tick_duration_seconds` | histogram | — | Loop latency |
| `sigils_reconcile_last_success_timestamp_seconds` | gauge | — | Same pattern as `sigils_config_last_reload_success_timestamp_seconds` / `sigils_version_sync_last_success_timestamp_seconds` |
| `sigils_rollout_planner_duration_seconds` | histogram | — | Planner cost (large clusters, deep topologies) |
| `sigils_rollout_dispatches_total` | counter | executor (`local|<plugin name>`), result (`ok|error`) | Wave/hop operations sent to executors |
| `sigils_rollout_lease_events_total` | counter | event (`acquired|renewed|lost|stale_takeover|conflict`) | Multi-replica ownership health |
| `sigils_rollout_rejections_total` | counter | trigger, reason (`active_rollout|target_suppressed|hold|version_check|missing_extension`) | Create attempts refused (partial unique index hit, etc.). For `version_check`, the specific reason is in `sigils_version_check_rejections_total`. |

- **Example alert rules.** Ship them as `docs/operations/prometheus/rollout-rules.yaml`, next to the stack's `version-sync-rules.yaml` and in the same format, referenced from the system overview.
  - `SigilsDriftNotReconciling` (warning): `max by (cluster,kind) (sigils_cluster_drift_age_seconds) > 3600` while there is no active rollout, `rollout_hold == 0`, `target_suppressed == 0`, and trigger ≠ manual. Drift exists and nothing is acting on it, which means the controller is broken. Maintenance-window clusters need a longer threshold or a window-aware expression.
  - `SigilsReprovisionAwaitingApproval` (ticket): `max by (cluster) (sigils_cluster_lagging_machines{status="awaiting_reprovision"}) > 0` for 1h.
  - `SigilsCatchUpStuck` (warning): `sigils_cluster_lagging_machines{status="catching_up"} > 0` for 6h with no increase in `sigils_rollout_catchup_hops_total`.
  - `SigilsRolloutMissingExtension` (ticket): `max by (cluster) (sigils_rollout_blocked_violations{constraint=~"missing_extension|extension_data_missing"}) > 0` for 1h. Someone needs to fix the `SchematicRule`, run a sync, or import artifacts.
  - `SigilsRolloutPaused` (page): `max by (cluster,kind) (sigils_rollouts_active{state="paused"}) == 1` for 5m. By definition (§5) this needs a human.
  - `SigilsRolloutBlockedTooLong` (warning): `sigils_rollout_state_age_seconds{state="blocked"} > 3600`.
  - `SigilsRolloutStalled` (warning): `state="progressing"` and `changes(sigils_rollout_progress_ratio[2×health.timeout×max_hops]) == 0`.
  - `SigilsRolloutAborted` (ticket): `increase(sigils_rollouts_completed_total{outcome="aborted"}[1h]) > 0`.
  - `SigilsRolloutSafetyViolation` (page): `increase(sigils_rollout_safety_violations_total[5m]) > 0`.
  - `SigilsReconcileLoopStalled` (page): `time() - sigils_reconcile_last_success_timestamp_seconds > 5 × interval`.
  - `SigilsHealthObserverStale` (warning): `sigils_machine_health_oldest_observation_seconds > 3 × probe interval`.
  - `SigilsEtcdNoMargin` (warning): `sigils_etcd_quorum_margin == 0` for 10m.
  - `SigilsRolloutLeaseFlapping` (warning): `sum(rate(sigils_rollout_lease_events_total{event="lost"}[15m])) > 0.1`.
- **Dashboard.** Ship an example dashboard JSON next to the alerts. Rows: drift by cluster (including lagging/catch-up), active rollouts (state timeline), progress and wave durations, budget utilization per level, health distribution, version-check and extension-check rejections, and controller and lease health.
- **Logs and audit correlate with metrics.** Every state transition that increments `sigils_rollout_transitions_total` also emits a structured log line with `rollout_id`, `cluster`, `from`, `to`, and `reason` (plus `machine_id`, `hop_from`, `hop_to` for hop events, and the artifact name for `missing_extension`). Operator-driven and security-relevant transitions also get an `audit_events` record (`S-0009 R3`). Controller-driven transitions use principal `system:rollout-controller`, mirroring the stack's `system:version-sync`. High-cardinality IDs live in logs, not metric labels.
- **Spec.** Metric names, label sets, and the "safety violations are always 0" guarantee are observable behavior. They go into the rollout spec scenarios (`S-0010 R4`), and integration tests assert them (slice 12).


## §9 Storage layout (decided during implementation)

IaC-owned desired fields and Sigils-owned status are stored apart so `Cluster`/`Machine` writes from IaC never race
with controller writes (`S-0015 R1`):

| Table / column | Owner | Contents |
|---|---|---|
| `clusters.rollout_policy_id`, `machine_pools.rollout_policy_id` | IaC | Attached `RolloutPolicy` (pool overrides cluster) |
| `schematic_rules.extensions_json`, `schematic_rules.overlay` | IaC | Extensions/overlay the rule's schematic requires (§2b). A rule that declares none skips the gate. |
| `machine_status` | Sigils | `health`, `health_detail`, `last_seen_at`, `catchup_k8s_version` per machine |
| `cluster_status` | Sigils / operator | `drift_since` per drift kind, `rollout_hold` (`reason`, `by`, `until`) |
| `rollout_policies` | IaC | Policy spec JSON (§3) |
| `rollouts` | Sigils | One row per rollout; partial unique index on `cluster_id` for non-terminal states (`S-0015 R2`) |
| `rollout_suppressions` | Sigils | Suppressed target per `(cluster_id, kind)` after an abort (`S-0015 R5`) |
| `talos_releases.artifacts_synced_at` | Sigils | Set whenever a release's artifact list is replaced, even when empty (§2b) |

`observed_talos_version`, `observed_k8s_version`, and `observed_schematic_id` stay on `machines`, where the executor
already records them.

The Image Factory schematic ID is a content hash, and Sigils does not fetch schematic bodies. The extensions and
overlay a machine needs therefore come from the `SchematicRule` that resolved its schematic. A pool schematic or the
cluster default schematic declares none.

## §10 Metric cardinality

Rollout and reconcile metrics never use machine IDs or names, topology node IDs, rollout IDs, operation IDs, or
extension names as labels. `version` appears only on `sigils_cluster_observed_talos_version_machines`. Per-object
detail is served by `GetRollout`, `WatchRollout`, and `PlanRollout`. This follows the version matrix's informal rule
("version strings only on a few explicit gauges"). If a future change needs it to be enforced, it should become an
ADR rule.

## Decisions (from review)

- Health checks: **Talos-only** for v1. No Kubernetes API dependency in core.
- Stage-0 render contract during a rollout: **observed** version per machine (Talos) and per cluster (K8s). Machines with no observed version fall back to desired. The ceiling check applies to the rendered version.
- `failure_domain_kind`: **map** it to a single-level ephemeral policy. The wire format is unchanged.
- Canary failure: **auto-abort** only when verified back in the previous healthy state; otherwise `paused`. `paused` is reserved for explicit operator pauses and states that need manual recovery. Constraint waits use the separate, self-resuming `blocked` state.
- Metrics: state gauges come from a scrape-time collector (aggregate with `max by`), and events are counters/histograms (aggregate with `sum`). No high-cardinality IDs as labels. Version-check reasons are not duplicated from `sigils_version_check_rejections_total`.
- ADR is **S-0015**, with R6 (per-machine path check from observed, with hops), R7 (extension/overlay gate), and R8 (no data wipe without explicit opt-in; opt-out always wins; non-system disks never wiped).
- The stack's "refuse version edits while an upgrade is running" is **relaxed** and replaced with supersede, shipped in the same PR as the observed render contract (slice 5).
- Desired edits are path-checked against the **lowest observed** version.
- Talos/K8s order is chosen by `CheckPair` feasibility. **K8s may have to go first**, not always Talos.
- Lagging machines **always catch up automatically** through legal one-minor hops, holding one budget slot. Hops whose Talos can't run the cluster's K8s render an older, supported kubelet (skew-safe) instead of being skipped.
- Missing Talos extensions/overlays are a **blocker**: rejected at edit time when the data proves the artifact is absent, and `blocked` (never assumed OK) when no data exists yet.
- The global default is for **new clusters only**. Existing clusters are driven solely by config applied through the API.
- Reprovision is an **optional fallback/accelerator**: `never` (the default) means the hop path only and never wipe; `on_failure`; `prefer`. Workers only in v1, with per-machine approval by default and opt-out per machine or pool. It never touches non-system disks or user volumes (local PVs, LVM).
- For `extension_data_missing`, the controller **triggers an on-demand artifact fetch** for the affected release(s), outside the sync's 20-per-run budget (for now).
