# Proposal: declarative-rollouts

## Why

Applying changes from GitOps, Terraform, or Pulumi to Sigils should make Sigils reconcile on its own, with no extra
imperative command. Today it cannot:

- `Cluster.talos_version` / `kubernetes_version` are both the IaC-owned desired versions and the Stage-0 render input
  (`S-0006 R1`), and the executor compare-and-swaps them when an upgrade finishes. Bumping `talos_version` on a
  cluster with machines changes every node's render contract without upgrading any node. Bumping
  `kubernetes_version` leaks new kubelet images through reconcile re-applies, outside `upgrade-k8s`.
- Observed per-machine versions exist (`Machine.observed_talos_version`, `observed_schematic_id`) but nothing compares
  them with desired.
- `S-0014 R2` is checked once against the cluster's stored version, never per machine, so a machine that missed a
  rollout can skip a minor.
- Failure domains are one level deep, with no disruption budget, canary, soak, or store-level overlap guard. The local
  executor ignores `req.machine_ids` and `max_concurrency_per_domain`.
- Nothing checks that a schematic's extensions and overlays are published for the target release.

## What changes

- ADR `S-0015` (R1–R8): desired vs observed ownership, one rollout per cluster in the store, planning in core,
  budget/quorum safety with automatic blocking, verified auto-abort, per-machine path checks with catch-up hops,
  an extension/overlay availability gate, and no data wipe without an explicit opt-in.
- Executor fix: the local executor upgrades exactly `req.machine_ids` and honors `max_concurrency_per_domain`.
- Schema `0005_rollouts`: machine health, cluster drift/hold status, rollout policies, rollouts with a partial unique
  index, suppressed targets, `talos_releases.artifacts_synced_at`, and the extensions/overlay a `SchematicRule`
  requires. State export/import carries policies and holds.
- The executor stops writing desired versions and records observed state only.
- Stage 0 renders against observed versions (per machine for Talos, per cluster for Kubernetes) with a desired
  fallback. `UpdateCluster` no longer refuses edits mid-upgrade, path-checks against the lowest observed version, and
  rejects targets whose required extensions are proven absent.
- A pure planner (`internal/rollout`) with nested topology levels, budgets, canary, hop chains, and violations as
  data, exposed as `RolloutService.PlanRollout` and `sigils rollout plan`.
- A Talos-only health observer, a rollout controller inside the reconcile loop, imperative upgrades rewired onto
  rollouts, Kubernetes reconciliation ordered by the SDK, metrics and alerts, and optional reprovisioning.

## Non-goals

- Kubernetes API health checks in core (health is Talos-only; `S-0008 R1` stays clear-cut).
- Per-policy failure handling knobs. Failure rules are fixed (blocked / paused / aborted).
- Version fields on rollout policies. Targets come only from desired cluster state (`S-0014 R1`).
- Reprovisioning control-plane machines.
- Moving hop, budget, or version logic into executor plugins (`S-0015 R3`).

## Impact

- Governing rules: `S-0001 R1`, `S-0001 R2`, `S-0003 R3`, `S-0004 R1`, `S-0006 R1`, `S-0008 R2`, `S-0008 R3`,
  `S-0009 R3`, `S-0010 R4`, `S-0011 R1`, `S-0012 R1`, `S-0013 R1`, `S-0014 R1`–`R4`, `S-0015 R1`–`R8`.
- Behavior changes:
  - Finished upgrades no longer write `cluster.talos_version` / `kubernetes_version`; observed fields change instead.
  - `UpdateCluster` accepts version edits while an upgrade runs (the rollout is superseded), and path-checks against
    the lowest observed version rather than the stored one.
  - Stage 0 renders against observed versions.
  - Imperative `UpgradeTalos` / `UpgradeKubernetes` create rollouts, share the overlap lock, and reject targets that
    differ from desired unless the caller holds the cluster.
- Specs: new `rollouts`; modified `upgrades`, `clusters`, `versions`, `patching`, `boot-config`, `reconciliation`,
  `state-migration`, `cli`. Contract: `docs/contracts/control-plane-v1.md`. Design: `docs/design/system-overview.md`,
  new `docs/design/rollouts.md`, new `docs/operations/rollouts.md`.
