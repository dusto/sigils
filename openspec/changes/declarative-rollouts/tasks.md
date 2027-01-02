# Tasks: declarative-rollouts

One PR per slice, stacked in order. Each slice ships the metrics for the code it adds and folds its spec deltas into
`openspec/specs/` (`S-0010 R4`).

1. [x] ADR `S-0015` plus the regenerated index, and this OpenSpec change.
2. [x] Executor fix: `runUpgradeTalos` upgrades exactly `req.machine_ids` (control plane serially first) and honors
   `max_concurrency_per_domain` inside each failure-domain wave. Adds `sigils_rollout_machine_upgrade_duration_seconds`
   and `sigils_rollout_machine_attempts_total`.
3. [ ] Schema `0005_rollouts` on both backends (`S-0001 R1`, `S-0001 R2`): `machine_status`, `cluster_status`,
   `rollout_policies`, `rollouts` plus the partial unique index (`S-0015 R2`), `rollout_suppressions`,
   `clusters.rollout_policy_id`, `machine_pools.rollout_policy_id`, `schematic_rules.extensions_json` / `overlay`,
   and `talos_releases.artifacts_synced_at` (set by sync and the mirror import). Contract tests, state export/import
   of policies and holds, `VersionService.ImportTalosArtifacts`, and `sigils versions import-artifacts`.
4. [ ] Stop the executor CAS (`S-0015 R1`): delete `AdvanceClusterVersion`, the CAS store method, and the
   `version_rejected` path; record observed versions only. Update the upgrades spec.
5. [ ] Render and edit gates: Stage 0 renders against observed Talos per machine and observed Kubernetes per cluster
   with the desired fallback and the ceiling check on the rendered version. Relax `updateVersions`: accept edits
   mid-upgrade, path-check against the lowest observed version with an SDK-chosen order, and add the §2b
   `missing_extension` edit gate (also on `SchematicRule` writes). Adds `sigils_render_version_fallback_total` and
   `sigils_extension_check_rejections_total{stage="edit"}`.
6. [ ] Planner (`internal/rollout`): policies, hop chains, per-hop `S-0014` checks, the §2b artifact gate, Talos/K8s
   ordering, nested levels and budgets, canary, violations as data, and the `failure_domain_kind` mapping.
   `RolloutService.PlanRollout` plus policy CRUD, `sigils rollout plan`, `sigils rollout-policy`. Adds
   `sigils_rollout_planner_duration_seconds`.
7. [ ] Health observer: periodic Talos-only probe filling `machine_status` and observed versions. Adds the health and
   etcd-margin metrics.
8. [ ] Rollout controller: drift detection, rollout creation, windows, wave stepping, catch-up hops holding one slot,
   soak, retries, blocked/paused/aborted rules, targeted artifact fetch, suppression, supersede-on-edit, lease, and
   the safety self-check (`S-0015 R2`–`R7`). `Get/List/Watch/Approve/Pause/Resume/Abort/Retry/RetryMachine/SkipMachine`
   RPCs and `sigils rollout` commands. Adds the scrape-time collector and lifecycle, safety, controller, lease,
   catch-up, and lagging metrics.
9. [ ] Imperative `UpgradeTalos` / `UpgradeKubernetes` create rollouts (`trigger=imperative`); `--hold` and
   `SetClusterRolloutHold`; pause/resume/abort/retry CLI. Adds `sigils_rollout_rejections_total`.
10. [ ] Kubernetes version reconciliation: cluster-wide `UPGRADE_KUBERNETES` rollouts ordered by the §2 SDK rule, with
    observed Kubernetes recorded on success.
11. [ ] Ops docs: `docs/operations/prometheus/rollout-rules.yaml`, dashboard JSON, `docs/operations/rollouts.md`,
    `docs/design/rollouts.md`, metrics reference in `docs/design/system-overview.md`, contract updates.
12. [ ] Integration scenarios on the multi-container Talos harness, each asserting metric deltas and ending with
    `sigils_rollout_safety_violations_total == 0`.
13. [ ] Optional reprovision (§2c, `S-0015 R8`): policy `catchup` block, `sigils.io/reprovision` label, pool override,
    reset + reinstall step with the disk-layout guard, `ApproveRolloutMachine`, `sigils rollout approve --machine`,
    and `sigils_rollout_reprovisions_total`. Archive this change.
