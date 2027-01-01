# Version matrix (living design)

> Living document: edit in place as the system evolves; Git history is the record.
> The permanent rules are `S-0014 R1`–`R4`; operator guidance is in
> [`../operations/version-matrix.md`](../operations/version-matrix.md).

## Layers

```text
internal/versions          SDK-only checks (no DB): CheckPair, CheckTalosUpgrade, CheckKubernetesUpgrade,
                           SupportedRange, Ceiling, rejection + ceiling metrics          (S-0014 R1–R3)
internal/versions/catalog  Store-backed: seed/backfill, default resolution, inventory existence check,
                           default metrics, upstream sync runner + sync metrics          (S-0001 R1, S-0014 R4)
internal/api               VersionService handlers; Cluster/Operations call sites
cmd                        `sigils versions …`, server wiring, `versions:` config block
```

## SDK-derived checks (`S-0014 R1`–`R3`)

- **Ceiling.** The largest Talos minor for which `KubernetesVersion.SupportedWith` accepts any Kubernetes
  version, probed once at init from the SDK. A test asserts it equals the minor of `gendata.VersionTag`, so an
  SDK bump changes the ceiling with no code change.
- **Supported ranges.** `SupportedRange(talosMinor)` probes `SupportedWith` across Kubernetes minors, so no
  hand-maintained table exists. The range is used only for messages and listing; `CheckPair` always calls the SDK
  directly with the full patch version.
- **One-minor rule (`S-0014 R2`).** Talos: `|target.minor − current.minor| ≤ 1` and same major; any patch of
  the target minor is allowed, so `v1.13.0 → v1.14.9` is a single step. `TalosVersion.UpgradeableFrom(current)`
  then runs only as an extra guard (denied host versions, downgrade bounds). Its `MinimumHostUpgradeVersion`
  (e.g. 1.12 for Talos 1.14) describes which older nodes still work alongside a newer Talos during a rolling
  upgrade and never permits skipping a minor. Kubernetes: `target.minor ∈ {current.minor, current.minor+1}`;
  patch downgrades within a minor are allowed.
- **Cross-checks.** A Talos upgrade also runs `CheckPair(target, clusterK8s)`; if Kubernetes is too old the error
  says to upgrade Kubernetes first. A Kubernetes upgrade runs `CheckPair(clusterTalos, target)`; if the target is
  too new the error says to upgrade Talos first.
- **Errors.** `*versions.CheckError{Check, Reason, Code}` maps directly to a Connect code:

  | Reason | Code |
  |---|---|
  | `invalid_version`, `k8s_out_of_range`, `minor_skip`, `downgrade`, `sdk_upgrade_path` | `CodeInvalidArgument` |
  | `above_ceiling`, `upgrade_other_first`, `unknown_release` | `CodeFailedPrecondition` |

  The plan's reason list gained `invalid_version`, `downgrade`, and `sdk_upgrade_path` so parse errors,
  cross-minor Kubernetes downgrades, and SDK-denied host versions are not mislabeled.

## Inventory, existence, and defaults

- Versions are stored canonically as `vMAJOR.MINOR.PATCH` (input without `v` is accepted and normalized).
- `talos_releases` / `kubernetes_releases` hold every known release with `source ∈ {seed, sync, manual}`.
  Above-ceiling Talos releases are stored too; "needs Sigils upgrade" is computed at read time, never stored.
- **Existence check (`unknown_release`).** A requested version must exist in the inventory only when the
  inventory is authoritative for that minor, i.e. it holds at least one `source='sync'` release in the same minor.
  Seed-only or air-gapped installs keep accepting any SDK-supported patch. This rejects typos such as `v1.14.99`
  once sync has run, without making the inventory a support gate (`S-0014 R1`).
- **Default resolution.** `mode='latest'`: newest Talos release ≤ ceiling, then the newest Kubernetes release that
  passes `CheckPair` with it. `mode='pinned'`: the stored pair, re-checked on every use; an invalid pin returns
  `CodeFailedPrecondition` and sets `sigils_version_default_invalid 1` (`S-0014 R4`).
- **Partial requests.** Only Talos given → newest known Kubernetes passing `CheckPair`. Only Kubernetes given →
  newest known Talos ≤ ceiling that supports it. The stored cluster versions are the per-cluster override.
- **Seed (every startup, idempotent).** Upsert the SDK Talos tag and `constants.DefaultKubernetesVersion`
  (`source='seed'`), backfill every existing cluster's versions, and insert `version_defaults` as `latest` if
  absent.

## Image Factory data

`talos_release_artifacts(talos_version, kind ∈ {extension, overlay}, name, ref, digest, description)` is filled by
sync from `/version/{v}/extensions/official` and `/version/{v}/overlays/official` for supported releases that have
no artifacts yet (releases are immutable, so each is fetched once; at most 20 upstream fetches per run; the mirror document is already in memory, so its entries are not budgeted). `GetTalosRelease` returns
them so operators can check which extensions and overlays a target release offers before editing the
`SchematicRule` that selects the schematic; `SchematicRule` resolution itself is unchanged.

## Sync

- Sources (stdlib `net/http`, no provider SDK, `S-0008 R1`):
  - Talos: Image Factory `GET /versions`; GitHub `GET /repos/siderolabs/talos/releases` as fallback.
  - Kubernetes: `ghcr.io` anonymous token + `GET /v2/siderolabs/kubelet/tags/list` (Link pagination);
    `dl.k8s.io/release/stable-1.NN.txt` per relevant minor as fallback.
  - `mirror_url`: when set it replaces all sources with one JSON document (`talos`, `kubernetes`,
    `talos_artifacts`) for air-gapped installs.
- Stable releases only (no pre-release suffix). Talos minors from `ceiling−2` upward; Kubernetes minors from
  the lowest minimum among those Talos minors upward.
- Each attempted source records one `version_sync_runs` row (`success` / `partial` / `failed`); at most 100 rows
  per source are kept.
- Trigger: periodic `versions.sync_interval` (default `6h`; `0` disables; disabled by default in `--bootstrap`),
  plus manual `SyncVersions(dry_run)`. Config changes need a restart.
- `Store.TryVersionSyncLock` uses `pg_try_advisory_lock` on a dedicated PostgreSQL session outside the
  pool so readiness and inventory queries can still use the pool (`S-0013 R1`, `S-0013 R4`).
  SQLite uses an in-process mutex. A replica that cannot take the lock records
  `result="skipped_locked"` in metrics only.
- Under the lock, the scheduler checks the last scheduled attempt for the first primary source.
  A recent attempt produces `skipped_recent` even if that replica has already released the lock.
  Manual sync bypasses the interval check. The scheduler adds up to 10% positive jitter.
- A replica that skips the sync re-reads the latest persisted runs so its timestamp gauges match
  the leader's; alerts still aggregate with `max()` across replicas.
- Outbound HTTPS uses `crypto.NewClientTLSConfig` (TLS 1.3, hybrid PQC preferred, strict with
  `--tls-pqc-only`) per `S-0002 R1`. Plain HTTP requires `--bootstrap` and `127.0.0.1`. `versions.ca_file`
  replaces the system roots for a private mirror.
- Default changes caused by sync are audited with principal `system:version-sync` (`S-0009 R3`). A change
  counts as caused by sync only if the stored policy is unchanged, in `latest` mode, and the new pair uses a
  release the sync added; before/after comparison alone would claim concurrent administrator changes.
- Sync never affects `/readyz` (`S-0013 R1`).

## Metrics

All `sigils_` metrics from the plan's observability table, registered on the existing registry served on
`:9001`, plus `sigils_version_sync_enabled` (needed by the `VersionSyncNotRunning` alert). The
`sigils_version_sync_errors_total` reason set gains `network` for transport failures that are neither
timeouts nor TLS errors (e.g. connection refused). `sigils_version_sync_last_success_timestamp_seconds` / `last_attempt_timestamp_seconds` are rebuilt from
`version_sync_runs` at startup. Alerts ship as [`../operations/prometheus/version-sync-rules.yaml`](../operations/prometheus/version-sync-rules.yaml).

## Rejected alternatives

- **Persisted support matrix or overrides.** Drifts from the SDK and lets data widen support (`S-0014 R1`).
- **Hand-maintained Talos-minor → K8s-range table.** Probing the SDK produces the same data without a second
  place to update on an SDK bump.
- **Strict existence check everywhere.** Would break air-gapped installs and seed-only databases that have only
  two known releases.
- **Leader election via a lease row.** The advisory lock is already used for migrations and releases itself when
  the holder dies.
