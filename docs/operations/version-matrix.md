# Operating the Talos/Kubernetes version matrix

Sigils decides whether a Talos/Kubernetes pair is supported, and whether an upgrade is allowed, only
from the Talos SDK compiled into the server plus a one-minor-at-a-time rule (`S-0014 R1`, `S-0014 R2`).
The database records which releases exist and the default pair; it never grants or revokes support.
Mechanism: [`../design/version-matrix.md`](../design/version-matrix.md).

## What is supported

```sh
sigils versions list          # releases, SDK support per release, the SDK ceiling, and the resolved default
sigils versions release v1.14.9   # one Talos release plus its Image Factory extensions/overlays
```

- **SDK ceiling.** The newest Talos minor this build supports (`sdk.talos_ceiling`, and
  `sigils_version_sdk_ceiling_info`). Newer Talos releases are listed with `needs_sigils_upgrade` and
  are rejected with `FailedPrecondition` until you run a Sigils release built with a newer SDK
  (`S-0014 R3`).
- **Kubernetes range.** Each supported Talos minor supports a range of Kubernetes minors (for example
  Talos v1.14 supports Kubernetes v1.32–v1.37 with SDK v1.14.x).

## Defaults

New clusters that omit versions get the **global default**; a cluster's stored versions are its
per-cluster override. If only one version is given, the other is the newest known release compatible
with it.

```sh
sigils versions default get
sigils versions default set --latest                                   # follow the newest supported pair (initial mode)
sigils versions default set --pin --talos v1.14.9 --kubernetes v1.36.2  # e.g. keep prod on a tested pair
```

A pinned pair is re-checked on every use (`S-0014 R4`). After an SDK bump that drops it,
`sigils_version_default_invalid` becomes `1`, `CreateCluster` without versions fails with
`FailedPrecondition`, and you must re-pin or switch to `--latest`. Sigils never silently substitutes
another pair.

## Upgrades

Upgrades move one minor at a time for both Talos and Kubernetes. Within that step any patch is allowed,
so a Talos upgrade can go straight to the newest patch of the next minor (`v1.13.0 → v1.14.9`). The
SDK's host bounds (Talos 1.14 still works alongside 1.12 nodes) only describe mixed-version
compatibility during a rolling upgrade; they are not an upgrade path. Kubernetes cannot be downgraded
across minors. Each step must also keep the pair supported, so a
cluster that is far behind alternates:

```text
Talos v1.12 / K8s v1.34  →  Talos v1.13  →  K8s v1.35 → K8s v1.36  →  Talos v1.14  →  K8s v1.37
```

Version edits through `UpdateCluster` are path-checked against the lowest version the machines observably
run, and are accepted while an upgrade is running; each machine keeps rendering its observed versions until
it is upgraded. A finished upgrade records only observed versions (each machine's
`observed_talos_version`, or `observed_k8s_version` after `upgrade-k8s`); it never writes the cluster's
desired `talos_version` / `kubernetes_version`, which stay owned by whoever applies them through the API
(`S-0015 R1`). Re-plan the next step from the machines' observed versions.

Dry-run any step before starting it:

```sh
sigils versions check --talos v1.14.9 --current-talos v1.13.5 --current-kubernetes v1.36.2
```

`check` prints every applicable check (`pair`, `talos_upgrade`, `k8s_upgrade`) with its `reason` and
exits non-zero if any fails. The same checks run inside `CreateCluster`, `ImportCluster`,
`UpdateCluster`, `UpgradeTalos`, and `UpgradeKubernetes`:

| Reason | Code | Meaning |
|---|---|---|
| `invalid_version` | `InvalidArgument` | Not a `vMAJOR.MINOR.PATCH` version, or a Talos minor the SDK does not know |
| `k8s_out_of_range` | `InvalidArgument` | Kubernetes outside the supported range for that Talos minor |
| `minor_skip` | `InvalidArgument` | Upgrade skips a minor |
| `downgrade` | `InvalidArgument` | Kubernetes minor downgrade, or a Talos downgrade of more than one minor |
| `sdk_upgrade_path` | `InvalidArgument` | The SDK denies the Talos host → target path |
| `above_ceiling` | `FailedPrecondition` | Talos newer than this build's SDK |
| `upgrade_other_first` | `FailedPrecondition` | Upgrade the other component first (the message says which) |
| `unknown_release` | `FailedPrecondition` | A patch that is not a known release in a minor that sync has populated |

## Release sync

The inventory starts with the SDK's own Talos version, the SDK's default Kubernetes version, and every
existing cluster's versions (re-seeded on every start). Sync adds published releases:

| Kind | Primary source | Fallback |
|---|---|---|
| Talos releases and Image Factory extensions/overlays | Image Factory (`/versions`, `/version/{v}/extensions/official`, `/version/{v}/overlays/official`) | GitHub releases (`siderolabs/talos`) |
| Kubernetes releases | `ghcr.io/siderolabs/kubelet` tags | `dl.k8s.io/release/stable-1.NN.txt` (latest patch per minor) |

```yaml
# server.yaml
versions:
  sync_interval: 6h        # default; "0" disables scheduled sync; disabled by default with --bootstrap
  # mirror_url: https://mirror.internal/sigils/versions.json   # air-gapped: replaces every source
  # ca_file: /etc/sigils/mirror-ca.pem                          # replaces system roots for upstream TLS
  # image_factory_url / github_api_url / kubelet_registry_url / dl_k8s_io_url: per-source overrides
```

Changes to `versions:` need a restart (hot-reload validates them and logs a warning). Upstream requests
use TLS 1.3 with hybrid PQC key exchange (`S-0002 R1`). Plain HTTP requires `--bootstrap` and the
literal address `127.0.0.1`. Registry pagination must stay on the same origin. URLs may carry
credentials or a signed query string; `sync status`, recorded run errors, and logs show them only as
`scheme://host/path` (a query appears as `?<redacted>`).

```sh
sigils versions sync --dry-run   # what would be added
sigils versions sync             # run now (admin; audited)
sigils versions sync status      # last run per source, last success, next scheduled run
```

- Only one replica runs each scheduled sync. Others record `skipped_locked` while the PostgreSQL
  advisory lock is held or `skipped_recent` if the sync already ran in this interval. Manual
  syncs still take the lock and can run between scheduled attempts.
- Allow for an extra PostgreSQL session per concurrent sync attempt. The lock session stays
  outside the connection pool so readiness probes can run even with a pool size of one.
- Sync failures never affect `/readyz` (`S-0013 R1`); they show up only in metrics and `sync status`.
- In `latest` mode the default moves forward automatically after a sync. The change is audited with
  principal `system:version-sync` (`S-0009 R3`) only when the new pair uses a release that sync added;
  a concurrent administrator change is audited only as the administrator's. A pinned default never moves.
- Without a sync the inventory does not block unknown patches; once sync has recorded releases for a
  minor, a patch missing from that minor is rejected (`unknown_release`). Use
  `sigils versions add-release` for releases sync cannot see.

### Air-gapped mirror document

`mirror_url` points at one JSON document. Entries in `talos_artifacts` are optional; a release without
one is simply skipped, and the 20-per-run Image Factory fetch budget does not apply to the mirror:

```json
{
  "talos": [{"version": "v1.14.9", "released_at": "2026-12-01T00:00:00Z"}],
  "kubernetes": [{"version": "v1.37.1"}],
  "talos_artifacts": {
    "v1.14.9": {
      "extensions": [{"name": "siderolabs/iscsi-tools", "ref": "ghcr.io/siderolabs/iscsi-tools:v0.2.0", "digest": "sha256:…"}],
      "overlays": [{"name": "rpi_generic", "image": "ghcr.io/siderolabs/sbc-raspberrypi:v0.1.0"}]
    }
  }
}
```

## Metrics

Served on the metrics listener (`:9001`). Once shipped, these names and labels are part of the operator
contract. Labels are low-cardinality; version strings appear only on the two `_info` gauges.

| Metric | Type | Labels |
|---|---|---|
| `sigils_version_check_rejections_total` | counter | `check` (`pair`, `talos_upgrade`, `k8s_upgrade`), `reason` (table above) |
| `sigils_version_sdk_ceiling_info` | gauge (=1) | `talos_minor`, `sdk_version` |
| `sigils_version_default_info` | gauge (=1) | `mode`, `talos_version`, `kubernetes_version` |
| `sigils_version_default_invalid` | gauge (0/1) | — |
| `sigils_version_default_changes_total` | counter | `mode`, `cause` (`sync`, `api`, `seed`) |
| `sigils_version_sync_enabled` | gauge (0/1) | — |
| `sigils_version_sync_runs_total` | counter | `source`, `trigger` (`schedule`, `manual`), `result` (`success`, `partial`, `failed`, `skipped_locked`, `skipped_recent`) |
| `sigils_version_sync_duration_seconds` | histogram | `source` |
| `sigils_version_sync_last_success_timestamp_seconds` | gauge | `source` |
| `sigils_version_sync_last_attempt_timestamp_seconds` | gauge | `source` |
| `sigils_version_sync_errors_total` | counter | `source`, `reason` (`http_status`, `timeout`, `tls`, `network`, `parse`, `store`) |
| `sigils_version_sync_upstream_http_requests_total` | counter | `source`, `code` |
| `sigils_version_releases_discovered_total` | counter | `kind` (`talos`, `kubernetes`, `schematic`), `source` |
| `sigils_version_releases_known` | gauge | `kind`, `source` (`seed`, `sync`, `manual`) |
| `sigils_version_releases_above_ceiling` | gauge | `kind` |

`source` is one of `image_factory`, `github`, `kubelet_registry`, `dl_k8s_io`, `mirror`.

### Alerts

[`prometheus/version-sync-rules.yaml`](prometheus/version-sync-rules.yaml) is an example
`PrometheusRule` with `VersionSyncStale`, `VersionSyncFailing`, `VersionSyncNotRunning`,
`VersionDefaultInvalid`, and `SigilsUpgradeAvailable`. Its thresholds assume the default 6h interval.

## Bumping the Talos SDK (CI / Renovate)

The SDK version (`github.com/siderolabs/talos/pkg/machinery` in `go.mod`) *is* the support matrix. A bump
(manual or from a dependency bot):

1. Changes the ceiling and Kubernetes ranges with no code change. `go test ./internal/versions/...`
   asserts the ceiling equals the SDK tag's minor; update the pinned test versions in
   `internal/versions/versions_test.go` when the ranges move.
2. Re-seeds the new SDK Talos version and default Kubernetes version on the next start.
3. May invalidate a pinned default (`sigils_version_default_invalid`), so call it out in release notes.

Review SDK bump PRs as support-matrix changes and keep them separate from unrelated dependency updates.
