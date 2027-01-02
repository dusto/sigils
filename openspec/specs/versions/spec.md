# Specification: versions

## Requirements

### Requirement: SDK-derived version compatibility
The system SHALL decide whether a Talos/Kubernetes pair is supported only from the compiled Talos SDK
(`pkg/machinery/compatibility`), SHALL reject Talos versions whose minor is newer than the SDK's own minor with
`CodeFailedPrecondition`, and SHALL reject unsupported pairs with `CodeInvalidArgument` naming the supported
Kubernetes range for that Talos minor. Persisted data SHALL NOT change the result.
(Constrained by: `S-0014 R1`, `S-0014 R3`)

#### Scenario: Kubernetes outside the Talos range
- **WHEN** a caller checks Talos `v1.14.9` with Kubernetes `v1.31.0`
- **THEN** the check fails with `CodeInvalidArgument` and a message stating that Talos `v1.14` supports Kubernetes `v1.32`–`v1.37`

#### Scenario: Talos newer than the SDK ceiling
- **WHEN** a caller checks Talos `v1.15.0` on a build whose SDK is `v1.14.9`
- **THEN** the check fails with `CodeFailedPrecondition` and a message stating that Talos `v1.15` requires a Sigils release built with Talos SDK ≥ `v1.15`

#### Scenario: Restore a cluster from a newer SDK
- **WHEN** a restored cluster uses a Talos minor above the receiving server's SDK ceiling (as its desired version, or as a machine's observed version)
- **THEN** bootstrap, pool and rendering of the affected machines fail with `CodeFailedPrecondition` before any configuration is generated

### Requirement: Release inventory and defaults
The system SHALL keep a release inventory of Talos and Kubernetes patch releases (`source` = `seed`, `sync`, or
`manual`), seeded at startup with the SDK's Talos version, the SDK's default Kubernetes version, and every existing
cluster's versions, and a global default that either follows the newest supported pair (`latest`) or is pinned by
an administrator (`pinned`). When the inventory holds a synced release in a minor, a requested version in that
minor that is not in the inventory SHALL be rejected with `CodeFailedPrecondition`. A pinned default SHALL be
re-checked against the SDK and the inventory on every use and fail loudly when it no longer passes.
Each Talos release SHALL record `artifacts_synced_at` whenever its Image Factory artifact list is replaced by sync,
the mirror document, or `ImportTalosArtifacts`, even when the list is empty; only releases with that marker count as
having artifact data, and sync does not re-fetch them.
(Constrained by: `S-0001 R1`, `S-0001 R2`, `S-0014 R1`, `S-0014 R4`, `S-0015 R7`)

#### Scenario: Latest default follows new releases
- **WHEN** the default mode is `latest` and a newer supported Talos or Kubernetes release is added to the inventory
- **THEN** the resolved default moves to the newest Talos release at or below the SDK ceiling and the newest Kubernetes release supported with it

#### Scenario: Stale pin after an SDK bump
- **WHEN** the default is pinned to a pair the current SDK no longer supports
- **THEN** creating a cluster without explicit versions fails with `CodeFailedPrecondition` and `sigils_version_default_invalid` is `1`

#### Scenario: Unknown patch in a synced minor
- **WHEN** the inventory holds synced Talos `v1.14.x` releases and a caller requests Talos `v1.14.99`
- **THEN** the request fails with `CodeFailedPrecondition` (`unknown_release`)

#### Scenario: Pin to a patch that sync later shows does not exist
- **WHEN** the default was pinned to Talos `v1.14.99` before any `v1.14` release was synced, and sync then records `v1.14.10`
- **THEN** creating a cluster without explicit versions fails with `CodeFailedPrecondition` (`unknown_release`), exactly as an explicit request for `v1.14.99` does, and `sigils_version_default_invalid` is `1`

### Requirement: VersionService
The system SHALL expose `VersionService` with `ListVersions`, `CheckVersions`, `GetDefaultVersions`,
`SetDefaultVersions`, `AddRelease`, `ImportTalosArtifacts`, `SyncVersions`, `GetSyncStatus`, and `GetTalosRelease`,
each annotated with `sigils.v1.rpc_auth`; listing and checking are available to any authenticated caller, mutations
require the admin role and are audited. `ImportTalosArtifacts` replaces a known Talos release's extension and
overlay lists, and `GetTalosRelease` reports `artifacts_synced_at`.
(Constrained by: `S-0003 R3`, `S-0009 R3`, `S-0012 R1`)

#### Scenario: Dry-run an upgrade
- **WHEN** a caller invokes `CheckVersions` with `current_talos_version = v1.13.5`, `current_kubernetes_version = v1.36.2`, and `talos_version = v1.14.9`
- **THEN** the response reports the `talos_upgrade` check (a `pair` check also runs when both target versions are given) with its result, reason, and message without changing state

#### Scenario: Import artifacts for a manual release
- **WHEN** an administrator imports an empty artifact list for manual release `v1.14.7`
- **THEN** `GetTalosRelease` reports `artifacts_synced_at` and no artifacts, and a second import replaces the lists

#### Scenario: Pin the default
- **WHEN** an administrator calls `SetDefaultVersions(mode = pinned, talos_version = v1.14.9, kubernetes_version = v1.36.2)`
- **THEN** the pair is checked, stored, audited, and returned as the resolved default until changed

### Requirement: Automatic release sync
The system SHALL periodically (and on `SyncVersions`) discover Talos and Kubernetes patch releases and Image
Factory extension/overlay data from upstream or a configured mirror using stdlib HTTP, run each scheduled sync on
at most one replica, record each run, expose Prometheus metrics under the `sigils_version_` prefix on the metrics
listener, and never affect readiness. Sync SHALL use HTTPS with TLS 1.3 or newer except for
`http://127.0.0.1` in bootstrap mode. Registry pagination and authenticated redirects SHALL stay
on the original origin. Configured upstream URLs SHALL appear in `GetSyncStatus`, recorded run errors, and logs
only without userinfo, query, or fragment. A sync SHALL report and audit a default change as its own
(principal `system:version-sync`) only when the stored default policy is unchanged, in `latest` mode, and the
new resolved pair uses a release that sync added.
(Constrained by: `S-0002 R1`, `S-0008 R1`, `S-0009 R3`, `S-0013 R1`, `S-0013 R4`, `S-0014 R1`)

#### Scenario: Above-ceiling release discovered
- **WHEN** sync discovers Talos `v1.15.0` on a build whose SDK ceiling is `v1.14`
- **THEN** the release is recorded and listed as "needs Sigils upgrade", is not used as a default, and `sigils_version_releases_above_ceiling{kind="talos"}` is at least `1`

#### Scenario: Upstream rate limited
- **WHEN** the Talos source returns HTTP `429`
- **THEN** the run is recorded as `failed` (or the fallback source is used), `sigils_version_sync_errors_total{reason="http_status"}` increases, and `/readyz` stays `200`

#### Scenario: Concurrent replicas
- **WHEN** two PostgreSQL-backed replicas start a scheduled sync at the same time
- **THEN** one runs the sync and the other records `sigils_version_sync_runs_total{result="skipped_locked"}`

#### Scenario: Readiness with a single pooled connection
- **WHEN** a PostgreSQL replica with one pooled connection holds the version sync lock
- **THEN** readiness probes can still ping the store and inventory queries can proceed

#### Scenario: Staggered replicas
- **WHEN** another replica wakes after the first scheduled sync finishes but before the interval elapses
- **THEN** it records `skipped_recent`, refreshes its gauges from shared state and makes no upstream requests
- **AND** a manual sync can still run before the next scheduled interval

#### Scenario: Mirror URL with credentials
- **WHEN** `versions.mirror_url` contains userinfo or a signed query string and the mirror request fails
- **THEN** `GetSyncStatus.mirror_url`, the recorded run error, and the log line show only `scheme://host/path` (a query is shown as `?<redacted>`)

#### Scenario: Sparse mirror artifacts
- **WHEN** the mirror document lists more than 20 supported Talos releases but has Image Factory data only for the oldest
- **THEN** one sync records that release's artifacts; the per-run fetch budget applies only to upstream Image Factory requests

#### Scenario: Administrator changes the default during a sync
- **WHEN** an administrator pins the default (or adds a manual release in `latest` mode) while a sync runs that discovers no releases
- **THEN** the sync reports no default change, emits no `version.default.auto_advance` audit event, and does not count `sigils_version_default_changes_total{cause="sync"}`
