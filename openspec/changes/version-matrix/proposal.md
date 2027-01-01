# Proposal: version-matrix

## Why

`CreateCluster` hardcodes `v1.14.9` / `v1.33.0`, nothing checks that a requested Talos/Kubernetes pair works
together, `UpgradeTalos` only checks that the target is non-empty, and `UpgradeKubernetes` never compares the
target with the cluster's Talos version. Operators can create unsupported clusters and start upgrades that skip
minors or break the Talos/Kubernetes pairing mid-flight.

## What changes

- New `internal/versions` package: SDK-backed `CheckPair`, `CheckTalosUpgrade`, `CheckKubernetesUpgrade`,
  `SupportedRange`, and `Ceiling`, all derived from `github.com/siderolabs/talos/pkg/machinery/compatibility`
  plus the no-minor-skip rule (`S-0014 R1`–`R3`).
- New persisted release inventory (`talos_releases`, `kubernetes_releases`), per-release Image Factory
  extension/overlay data, a singleton `version_defaults` row (`latest` or `pinned`), and `version_sync_runs`
  history, behind `Store` on both backends (`S-0001 R1`, `S-0001 R2`). No support-matrix table (`S-0014 R1`).
- Startup seed (SDK Talos tag, SDK default Kubernetes version, backfill from existing clusters).
- New additive `VersionService` (`ListVersions`, `CheckVersions`, `GetDefaultVersions`, `SetDefaultVersions`,
  `AddRelease`, `SyncVersions`, `GetSyncStatus`, `GetTalosRelease`) with `sigils.v1.rpc_auth` on every RPC
  (`S-0003 R3`, `S-0012 R1`), audited mutations (`S-0009 R3`), and a `sigils versions` CLI.
- `CreateCluster` / `ImportCluster` resolve missing versions from the default and inventory, then check the pair;
  `UpdateCluster` checks the resulting pair; `UpgradeTalos` / `UpgradeKubernetes` check the upgrade path.
- Phase 2: periodic and manual upstream sync (Image Factory / GitHub for Talos, `ghcr.io/siderolabs/kubelet` /
  `dl.k8s.io` for Kubernetes, or a single mirror), single-replica leadership via a PostgreSQL advisory lock, and
  Prometheus metrics on `:9001` with example alerts.

## Non-goals

- Supporting Talos minors newer than the compiled SDK (`S-0014 R3`).
- Topology- or tenant-level version defaults.
- Automatically upgrading existing clusters when the default moves.
- Verifying that a custom schematic's extensions exist for a target release (the stored Image Factory data makes
  this possible later; this change only stores and exposes it).

## Impact

- Governing rules: `S-0001 R1`, `S-0001 R2`, `S-0003 R1`, `S-0003 R3`, `S-0008 R1`, `S-0009 R3`, `S-0011 R1`,
  `S-0012 R1`, `S-0012 R2`, `S-0013 R1`, `S-0013 R4`, `S-0014 R1`–`R4`.
- Behavior change: requests that previously succeeded with unsupported pairs or minor-skipping upgrades now fail
  with `CodeInvalidArgument` / `CodeFailedPrecondition`. New clusters without explicit versions get the resolved
  default (initially the SDK's Talos tag and `constants.DefaultKubernetesVersion`) instead of `v1.33.0`.
- Specs: new `versions`; modified `clusters`, `upgrades`, `cli`. Contract: `docs/contracts/control-plane-v1.md`.
  Design: `docs/design/system-overview.md`, new `docs/operations/version-matrix.md`.
