# S-0014: Talos/Kubernetes compatibility comes only from the compiled Talos SDK plus a no-minor-skip rule

- Status: accepted
- Date: 2027-01-01
- PR: #17
- Sign-off: @dusto
- Supersedes: —
- Superseded-by: —

## Context

Sigils creates clusters and drives Talos and Kubernetes upgrades, but until now nothing checked that a requested
Talos/Kubernetes pair works together or that an upgrade path is legal. `CreateCluster` hardcoded a version pair,
`UpgradeTalos` only checked that a target was non-empty, and `UpgradeKubernetes` never compared the target with the
cluster's Talos version.

The Talos machinery SDK already encodes the authoritative answer in `pkg/machinery/compatibility`: per Talos minor it
declares the supported Kubernetes range, the host versions it stays compatible with, and denied host versions. Config generation also
goes through that SDK's `VersionContract`, so Sigils cannot safely render configs for a Talos minor newer than the SDK
it was built with.

Sigils is adding a persisted release inventory (seeded and auto-synced from upstream), per-release Image Factory data,
and a global default version pair. Such tables are an obvious place for a future change to add "support overrides" or
a hand-maintained matrix that drifts from the SDK. Upstream Talos and Kubernetes both require upgrading one minor at a
time; a Talos upgrade may go straight to the newest patch of the next minor. The SDK's host bounds (for example,
`MinimumHostUpgradeVersion` 1.12 for Talos 1.14) describe which older nodes a newer Talos still works alongside during a
rolling upgrade. They are not an upgrade path, and reading them as one would let a cluster skip a minor.

## Decision

- **R1** Whether a Talos/Kubernetes version pair is supported, and whether a Talos or Kubernetes upgrade path is allowed, MUST be decided only by the compiled Talos SDK (`github.com/siderolabs/talos/pkg/machinery/compatibility`) together with `R2`. Persisted data (release inventory, Image Factory data, defaults, sync results) MUST NOT grant or revoke support, and no persisted compatibility-matrix or support-override table may be introduced.
- **R2** Talos and Kubernetes upgrades MUST NOT skip a minor version: the target minor MUST equal the current minor or the current minor plus one, and any patch of that minor (including its newest) is allowed. The SDK's host-compatibility bounds MUST NOT be treated as permission to skip a minor. Kubernetes downgrades across minors MUST be rejected; Talos downgrades MUST stay within one minor and within the SDK's downgrade bounds.
- **R3** Talos versions whose minor is newer than the compiled SDK's own minor (the "SDK ceiling") MUST be rejected with `CodeFailedPrecondition` and never used to render configuration; supporting a newer Talos minor requires a Sigils release built against a newer SDK.
- **R4** A stored default version pair (including an operator-pinned default) MUST be re-validated against `R1` and `R3` on every use, and MUST fail loudly when no longer valid instead of silently falling back to another pair.

## Consequences

- Bumping the Talos SDK is the only way to widen or change the support matrix, and doing so changes it automatically; CI must re-run the compatibility tests after an SDK bump.
- The release inventory can still reject a version that does not exist as a published release (an existence check), but it can never make an SDK-unsupported pair usable or an SDK-supported published release unsupported.
- Operators who pin a default must re-pin after an SDK bump that drops the pinned pair; the system surfaces this instead of guessing.
- Clusters more than one minor behind must be walked forward one minor at a time, alternating Talos and Kubernetes upgrades as the SDK ranges require.
