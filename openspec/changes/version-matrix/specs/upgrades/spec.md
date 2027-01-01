## ADDED Requirements

### Requirement: Upgrade path validation
The system SHALL validate `UpgradeTalos` and `UpgradeKubernetes` targets before planning or dispatching any
operation: the target SHALL be at most one minor away from the cluster's current version (no Kubernetes
downgrade across minors), SHALL satisfy the SDK's upgrade path, and SHALL remain compatible with the cluster's
other component version, with errors telling the caller which component to upgrade first.
(Constrained by: `S-0014 R1`, `S-0014 R2`, `S-0014 R3`)

#### Scenario: Minor skip rejected
- **WHEN** `UpgradeTalos` targets `v1.14.9` on a cluster running Talos `v1.12.4`
- **THEN** the call fails with `CodeInvalidArgument` (`minor_skip`) telling the caller to upgrade to the newest `v1.13` patch first, and no operation is created (the SDK's host-compatibility bound of `v1.12` for Talos `v1.14` is not an upgrade path)

#### Scenario: Jump to the newest patch of the next minor
- **WHEN** `UpgradeTalos` targets `v1.14.9` on a cluster running Talos `v1.13.0` with a supported Kubernetes version
- **THEN** the check passes: patch versions within the next minor may be skipped

#### Scenario: Kubernetes too new for Talos
- **WHEN** `UpgradeKubernetes` targets `v1.37.1` on a cluster running Talos `v1.13.5` (supports up to `v1.36`)
- **THEN** the call fails with `CodeFailedPrecondition` (`upgrade_other_first`) telling the caller to upgrade Talos first

#### Scenario: Kubernetes too old for the Talos target
- **WHEN** `UpgradeTalos` targets `v1.14.9` on a cluster running Kubernetes `v1.31.4`
- **THEN** the call fails with `CodeFailedPrecondition` (`upgrade_other_first`) telling the caller to upgrade Kubernetes first

#### Scenario: Patch upgrade
- **WHEN** `UpgradeTalos` targets `v1.14.9` on a cluster running Talos `v1.14.2` with a supported Kubernetes version
- **THEN** the check passes and the upgrade is planned
