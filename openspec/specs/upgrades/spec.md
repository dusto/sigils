# Specification: upgrades

## Requirements

### Requirement: Failure-domain-aware rolling Talos upgrades
The system SHALL expose `OperationsService.UpgradeTalos` to upgrade cluster nodes to a
target `talos_version` using each machine's resolved hardware `SchematicRule`,
upgrading control-plane nodes strictly one at a time with etcd/Talos health
verification and upgrading workers across at most one `TopologyNode` failure domain
(`failure_domain_kind`, e.g., `cab-pair` or `availability-zone`) at a time. The local
executor SHALL upgrade exactly the machines listed in the operation's `machine_ids`
(every cluster machine when the list is empty), and SHALL run up to
`max_concurrency_per_domain` (default 1) workers of the current failure domain in
parallel; after a failure no further worker starts.
(Constrained by: `S-0004 R1`, `S-0006 R1`, `S-0015 R3`)

#### Scenario: Rolling upgrade respects cab-pair failure domains by topology node identity
- **WHEN** `UpgradeTalos` runs on a cluster spanning `site:dc1/cab-pair:pair-01` and `site:dc2/cab-pair:pair-01` with `failure_domain_kind = "cab-pair"`
- **THEN** control-plane nodes upgrade one by one with etcd quorum checks, and workers are grouped by `TopologyNode` ID (`domain_id`) rather than bare node name so identically named domains across sites execute in separate sequential waves

#### Scenario: Only the requested machines upgrade
- **WHEN** an `UPGRADE_TALOS` operation lists two of a cluster's eight machines
- **THEN** only those two machines are upgraded, and a listed machine outside the cluster fails the operation before any upgrade

#### Scenario: Concurrency inside a failure domain
- **WHEN** a failure domain has four workers and `max_concurrency_per_domain = 2`
- **THEN** at most two of them upgrade at the same time, and the next domain starts only after all four finish

#### Scenario: Preserve per-node hardware schematic on upgrade
- **WHEN** `UpgradeTalos` bumps a cluster from `v1.14.0` to `v1.14.1`
- **THEN** each node upgrades with its own hardware-matched schematic installer image (e.g., NVIDIA, iSCSI, Mellanox)

#### Scenario: Stream upgrade progress
- **WHEN** a client subscribes to `OperationsService.WatchOperation` for an active upgrade
- **THEN** per-node drain, upgrade, reboot, and health-check events stream in real time until terminal state

### Requirement: Orchestrated Kubernetes upgrades
The system SHALL expose `OperationsService.UpgradeKubernetes` to execute the Talos
`upgrade-k8s` workflow (preflight → control-plane manifests → kubelet rollout →
cluster addons) and atomically update `cluster.kubernetes_version` upon verified
completion across both callback (`ReportOperationProgress`) and executor-polling
(`GetOperation`) finalization paths.

#### Scenario: Successful Kubernetes upgrade
- **WHEN** `UpgradeKubernetes` runs for a healthy cluster targeting a supported Kubernetes version
- **THEN** preflight, control-plane, kubelet, and addon stages complete in order and `cluster.kubernetes_version` is updated transactionally regardless of whether completion is observed via callback or executor status polling

### Requirement: Upgrade path validation
The system SHALL validate `UpgradeTalos` and `UpgradeKubernetes` targets before planning or dispatching any
operation: the target SHALL be at most one minor away from the cluster's current version (no Kubernetes
downgrade across minors), SHALL satisfy the SDK's upgrade path, and SHALL remain compatible with the cluster's
other component version, with errors telling the caller which component to upgrade first. Whichever path records
a finished upgrade (API finalization or the local executor) SHALL re-check the resulting pair against the cluster's
current version of the other component and write the new version only if neither version changed since that
check; it SHALL NOT persist a pair the SDK rejects. A rejected pair SHALL fail the operation with the SDK
rejection and record `version_rejected` in its progress, whichever executor ran it, and active
`WatchOperation` streams SHALL end with that `FAILED` status rather than the executor's reported step status.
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

#### Scenario: The other component moved during the upgrade
- **WHEN** an `UpgradeKubernetes` operation to `v1.37.1` finishes on every node after the cluster's Talos version changed to `v1.13.5` (supports Kubernetes up to `v1.36`)
- **THEN** `cluster.kubernetes_version` keeps its previous value and the operation is `FAILED` with the SDK rejection and `version_rejected` in its progress, for both the local and a remote executor

#### Scenario: Last machine report completes a rejected local upgrade
- **WHEN** the local executor reports the last machine of an `UpgradeTalos` operation to `v1.13.5` as succeeded after the cluster's Kubernetes version changed to `v1.37.1`
- **THEN** `GetOperation`, the stored operation, and the terminal event of an active `WatchOperation` stream all show `FAILED`, and `cluster.talos_version` keeps its previous value

#### Scenario: Local Kubernetes upgrade rejected after a Talos downgrade
- **WHEN** a Talos downgrade to `v1.13.5` completes while a local `UpgradeKubernetes` operation to `v1.37.1` runs
- **THEN** the Kubernetes operation is `FAILED` with `version_rejected` in its progress, and `cluster.kubernetes_version` keeps its previous value
