# Specification: upgrades

## Requirements

### Requirement: Failure-domain-aware rolling Talos upgrades
The system SHALL expose `OperationsService.UpgradeTalos` to start an imperative rollout
(`trigger = imperative`) that upgrades cluster nodes to a target `talos_version` using each
machine's resolved hardware `SchematicRule`, planned by the same planner, lock, and gates as
declarative rollouts and dispatched one wave per operation. A `failure_domain_kind` /
`max_concurrency_per_domain` request without a policy maps to a single-level policy that
reproduces one failure domain at a time; combining them with `rollout_policy_id` /
`rollout_policy` SHALL fail with `CodeInvalidArgument`. A target other than the cluster's
desired version SHALL fail with `CodeFailedPrecondition` unless `hold` is set, which places a
rollout hold; a second upgrade while a rollout is active SHALL fail with `CodeAlreadyExists`.
`max_unavailable` and `ignore_window` MAY override the policy; quorum, version, and extension
checks are never bypassed. `dry_run` plans an operation without touching nodes. The upgrade
covers the cluster's nodes
upgrading control-plane nodes strictly one at a time with etcd/Talos health
verification and upgrading workers across at most one `TopologyNode` failure domain
(`failure_domain_kind`, e.g., `cab-pair` or `availability-zone`) at a time. The local
executor SHALL upgrade exactly the machines listed in the operation's `machine_ids`
(every cluster machine when the list is empty), and SHALL run up to
`max_concurrency_per_domain` (default 1) workers of the current failure domain in
parallel; after a failure no further worker starts.
(Constrained by: `S-0004 R1`, `S-0006 R1`, `S-0003 R3`, `S-0015 R2`, `S-0015 R3`)

#### Scenario: Rolling upgrade respects cab-pair failure domains by topology node identity
- **WHEN** `UpgradeTalos` runs on a cluster spanning `site:dc1/cab-pair:pair-01` and `site:dc2/cab-pair:pair-01` with `failure_domain_kind = "cab-pair"`
- **THEN** control-plane nodes upgrade one by one with etcd quorum checks, and workers are grouped by `TopologyNode` ID rather than bare node name so identically named domains across sites execute in separate sequential waves

#### Scenario: Imperative target other than desired
- **WHEN** `UpgradeTalos` targets `v1.14.10` on a cluster whose desired Talos is `v1.14.9`
- **THEN** the call fails with `CodeFailedPrecondition`; with `hold = true` a held imperative rollout starts and declarative rollouts stay suppressed until the hold is released or desired changes

#### Scenario: Overlapping upgrades
- **WHEN** a second `UpgradeTalos` is requested while the cluster's rollout is active
- **THEN** it fails with `CodeAlreadyExists` and `sigils_rollout_rejections_total{trigger="imperative",reason="active_rollout"}` increases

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
cluster addons) and, upon verified completion, record `observed_k8s_version` on every
machine the operation covered, across both callback (`ReportOperationProgress`) and
executor-polling (`GetOperation`) finalization paths. Finished upgrades SHALL NOT write the
cluster's desired `kubernetes_version` or `talos_version`.
(Constrained by: `S-0015 R1`)

#### Scenario: Successful Kubernetes upgrade
- **WHEN** `UpgradeKubernetes` runs for a healthy cluster targeting a supported Kubernetes version
- **THEN** preflight, control-plane, kubelet, and addon stages complete in order and every covered machine's `observed_k8s_version` is recorded transactionally regardless of whether completion is observed via callback or executor status polling, while `cluster.kubernetes_version` keeps the value last applied through the API

### Requirement: Upgrade path validation
The system SHALL validate `UpgradeTalos` and `UpgradeKubernetes` targets before planning or dispatching any
operation: the target SHALL be at most one minor away from the cluster's current version (no Kubernetes
downgrade across minors), SHALL satisfy the SDK's upgrade path, and SHALL remain compatible with the cluster's
other component version, with errors telling the caller which component to upgrade first. Finished upgrades
SHALL record observed versions only: a finished Talos upgrade records each machine's `observed_talos_version`
from its own report, and no path (API finalization or the local executor) SHALL write the cluster's desired
versions or re-check the pair at finalization, whichever executor ran the operation.
(Constrained by: `S-0014 R1`, `S-0014 R2`, `S-0014 R3`, `S-0015 R1`)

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

#### Scenario: The other component is mid-change before a wave
- **WHEN** a Talos rollout is about to dispatch a wave and a machine's rendered pair (its hop's Talos with the cluster's observed Kubernetes) fails `CheckPair`
- **THEN** the wave is not dispatched and the rollout is `blocked(version_check)`; rollouts re-plan from each machine's observed version before every wave instead of re-checking at finalization (`S-0015 R6`)

#### Scenario: Finished upgrades leave desired versions alone
- **WHEN** a local or remote `UpgradeTalos` to `v1.14.1` or `UpgradeKubernetes` to `v1.37.1` succeeds on every machine
- **THEN** the operation is `SUCCEEDED`, the machines report the new observed version, and `cluster.talos_version` / `kubernetes_version` keep the values last applied through the API
