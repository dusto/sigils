# Specification: upgrades

## Requirements

### Requirement: Failure-domain-aware rolling Talos upgrades
The system SHALL expose `OperationsService.UpgradeTalos` to upgrade cluster nodes to a
target `talos_version` using each machine's resolved hardware `SchematicRule`,
upgrading control-plane nodes strictly one at a time with etcd/Talos health
verification and upgrading workers across at most one `TopologyNode` failure domain
(`failure_domain_kind`, e.g., `cab-pair` or `availability-zone`) at a time.
(Constrained by: `S-0004 R1`, `S-0006 R1`)

#### Scenario: Rolling upgrade respects cab-pair failure domains by topology node identity
- **WHEN** `UpgradeTalos` runs on a cluster spanning `site:dc1/cab-pair:pair-01` and `site:dc2/cab-pair:pair-01` with `failure_domain_kind = "cab-pair"`
- **THEN** control-plane nodes upgrade one by one with etcd quorum checks, and workers are grouped by `TopologyNode` ID (`domain_id`) rather than bare node name so identically named domains across sites execute in separate sequential waves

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
