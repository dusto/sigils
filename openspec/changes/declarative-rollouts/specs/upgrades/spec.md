## MODIFIED Requirements

### Requirement: Orchestrated Kubernetes upgrades
A finished `UPGRADE_KUBERNETES` operation SHALL record `observed_k8s_version` on the cluster's machines and SHALL NOT
write `cluster.kubernetes_version` (`S-0015 R1`).

### Requirement: Upgrade path validation
Finished upgrades SHALL NOT write `cluster.talos_version` / `kubernetes_version` and SHALL NOT re-check the pair at
finalization. Rollouts SHALL instead check each machine's rendered pair with `CheckPair` before every wave, and
check each step's path from the machine's observed version (`S-0015 R6`).

#### Scenario: The other component is mid-change before a wave
- **WHEN** a Talos rollout is about to dispatch a wave and the rendered pair of a machine in it fails `CheckPair`
- **THEN** the wave is not dispatched and the rollout is `blocked(version_check)`

## REMOVED Requirements

### Scenario: The other component moved during the upgrade
Replaced by "The other component is mid-change before a wave".
