## MODIFIED Requirements

### Requirement: Upgrade path validation
Rollouts SHALL check each machine's rendered pair with `CheckPair` before every wave, and
check each step's path from the machine's observed version (`S-0015 R6`).

#### Scenario: The other component is mid-change before a wave
- **WHEN** a Talos rollout is about to dispatch a wave and the rendered pair of a machine in it fails `CheckPair`
- **THEN** the wave is not dispatched and the rollout is `blocked(version_check)`

