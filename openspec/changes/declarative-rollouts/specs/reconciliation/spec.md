## ADDED Requirements

### Requirement: Talos-only health observer
The system SHALL periodically probe every assigned machine with a management address over apid and record `health`
(`healthy` | `degraded` | `unreachable` | `unknown`), `last_seen_at`, and `observed_talos_version`, without any
Kubernetes API dependency.
(Constrained by: `S-0008 R1`, `S-0015 R1`)

#### Scenario: Unreachable machine
- **WHEN** a machine's apid does not answer within the probe timeout
- **THEN** its health becomes `unreachable` and `last_seen_at` keeps the last successful probe time
