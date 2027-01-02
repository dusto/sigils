## MODIFIED Requirements

### Requirement: Logical state export and import
Exports SHALL include rollout policies, cluster and pool policy attachments, schematic rule artifact requirements,
and rollout holds. Rollout history, machine health, drift, and suppressed targets SHALL NOT be exported; they are
rebuilt on the target.

#### Scenario: Import rollout policies and holds
- **WHEN** a snapshot with a rollout policy attached to a cluster and an active hold is imported
- **THEN** the target has the policy, the attachment, and the hold, and no rollout rows
