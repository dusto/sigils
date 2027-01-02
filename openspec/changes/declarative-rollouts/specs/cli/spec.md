## ADDED Requirements

### Requirement: Rollout commands
The CLI SHALL provide `sigils rollout plan|get|list|watch|approve|pause|resume|abort|retry|skip`,
`sigils rollout-policy create|get|list|update|delete`, and `sigils cluster hold|release`.

#### Scenario: Preview a rollout
- **WHEN** an operator runs `sigils rollout plan --cluster prod --talos v1.14.9`
- **THEN** the CLI prints waves, domains, hop chains, budget use, skipped machines, and violations without changing state
