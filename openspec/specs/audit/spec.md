# Specification: audit

## Requirements

### Requirement: Structured and persisted audit trail
The system SHALL emit structured logs and persist immutable records in `audit_events`
for every credential mint, authentication or authorization failure, enrichment run,
master key rotation, and state mutation, queryable via `AuthService.ListAuditEvents`.
(Constrained by: `S-0009 R3`)

#### Scenario: Credential mint recorded in audit log
- **WHEN** `CredentialService.MintKubeconfig` succeeds or is denied by policy
- **THEN** an immutable `audit_events` record capturing principal, cluster ID, requested groups/TTL, outcome, and timestamp is queryable via `AuthService.ListAuditEvents`

#### Scenario: Auth failure audited
- **WHEN** a request presents an invalid bearer token
- **THEN** an authentication failure event is recorded without logging the raw secret token value
