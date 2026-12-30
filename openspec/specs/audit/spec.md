# Specification: audit

## Requirements

### Requirement: Structured and persisted audit trail
The system SHALL emit structured logs and persist immutable records in `audit_events`
according to each RPC's declared `sigils.v1.rpc_auth` `audit_policy` and default
`resource_type` — auditing every credential mint, authentication or authorization
failure, enrichment run, master key rotation, kubeconfig fetch, and state mutation
(including conditional mutations), queryable via `AuthService.ListAuditEvents`.
For `AUDIT_POLICY_SECURITY_CRITICAL` RPCs (`CredentialService.MintTalosConfig`,
`CredentialService.MintKubeconfig`, `StateService.ExportState`,
`StateService.ImportState`, `StateService.RotateMasterKey`,
`ClusterService.ImportCluster`, `AuthService.CreateServiceToken`,
`AuthService.RevokeServiceToken`, `AuthService.UpsertClusterPolicy`, and
`AuthService.DeleteClusterPolicy`), persistence failures MUST fail closed with
`CodeInternal`. (Constrained by: `S-0003 R3`, `S-0009 R3`, `S-0012 R1`, `S-0012 R3`, `S-0012 R4`)

#### Scenario: Credential mint recorded in audit log
- **WHEN** `CredentialService.MintKubeconfig` succeeds or is denied by policy
- **THEN** an immutable `audit_events` record capturing principal, cluster ID, requested groups/TTL, outcome, and timestamp is queryable via `AuthService.ListAuditEvents`

#### Scenario: Auth failure audited
- **WHEN** a request presents an invalid bearer token
- **THEN** an authentication failure event is recorded without logging the raw secret token value

#### Scenario: Mutating bootstrap confirmation audited
- **WHEN** `ConfigService.RenderBootstrapConfig` is called with `mark_bootstrap_applied = true`
- **THEN** an immutable `audit_events` record capturing `resource_type = "machine"`, `resource_id = machine_id`, `mark_bootstrap_applied = true`, `cluster_id`, `role`, and outcome is persisted (`S-0009 R3`)

#### Scenario: Pure patch validation not audited on success
- **WHEN** an authorized caller invokes `PatchService.ValidatePatch` and the RPC succeeds
- **THEN** no mutation audit event is persisted (failures and authorization denials are still audited)

#### Scenario: Security-critical auth and cluster-import RPCs fail closed on audit write error
- **WHEN** `AuthService.CreateServiceToken`, `AuthService.RevokeServiceToken`, `AuthService.UpsertClusterPolicy`, `AuthService.DeleteClusterPolicy`, `ClusterService.ImportCluster`, `StateService.ImportState`, or `StateService.RotateMasterKey` encounters an `audit_events` persistence failure (whether on success, authentication failure, or authorization denial)
- **THEN** the control plane fails closed with `CodeInternal` and rolls back any database mutation made by the RPC within the same transaction

#### Scenario: Streaming RPC failure audited per declared policy
- **WHEN** an authenticated caller invokes `OperationsService.WatchOperation` and the handler returns an error (such as `CodeNotFound` or `CodePermissionDenied`)
- **THEN** an `audit_events` record capturing `resource_type = "operation"`, `resource_id`, outcome, and error detail is persisted according to `sigils.v1.rpc_auth`

#### Scenario: Operation read-path executor reconciliation mutation audited
- **WHEN** `GetOperation`, `ListOperations`, or `WatchOperation` reconciles a terminal executor status that updates the operation, releases machine apply claims, or finalizes cluster versions
- **THEN** an immutable `audit_events` record (`action = "/sigils.v1.OperationsService/ReconcileExecutorStatus"`) is persisted atomically in the same transaction as the state transition (`S-0009 R3`)
