# S-0012: Declarative Protobuf method options for RPC RBAC and audit policy

- Status: accepted
- Date: 2026-12-29
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Control-plane RBAC (`internal/auth/rbac.go`) and audit classification (`internal/auth/interceptor.go`) currently derive method permissions, read-only status, audit criticality, and default resource types from ad-hoc procedure-name string matching (`strings.Contains`, `strings.HasSuffix`, and method-name prefix lists like `Get`, `List`, `Render`).

That implicit string matching creates two recurring risks as `sigils.v1` evolves:

1. **Silent policy drift and privilege inversion:** Adding or renaming an RPC can silently grant or deny roles based on method naming alone (for example, `AuthService.ListServiceTokens`, `ListClusterPolicies`, `ListAuditEvents`, and `StateService.GetEncryptionPublicKey` match `List*`/`Get*` for `viewer` while being blanket-denied to `operator`, and pure read-only `PatchService.ValidatePatch` is treated as a mutation because `Validate` is not in the prefix list).
2. **Split sources of truth:** RBAC rules, audit criticality (`isSecurityCriticalProcedure`), conditional mutation flags (`RenderBootstrapConfigRequest.mark_bootstrap_applied`), and default audit `resource_type` mappings are scattered across Go helper functions instead of living alongside the RPC contract in `proto/sigils/v1/*.proto`.

Declaring authorization and audit metadata directly on `google.protobuf.MethodOptions` keeps every RPC's security posture versioned and reviewed in the same `.proto` diff that introduces or modifies the RPC, while remaining strictly additive and wire-compatible within `sigils.v1` (`S-0003 R3`).

## Decision

- **R1** Every control-plane RPC in `proto/sigils/v1/*.proto` MUST annotate `google.protobuf.MethodOptions` with the additive `sigils.v1.rpc_auth` extension (`proto/sigils/v1/options.proto`) declaring its authorized `Role` set (or explicit `allow_any_authenticated = true`), `read_only` flag, `audit_policy`, and default `resource_type`; ad-hoc procedure-name string or prefix matching MUST NOT be used for RBAC, read-only, audit-policy, or default resource-type decisions.
- **R2** `Authorizer` and the ConnectRPC auth/audit interceptor MUST load and validate the immutable RPC metadata table once from compiled `sigils.v1` Protobuf descriptors at construction time, returning an error if any registered `sigils.v1.*` RPC is unannotated or invalid, and MUST fail closed (`CodePermissionDenied`) at runtime for any unknown or unannotated procedure (except explicit public gRPC health and reflection endpoints).
- **R3** Any unary RPC that is read-only by default but conditionally mutates state based on a boolean request field (such as `ConfigService.RenderBootstrapConfig` with `mark_bootstrap_applied = true`) MUST declare `conditional_mutation_field`, `conditional_mutation_allowed_roles`, and `conditional_mutation_audit_policy` in `RpcAuthOptions`; the loader MUST validate that the named field exists as a `bool` field on the RPC's request message descriptor, and the authorizer/interceptor MUST evaluate it dynamically via `protoreflect` (failing closed to the stricter mutation roles if no request message is available).
- **R4** Security-critical RPCs — credential minting (`MintTalosConfig`, `MintKubeconfig`), state export/import and master-key rotation (`ExportState`, `ImportState`, `RotateMasterKey`), cluster secrets import (`ImportCluster`), and authentication/policy administration (`CreateServiceToken`, `RevokeServiceToken`, `UpsertClusterPolicy`, `DeleteClusterPolicy`) — MUST declare `AUDIT_POLICY_SECURITY_CRITICAL` and fail closed (`CodeInternal`) if persisting the audit event fails.

## Consequences

- Every new or modified RPC in `proto/sigils/v1/*.proto` makes its RBAC roles, read-only classification, conditional mutation guard, audit criticality, and default audit resource type explicit in the `.proto` diff and enforced by construction-time validation and unit tests.
- Multi-role principals are evaluated consistently as the union of their effective roles against the RPC's active `allowed_roles`, eliminating order-dependent privilege inversions between `operator` and `viewer`.
- `auth.NewAuthorizer` and `auth.NewConnectInterceptor` return errors on invalid or missing descriptor annotations, catching misconfigured RPCs at startup and in CI rather than silently allowing or misclassifying traffic.
- Fine-grained resource-level policies (per-cluster `AuthorizeCredentialMint`, `AuthorizeConfigRender` secret redaction, and `AuthorizeOperationAccess` executor/cluster binding) remain enforced inside domain handlers and are documented via `RpcAuthOptions.note`.
