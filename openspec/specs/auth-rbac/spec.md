# Specification: auth-rbac

## Requirements

### Requirement: Pluggable configurable multi-backend authentication
The system SHALL authenticate every control-plane RPC (except health/reflection and
loopback `--bootstrap` local token mode) via a configurable, pluggable `Authenticator`
chain supporting:
- multi-issuer OIDC/JWT via OIDC discovery, direct JWKS URL, or static public key /
  JWKS file, with configurable token header name, audience checks, allowed signing
  algorithms, and claim mapping (`subject`, `email`, `groups`),
- Argon2id/SHA-384 hashed service bearer tokens, and
- mTLS client certificates, including a trusted-proxy mTLS mode where gateway/mesh
  mTLS validates the transport hop while caller identity is extracted from a forwarded
  internal JWT.
(Constrained by: `S-0002 R3`, `S-0009 R1`)

#### Scenario: Multi-issuer OIDC discovery authentication
- **WHEN** a client sends a valid JWT in `Authorization: Bearer` signed by a configured OIDC discovery issuer
- **THEN** `AuthService.WhoAmI` resolves the caller's issuer, subject, email, and group claims

#### Scenario: Federated gateway ext_authz internal JWT over mesh mTLS
- **WHEN** Envoy connects over mTLS using a configured trusted-proxy client certificate and forwards an internally minted JWT in a configured custom header (`X-Internal-JWT`) verified against a direct JWKS URL or static public key with custom `groups_claim: "roles"`
- **THEN** the server validates the internal JWT without requiring `.well-known/openid-configuration`, resolves the caller's principal from the JWT's configured claims (not from Envoy's peer certificate), and rejects requests from the proxy if the JWT is missing or invalid

#### Scenario: Revoked service token rejected
- **WHEN** a service token is revoked via `AuthService.RevokeServiceToken` and subsequently presented
- **THEN** the control plane rejects the request with `CodeUnauthenticated`

#### Scenario: mTLS client certificate identity
- **WHEN** a client connects over TLS 1.3 with a client cert signed by a trusted CA (`CN=temporal-worker`, `O=executor-worker`)
- **THEN** the server authenticates the principal with subject `temporal-worker` and group `executor-worker`

### Requirement: RBAC and scoped executor worker policies
The system SHALL authorize every control-plane RPC against declarative YAML,
`cluster_access_policies` RBAC rules, and per-RPC Protobuf method options
(`sigils.v1.rpc_auth`), supporting tightly scoped executor/activity service
identities, union evaluation across a principal's effective roles, and
fail-closed rejection of any unknown or unannotated procedure.
(Constrained by: `S-0003 R3`, `S-0008 R3`, `S-0009 R1`, `S-0012 R1`, `S-0012 R2`, `S-0012 R3`)

#### Scenario: Scoped executor denied cluster deletion
- **WHEN** an identity granted only `executor-worker` permissions calls `ClusterService.DeleteCluster` or `StateService.ExportState`
- **THEN** the control plane rejects the request with `CodePermissionDenied`

#### Scenario: Read-only viewer denied mutating bootstrap confirmation
- **WHEN** an identity granted only `viewer` permissions calls `ConfigService.RenderBootstrapConfig` with `mark_bootstrap_applied = true`
- **THEN** the control plane rejects the request with `CodePermissionDenied` and records a denied audit event, while preview calls (`mark_bootstrap_applied = false`) remain permitted with secrets redacted

#### Scenario: Admin-only enforcement on auth administration list RPCs
- **WHEN** an identity granted `viewer` or `operator` permissions (without `admin`) calls `AuthService.ListServiceTokens`, `AuthService.ListClusterPolicies`, or `AuthService.ListAuditEvents`
- **THEN** the control plane rejects the request with `CodePermissionDenied`

#### Scenario: Read-only access to pure validation and encryption public key RPCs
- **WHEN** an identity granted `viewer` or `operator` permissions calls `PatchService.ValidatePatch` or `StateService.GetEncryptionPublicKey`
- **THEN** the control plane permits the request without requiring `admin` privileges

#### Scenario: Unannotated or unknown procedure fails closed
- **WHEN** the authorizer evaluates a procedure path that has no valid `sigils.v1.rpc_auth` metadata (outside explicit public health and reflection endpoints)
- **THEN** the request is rejected with `CodePermissionDenied`

#### Scenario: Conditional mutation fails closed without request payload
- **WHEN** `AuthorizeRPC` is invoked without a request message for a conditionally mutating RPC (`ConfigService.RenderBootstrapConfig`) by a `viewer` principal
- **THEN** the authorizer applies the stricter conditional-mutation role set and rejects the request with `CodePermissionDenied`

#### Scenario: Combined viewer and executor-worker roles cannot bypass config redaction
- **WHEN** a principal holding both `viewer` and `executor-worker` roles (with a matching cluster access policy) invokes `ConfigService.RenderBootstrapConfig` or `MachinePoolService.RenderPoolConfig`
- **THEN** downstream config-render authorization is scoped to the roles permitted by the invoked RPC (`viewer`) and returns redacted YAML rather than applying `executor-worker` privileges
