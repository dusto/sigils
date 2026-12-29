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
The system SHALL authorize every control-plane RPC against declarative YAML and
`cluster_access_policies` RBAC rules, supporting tightly scoped executor/activity
service identities. (Constrained by: `S-0008 R3`, `S-0009 R1`)

#### Scenario: Scoped executor denied cluster deletion
- **WHEN** an identity granted only `executor-worker` permissions calls `ClusterService.DeleteCluster` or `StateService.ExportState`
- **THEN** the control plane rejects the request with `CodePermissionDenied`

#### Scenario: Read-only viewer denied mutating bootstrap confirmation
- **WHEN** an identity granted only `viewer` permissions calls `ConfigService.RenderBootstrapConfig` with `mark_bootstrap_applied = true`
- **THEN** the control plane rejects the request with `CodePermissionDenied` and records a denied audit event, while preview calls (`mark_bootstrap_applied = false`) remain permitted with secrets redacted
