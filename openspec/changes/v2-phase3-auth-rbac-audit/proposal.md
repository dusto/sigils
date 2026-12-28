# Proposal: Phase 3 — Pluggable Auth (OIDC / Token / mTLS), RBAC & Audit

- Change ID: `v2-phase3-auth-rbac-audit`
- Respects: `S-0002 R1`, `S-0002 R3`, `S-0002 R4`, `S-0008 R3`, `S-0009 R1`, `S-0009 R2`, `S-0009 R3`
- Decided first: `S-0002`, `S-0008`, `S-0009` (accepted)

## Why

Sigils v2 holds encrypted cluster root CAs (`secrets.Bundle`) and mints short-lived Talos and Kubernetes client certificates for operators, CI pipelines, and remote Temporal executor workers. Before exposing the ConnectRPC control plane in shared or production environments, Sigils requires pluggable authentication, fine-grained RBAC with per-cluster credential policy enforcement, and an immutable audit trail.

## What changes

- Implement `internal/auth/` with a configurable, ordered `Authenticator` chain supporting:
  1. Multi-issuer OIDC/JWT validation supporting three verification modes per issuer: full OIDC discovery (`coreos/go-oidc/v3` for Authentik, Keycloak, Pocket ID, Dex, GitHub Actions), direct JWKS URL (no `.well-known/openid-configuration` required), and static public key / JWKS files (ideal for dedicated internal auth services / Envoy `ext_authz` minting internal JWTs). Supports configurable token headers (default `Authorization: Bearer`, or custom headers like `X-Internal-JWT`), audience validation, allowed signing algorithms, and configurable claim mapping (`subject`, `email`, `groups`).
  2. Static / service account bearer tokens (prefixed opaque tokens hashed with Argon2id/SHA-384 at rest, revocable and expirable, including tightly scoped identities for remote Temporal/CI executors).
  3. mTLS client certificates (`VerifyClientCertIfGiven` + `net/http` middleware forwarding `r.TLS.PeerCertificates` into context; `CN` → Subject, `O` → Groups, SAN email → Email), including a trusted-proxy mTLS mode so mesh/gateway mTLS (e.g., Envoy) verifies the transport hop without shadowing a forwarded user JWT.
- Implement the RBAC policy engine combining declarative YAML server config (bootstrap/GitOps) and DB-backed `cluster_access_policies`.
- Wire ConnectRPC authn/authz/audit interceptors across all control-plane services.
- Implement `CredentialService` supporting both cluster-configured kubeconfig distribution (`GetKubeconfig`, emitting the cluster's public K8s CA and configured OIDC/`exec` auth options with zero CA private key access) and policy-gated short-lived client cert minting (`MintTalosConfig`, `MintKubeconfig` YAML and `ExecCredential` JSON) enforcing policy limits on Talos roles, Kubernetes groups, and max TTLs.
- Implement `AuthService` (`WhoAmI`, service token lifecycle, cluster access policy CRUD, `ListAuditEvents`) and persist `audit_events`.

## Non-goals

- CLI OIDC login flow (`sigils login`), `sigils kubeconfig`, `sigils exec-credential`, and Day-0 `--bootstrap` local bearer token auto-init (Phase 4: `v2-phase4-local-executor-cli`).

## Impact

- New package: `internal/auth/`.
- Spec deltas: `auth-rbac` (new), `credentials` (new), `audit` (new).
