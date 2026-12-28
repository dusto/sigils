# Design: Phase 3 — Pluggable Auth (OIDC / Token / mTLS), RBAC & Audit

## Decisions

1. **Configurable Authenticator Chain & Context Propagation (`internal/auth`).**
   - A thin `net/http` wrapper captures `r.TLS.PeerCertificates` into `context.Context` before ConnectRPC dispatch so mTLS works uniformly across gRPC, gRPC-Web, and Connect JSON (`S-0009 R1`).
   - ConnectRPC interceptor runs configured authenticators in deterministic, operator-configurable order — defaulting to **(1) prefixed static/service bearer token (`sgl_...`), (2) multi-issuer OIDC/JWT, (3) mTLS client certificate** so mesh/proxy mTLS (e.g., Envoy sidecars) does not accidentally shadow a forwarded user JWT.
   - **Flexible OIDC / JWT Issuer Configuration:** Each entry in `auth.jwt_issuers[]` can configure:
     - **Verification mode:**
       - `oidc_discovery`: standard OIDC discovery (`<issuer>/.well-known/openid-configuration` via `coreos/go-oidc/v3`).
       - `jwks`: direct `jwks_url` (`oidc.NewRemoteKeySet` + `oidc.NewVerifier`) with no discovery endpoint required and support for non-URL `iss` values (e.g., `internal-auth`, `spiffe://...`).
       - `static_keys`: local public key PEM or JWKS file (`oidc.StaticKeySet` with reload support) for air-gapped or Kubernetes Secret-mounted internal token minters.
     - **Token extraction:** configurable `header` (default `Authorization` expecting `Bearer <token>`, or a custom header such as `X-Internal-JWT` / `X-Auth-Assertion` injected by Envoy `ext_authz`, with optional prefix stripping).
     - **Validation & claim mapping:** `issuer`, `audiences[]`, `allowed_algs[]` (e.g., `ES384`, `EdDSA`, `RS256`), `subject_claim` (default `sub`), `email_claim` (default `email`), `groups_claim` (default `groups`, supporting flat or dot-path nested claims), and optional `require_trusted_proxy_mtls: true`.
   - **Direct vs. Trusted-Proxy mTLS:**
     - Direct mTLS clients (e.g., remote workers) authenticate from their verified peer cert (`CN` → Subject, `O` → Groups, SAN email → Email).
     - Operators running behind a federated API gateway / Envoy `ext_authz` can configure `auth.mtls.trusted_proxies` (matching gateway cert SAN/CN/SPIFFE ID): when a request arrives from a trusted proxy, mTLS proves transport authenticity while caller identity is resolved from the forwarded internal JWT (and never falls back to authenticating the request as the proxy itself).
   - Every successful authentication produces a normalized `Principal{Issuer, Subject, Email, Groups, TokenID, AuthMethod}`.
   - *ADR:* accepted as `S-0009`.

2. **Hybrid Declarative + DB RBAC Policy Engine.**
   - Merges static YAML policies from server config (ideal for GitOps/bootstrap admin bindings) with dynamic `cluster_access_policies` rows in `Store`.
   - Maps `(issuer, subject | group)` → Sigils management roles (`admin`, `operator`, `viewer`, `executor-worker`) plus per-cluster rules `{cluster_id_or_wildcard, allowed_talos_roles[], allowed_k8s_groups[], max_talos_ttl, max_k8s_ttl}` (`S-0009 R2`).
   - Scoped `executor-worker` identities can ONLY call `ConfigService.RenderMachineConfig`, `CredentialService.MintTalosConfig`/`MintKubeconfig` (capped at 5m TTL), and `OperationsService.ReportOperationProgress` (`S-0008 R3`).

3. **Kubeconfig Distribution & Offline Short-Lived Credential Minting (`CredentialService`).**
   - **Cluster-Configured OIDC / `exec` Kubeconfig (`GetKubeconfig`):**
     - For clusters configured with native Kubernetes OIDC auth on `kube-apiserver`, Sigils does not need to mint client certs or touch the K8s CA private key.
     - Clusters define `kubeconfig_auth` (with optional server-level defaults inherited unless overridden per cluster), supporting either a structured OIDC helper (`issuer_url`, `client_id`, optional `client_secret`, `extra_scopes[]`, `extra_args[]`, `exec_command`) or a full custom Kubernetes `user.exec` block (`apiVersion`, `command`, `args[]`, `env[]`, `interactiveMode`, `provideClusterInfo`), plus optional `server_url` override, `context_name`, and `default_namespace`.
     - `GetKubeconfig` assembles and returns a ready-to-use `kubeconfig` YAML combining the cluster API endpoint, public Kubernetes CA (`secrets.Bundle.Certs.K8s.Crt`), context/namespace defaults, and the configured OIDC / `exec` user block.
   - **Policy-Gated Short-Lived Client Cert Minting (`MintTalosConfig`, `MintKubeconfig`):**
     - Used for Talos `apid` access, Day-0 cluster bootstrap (before OIDC is active on `kube-apiserver`), break-glass admin access, and automated executors (`S-0008 R3`).
     - Unseals the target cluster's `secrets.Bundle` via `KeyManager` in memory, invokes `CertSigner` (`S-0002 R4`), zeroizes temporary key material where feasible, and returns:
       - `MintTalosConfig`: `talosconfig` YAML + cert serial + `expires_at` (`CN = email/sub`, `O = requested roles`).
       - `MintKubeconfig`: either standalone `kubeconfig` YAML or `client.authentication.k8s.io/v1` `ExecCredential` JSON for `kubectl` auto-refresh.
     - Requests exceeding policy-allowed roles, groups, or max TTL are rejected with `CodePermissionDenied` and logged to `audit_events`.

4. **Immutable Audit Trail (`audit_events`).**
   - ConnectRPC audit interceptor + explicit domain hooks write structured `slog` entries and insert append-only rows in `audit_events(id, timestamp, issuer, subject, auth_method, action, resource_type, resource_id, outcome, detail_json, remote_addr)` (`S-0009 R3`).
   - Audit failures on security-critical operations (`MintTalosConfig`, `MintKubeconfig`, `RotateMasterKey`, `ExportState`, `ImportState`) fail closed.

## Rejected Alternatives

- **Embed an OIDC IdP inside Sigils:** Rejected; operators already run Authentik, Keycloak, Pocket ID, Dex, or GitHub Actions, and Day-0 bootstrap uses a local bearer token (`S-0007 R1`).
- **Store long-lived static `talosconfig` / `kubeconfig` files per user:** Rejected; offline short-lived cert minting eliminates credential revocation gaps and aligns with PQC transition mitigation (`S-0002 R4`).

## Risks

- OIDC JWKS endpoint downtime: cache JWKS with background refresh and bounded stale tolerance so brief IdP blips do not lock out active tokens, while respecting `exp`/`nbf`.
