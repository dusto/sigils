# S-0009: Pluggable authentication, policy-gated RBAC, and immutable audit trail

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Because Sigils v2 holds encrypted cluster root CAs (`secrets.Bundle`) and mints short-lived Talos and Kubernetes client credentials for both humans and automated workers (CI, Terraform/Pulumi, Temporal activities), unauthenticated access or coarse static admin keys are unacceptable outside local loopback `--bootstrap` mode.

## Decision

- **R1** Every control-plane RPC (except explicit health/reflection endpoints and loopback `--bootstrap` local bearer mode) MUST authenticate via a configurable, pluggable `Authenticator` chain supporting multi-issuer OIDC/JWT (OIDC discovery, direct JWKS, or static public keys over configurable headers with per-issuer claim mapping), hashed static/service bearer tokens, and mTLS client certificates (including proxy-safe mode where mesh/gateway mTLS authenticates the hop while a forwarded JWT supplies the caller principal), and MUST pass RBAC policy evaluation before invoking domain services.
- **R2** `CredentialService` MUST support both cluster-configured kubeconfig distribution (`GetKubeconfig`, emitting the cluster's public K8s CA and configured OIDC/`exec` auth options without touching CA private keys) and policy-gated short-lived certificate minting (`MintTalosConfig`, `MintKubeconfig`) enforcing per-cluster access policies (`cluster_access_policies` and declarative YAML server config) restricting allowed Talos roles, Kubernetes groups, and maximum certificate TTLs.
- **R3** Every credential mint, authentication or authorization failure, enrichment run, master key rotation, and state-mutating RPC MUST emit a structured log entry and persist an immutable record to `audit_events`.

## Consequences

- Humans receive either ready-to-use OIDC/`exec` kubeconfigs (for clusters configured with native Kubernetes OIDC auth) or short-lived `talosconfig` / break-glass `kubeconfig` credentials via `sigils login` without distributing long-lived cluster admin certs.
- Remote Temporal/CI executors use tightly scoped service tokens or mTLS identities limited to config reads, ephemeral cert minting, and `ReportOperationProgress`.
- Every security-relevant action is forensically traceable via `AuthService.ListAuditEvents`.
