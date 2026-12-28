# Specification: credentials

## Requirements

### Requirement: Policy-gated short-lived Talos credential minting
The system SHALL expose `CredentialService.MintTalosConfig` to mint short-lived Talos
client certificates offline from the cluster's `secrets.Bundle.Certs.OS`, enforcing
per-cluster policy limits on allowed Talos roles and maximum TTL.
(Constrained by: `S-0002 R4`, `S-0009 R2`)

#### Scenario: Mint allowed Talos config
- **WHEN** an authorized user requests `MintTalosConfig` with role `os:reader` and `ttl = 30m` within cluster policy
- **THEN** the response returns a valid `talosconfig` YAML, certificate serial, and expiry 30 minutes from issuance

#### Scenario: Reject role or TTL exceeding policy
- **WHEN** a caller requests role `os:admin` or a TTL exceeding the cluster policy `max_talos_ttl`
- **THEN** the RPC fails with `CodePermissionDenied` and records an audit event

### Requirement: Cluster-configured OIDC and exec kubeconfig distribution
The system SHALL expose `CredentialService.GetKubeconfig` to render `kubeconfig` YAML
for clusters configured with native Kubernetes OIDC / `exec` authentication, combining
the cluster's API server endpoint (or configured `server_url` override), public
Kubernetes CA certificate (`secrets.Bundle.Certs.K8s.Crt`), context/namespace options,
and the cluster's configured `kubeconfig_auth` block (inheriting server-level defaults
when not overridden per cluster) without minting client certificates or accessing the
K8s CA private key. (Constrained by: `S-0009 R2`)

#### Scenario: Fetch OIDC exec kubeconfig for a cluster
- **WHEN** an authorized user calls `GetKubeconfig` for a cluster configured with OIDC `exec` plugin options (e.g., `kubectl oidc-login` with issuer URL, client ID, and extra scopes)
- **THEN** the response returns valid `kubeconfig` YAML containing the cluster endpoint, public `certificate-authority-data`, and the configured `user.exec` block with zero embedded client certificate or private key

#### Scenario: Per-cluster override of server-level default kubeconfig auth
- **WHEN** server config defines default OIDC kubeconfig options and a specific cluster sets a custom `client_id` or `exec` block in `kubeconfig_auth`
- **THEN** `GetKubeconfig` renders the cluster's overridden auth options for that cluster and the server defaults for clusters without an override

### Requirement: Policy-gated short-lived Kubernetes credential minting
The system SHALL expose `CredentialService.MintKubeconfig` to mint short-lived
Kubernetes client certificates offline from `secrets.Bundle.Certs.K8s` (for Day-0
bootstrap, break-glass admin access, and automated executors), supporting both
standalone `kubeconfig` YAML and `client.authentication.k8s.io/v1` `ExecCredential`
JSON output while enforcing allowed Kubernetes groups and maximum TTL.
(Constrained by: `S-0002 R4`, `S-0009 R2`)

#### Scenario: Mint ExecCredential for kubectl plugin
- **WHEN** an authorized user requests `MintKubeconfig` with `format = EXEC_CREDENTIAL` and allowed group `system:masters` within TTL limits
- **THEN** the response returns valid `client.authentication.k8s.io/v1` `ExecCredential` JSON containing the signed client cert, key, and `expirationTimestamp`
