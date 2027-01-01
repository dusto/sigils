## MODIFIED Requirements

### Requirement: Cluster generation and import
The system SHALL generate or import Talos `v1.14+` clusters by persisting the full
`secrets.Bundle` encrypted at rest via `KeyManager` (`secrets_bundle_enc`, `secrets_nonce`,
`secrets_key_id`) alongside `talos_version`, `kubernetes_version`, `installer_registry`,
`default_schematic_id`, `gen_options`, `kubeconfig_auth` (optional OIDC/`exec` auth
options, server URL override, and default context/namespace for kubeconfig generation),
`controlplane_selector`, `worker_selector`, `k8s_label_sync`, `auto_hostname_config`,
and `revision`, rather than storing plaintext static YAML configs. When `talos_version` and
`kubernetes_version` are both omitted the resolved global default is used; when only one is given the
other is the newest known release supported with it. The resulting pair (and any pair produced by
`UpdateCluster`) SHALL pass the SDK compatibility check before anything is persisted, and the stored
cluster versions act as the per-cluster override of the global default.
(Constrained by: `S-0002 R2`, `S-0005 R1`, `S-0006 R1`, `S-0014 R1`, `S-0014 R3`, `S-0014 R4`)

#### Scenario: Generate v2 cluster with encrypted secrets bundle
- **WHEN** a new cluster is created
- **THEN** a Talos `secrets.Bundle` is generated, encrypted with the active PQC `KeyManager`, and persisted with zero plaintext private keys in the database

#### Scenario: Create without versions uses the default
- **WHEN** `CreateCluster` is called without `talos_version` or `kubernetes_version`
- **THEN** the cluster is created with the resolved default pair

#### Scenario: Reject an unsupported pair
- **WHEN** `CreateCluster`, `ImportCluster`, or `UpdateCluster` would store Talos `v1.14.9` with Kubernetes `v1.31.0`
- **THEN** the call fails with `CodeInvalidArgument` and nothing is persisted
