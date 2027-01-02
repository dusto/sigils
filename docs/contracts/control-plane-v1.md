# Contract: Control Plane API (`sigils.v1`)

- Package: `proto/sigils/v1/*.proto` (`buf` managed)
- Listener: ConnectRPC over HTTP/2 (`:9090` default; `127.0.0.1:9090` in `--bootstrap` mode)
- Protocols: gRPC, gRPC-Web, Connect HTTP/JSON + gRPC reflection + health check
- Governing rules: `S-0002 R1`, `S-0003 R1`, `S-0003 R3`, `S-0005 R2`, `S-0005 R3`, `S-0009 R1`, `S-0009 R2`, `S-0012 R1`, `S-0012 R2`, `S-0012 R3`, `S-0012 R4`, `S-0013 R1`, `S-0013 R2`, `S-0013 R3`, `S-0014 R1`, `S-0014 R2`, `S-0014 R3`, `S-0014 R4`

> Living contract. Additive changes only within `sigils.v1` (`S-0003 R3`).

## Authentication, Transport & Method Options

- TLS 1.3 minimum with hybrid PQC key exchange (`SecP384r1MLKEM1024` / `X25519MLKEM768`) and `VerifyClientCertIfGiven` (or `RequireAndVerifyClientCert` when enabled) for mTLS (`S-0002 R1`). File-backed server certificates and mTLS client CA bundles hot-reload atomically via `GetConfigForClient` (`S-0013 R2`). Plaintext allowed only on `127.0.0.1` in `--bootstrap` mode or explicit `h2c` behind an internal mesh.
- Public health endpoints (`S-0009 R1`, `S-0012 R2`, `S-0013 R1`):
  - `GET /healthz`: Kubernetes liveness probe (`200 OK` while process is alive, including during graceful shutdown drain and transient storage blips).
  - `GET /readyz`: Kubernetes readiness probe (`200 OK` only when started, not draining, and bounded `Store.Ping` succeeds; `503 Service Unavailable` otherwise).
  - `grpc.health.v1.Health`: dynamic gRPC health check mirroring readiness (`SERVING` when ready, `NOT_SERVING` when starting, draining, or when `Store.Ping` fails; `CodeNotFound` for unknown non-empty service names).
- Accepted credentials (configurable chain order; default evaluates explicit token/JWT headers before mTLS fallback — `S-0009 R1`):
  - **OIDC / JWT** (`Authorization: Bearer <jwt>` by default, or a configured custom header such as `X-Internal-JWT` for API gateway / Envoy `ext_authz` minted internal tokens): validated per issuer via OIDC discovery, direct JWKS URL, or static public key / JWKS file, with configurable audience and claim mapping (`subject`, `email`, `groups`).
  - **Service bearer token** (`Authorization: Bearer <service-token>`): prefixed opaque token, Argon2id/SHA-384 hashed at rest.
  - **mTLS client certificate** (`CN` → Subject, `O` → Groups, SAN email → Email): authenticates direct mTLS clients, or acts as a trusted proxy transport check (e.g., Envoy/mesh mTLS) while delegating caller identity to a forwarded internal JWT.
- **Declarative RPC RBAC & Audit Method Options (`proto/sigils/v1/options.proto` — `S-0012 R1`–`R4`):**
  - Every `sigils.v1` RPC annotates `google.protobuf.MethodOptions` with `(sigils.v1.rpc_auth)` (`RpcAuthOptions`) specifying `allowed_roles` (`Role` enum) or `allow_any_authenticated`, `read_only`, `audit_policy` (`ON_FAILURE`, `ALWAYS`, `SECURITY_CRITICAL`), default `resource_type`, optional `conditional_mutation_field` / `conditional_mutation_allowed_roles` / `conditional_mutation_audit_policy`, optional `transactional_audit` / `transactional_audit_skip_field`, and optional `note`.
  - The server loads and validates all `sigils.v1` method options once at startup and fails closed (`CodePermissionDenied`) on any unknown or unannotated procedure (outside explicit public gRPC health and reflection endpoints).

## Services & RPCs

### `TopologyService`
- `CreateTopologyNode`, `GetTopologyNode`, `ListTopologyNodes`, `UpdateTopologyNode`, `DeleteTopologyNode`
- `EnsureTopologyPath`: declarative idempotent upsert of a path (e.g., `site:dc1 / cab-pair:pair-01 / cabinet:cab-01a`), reusing existing parents and auto-creating missing nodes with `source="auto"` (`S-0004 R1`)
- `GetTopologyTree`, `ListNodeMachines`

### `MachineService`
- `CreateMachine`, `UpsertMachine` (supports optional `topology_path` auto-upsert and `enrich=true`), `GetMachine`, `ListMachines` (filters: cluster, topology subtree, provider, label selector, provisioning/sync status, search), `UpdateMachine`, `DeleteMachine`
- `SetMachineLabels` (mutates `manual_labels` only; never clobbers `auto_labels` or `facts` — `S-0004 R3`)
- `SetMachineTopology` (primary topology node + secondary `machine_topology_links`)
- `EnrichMachine` (runs configured enricher chain + CEL `LabelRule`s)

### `MachinePoolService`
- `CreatePool`, `GetPool`, `ListPools`, `UpdatePool`, `DeletePool`, `RenderPoolConfig`

### `LabelRuleService`
- `CreateLabelRule`, `GetLabelRule`, `ListLabelRules`, `UpdateLabelRule`, `DeleteLabelRule`
- `TestLabelRule` (dry-run CEL evaluation against a machine or sample facts)

### `ClusterService`
- `CreateCluster`, `ImportCluster`, `GetCluster`, `ListClusters`, `UpdateCluster`, `DeleteCluster` (clusters may define `kubeconfig_auth` options — OIDC / `exec` plugin command, args, env, scopes, server URL override, and default namespace — overriding server-level defaults)
- `CreateCluster` / `ImportCluster`: omitted `talos_version` / `kubernetes_version` resolve from the global default (or the newest known release compatible with the one given); the resulting pair, and any pair produced by `UpdateCluster`, must pass the SDK compatibility check before anything is persisted. Versions are stored as `vMAJOR.MINOR.PATCH` (`S-0014 R1`, `S-0014 R3`, `S-0014 R4`)
- `UpdateCluster` enforces upgrade paths for version edits when machines are assigned, against the lowest observed version of the cluster's machines (machines being caught up excluded), including edits to both components in one request (an SDK-valid order must exist). It accepts version edits while an upgrade is in progress, and rejects a Talos target with `FailedPrecondition` (`missing_extension`) when recorded artifact data proves a machine's required extension or overlay absent (`S-0014 R1`, `S-0014 R2`, `S-0015 R6`, `S-0015 R7`).
- `SchematicRule` carries optional required `extensions` and `overlay`; `CreateSchematicRule` / `UpdateSchematicRule` reject requirements proven absent for an affected cluster's desired Talos version, and `ResolveMachineSchematic` returns them (`S-0015 R7`).
- Stage-0 rendering (`RenderMachineConfig`, `DiffMachineConfig`, Boot HTTP) follows each machine's observed Talos version and the cluster's observed Kubernetes version, falling back to desired before anything is observed (`S-0015 R1`).
- `ListClusterMachines`, `PreviewSelectorMatches`
- Selector changes re-evaluate affected machines transactionally and fail with `CodeFailedPrecondition` on overlap or unforced locked/IaC eviction (`S-0005 R2`, `S-0005 R3`)

### `PatchService`
- `CreatePatch`, `GetPatch`, `ListPatches`, `UpdatePatch`, `DeletePatch`, `ValidatePatch`
- `CreatePatchBinding`, `UpdatePatchBinding`, `ListPatchBindings`, `DeletePatchBinding`
- Scopes: `cluster`, `topology_node` (`include_descendants`), `label_selector`, `machine_pool`, `machine`

### `SchematicService`
- `CreateSchematicRule`, `ListSchematicRules`, `UpdateSchematicRule`, `DeleteSchematicRule`, `ResolveMachineSchematic`

### `ConfigService`
- Rendering a cluster above the SDK ceiling fails with `CodeFailedPrecondition`, including after a state import (`S-0014 R3`).
- `RenderBootstrapConfig`: Stage-1 render from cluster + role + coarse topology/labels (excludes `post_enrich` patches — `S-0006 R3`)
- `RenderMachineConfig`: Stage-2 full 7-stage multi-doc YAML + SHA-384/512 `desired_config_hash` + effective labels + K8s labels + resolved schematic + applied patch provenance trace + warnings (`S-0006 R1`, `S-0006 R4`)
- `DiffMachineConfig`: diff between desired and last applied/observed configuration

### `CredentialService` *(policy-gated — `S-0009 R2`)*
- `GetKubeconfig(cluster_id, context_name, namespace)`: generates `kubeconfig` YAML using the cluster's API endpoint, public Kubernetes CA (`secrets.Bundle.Certs.K8s.Crt`), and configured OIDC / `exec` user auth options (from cluster `kubeconfig_auth` with server-level defaults) — no client cert minting or CA private key access
- `MintTalosConfig(cluster_id, roles[], ttl, endpoints[])`: signs short-lived client cert via `CertSigner` (`S-0002 R4`) with `secrets.Bundle.Certs.OS` (`CN = email/sub`, `O = roles`); returns `talosconfig` YAML + serial + expiry
- `MintKubeconfig(cluster_id, groups[], ttl, format)`: policy-gated short-lived client cert minting via `CertSigner` with `secrets.Bundle.Certs.K8s` (`CN = email/sub`, `O = groups`) for Day-0 bootstrap, break-glass, and automated executors; returns standalone `kubeconfig` YAML or `client.authentication.k8s.io/v1` `ExecCredential` JSON

### `AuthService`
- `WhoAmI`
- `CreateServiceToken`, `ListServiceTokens`, `RevokeServiceToken`
- `UpsertClusterPolicy`, `ListClusterPolicies`, `DeleteClusterPolicy`
- `ListAuditEvents` (`S-0009 R3`)

### `StateService` *(Day-0 State Migration & DR — `S-0001 R4`, `S-0007 R3`)*
- Snapshots carry manually added releases and any pinned default. Import reports conflicting pins and rechecks the imported default against the target SDK (`S-0014 R4`).
- `ExportState`: versioned, SHA-384/512 checksummed logical snapshot of clusters (+ envelope-encrypted `secrets.Bundle`), topology, machines, pools, patches, bindings, rules, schematics, and policies; supports optional ML-DSA-87 signature (`S-0002 R2`, `S-0002 R3`)
- `ImportState`: transactional import re-encrypting every `secrets.Bundle` under the target server's `KeyManager`, with `dry_run` conflict report (`S-0007 R3`)
- `RotateMasterKey`: zero-downtime re-wrapping of stored cluster DEKs (`S-0002 R2`)

### `OperationsService` (Reconcile & Lifecycle)
- `ApplyMachineConfig` (supports `insecure` Maintenance Mode push, `dry_run`, `TRY` rollback timeout, `NO_REBOOT` / `AUTO` / `STAGED` / `REBOOT`)
- `BootstrapCluster` (initial etcd bootstrap on first control-plane node)
- `ReconcileCluster`
- `DecommissionMachine` (idempotent drain + etcd leave + Talos reset)
- `MoveMachine` (guarded by `cluster_locked` / `managed_by` unless `force=true` — `S-0005 R3`)
- `UpgradeTalos`, `UpgradeKubernetes` start imperative rollouts (`trigger = imperative`, same lock, planner, and gates as declarative rollouts; the response carries the `Rollout` and the first wave's `Operation`). `failure_domain_kind` / `max_concurrency_per_domain` map to a single-level policy and are mutually exclusive with `rollout_policy_id` / `rollout_policy`; a target other than desired needs `hold`; `max_unavailable` and `ignore_window` override the policy; a second upgrade while a rollout is active fails with `AlreadyExists` (`S-0015 R2`, `S-0015 R3`). Targets are checked before any wave is planned: one minor at a time, no Kubernetes minor downgrade, SDK upgrade path, and the other component's compatibility ("upgrade Talos/Kubernetes first"). Finished upgrades record observed versions only (per-machine `observed_talos_version`, and `observed_k8s_version` on every covered machine after `upgrade-k8s`) and never write the cluster's desired versions, for every executor (`S-0014 R1`, `S-0014 R2`, `S-0015 R1`)
- `ReportOperationProgress` (callback RPC for remote/Temporal executors to update step state, `applied_config_hash`, `observed_talos_version`, `observed_k8s_version`, `observed_schematic_id`)
- `GetOperation`, `ListOperations`, `WatchOperation` (server-streaming progress events; the stream ends with an event carrying the operation's terminal status, which can differ from the status of the executor report that ended it, e.g. `FAILED` after a rejected upgrade pair; nothing is sent after it, even progress events that were published late)

### `RolloutService` *(declarative rollouts — `S-0015 R1`–`R8`)*
- `PlanRollout` *(admin, operator, viewer)*: read-only dry run with optional hypothetical targets, an existing or inline policy, or the legacy failure-domain mapping; returns waves, hop chains, skipped machines, and violations with `S-0014` reason codes
- `CreateRolloutPolicy`, `UpdateRolloutPolicy`, `DeleteRolloutPolicy` *(admin, operator, audited)*; `GetRolloutPolicy`, `ListRolloutPolicies` *(admin, operator, viewer)*. Specs are JSON or YAML, strictly validated, and never contain version fields; attached policies cannot be deleted
- `GetRollout`, `ListRollouts`, `WatchRollout` *(admin, operator, viewer; `WatchRollout` streams on change and closes on drain, `S-0013 R1`)*
- `ApproveRollout`, `PauseRollout`, `ResumeRollout`, `AbortRollout` (suppresses the target), `RetryRollout` (clears a suppression), `RetryRolloutMachine`, `SkipRolloutMachine`, `ApproveRolloutMachine` (releases a reprovision awaiting approval), `SetClusterRolloutHold` *(admin, operator, audited)*
- `Cluster.rollout_policy_id` and `MachinePool.rollout_policy_id` attach policies; `Cluster.rollout_status` is read-only observed status (observed versions, drift, suppression, active rollout, hold)
- `SchematicRule.extensions` / `overlay` declare required Image Factory artifacts; `VersionService.ImportTalosArtifacts` *(admin, audited)* records them for manual releases and `GetTalosRelease` reports `artifacts_synced_at`

### `VersionService` *(Talos/Kubernetes version matrix — `S-0014 R1`–`R4`)*
- `ListVersions` *(any authenticated)*: known Talos and Kubernetes releases with SDK-computed support (`supported`, `needs_sigils_upgrade`, Kubernetes range per Talos minor / Talos minors per Kubernetes release), the SDK version and Talos ceiling, and the resolved default
- `CheckVersions` *(any authenticated)*: read-only dry-run of the pair (`talos_version` + `kubernetes_version`), Talos upgrade (`current_talos_version`), and Kubernetes upgrade (`current_kubernetes_version`) checks; returns one result per applicable check with `reason` and `message`
- `GetDefaultVersions` *(any authenticated)*, `SetDefaultVersions(mode, talos_version, kubernetes_version)` *(admin, audited)*: `LATEST` follows the newest supported pair; `PINNED` stores a checked pair that is re-checked on every use
- `AddRelease(kind, version, released_at)` *(admin, audited)*: records a release manually; cannot make an SDK-unsupported release usable
- `SyncVersions(dry_run)` *(admin, audited)*: runs upstream sync now; per-source results are returned (`skipped` when another replica holds the sync lock)
- `GetSyncStatus` *(admin, operator, viewer)*: last run and last success per source, whether scheduled sync is enabled, the next run, and `mirror_url` without userinfo, query, or fragment
- `GetTalosRelease(version)` *(any authenticated)*: one Talos release with its Image Factory extensions and overlays

## Standard Error Mapping

| Condition | Connect Code |
|-----------|--------------|
| Missing or invalid credentials | `CodeUnauthenticated` |
| RBAC policy or cluster TTL/role/group denial | `CodePermissionDenied` |
| Multi-cluster / dual-role selector overlap, `cluster_locked`, or IaC `managed_by` conflict without `force` | `CodeFailedPrecondition` |
| Invalid patch syntax, template missing key, or Talos `Validate` failure | `CodeInvalidArgument` |
| Unsupported Talos/Kubernetes pair, minor-skipping or cross-minor-downgrade upgrade, SDK-denied Talos upgrade path, or malformed version | `CodeInvalidArgument` |
| Talos above the SDK ceiling, "upgrade the other component first", unknown patch in a synced minor, or unusable default pair | `CodeFailedPrecondition` |
| Unknown resource ID or identifier | `CodeNotFound` |
| Duplicate unique name or `(kind, value)` identifier, or an imperative upgrade while a rollout is active | `CodeAlreadyExists` |
| Required extension/overlay proven absent for the target release (`missing_extension`), imperative target other than desired without `hold`, or an action not allowed in the rollout's state | `CodeFailedPrecondition` |

## Changelog

| Date | Change |
|------|--------|
| 2026-12-26 | Initial v2 `sigils.v1` contract drafted from architecture plan |
| 2026-12-29 | Added additive `proto/sigils/v1/options.proto` (`sigils.v1.rpc_auth`) method options across all 81 `sigils.v1` RPCs (`S-0012 R1`–`R4`) |
| 2026-12-30 | Added Kubernetes `/healthz` and `/readyz` HTTP probes, dynamic `grpc.health.v1.Health`, and zero-downtime TLS/mTLS and config hot-reload (`S-0013 R1`–`R3`) |
| 2027-01-01 | Added `VersionService` (8 RPCs) and SDK-derived version checks on `CreateCluster`, `ImportCluster`, `UpdateCluster`, `UpgradeTalos`, and `UpgradeKubernetes` (`S-0014 R1`–`R4`) |
| 2027-01-02 | Added `RolloutService` (18 RPCs), `VersionService.ImportTalosArtifacts`, rollout policy attachments, `Cluster.rollout_status`, `SchematicRule` artifact requirements; `UpgradeTalos` / `UpgradeKubernetes` create rollouts (`S-0015 R1`–`R8`) |
