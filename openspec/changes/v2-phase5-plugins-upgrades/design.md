# Design: Phase 5 — Temporal Executor Bridge, Provider Enricher Plugins & Rolling Upgrades

## Decisions

1. **Failure-Domain-Aware Rolling Upgrades (`UpgradeTalos` & `UpgradeKubernetes`).**
   - `UpgradeTalos(cluster_id, target_talos_version, failure_domain_kind)`:
     - Updates `cluster.talos_version` (or stages target version on the operation), resolves each machine's hardware-matched Image Factory installer via `SchematicRule` (`S-0006 R1`), and partitions machines by ancestor `TopologyNode` of `failure_domain_kind` (e.g., `cab-pair`, `availability-zone`).
     - Upgrades control-plane nodes strictly one at a time, verifying etcd quorum and Talos service health before advancing.
     - Upgrades worker nodes across at most one failure domain at a time (respecting configurable concurrency per domain and K8s cordon/drain PDBs).
   - `UpgradeKubernetes(cluster_id, target_k8s_version)`:
     - Orchestrates the Talos `upgrade-k8s` workflow: preflight checks → control-plane static pod manifests → kubelet rollout → cluster addons, updating `cluster.kubernetes_version` upon verified completion.
   - Progress is persisted in `operations` and streamed to CLI/UI via `OperationsService.WatchOperation`.

2. **Decoupled Temporal Executor Bridge (`ExecutorPluginService`).**
   - Packaged as a separate Go module / standalone plugin binary (outside Sigils core `go.mod` — `S-0008 R1`) implementing `sigils.plugin.v1.ExecutorPluginService`, runnable either as a local subprocess plugin (Unix domain socket) or as a remote gRPC service.
   - `StartOperation` starts a Temporal workflow with a payload containing **only** `{operation_id, kind, cluster_id, machine_ids, desired_config_hash, apply_mode, failure_domain_kind, target_version}` — zero `secrets.Bundle`, zero CA keys, zero rendered secrets (`S-0008 R3`).
   - Temporal activities authenticate to Sigils Control Plane (`:9090`) over TLS 1.3 + PQC (`S-0002 R1`) using mTLS or a scoped `executor-worker` service token:
     1. Call `ConfigService.RenderMachineConfig` to obtain rendered YAML in activity memory.
     2. Call `CredentialService.MintTalosConfig` / `MintKubeconfig` with `ttl = 5m` in activity memory (`S-0002 R4`).
     3. Execute Talos `apid:50000` / K8s API calls (with `DryRun: true`, `TRY` rollback, PDB drain retries, or Temporal human-approval signals).
     4. Call `OperationsService.ReportOperationProgress` to record step outcome, `applied_config_hash`, and observed versions.

3. **Decoupled Cloud Instance & CMDB Enricher Plugins (`EnricherPluginService`).**
   - Packaged as separate Go modules / standalone plugin binaries implementing `sigils.plugin.v1.EnricherPluginService` (`S-0008 R1`), runnable either as local subprocess plugins (Unix domain socket) or remote gRPC services.
   - **Cloud instance plugin:** looks up an instance by `instance_id` or `provider_id`; emits `provider_id`, multi-NIC `mac`s, serial/asset tag, instance flavor/size, cloud region/availability-zone/host-group, and `management_address`.
   - **CMDB plugin:** looks up physical or virtual devices by `provider_id`, `serial`, `mac`, or `fqdn`; emits full placement path (`site → cab-pair → cabinet` with ToR BGP ASN / rack VLAN metadata for `EnsureTopologyPath` — `S-0004 R1`), bond/NIC/CIDR/gateway facts (`facts_patch_json`), and `cmdb_device_id` — never touching `manual_labels` (`S-0004 R3`).

## Rejected Alternatives

- **Embed Temporal client/worker or cloud provider / CMDB SDKs inside Sigils core:** Rejected to keep Sigils core lean, CGO-free, and free of external provider dependency churn (`S-0008 R1`).
- **Pass `secrets.Bundle` in Temporal workflow input so activities avoid callbacks:** Rejected because Temporal persists workflow inputs in its database and UI event history, which would expose cluster root CAs (`S-0008 R3`).

## Risks

- Long-running upgrades may outlive a single 5-minute ephemeral certificate: activities MUST mint a fresh 5m certificate per activity attempt (never caching certs across Temporal workflow sleeps or passing certs in activity return values).
