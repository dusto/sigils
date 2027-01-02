-- name: InsertTopologyNode :exec
INSERT INTO topology_nodes (id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetTopologyNode :one
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes WHERE id = ?;

-- name: FindTopologyNodeByParent :one
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes WHERE parent_id = ? AND kind = ? AND name = ?;

-- name: FindRootTopologyNode :one
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes WHERE parent_id IS NULL AND kind = ? AND name = ?;

-- name: ListTopologyNodes :many
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes ORDER BY kind, name;

-- name: UpdateTopologyNode :execrows
UPDATE topology_nodes
SET kind = ?, name = ?, parent_id = ?, labels_json = ?, metadata_json = ?, source = ?, external_id = ?, updated_at = ?
WHERE id = ?;

-- name: DeleteTopologyNode :execrows
DELETE FROM topology_nodes WHERE id = ?;

-- name: InsertCluster :exec
INSERT INTO clusters (
    id, name, endpoint, talos_version, kubernetes_version, installer_registry, default_schematic_id,
    gen_options_json, kubeconfig_auth_json, controlplane_selector_json, worker_selector_json,
    k8s_label_sync_json, auto_hostname_config, reconcile_policy,
    secrets_bundle_enc, secrets_nonce, secrets_key_id, revision, created_at, updated_at, rollout_policy_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetCluster :one
SELECT * FROM clusters WHERE id = ?;

-- name: GetClusterByName :one
SELECT * FROM clusters WHERE name = ?;

-- name: ListClusters :many
SELECT * FROM clusters ORDER BY name;

-- name: UpdateCluster :execrows
UPDATE clusters SET
    name = ?, endpoint = ?, talos_version = ?, kubernetes_version = ?, installer_registry = ?,
    default_schematic_id = ?, gen_options_json = ?, kubeconfig_auth_json = ?,
    controlplane_selector_json = ?, worker_selector_json = ?, k8s_label_sync_json = ?,
    auto_hostname_config = ?, reconcile_policy = ?, secrets_bundle_enc = ?, secrets_nonce = ?,
    secrets_key_id = ?, revision = ?, updated_at = ?, rollout_policy_id = ?
WHERE id = ?;

-- name: DeleteCluster :execrows
DELETE FROM clusters WHERE id = ?;

-- name: InsertMachinePool :exec
INSERT INTO machine_pools (
    id, name, cluster_id, role, provider_type, topology_node_id, labels_json, schematic_id,
    bootstrap_token_hash, created_at, updated_at, rollout_policy_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetMachinePool :one
SELECT * FROM machine_pools WHERE id = ?;

-- name: GetMachinePoolByName :one
SELECT * FROM machine_pools WHERE name = ?;

-- name: ListMachinePools :many
SELECT * FROM machine_pools ORDER BY name;

-- name: UpdateMachinePool :execrows
UPDATE machine_pools SET
    name = ?, cluster_id = ?, role = ?, provider_type = ?, topology_node_id = ?,
    labels_json = ?, schematic_id = ?, bootstrap_token_hash = ?, updated_at = ?, rollout_policy_id = ?
WHERE id = ?;

-- name: DeleteMachinePool :execrows
DELETE FROM machine_pools WHERE id = ?;

-- name: InsertMachine :exec
INSERT INTO machines (
    id, name, fqdn, provider_type, topology_node_id, pool_id, cluster_id, role,
    management_address, facts_json, auto_labels_json, manual_labels_json, managed_by,
    owner_ref, cluster_locked, provisioning_state, sync_status, applying_owner, operation_generation, desired_config_hash,
    applied_config_hash, observed_talos_version, observed_k8s_version, observed_schematic_id,
    last_enriched_at, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetMachine :one
SELECT * FROM machines WHERE id = ?;

-- name: GetMachineByName :one
SELECT * FROM machines WHERE name = ?;

-- name: FindMachineByIdentifier :one
SELECT m.* FROM machines m
JOIN machine_identifiers mi ON mi.machine_id = m.id
WHERE mi.kind = ? AND mi.value = ?;

-- name: ListMachines :many
SELECT * FROM machines ORDER BY name;

-- name: UpdateMachine :execrows
UPDATE machines SET
    name = ?, fqdn = ?, provider_type = ?, topology_node_id = ?, pool_id = ?, cluster_id = ?, role = ?,
    management_address = ?, facts_json = ?, auto_labels_json = ?, manual_labels_json = ?, managed_by = ?,
    owner_ref = ?, cluster_locked = ?, provisioning_state = ?, sync_status = ?, applying_owner = ?, operation_generation = ?, desired_config_hash = ?,
    applied_config_hash = ?, observed_talos_version = ?, observed_k8s_version = ?, observed_schematic_id = ?,
    last_enriched_at = ?, updated_at = ?
WHERE id = ?;

-- name: DeleteMachine :execrows
DELETE FROM machines WHERE id = ?;

-- name: DeleteMachineIdentifiers :exec
DELETE FROM machine_identifiers WHERE machine_id = ?;

-- name: InsertMachineIdentifier :exec
INSERT INTO machine_identifiers (machine_id, kind, value) VALUES (?, ?, ?);

-- name: ListMachineIdentifiers :many
SELECT machine_id, kind, value FROM machine_identifiers WHERE machine_id = ? ORDER BY kind, value;

-- name: DeleteMachineTopologyLinks :exec
DELETE FROM machine_topology_links WHERE machine_id = ?;

-- name: InsertMachineTopologyLink :exec
INSERT INTO machine_topology_links (machine_id, topology_node_id, priority) VALUES (?, ?, ?);

-- name: ListMachineTopologyLinks :many
SELECT machine_id, topology_node_id, priority FROM machine_topology_links WHERE machine_id = ? ORDER BY priority ASC, topology_node_id ASC;

-- name: InsertLabelRule :exec
INSERT INTO label_rules (id, name, description, expression, priority, enabled, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetLabelRule :one
SELECT * FROM label_rules WHERE id = ?;

-- name: ListLabelRules :many
SELECT * FROM label_rules ORDER BY priority ASC, name ASC;

-- name: UpdateLabelRule :execrows
UPDATE label_rules SET name = ?, description = ?, expression = ?, priority = ?, enabled = ?, updated_at = ? WHERE id = ?;

-- name: DeleteLabelRule :execrows
DELETE FROM label_rules WHERE id = ?;

-- name: InsertPatch :exec
INSERT INTO patches (id, name, description, format, render_mode, stage, content, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetPatch :one
SELECT * FROM patches WHERE id = ?;

-- name: GetPatchByName :one
SELECT * FROM patches WHERE name = ?;

-- name: ListPatches :many
SELECT * FROM patches ORDER BY name ASC;

-- name: UpdatePatch :execrows
UPDATE patches SET name = ?, description = ?, format = ?, render_mode = ?, stage = ?, content = ?, updated_at = ? WHERE id = ?;

-- name: DeletePatch :execrows
DELETE FROM patches WHERE id = ?;

-- name: InsertPatchBinding :exec
INSERT INTO patch_bindings (
    id, patch_id, scope_kind, cluster_id, topology_node_id, include_descendants,
    selector_json, pool_id, machine_id, target_role, priority, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetPatchBinding :one
SELECT * FROM patch_bindings WHERE id = ?;

-- name: ListPatchBindings :many
SELECT * FROM patch_bindings ORDER BY priority ASC, id ASC;

-- name: UpdatePatchBinding :execrows
UPDATE patch_bindings SET
    patch_id = ?, scope_kind = ?, cluster_id = ?, topology_node_id = ?, include_descendants = ?,
    selector_json = ?, pool_id = ?, machine_id = ?, target_role = ?, priority = ?, updated_at = ?
WHERE id = ?;

-- name: DeletePatchBinding :execrows
DELETE FROM patch_bindings WHERE id = ?;

-- name: InsertSchematicRule :exec
INSERT INTO schematic_rules (
    id, name, description, scope_kind, cluster_id, topology_node_id,
    selector_json, pool_id, machine_id, schematic_id, priority, created_at, updated_at,
    extensions_json, overlay
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetSchematicRule :one
SELECT * FROM schematic_rules WHERE id = ?;

-- name: ListSchematicRules :many
SELECT * FROM schematic_rules ORDER BY priority ASC, name ASC;

-- name: UpdateSchematicRule :execrows
UPDATE schematic_rules SET
    name = ?, description = ?, scope_kind = ?, cluster_id = ?, topology_node_id = ?,
    selector_json = ?, pool_id = ?, machine_id = ?, schematic_id = ?, priority = ?, updated_at = ?,
    extensions_json = ?, overlay = ?
WHERE id = ?;

-- name: DeleteSchematicRule :execrows
DELETE FROM schematic_rules WHERE id = ?;

-- name: InsertOperation :exec
INSERT INTO operations (
    id, kind, cluster_id, machine_ids_json, desired_config_hash, apply_mode, status,
    external_execution_id, external_run_id, target_version, failure_domain_kind,
    payload_json, progress_json, error_message, created_by, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetOperation :one
SELECT * FROM operations WHERE id = ?;

-- name: ListOperations :many
SELECT * FROM operations ORDER BY created_at DESC;

-- name: ListOperationsByCluster :many
SELECT * FROM operations WHERE cluster_id = ? ORDER BY created_at DESC;

-- name: UpdateOperation :execrows
UPDATE operations SET
    status = ?, external_execution_id = ?, external_run_id = ?, progress_json = ?,
    error_message = ?, updated_at = ?
WHERE id = ?;

-- name: InsertServiceToken :exec
INSERT INTO service_tokens (
    id, name, prefix, token_hash, subject, groups_json, roles_json, expires_at, revoked_at, created_by, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetServiceToken :one
SELECT * FROM service_tokens WHERE id = ?;

-- name: ListServiceTokensByPrefix :many
SELECT * FROM service_tokens WHERE prefix = ?;

-- name: ListServiceTokens :many
SELECT * FROM service_tokens ORDER BY name ASC;

-- name: RevokeServiceToken :execrows
UPDATE service_tokens SET revoked_at = ? WHERE id = ?;

-- name: UpsertClusterAccessPolicy :exec
INSERT INTO cluster_access_policies (
    id, name, issuer, subject, group_name, cluster_id_pattern, management_roles_json,
    allowed_talos_roles_json, allowed_k8s_groups_json, max_talos_ttl_seconds,
    max_k8s_ttl_seconds, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(name) DO UPDATE SET
    issuer = excluded.issuer,
    subject = excluded.subject,
    group_name = excluded.group_name,
    cluster_id_pattern = excluded.cluster_id_pattern,
    management_roles_json = excluded.management_roles_json,
    allowed_talos_roles_json = excluded.allowed_talos_roles_json,
    allowed_k8s_groups_json = excluded.allowed_k8s_groups_json,
    max_talos_ttl_seconds = excluded.max_talos_ttl_seconds,
    max_k8s_ttl_seconds = excluded.max_k8s_ttl_seconds,
    updated_at = excluded.updated_at;

-- name: GetClusterAccessPolicy :one
SELECT * FROM cluster_access_policies WHERE id = ?;

-- name: ListClusterAccessPolicies :many
SELECT * FROM cluster_access_policies ORDER BY name ASC;

-- name: DeleteClusterAccessPolicy :execrows
DELETE FROM cluster_access_policies WHERE id = ?;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
    id, timestamp, issuer, subject, auth_method, action, resource_type, resource_id, outcome, detail_json, remote_addr
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListAuditEvents :many
SELECT * FROM audit_events
WHERE (CAST(sqlc.arg(action) AS TEXT) = '' OR action = CAST(sqlc.arg(action) AS TEXT))
  AND (CAST(sqlc.arg(subject) AS TEXT) = '' OR subject = CAST(sqlc.arg(subject) AS TEXT))
  AND (CAST(sqlc.arg(outcome) AS TEXT) = '' OR outcome = CAST(sqlc.arg(outcome) AS TEXT))
ORDER BY timestamp DESC
LIMIT sqlc.arg(limit_count);

-- Version inventory, defaults, and sync runs (S-0014)

-- name: InsertTalosRelease :execrows
INSERT INTO talos_releases (version, minor, source, released_at, discovered_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(version) DO NOTHING;

-- name: FillTalosReleaseReleasedAt :exec
UPDATE talos_releases SET released_at = ? WHERE version = ? AND released_at IS NULL;

-- name: GetTalosRelease :one
SELECT * FROM talos_releases WHERE version = ?;

-- name: ListTalosReleases :many
SELECT * FROM talos_releases ORDER BY version;

-- name: InsertKubernetesRelease :execrows
INSERT INTO kubernetes_releases (version, minor, source, released_at, discovered_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(version) DO NOTHING;

-- name: FillKubernetesReleaseReleasedAt :exec
UPDATE kubernetes_releases SET released_at = ? WHERE version = ? AND released_at IS NULL;

-- name: GetKubernetesRelease :one
SELECT * FROM kubernetes_releases WHERE version = ?;

-- name: ListKubernetesReleases :many
SELECT * FROM kubernetes_releases ORDER BY version;

-- name: DeleteTalosReleaseArtifacts :exec
DELETE FROM talos_release_artifacts WHERE talos_version = ?;

-- name: InsertTalosReleaseArtifact :exec
INSERT INTO talos_release_artifacts (talos_version, kind, name, ref, digest, description)
VALUES (?, ?, ?, ?, ?, ?);

-- name: ListTalosReleaseArtifacts :many
SELECT * FROM talos_release_artifacts WHERE talos_version = ? ORDER BY kind, name;

-- name: ListTalosVersionsWithArtifacts :many
SELECT version FROM talos_releases WHERE artifacts_synced_at IS NOT NULL ORDER BY version;

-- name: SetTalosArtifactsSyncedAt :execrows
UPDATE talos_releases SET artifacts_synced_at = ? WHERE version = ?;

-- name: GetVersionDefaults :one
SELECT * FROM version_defaults WHERE id = 1;

-- name: UpsertVersionDefaults :exec
INSERT INTO version_defaults (id, mode, talos_version, kubernetes_version, updated_by, updated_at)
VALUES (1, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
    mode = excluded.mode,
    talos_version = excluded.talos_version,
    kubernetes_version = excluded.kubernetes_version,
    updated_by = excluded.updated_by,
    updated_at = excluded.updated_at;

-- name: InsertVersionDefaultsIfAbsent :execrows
INSERT INTO version_defaults (id, mode, talos_version, kubernetes_version, updated_by, updated_at)
VALUES (1, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO NOTHING;

-- name: InsertVersionSyncRun :exec
INSERT INTO version_sync_runs (
    id, source, trigger_kind, started_at, finished_at, result, error, added_count, above_ceiling_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListVersionSyncRuns :many
SELECT * FROM version_sync_runs
WHERE (CAST(sqlc.arg(source) AS TEXT) = '' OR source = CAST(sqlc.arg(source) AS TEXT))
ORDER BY started_at DESC, id DESC
LIMIT sqlc.arg(limit_count);

-- name: ListLatestVersionSyncRuns :many
SELECT r.* FROM version_sync_runs r
WHERE (CAST(sqlc.arg(result) AS TEXT) = '' OR r.result = CAST(sqlc.arg(result) AS TEXT))
  AND r.started_at = (
    SELECT MAX(x.started_at) FROM version_sync_runs x
    WHERE x.source = r.source
      AND (CAST(sqlc.arg(result) AS TEXT) = '' OR x.result = CAST(sqlc.arg(result) AS TEXT))
  )
ORDER BY r.source;

-- name: PruneVersionSyncRuns :execrows
DELETE FROM version_sync_runs
WHERE version_sync_runs.source = sqlc.arg(source)
  AND version_sync_runs.id NOT IN (
    SELECT k.id FROM version_sync_runs k
    WHERE k.source = sqlc.arg(source)
    ORDER BY k.started_at DESC, k.id DESC
    LIMIT sqlc.arg(keep_count)
  );

-- name: GetMachineStatus :one
SELECT * FROM machine_status WHERE machine_id = ?;

-- name: ListMachineStatuses :many
SELECT * FROM machine_status ORDER BY machine_id;

-- name: ListMachineStatusesByCluster :many
SELECT * FROM machine_status WHERE cluster_id = ? ORDER BY machine_id;

-- name: UpsertMachineStatus :exec
INSERT INTO machine_status (
    machine_id, cluster_id, health, health_detail, last_seen_at, probed_at, catchup_k8s_version, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (machine_id) DO UPDATE SET
    cluster_id = excluded.cluster_id, health = excluded.health, health_detail = excluded.health_detail,
    last_seen_at = excluded.last_seen_at, probed_at = excluded.probed_at,
    catchup_k8s_version = excluded.catchup_k8s_version, updated_at = excluded.updated_at;

-- name: GetClusterStatus :one
SELECT * FROM cluster_status WHERE cluster_id = ?;

-- name: ListClusterStatuses :many
SELECT * FROM cluster_status ORDER BY cluster_id;

-- name: UpsertClusterStatus :exec
INSERT INTO cluster_status (cluster_id, drift_since_json, hold_json, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT (cluster_id) DO UPDATE SET
    drift_since_json = excluded.drift_since_json, hold_json = excluded.hold_json, updated_at = excluded.updated_at;

-- name: InsertRolloutPolicy :exec
INSERT INTO rollout_policies (id, name, description, spec_json, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: GetRolloutPolicy :one
SELECT * FROM rollout_policies WHERE id = ?;

-- name: GetRolloutPolicyByName :one
SELECT * FROM rollout_policies WHERE name = ?;

-- name: ListRolloutPolicies :many
SELECT * FROM rollout_policies ORDER BY name;

-- name: UpdateRolloutPolicy :execrows
UPDATE rollout_policies SET name = ?, description = ?, spec_json = ?, updated_at = ? WHERE id = ?;

-- name: DeleteRolloutPolicy :execrows
DELETE FROM rollout_policies WHERE id = ?;

-- name: InsertRollout :exec
INSERT INTO rollouts (
    id, cluster_id, kind, target_talos_version, target_kubernetes_version, target_key, trigger_kind,
    state, state_reason, state_entered_at, approved, current_wave, policy_json, plan_json, progress_json,
    owner, lease_expires_at, created_by, superseded_by, revision, created_at, updated_at, finished_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetRollout :one
SELECT * FROM rollouts WHERE id = ?;

-- name: GetActiveRollout :one
SELECT * FROM rollouts WHERE cluster_id = ? AND state NOT IN ('succeeded', 'succeeded_with_skips', 'aborted', 'failed', 'superseded');

-- name: ListRollouts :many
SELECT * FROM rollouts ORDER BY created_at DESC, id;

-- name: ListRolloutsByCluster :many
SELECT * FROM rollouts WHERE cluster_id = ? ORDER BY created_at DESC, id;

-- name: ListActiveRollouts :many
SELECT * FROM rollouts WHERE state NOT IN ('succeeded', 'succeeded_with_skips', 'aborted', 'failed', 'superseded') ORDER BY created_at DESC, id;

-- name: UpdateRollout :execrows
UPDATE rollouts SET
    target_talos_version = ?, target_kubernetes_version = ?, target_key = ?, state = ?, state_reason = ?,
    state_entered_at = ?, approved = ?, current_wave = ?, policy_json = ?, plan_json = ?, progress_json = ?,
    superseded_by = ?, revision = ?, updated_at = ?, finished_at = ?
WHERE id = ? AND revision = ?;

-- name: ClaimRolloutLease :execrows
UPDATE rollouts SET owner = ?, lease_expires_at = ?
WHERE id = ? AND (owner = '' OR owner = ? OR lease_expires_at IS NULL OR lease_expires_at < ?);

-- name: ReleaseRolloutLease :exec
UPDATE rollouts SET owner = '', lease_expires_at = NULL WHERE id = ? AND owner = ?;

-- name: UpsertRolloutSuppression :exec
INSERT INTO rollout_suppressions (cluster_id, kind, target_key, rollout_id, reason, created_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (cluster_id, kind) DO UPDATE SET
    target_key = excluded.target_key, rollout_id = excluded.rollout_id, reason = excluded.reason,
    created_at = excluded.created_at;

-- name: GetRolloutSuppression :one
SELECT * FROM rollout_suppressions WHERE cluster_id = ? AND kind = ?;

-- name: ListRolloutSuppressions :many
SELECT * FROM rollout_suppressions ORDER BY cluster_id, kind;

-- name: DeleteRolloutSuppression :exec
DELETE FROM rollout_suppressions WHERE cluster_id = ? AND kind = ?;
