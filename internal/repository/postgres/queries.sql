-- name: InsertTopologyNode :exec
INSERT INTO topology_nodes (id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: GetTopologyNode :one
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes WHERE id = $1;

-- name: FindTopologyNodeByParent :one
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes WHERE parent_id = $1 AND kind = $2 AND name = $3;

-- name: FindRootTopologyNode :one
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes WHERE parent_id IS NULL AND kind = $1 AND name = $2;

-- name: ListTopologyNodes :many
SELECT id, kind, name, parent_id, labels_json, metadata_json, source, external_id, created_at, updated_at
FROM topology_nodes ORDER BY kind, name;

-- name: UpdateTopologyNode :execrows
UPDATE topology_nodes
SET kind = $1, name = $2, parent_id = $3, labels_json = $4, metadata_json = $5, source = $6, external_id = $7, updated_at = $8
WHERE id = $9;

-- name: DeleteTopologyNode :execrows
DELETE FROM topology_nodes WHERE id = $1;

-- name: InsertCluster :exec
INSERT INTO clusters (
    id, name, endpoint, talos_version, kubernetes_version, installer_registry, default_schematic_id,
    gen_options_json, kubeconfig_auth_json, controlplane_selector_json, worker_selector_json,
    k8s_label_sync_json, auto_hostname_config, reconcile_policy,
    secrets_bundle_enc, secrets_nonce, secrets_key_id, revision, created_at, updated_at, rollout_policy_id
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21);

-- name: GetCluster :one
SELECT * FROM clusters WHERE id = $1;

-- name: GetClusterByName :one
SELECT * FROM clusters WHERE name = $1;

-- name: ListClusters :many
SELECT * FROM clusters ORDER BY name;

-- name: UpdateCluster :execrows
UPDATE clusters SET
    name = $1, endpoint = $2, talos_version = $3, kubernetes_version = $4, installer_registry = $5,
    default_schematic_id = $6, gen_options_json = $7, kubeconfig_auth_json = $8,
    controlplane_selector_json = $9, worker_selector_json = $10, k8s_label_sync_json = $11,
    auto_hostname_config = $12, reconcile_policy = $13, secrets_bundle_enc = $14, secrets_nonce = $15,
    secrets_key_id = $16, revision = $17, updated_at = $18, rollout_policy_id = $19
WHERE id = $20;

-- name: DeleteCluster :execrows
DELETE FROM clusters WHERE id = $1;

-- name: InsertMachinePool :exec
INSERT INTO machine_pools (
    id, name, cluster_id, role, provider_type, topology_node_id, labels_json, schematic_id,
    bootstrap_token_hash, created_at, updated_at, rollout_policy_id
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12);

-- name: GetMachinePool :one
SELECT * FROM machine_pools WHERE id = $1;

-- name: GetMachinePoolByName :one
SELECT * FROM machine_pools WHERE name = $1;

-- name: ListMachinePools :many
SELECT * FROM machine_pools ORDER BY name;

-- name: UpdateMachinePool :execrows
UPDATE machine_pools SET
    name = $1, cluster_id = $2, role = $3, provider_type = $4, topology_node_id = $5,
    labels_json = $6, schematic_id = $7, bootstrap_token_hash = $8, updated_at = $9, rollout_policy_id = $10
WHERE id = $11;

-- name: DeleteMachinePool :execrows
DELETE FROM machine_pools WHERE id = $1;

-- name: InsertMachine :exec
INSERT INTO machines (
    id, name, fqdn, provider_type, topology_node_id, pool_id, cluster_id, role,
    management_address, facts_json, auto_labels_json, manual_labels_json, managed_by,
    owner_ref, cluster_locked, provisioning_state, sync_status, applying_owner, operation_generation, desired_config_hash,
    applied_config_hash, observed_talos_version, observed_k8s_version, observed_schematic_id,
    last_enriched_at, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27);

-- name: GetMachine :one
SELECT * FROM machines WHERE id = $1;

-- name: GetMachineByName :one
SELECT * FROM machines WHERE name = $1;

-- name: FindMachineByIdentifier :one
SELECT m.* FROM machines m
JOIN machine_identifiers mi ON mi.machine_id = m.id
WHERE mi.kind = $1 AND mi.value = $2;

-- name: ListMachines :many
SELECT * FROM machines ORDER BY name;

-- name: UpdateMachine :execrows
UPDATE machines SET
    name = $1, fqdn = $2, provider_type = $3, topology_node_id = $4, pool_id = $5, cluster_id = $6, role = $7,
    management_address = $8, facts_json = $9, auto_labels_json = $10, manual_labels_json = $11, managed_by = $12,
    owner_ref = $13, cluster_locked = $14, provisioning_state = $15, sync_status = $16, applying_owner = $17, operation_generation = $18, desired_config_hash = $19,
    applied_config_hash = $20, observed_talos_version = $21, observed_k8s_version = $22, observed_schematic_id = $23,
    last_enriched_at = $24, updated_at = $25
WHERE id = $26;

-- name: DeleteMachine :execrows
DELETE FROM machines WHERE id = $1;

-- name: DeleteMachineIdentifiers :exec
DELETE FROM machine_identifiers WHERE machine_id = $1;

-- name: InsertMachineIdentifier :exec
INSERT INTO machine_identifiers (machine_id, kind, value) VALUES ($1, $2, $3);

-- name: ListMachineIdentifiers :many
SELECT machine_id, kind, value FROM machine_identifiers WHERE machine_id = $1 ORDER BY kind, value;

-- name: DeleteMachineTopologyLinks :exec
DELETE FROM machine_topology_links WHERE machine_id = $1;

-- name: InsertMachineTopologyLink :exec
INSERT INTO machine_topology_links (machine_id, topology_node_id, priority) VALUES ($1, $2, $3);

-- name: ListMachineTopologyLinks :many
SELECT machine_id, topology_node_id, priority FROM machine_topology_links WHERE machine_id = $1 ORDER BY priority ASC, topology_node_id ASC;

-- name: InsertLabelRule :exec
INSERT INTO label_rules (id, name, description, expression, priority, enabled, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: GetLabelRule :one
SELECT * FROM label_rules WHERE id = $1;

-- name: ListLabelRules :many
SELECT * FROM label_rules ORDER BY priority ASC, name ASC;

-- name: UpdateLabelRule :execrows
UPDATE label_rules SET name = $1, description = $2, expression = $3, priority = $4, enabled = $5, updated_at = $6 WHERE id = $7;

-- name: DeleteLabelRule :execrows
DELETE FROM label_rules WHERE id = $1;

-- name: InsertPatch :exec
INSERT INTO patches (id, name, description, format, render_mode, stage, content, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: GetPatch :one
SELECT * FROM patches WHERE id = $1;

-- name: GetPatchByName :one
SELECT * FROM patches WHERE name = $1;

-- name: ListPatches :many
SELECT * FROM patches ORDER BY name ASC;

-- name: UpdatePatch :execrows
UPDATE patches SET name = $1, description = $2, format = $3, render_mode = $4, stage = $5, content = $6, updated_at = $7 WHERE id = $8;

-- name: DeletePatch :execrows
DELETE FROM patches WHERE id = $1;

-- name: InsertPatchBinding :exec
INSERT INTO patch_bindings (
    id, patch_id, scope_kind, cluster_id, topology_node_id, include_descendants,
    selector_json, pool_id, machine_id, target_role, priority, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13);

-- name: GetPatchBinding :one
SELECT * FROM patch_bindings WHERE id = $1;

-- name: ListPatchBindings :many
SELECT * FROM patch_bindings ORDER BY priority ASC, id ASC;

-- name: UpdatePatchBinding :execrows
UPDATE patch_bindings SET
    patch_id = $1, scope_kind = $2, cluster_id = $3, topology_node_id = $4, include_descendants = $5,
    selector_json = $6, pool_id = $7, machine_id = $8, target_role = $9, priority = $10, updated_at = $11
WHERE id = $12;

-- name: DeletePatchBinding :execrows
DELETE FROM patch_bindings WHERE id = $1;

-- name: InsertSchematicRule :exec
INSERT INTO schematic_rules (
    id, name, description, scope_kind, cluster_id, topology_node_id,
    selector_json, pool_id, machine_id, schematic_id, priority, created_at, updated_at,
    extensions_json, overlay
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15);

-- name: GetSchematicRule :one
SELECT * FROM schematic_rules WHERE id = $1;

-- name: ListSchematicRules :many
SELECT * FROM schematic_rules ORDER BY priority ASC, name ASC;

-- name: UpdateSchematicRule :execrows
UPDATE schematic_rules SET
    name = $1, description = $2, scope_kind = $3, cluster_id = $4, topology_node_id = $5,
    selector_json = $6, pool_id = $7, machine_id = $8, schematic_id = $9, priority = $10, updated_at = $11,
    extensions_json = $12, overlay = $13
WHERE id = $14;

-- name: DeleteSchematicRule :execrows
DELETE FROM schematic_rules WHERE id = $1;

-- name: InsertOperation :exec
INSERT INTO operations (
    id, kind, cluster_id, machine_ids_json, desired_config_hash, apply_mode, status,
    external_execution_id, external_run_id, target_version, failure_domain_kind,
    payload_json, progress_json, error_message, created_by, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17);

-- name: GetOperation :one
SELECT * FROM operations WHERE id = $1;

-- name: ListOperations :many
SELECT * FROM operations ORDER BY created_at DESC;

-- name: ListOperationsByCluster :many
SELECT * FROM operations WHERE cluster_id = $1 ORDER BY created_at DESC;

-- name: UpdateOperation :execrows
UPDATE operations SET
    status = $1, external_execution_id = $2, external_run_id = $3, progress_json = $4,
    error_message = $5, updated_at = $6
WHERE id = $7;

-- name: InsertServiceToken :exec
INSERT INTO service_tokens (
    id, name, prefix, token_hash, subject, groups_json, roles_json, expires_at, revoked_at, created_by, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: GetServiceToken :one
SELECT * FROM service_tokens WHERE id = $1;

-- name: ListServiceTokensByPrefix :many
SELECT * FROM service_tokens WHERE prefix = $1;

-- name: ListServiceTokens :many
SELECT * FROM service_tokens ORDER BY name ASC;

-- name: RevokeServiceToken :execrows
UPDATE service_tokens SET revoked_at = $1 WHERE id = $2;

-- name: UpsertClusterAccessPolicy :exec
INSERT INTO cluster_access_policies (
    id, name, issuer, subject, group_name, cluster_id_pattern, management_roles_json,
    allowed_talos_roles_json, allowed_k8s_groups_json, max_talos_ttl_seconds,
    max_k8s_ttl_seconds, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT(name) DO UPDATE SET
    issuer = EXCLUDED.issuer,
    subject = EXCLUDED.subject,
    group_name = EXCLUDED.group_name,
    cluster_id_pattern = EXCLUDED.cluster_id_pattern,
    management_roles_json = EXCLUDED.management_roles_json,
    allowed_talos_roles_json = EXCLUDED.allowed_talos_roles_json,
    allowed_k8s_groups_json = EXCLUDED.allowed_k8s_groups_json,
    max_talos_ttl_seconds = EXCLUDED.max_talos_ttl_seconds,
    max_k8s_ttl_seconds = EXCLUDED.max_k8s_ttl_seconds,
    updated_at = EXCLUDED.updated_at;

-- name: GetClusterAccessPolicy :one
SELECT * FROM cluster_access_policies WHERE id = $1;

-- name: ListClusterAccessPolicies :many
SELECT * FROM cluster_access_policies ORDER BY name ASC;

-- name: DeleteClusterAccessPolicy :execrows
DELETE FROM cluster_access_policies WHERE id = $1;

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
    id, timestamp, issuer, subject, auth_method, action, resource_type, resource_id, outcome, detail_json, remote_addr
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ListAuditEvents :many
SELECT * FROM audit_events
WHERE (sqlc.arg(action)::text = '' OR action = sqlc.arg(action)::text)
  AND (sqlc.arg(subject)::text = '' OR subject = sqlc.arg(subject)::text)
  AND (sqlc.arg(outcome)::text = '' OR outcome = sqlc.arg(outcome)::text)
ORDER BY timestamp DESC
LIMIT sqlc.arg(limit_count);

-- Version inventory, defaults, and sync runs (S-0014)

-- name: InsertTalosRelease :execrows
INSERT INTO talos_releases (version, minor, source, released_at, discovered_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (version) DO NOTHING;

-- name: FillTalosReleaseReleasedAt :exec
UPDATE talos_releases SET released_at = $1 WHERE version = $2 AND released_at IS NULL;

-- name: GetTalosRelease :one
SELECT * FROM talos_releases WHERE version = $1;

-- name: ListTalosReleases :many
SELECT * FROM talos_releases ORDER BY version;

-- name: InsertKubernetesRelease :execrows
INSERT INTO kubernetes_releases (version, minor, source, released_at, discovered_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (version) DO NOTHING;

-- name: FillKubernetesReleaseReleasedAt :exec
UPDATE kubernetes_releases SET released_at = $1 WHERE version = $2 AND released_at IS NULL;

-- name: GetKubernetesRelease :one
SELECT * FROM kubernetes_releases WHERE version = $1;

-- name: ListKubernetesReleases :many
SELECT * FROM kubernetes_releases ORDER BY version;

-- name: DeleteTalosReleaseArtifacts :exec
DELETE FROM talos_release_artifacts WHERE talos_version = $1;

-- name: InsertTalosReleaseArtifact :exec
INSERT INTO talos_release_artifacts (talos_version, kind, name, ref, digest, description)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListTalosReleaseArtifacts :many
SELECT * FROM talos_release_artifacts WHERE talos_version = $1 ORDER BY kind, name;

-- name: ListTalosVersionsWithArtifacts :many
SELECT version FROM talos_releases WHERE artifacts_synced_at IS NOT NULL ORDER BY version;

-- name: SetTalosArtifactsSyncedAt :execrows
UPDATE talos_releases SET artifacts_synced_at = $1 WHERE version = $2;

-- name: GetVersionDefaults :one
SELECT * FROM version_defaults WHERE id = 1;

-- name: UpsertVersionDefaults :exec
INSERT INTO version_defaults (id, mode, talos_version, kubernetes_version, updated_by, updated_at)
VALUES (1, $1, $2, $3, $4, $5)
ON CONFLICT (id) DO UPDATE SET
    mode = EXCLUDED.mode,
    talos_version = EXCLUDED.talos_version,
    kubernetes_version = EXCLUDED.kubernetes_version,
    updated_by = EXCLUDED.updated_by,
    updated_at = EXCLUDED.updated_at;

-- name: InsertVersionDefaultsIfAbsent :execrows
INSERT INTO version_defaults (id, mode, talos_version, kubernetes_version, updated_by, updated_at)
VALUES (1, $1, $2, $3, $4, $5)
ON CONFLICT (id) DO NOTHING;

-- name: InsertVersionSyncRun :exec
INSERT INTO version_sync_runs (
    id, source, trigger_kind, started_at, finished_at, result, error, added_count, above_ceiling_count
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListVersionSyncRuns :many
SELECT * FROM version_sync_runs
WHERE (sqlc.arg(source)::text = '' OR source = sqlc.arg(source)::text)
ORDER BY started_at DESC, id DESC
LIMIT sqlc.arg(limit_count);

-- name: ListLatestVersionSyncRuns :many
SELECT r.* FROM version_sync_runs r
WHERE (sqlc.arg(result)::text = '' OR r.result = sqlc.arg(result)::text)
  AND r.started_at = (
    SELECT MAX(x.started_at) FROM version_sync_runs x
    WHERE x.source = r.source
      AND (sqlc.arg(result)::text = '' OR x.result = sqlc.arg(result)::text)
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
SELECT * FROM machine_status WHERE machine_id = $1;

-- name: ListMachineStatuses :many
SELECT * FROM machine_status ORDER BY machine_id;

-- name: ListMachineStatusesByCluster :many
SELECT * FROM machine_status WHERE cluster_id = $1 ORDER BY machine_id;

-- name: UpsertMachineStatus :exec
INSERT INTO machine_status (
    machine_id, cluster_id, health, health_detail, last_seen_at, probed_at, catchup_k8s_version, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (machine_id) DO UPDATE SET
    cluster_id = excluded.cluster_id, health = excluded.health, health_detail = excluded.health_detail,
    last_seen_at = excluded.last_seen_at, probed_at = excluded.probed_at,
    catchup_k8s_version = excluded.catchup_k8s_version, updated_at = excluded.updated_at;

-- name: GetClusterStatus :one
SELECT * FROM cluster_status WHERE cluster_id = $1;

-- name: ListClusterStatuses :many
SELECT * FROM cluster_status ORDER BY cluster_id;

-- name: UpsertClusterStatus :exec
INSERT INTO cluster_status (cluster_id, drift_since_json, hold_json, updated_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (cluster_id) DO UPDATE SET
    drift_since_json = excluded.drift_since_json, hold_json = excluded.hold_json, updated_at = excluded.updated_at;

-- name: InsertRolloutPolicy :exec
INSERT INTO rollout_policies (id, name, description, spec_json, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: GetRolloutPolicy :one
SELECT * FROM rollout_policies WHERE id = $1;

-- name: GetRolloutPolicyByName :one
SELECT * FROM rollout_policies WHERE name = $1;

-- name: ListRolloutPolicies :many
SELECT * FROM rollout_policies ORDER BY name;

-- name: UpdateRolloutPolicy :execrows
UPDATE rollout_policies SET name = $1, description = $2, spec_json = $3, updated_at = $4 WHERE id = $5;

-- name: DeleteRolloutPolicy :execrows
DELETE FROM rollout_policies WHERE id = $1;

-- name: InsertRollout :exec
INSERT INTO rollouts (
    id, cluster_id, kind, target_talos_version, target_kubernetes_version, target_key, trigger_kind,
    state, state_reason, state_entered_at, approved, current_wave, policy_json, plan_json, progress_json,
    owner, lease_expires_at, created_by, superseded_by, revision, created_at, updated_at, finished_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23);

-- name: GetRollout :one
SELECT * FROM rollouts WHERE id = $1;

-- name: GetActiveRollout :one
SELECT * FROM rollouts WHERE cluster_id = $1 AND state NOT IN ('succeeded', 'succeeded_with_skips', 'aborted', 'failed', 'superseded');

-- name: ListRollouts :many
SELECT * FROM rollouts ORDER BY created_at DESC, id;

-- name: ListRolloutsByCluster :many
SELECT * FROM rollouts WHERE cluster_id = $1 ORDER BY created_at DESC, id;

-- name: ListActiveRollouts :many
SELECT * FROM rollouts WHERE state NOT IN ('succeeded', 'succeeded_with_skips', 'aborted', 'failed', 'superseded') ORDER BY created_at DESC, id;

-- name: UpdateRollout :execrows
UPDATE rollouts SET
    target_talos_version = $1, target_kubernetes_version = $2, target_key = $3, state = $4, state_reason = $5,
    state_entered_at = $6, approved = $7, current_wave = $8, policy_json = $9, plan_json = $10, progress_json = $11,
    superseded_by = $12, revision = $13, updated_at = $14, finished_at = $15
WHERE id = $16 AND revision = $17;

-- name: ClaimRolloutLease :execrows
UPDATE rollouts SET owner = $1, lease_expires_at = $2
WHERE id = $3 AND (owner = '' OR owner = $4 OR lease_expires_at IS NULL OR lease_expires_at < $5);

-- name: ReleaseRolloutLease :exec
UPDATE rollouts SET owner = '', lease_expires_at = NULL WHERE id = $1 AND owner = $2;

-- name: UpsertRolloutSuppression :exec
INSERT INTO rollout_suppressions (cluster_id, kind, target_key, rollout_id, reason, created_at)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (cluster_id, kind) DO UPDATE SET
    target_key = excluded.target_key, rollout_id = excluded.rollout_id, reason = excluded.reason,
    created_at = excluded.created_at;

-- name: GetRolloutSuppression :one
SELECT * FROM rollout_suppressions WHERE cluster_id = $1 AND kind = $2;

-- name: ListRolloutSuppressions :many
SELECT * FROM rollout_suppressions ORDER BY cluster_id, kind;

-- name: DeleteRolloutSuppression :exec
DELETE FROM rollout_suppressions WHERE cluster_id = $1 AND kind = $2;
