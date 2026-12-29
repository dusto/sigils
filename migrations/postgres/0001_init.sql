-- Sigils v2 clean-slate PostgreSQL schema (S-0001 R2)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS topology_nodes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    parent_id TEXT REFERENCES topology_nodes(id) ON DELETE RESTRICT,
    labels_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    source TEXT NOT NULL DEFAULT 'manual',
    external_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_topology_nodes_parent_kind_name
    ON topology_nodes(parent_id, kind, name) WHERE parent_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_topology_nodes_root_kind_name
    ON topology_nodes(kind, name) WHERE parent_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_topology_nodes_parent ON topology_nodes(parent_id);

CREATE TABLE IF NOT EXISTS clusters (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    endpoint TEXT NOT NULL,
    talos_version TEXT NOT NULL,
    kubernetes_version TEXT NOT NULL,
    installer_registry TEXT NOT NULL DEFAULT 'factory.talos.dev',
    default_schematic_id TEXT NOT NULL DEFAULT '',
    gen_options_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    kubeconfig_auth_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    controlplane_selector_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    worker_selector_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    k8s_label_sync_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    auto_hostname_config BOOLEAN NOT NULL DEFAULT TRUE,
    reconcile_policy TEXT NOT NULL DEFAULT 'auto_post_bootstrap',
    secrets_bundle_enc BYTEA NOT NULL,
    secrets_nonce BYTEA NOT NULL,
    secrets_key_id TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS machine_pools (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    cluster_id TEXT REFERENCES clusters(id) ON DELETE SET NULL,
    role TEXT NOT NULL DEFAULT 'worker',
    provider_type TEXT NOT NULL DEFAULT 'generic',
    topology_node_id TEXT REFERENCES topology_nodes(id) ON DELETE SET NULL,
    labels_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    schematic_id TEXT NOT NULL DEFAULT '',
    bootstrap_token_hash TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS machines (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    fqdn TEXT NOT NULL DEFAULT '',
    provider_type TEXT NOT NULL DEFAULT 'generic',
    topology_node_id TEXT REFERENCES topology_nodes(id) ON DELETE SET NULL,
    pool_id TEXT REFERENCES machine_pools(id) ON DELETE SET NULL,
    cluster_id TEXT REFERENCES clusters(id) ON DELETE SET NULL,
    role TEXT NOT NULL DEFAULT '',
    management_address TEXT NOT NULL DEFAULT '',
    facts_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    auto_labels_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    manual_labels_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    managed_by TEXT NOT NULL DEFAULT 'sigils',
    owner_ref TEXT NOT NULL DEFAULT '',
    cluster_locked BOOLEAN NOT NULL DEFAULT FALSE,
    provisioning_state TEXT NOT NULL DEFAULT 'discovered',
    sync_status TEXT NOT NULL DEFAULT 'pending_bootstrap',
    applying_owner TEXT NOT NULL DEFAULT '',
    desired_config_hash TEXT NOT NULL DEFAULT '',
    applied_config_hash TEXT NOT NULL DEFAULT '',
    observed_talos_version TEXT NOT NULL DEFAULT '',
    observed_k8s_version TEXT NOT NULL DEFAULT '',
    observed_schematic_id TEXT NOT NULL DEFAULT '',
    last_enriched_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_machines_cluster ON machines(cluster_id);
CREATE INDEX IF NOT EXISTS idx_machines_topology ON machines(topology_node_id);
CREATE INDEX IF NOT EXISTS idx_machines_pool ON machines(pool_id);

CREATE TABLE IF NOT EXISTS machine_identifiers (
    machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (machine_id, kind, value),
    UNIQUE (kind, value)
);

CREATE INDEX IF NOT EXISTS idx_machine_identifiers_lookup ON machine_identifiers(kind, value);

CREATE TABLE IF NOT EXISTS machine_topology_links (
    machine_id TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    topology_node_id TEXT NOT NULL REFERENCES topology_nodes(id) ON DELETE CASCADE,
    priority INTEGER NOT NULL DEFAULT 100,
    PRIMARY KEY (machine_id, topology_node_id)
);

CREATE TABLE IF NOT EXISTS label_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    expression TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS patches (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT 'strategic',
    render_mode TEXT NOT NULL DEFAULT 'static',
    stage TEXT NOT NULL DEFAULT 'all',
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS patch_bindings (
    id TEXT PRIMARY KEY,
    patch_id TEXT NOT NULL REFERENCES patches(id) ON DELETE CASCADE,
    scope_kind TEXT NOT NULL,
    cluster_id TEXT REFERENCES clusters(id) ON DELETE CASCADE,
    topology_node_id TEXT REFERENCES topology_nodes(id) ON DELETE CASCADE,
    include_descendants BOOLEAN NOT NULL DEFAULT TRUE,
    selector_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    pool_id TEXT REFERENCES machine_pools(id) ON DELETE CASCADE,
    machine_id TEXT REFERENCES machines(id) ON DELETE CASCADE,
    target_role TEXT NOT NULL DEFAULT 'all',
    priority INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_patch_bindings_scope ON patch_bindings(scope_kind);
CREATE INDEX IF NOT EXISTS idx_patch_bindings_patch ON patch_bindings(patch_id);

CREATE TABLE IF NOT EXISTS schematic_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    scope_kind TEXT NOT NULL,
    cluster_id TEXT REFERENCES clusters(id) ON DELETE CASCADE,
    topology_node_id TEXT REFERENCES topology_nodes(id) ON DELETE CASCADE,
    selector_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    pool_id TEXT REFERENCES machine_pools(id) ON DELETE CASCADE,
    machine_id TEXT REFERENCES machines(id) ON DELETE CASCADE,
    schematic_id TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    cluster_id TEXT NOT NULL DEFAULT '',
    machine_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    desired_config_hash TEXT NOT NULL DEFAULT '',
    apply_mode TEXT NOT NULL DEFAULT 'AUTO',
    status TEXT NOT NULL DEFAULT 'PENDING',
    external_execution_id TEXT NOT NULL DEFAULT '',
    external_run_id TEXT NOT NULL DEFAULT '',
    target_version TEXT NOT NULL DEFAULT '',
    failure_domain_kind TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    progress_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_operations_cluster ON operations(cluster_id);
CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status);

CREATE TABLE IF NOT EXISTS service_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    subject TEXT NOT NULL,
    groups_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    roles_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_service_tokens_prefix ON service_tokens(prefix);

CREATE TABLE IF NOT EXISTS cluster_access_policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    issuer TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    cluster_id_pattern TEXT NOT NULL DEFAULT '*',
    management_roles_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_talos_roles_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_k8s_groups_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_talos_ttl_seconds BIGINT NOT NULL DEFAULT 3600,
    max_k8s_ttl_seconds BIGINT NOT NULL DEFAULT 3600,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL,
    issuer TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    auth_method TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL DEFAULT '',
    resource_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL,
    detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    remote_addr TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_action ON audit_events(action);
