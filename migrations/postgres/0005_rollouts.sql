-- Declarative, topology-aware rollouts (S-0015). Desired fields (policy attachment, schematic
-- artifact requirements) stay on IaC-owned rows; observed health, drift, holds, and rollout
-- progress live in Sigils-owned tables (S-0015 R1).

ALTER TABLE clusters ADD COLUMN IF NOT EXISTS rollout_policy_id TEXT;
ALTER TABLE machine_pools ADD COLUMN IF NOT EXISTS rollout_policy_id TEXT;
ALTER TABLE schematic_rules ADD COLUMN IF NOT EXISTS extensions_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE schematic_rules ADD COLUMN IF NOT EXISTS overlay TEXT NOT NULL DEFAULT '';

-- Set whenever a release's artifact list is replaced (sync, mirror, manual import), even when
-- empty, so "fetched, none exist" is distinguishable from "never fetched" (S-0015 R7).
ALTER TABLE talos_releases ADD COLUMN IF NOT EXISTS artifacts_synced_at TIMESTAMPTZ;
UPDATE talos_releases SET artifacts_synced_at = discovered_at
WHERE version IN (SELECT DISTINCT talos_version FROM talos_release_artifacts);

CREATE TABLE IF NOT EXISTS machine_status (
    machine_id TEXT PRIMARY KEY REFERENCES machines(id) ON DELETE CASCADE,
    cluster_id TEXT NOT NULL DEFAULT '',
    health TEXT NOT NULL DEFAULT 'unknown' CHECK (health IN ('healthy', 'degraded', 'unreachable', 'unknown')),
    health_detail TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ,
    probed_at TIMESTAMPTZ,
    catchup_k8s_version TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_machine_status_cluster ON machine_status(cluster_id);

CREATE TABLE IF NOT EXISTS cluster_status (
    cluster_id TEXT PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
    drift_since_json TEXT NOT NULL DEFAULT '{}',
    hold_json TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS rollout_policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    spec_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS rollouts (
    id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('talos', 'kubernetes')),
    target_talos_version TEXT NOT NULL DEFAULT '',
    target_kubernetes_version TEXT NOT NULL DEFAULT '',
    target_key TEXT NOT NULL DEFAULT '',
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN ('declarative', 'imperative')),
    state TEXT NOT NULL,
    state_reason TEXT NOT NULL DEFAULT '',
    state_entered_at TIMESTAMPTZ NOT NULL,
    approved BOOLEAN NOT NULL DEFAULT FALSE,
    current_wave INTEGER NOT NULL DEFAULT 0,
    policy_json TEXT NOT NULL DEFAULT '{}',
    plan_json TEXT NOT NULL DEFAULT '{}',
    progress_json TEXT NOT NULL DEFAULT '{}',
    owner TEXT NOT NULL DEFAULT '',
    lease_expires_at TIMESTAMPTZ,
    created_by TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ
);

-- At most one non-terminal rollout per cluster, shared by declarative and imperative paths
-- (S-0015 R2). blocked and paused rollouts keep holding it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_rollouts_one_active ON rollouts(cluster_id)
WHERE state NOT IN ('succeeded', 'succeeded_with_skips', 'aborted', 'failed', 'superseded');

CREATE INDEX IF NOT EXISTS idx_rollouts_cluster_created ON rollouts(cluster_id, created_at DESC);

CREATE TABLE IF NOT EXISTS rollout_suppressions (
    cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('talos', 'kubernetes')),
    target_key TEXT NOT NULL,
    rollout_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (cluster_id, kind)
);
