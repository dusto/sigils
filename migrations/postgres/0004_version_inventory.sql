-- Release inventory, Image Factory artifacts, global version defaults, and sync history (S-0014).
-- There is deliberately no compatibility-matrix table: support is computed from the compiled
-- Talos SDK on every check and persisted data never grants or revokes it (S-0014 R1).

CREATE TABLE IF NOT EXISTS talos_releases (
    version TEXT PRIMARY KEY,
    minor TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('seed', 'sync', 'manual')),
    released_at TIMESTAMPTZ,
    discovered_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_talos_releases_minor ON talos_releases(minor);

CREATE TABLE IF NOT EXISTS kubernetes_releases (
    version TEXT PRIMARY KEY,
    minor TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('seed', 'sync', 'manual')),
    released_at TIMESTAMPTZ,
    discovered_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kubernetes_releases_minor ON kubernetes_releases(minor);

CREATE TABLE IF NOT EXISTS talos_release_artifacts (
    talos_version TEXT NOT NULL REFERENCES talos_releases(version) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('extension', 'overlay')),
    name TEXT NOT NULL,
    ref TEXT NOT NULL DEFAULT '',
    digest TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (talos_version, kind, name)
);

CREATE TABLE IF NOT EXISTS version_defaults (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL CHECK (mode IN ('latest', 'pinned')),
    talos_version TEXT NOT NULL DEFAULT '',
    kubernetes_version TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS version_sync_runs (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    trigger_kind TEXT NOT NULL DEFAULT 'schedule',
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    result TEXT NOT NULL CHECK (result IN ('success', 'partial', 'failed')),
    error TEXT NOT NULL DEFAULT '',
    added_count INTEGER NOT NULL DEFAULT 0,
    above_ceiling_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_version_sync_runs_source_started ON version_sync_runs(source, started_at DESC);
