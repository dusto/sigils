# Tasks: version-matrix

1. [x] `internal/versions` SDK checks with table-driven tests (`S-0011 R1`) covering above-ceiling, Kubernetes out
   of range, minor-skip rejection, "upgrade Talos/Kubernetes first" errors, and patch-only upgrades. Add
   `sigils_version_check_rejections_total` and `sigils_version_sdk_ceiling_info` (`S-0014 R1`–`R3`).
2. [x] Migrations and `Store` methods for releases, Image Factory artifacts, defaults, and sync runs on both
   backends, plus contract tests, seed, and backfill (`S-0001 R1`, `S-0001 R2`).
3. [ ] `VersionService` proto, `rpc_auth`, handlers, and `sigils versions` CLI. Add
   `sigils_version_default_info`, `sigils_version_default_invalid`, and `sigils_version_default_changes_total`
   (`S-0003 R3`, `S-0012 R1`, `S-0014 R4`).
4. [ ] Wire checks into `CreateCluster`, `ImportCluster`, `UpdateCluster`, `UpgradeTalos`, and
   `UpgradeKubernetes`; drop the hardcoded literals.
5. [ ] Phase 2 sync: releases and Image Factory data, `SyncVersions`, `GetSyncStatus`, `GetTalosRelease`,
   advisory-lock leadership, all sync metrics, example `PrometheusRule`. Tests use `httptest` upstreams (success,
   429, malformed payload, above-ceiling release) and assert metric deltas with `prometheus/testutil`
   (`S-0008 R1`, `S-0013 R1`, `S-0013 R4`).
6. [ ] CI/Renovate note for SDK bumps; update the contract, system overview, and operations doc; remove this
   change directory. Each earlier slice archives the spec changes for the behavior it ships into
   `openspec/specs/` in its own PR (`S-0010 R4`).
