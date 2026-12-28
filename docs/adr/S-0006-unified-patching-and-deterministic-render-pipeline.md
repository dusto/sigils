# S-0006: Unified patching, opt-in templating, and deterministic 7-stage render pipeline

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils v1 bundles patches inside host-attached `profiles` with broken `GROUP BY` filtering and no way to bind shared configuration to a cluster, rack, availability zone, or label selector. Additionally, bare-metal and cloud instance fleets need (a) two-phase provisioning where facts-dependent patches wait until post-creation enrichment, (b) safe templating of topology/hardware facts (BGP ASN, VLANs, bond interfaces), and (c) native Talos `v1.14+` multi-document `KubeNodeConfig` and `HostnameConfig` generation.

## Decision

- **R1** Machine config rendering MUST execute a deterministic 7-stage pipeline: Stage 0 base config (`secrets.Bundle`, Talos/K8s versions, resolved Image Factory `SchematicRule`) → Stage 1 synthesized docs (auto `HostnameConfig` + `KubeNodeConfig`) → Stage 2 global `label_selector` bindings → Stage 3 `topology_node` bindings (`root → leaf` + secondary groups, `depth ASC`) → Stage 4 `cluster` bindings (`target_role=all` then machine role) → Stage 5 cluster-scoped `label_selector` bindings → Stage 6 `machine_pool` then `machine`-pinned bindings; ties within a stage MUST break by `priority ASC, patch.name ASC`.
- **R2** Go `text/template` rendering MUST be strictly opt-in (`render_mode = template`), execute with `Option("missingkey=error")` against only the typed `TemplateContext` (`.Machine`, `.Cluster`, `.Topology`) and a curated safe helper set, and every rendered config MUST pass Talos `configpatcher` loading and `cfg.Validate(runtimeMode)`.
- **R3** Patch `stage` (`all` | `bootstrap_only` | `post_enrich`) MUST gate two-phase rendering: Stage-1 `RenderBootstrapConfig` excludes `post_enrich` patches, while Stage-2 `RenderMachineConfig` excludes `bootstrap_only` patches.
- **R4** Effective labels projected via `cluster.k8s_label_sync` MUST emit standalone `apiVersion: v1alpha1 / kind: KubeNodeConfig` on Talos `v1.14+` and fall back to `machine.nodeLabels` on `<v1.14`; projection MUST exclude `sigils.io/*` by default and MUST emit a non-fatal warning when a projected label matches `node-role.kubernetes.io/*`.

## Consequences

- Every rendered config has a reproducible SHA-384/SHA-512 `desired_config_hash` (`S-0002 R3`) and a complete provenance trace showing exactly which bindings and patches contributed.
- Replacing v1 `profiles` with `patches` + `patch_bindings` eliminates host-only patch duplication across sites, cabinets, clusters, and pools.
- Missing facts during Stage-1 bootstrap cannot silently render empty strings because `post_enrich` patches are deferred and `missingkey=error` fails fast.
