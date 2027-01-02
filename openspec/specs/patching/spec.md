# Specification: patching

## Requirements

### Requirement: Unified Patch and PatchBinding model
The system SHALL store reusable `Patch` records (`name`, `description`, `format`:
`strategic` | `json6902`, `render_mode`: `static` | `template`, `stage`: `all` |
`bootstrap_only` | `post_enrich`, `content`) and bind them via `PatchBinding` scopes
(`cluster`, `topology_node` with `include_descendants`, `label_selector`,
`machine_pool`, `machine`) with ascending `priority`.
(Constrained by: `S-0006 R1`, `S-0006 R3`)

#### Scenario: Static patch validated on save
- **WHEN** a caller saves a `static` patch with invalid Talos YAML or malformed JSON6902 operations
- **THEN** validation via Talos `configpatcher.LoadPatch` rejects the patch before persistence

### Requirement: Opt-in Go text/template patches
The system SHALL evaluate patches with `render_mode = "template"` using Go
`text/template` with `Option("missingkey=error")` and safe helpers (`cidrHost`, `join`,
`default`, `toYaml`) over typed `TemplateContext` (`.Machine`, `.Cluster`, `.Topology`),
and SHALL validate the rendered output with Talos `configpatcher` and `cfg.Validate`.
(Constrained by: `S-0006 R2`)

#### Scenario: Missing template fact fails fast
- **WHEN** a `template` patch references `.Machine.Facts.bgp_peer_ip` and the machine lacks that fact
- **THEN** rendering fails with a missing-key error rather than outputting `<no value>`

#### Scenario: Static patch ignores braces
- **WHEN** a `static` patch contains literal `{{ .Name }}` text
- **THEN** it is passed verbatim without template evaluation

### Requirement: Deterministic 7-stage rendering and two-phase stage gating
The system SHALL render Talos multi-doc configs in the 7-stage order defined by
`S-0006 R1` (breaking ties by `priority ASC, patch.name ASC`), returning YAML,
SHA-384/512 `desired_config_hash`, provenance trace, and warnings; Stage-1
`RenderBootstrapConfig` SHALL exclude `post_enrich` patches and Stage-2
`RenderMachineConfig` SHALL exclude `bootstrap_only` patches. Stage 0 SHALL render each
persisted machine against its own `observed_talos_version` and the cluster's observed
Kubernetes version (the lowest `observed_k8s_version` across control-plane machines), or the
machine's `catchup_k8s_version` while it is mid-chain, falling back to the cluster's desired
versions only when nothing has been observed (bootstrap and pool renders always use desired).
The rendered Talos version SHALL parse and pass the SDK ceiling check and is never replaced by
desired when it fails; fallbacks and refusals are counted in
`sigils_render_version_fallback_total{reason}`. Stage 0 SHALL accept Kubernetes versions with or
without a leading `v` and emit standard Kubernetes image tags (`ghcr.io/siderolabs/kubelet:v1.37.1`).
(Constrained by: `S-0002 R3`, `S-0006 R1`, `S-0006 R3`, `S-0014 R3`, `S-0015 R1`)

#### Scenario: Kubernetes version prefix normalized
- **WHEN** a cluster stores `kubernetes_version = "v1.33.0"` or `"1.33.0"`
- **THEN** the rendered config references `ghcr.io/siderolabs/kubelet:v1.33.0` and never a double-`v` tag

#### Scenario: Desired Kubernetes bump does not leak kubelet images
- **WHEN** `cluster.kubernetes_version` is raised while every control plane still observes the old version
- **THEN** every machine's rendered kubelet image and `desired_config_hash` stay unchanged until a control plane reports the new observed version

#### Scenario: Observed version above the SDK ceiling
- **WHEN** a machine observes Talos `v1.99.0` (for example after a restore into an older Sigils)
- **THEN** rendering it fails with `CodeFailedPrecondition` (`above_ceiling`) instead of falling back to the desired version

#### Scenario: Deterministic patch precedence and provenance
- **WHEN** a machine matches global selector, `site`, `cab-pair`, `cabinet`, cluster, cluster selector, pool, and machine-pinned patches
- **THEN** patches are applied strictly in Stages 0 through 6 and the returned provenance trace lists every binding and patch in exact application order

#### Scenario: Stage-1 bootstrap defers post_enrich patches
- **WHEN** `RenderBootstrapConfig` renders a Stage-1 config before hardware enrichment
- **THEN** `bootstrap_only` and `all` patches are applied while `post_enrich` templated patches are skipped without error, and the machine's `sync_status` remains unchanged unless `mark_bootstrap_applied = true` is explicitly supplied

#### Scenario: Explicit bootstrap confirmation validates machine identity, cluster, and role transactionally
- **WHEN** `RenderBootstrapConfig` is called with `mark_bootstrap_applied = true`
- **THEN** `machine_id` is required, the machine's persisted cluster and role are validated both before rendering and inside the write transaction, mismatches or unassigned machines are rejected (`CodeInvalidArgument` / `CodeFailedPrecondition`), and only matching `pending_bootstrap` machines transition to `bootstrap_applied`

#### Scenario: Auto HostnameConfig synthesis
- **WHEN** `cluster.auto_hostname_config` is enabled and `machine.fqdn` is set
- **THEN** Stage 1 synthesizes a Talos `HostnameConfig` document using `machine.fqdn`

### Requirement: Provider-aware render validation
The system SHALL validate every rendered config (both `RenderMachineConfig` and `RenderBootstrapConfig` when `machine_id` is supplied) with a Talos client-side runtime mode that
never requires an install disk, and that enforces Talos in-container requirements
(`hostDNS.enabled` and `hostDNS.forwardKubeDNSToHost`) when the machine's `provider_type`
is `container`, `docker`, or `podman` (case-insensitive). Validation failures SHALL map to `CodeInvalidArgument`.
(Constrained by: `S-0006 R2`)

#### Scenario: Container machine rejects disabled kube DNS forwarding
- **WHEN** a patch sets `ResolverConfig.hostDNS.forwardKubeDNSToHost: false` on a machine with `provider_type = "container"`
- **THEN** both `RenderMachineConfig` and `RenderBootstrapConfig` (with `machine_id`) fail with `CodeInvalidArgument` instead of producing a config that fails on the node or marking the machine `bootstrap_applied`

#### Scenario: Metal machine keeps permissive validation
- **WHEN** the same patch is bound to a machine with `provider_type = "baremetal"`
- **THEN** rendering succeeds, and no install disk is required for either provider
