# Architecture & living design

Living documents describing how Sigils is structured and how its components interact **now** (plus the target v2 architecture under implementation). Unlike ADRs (`docs/adr/`, append-only decisions), files here are edited in place as the system evolves; Git history is the record.

| Path | What it holds |
|------|---------------|
| [`system-overview.md`](system-overview.md) | Component boundaries, architecture diagram, data model, rendering pipeline, provisioning flows, active ADR rules, v1 audit summary |
| [`version-matrix.md`](version-matrix.md) | SDK-derived Talos/Kubernetes compatibility checks, release inventory, default resolution, and upstream sync (`S-0014`) |
| [`../operations/version-matrix.md`](../operations/version-matrix.md) | Operator guide: defaults, upgrade order, sync configuration, metrics, and alerts |
| [`rollouts.md`](rollouts.md) | Declarative, topology-aware rollouts: desired vs observed, render contract, edit gates, policies, planner, controller, metrics reference (`S-0015`) |
| [`../operations/rollouts.md`](../operations/rollouts.md) | Operator guide: policies, previews, rollout states, imperative upgrades and holds, catch-up, extensions, reprovisioning, alerts |
| [`../contracts/`](../contracts/README.md) | Versioned API & plugin contracts (`control-plane-v1`, `boot-http-v1`, `plugin-v1`) |

## Rules

- If a design edit introduces a permanent rule a future PR could break without knowing, or contradicts an accepted ADR rule, decide the ADR in `docs/adr/` first (`S-0010 R2`).
- Cite accepted ADR rules by ID (`S-NNNN Rn`) (`S-0010 R3`).
