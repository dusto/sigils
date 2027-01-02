# S-0015: Declarative, topology-aware rollouts reconcile observed state toward IaC-owned desired versions inside store-enforced safety limits

- Status: accepted
- Date: 2027-01-01
- PR: #26
- Sign-off: — (pending review)
- Supersedes: —
- Superseded-by: —

## Context

GitOps, Terraform, and Pulumi apply desired state to Sigils through the API. Today `Cluster.talos_version` and
`Cluster.kubernetes_version` mean two things at once. They are the desired versions IaC sets, and they are what
Stage 0 renders against (`S-0006 R1`). The executor also writes them (a compare-and-swap) when an upgrade finishes.
An IaC apply that bumps `talos_version` on a cluster with machines therefore changes the render contract of every
node without upgrading any of them. A Kubernetes bump leaks kubelet image changes through reconciliation with no
ordering or quorum gate. Nothing compares observed state with desired, so drift is never acted on.

Version compatibility is already decided only by the compiled Talos SDK plus the no-minor-skip rule (`S-0014 R1`,
`S-0014 R2`), and Talos minors above the SDK ceiling are never rendered (`S-0014 R3`). Those checks run once per
request against the cluster's stored version. They never run per machine, so a machine that missed an earlier
rollout can be upgraded across a skipped minor. Upgrades are planned against a single failure-domain level with no
disruption budget, no canary, and no store-level guard against two upgrades of the same cluster at once. Nothing
checks that the system extensions and overlays a machine's schematic needs exist for the target Talos release, so
an upgrade can fail at install time after the node is already disrupted.

Sigils is adding declarative rollouts: a controller detects drift between desired and observed state and drives
topology-aware rollouts through the existing local or Temporal executors (`S-0008 R2`). The rules below must hold
after the feature ships. Several of them are easy for a future change to break without noticing: writing desired
fields from the executor, moving wave logic into an executor plugin, or treating an extension table as a
compatibility matrix.

## Decision

- **R1** Cluster and machine-pool version, schematic, and rollout-policy fields are desired state owned by the API caller, and Sigils MUST NOT write them. Observed versions, health, drift, and rollout progress MUST live in separate Sigils-owned fields. The global default version pair applies only when a cluster is created and MUST NOT change an existing cluster's desired state.
- **R2** At most one non-terminal disruptive rollout (Talos, schematic, or Kubernetes) may exist per cluster. This MUST be enforced by a store constraint shared by declarative and imperative upgrade paths, not by a read-then-write check.
- **R3** Wave planning, disruption-budget evaluation, catch-up hop-chain construction, and version and artifact gating MUST live in Sigils core. Executors MUST receive explicit per-wave machine sets with resolved per-machine targets, and MUST NOT compute topology, version, or artifact policy.
- **R4** A rollout MUST NOT exceed a configured disruption budget or take etcd below its quorum margin. When the constraints cannot be met it MUST block, and resume automatically once they can be met, rather than violate them. Machines that are already unhealthy or unreachable count against the budget. The controller MUST continuously re-check this invariant against observed state and expose any breach as a metric.
- **R5** A rollout MAY abort automatically only after verifying that every failed machine is back on its previous version and schematic and healthy. Any unverified failure state MUST pause the rollout until an operator acts. An aborted target MUST NOT be retried automatically until desired state changes or an operator retries it.
- **R6** Every upgrade step MUST be checked against `S-0014 R2` from the machine's own observed version, immediately before dispatch. The cluster's desired or stored version MUST NOT stand in as a machine's current version for a path check. A machine more than one minor behind MUST be advanced through successive legal one-minor hops, each checked the same way, and never in a single skipping step.
- **R7** A Talos upgrade step MUST NOT be dispatched unless every extension and overlay in the machine's resolved schematic is recorded as published for that step's release. Missing or unknown artifact data MUST block the step rather than be assumed present. This is an artifact-availability check and MUST NOT widen or narrow the version support that `S-0014 R1` derives from the SDK.
- **R8** A rollout MUST NOT erase machine data unless the effective rollout policy explicitly opts in to reprovisioning (the default is never). A machine- or pool-level opt-out MUST override the policy, and non-system disks and Talos user volumes MUST NOT be wiped by a rollout.

## Consequences

- Stage 0 renders each machine against its observed Talos version and the cluster's observed Kubernetes version,
  falling back to desired only when nothing has been observed yet. This stays within `S-0006 R1` and `S-0014 R3`:
  the rendered version is still checked against the SDK ceiling.
- IaC plans never show Sigils status churn, because observed fields are separate (the same reasoning as
  `S-0004 R3`).
- Desired edits are accepted while a rollout runs. The active rollout is superseded instead of the edit being
  refused, so IaC can always change its mind.
- Every rollout-affecting version rejection still comes from `internal/versions` and is counted once in
  `sigils_version_check_rejections_total`. Rollout code never re-implements minor arithmetic (`S-0014 R1`).
- Artifact data becomes a hard dependency for machines whose schematic requires extensions or overlays: air-gapped
  installs must import artifact data (mirror document or manual import) before those machines can upgrade.
- Executor plugins stay simple and stateless with respect to policy. New rollout behavior never requires an executor
  change beyond honoring the machine set and targets it is given.
- Reprovisioning a lagging worker is always an explicit, audited operator opt-in, and control-plane machines are
  never reprovisioned automatically.
