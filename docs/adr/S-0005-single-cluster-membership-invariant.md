# S-0005: Single-cluster membership invariant and ownership guards

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

In label-selector-driven fleet management, editing a cluster selector, mutating a topology node's labels, or running an enricher can accidentally match a machine to multiple clusters or to both `controlplane` and `worker` roles simultaneously. Without transactional enforcement and ownership guards, a live node could receive conflicting configs or be silently evicted from a running cluster out-of-band from Terraform/Pulumi state.

## Decision

- **R1** A `Machine` MUST belong to at most one `Cluster` and resolve to at most one role (`controlplane` or `worker`) at any point in time.
- **R2** Every write that changes effective machine labels (manual edit, enrichment, topology move, pool update) or cluster selectors MUST re-evaluate all affected machines inside the same database transaction and reject the entire transaction (`CodeFailedPrecondition`) if any machine matches more than one cluster or matches both `controlplane_selector` and `worker_selector`.
- **R3** Moving or unassigning a machine whose `cluster_locked` is `true` or whose `managed_by` is not `sigils` MUST be rejected (`CodeFailedPrecondition`) unless the caller explicitly specifies `force = true`.

## Consequences

- Ambiguous selector overlaps fail loudly at write time rather than corrupting boot or reconciliation renders.
- IaC-managed machines (`managed_by = terraform | pulumi | external`) are protected against accidental CLI/RPC cluster moves that would cause state drift.
- Selector updates on large fleets must evaluate affected machines efficiently inside a transaction (using SQLite write lock or PostgreSQL row/advisory locking).
