# S-0010: Single-repo ADR and OpenSpec governance

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils is evolving from a v1 prototype into a multi-phase v2 platform with external plugin contracts. Without durable records of architectural decisions separate from temporary implementation plans, future changes and AI agents risk silently contradicting locked constraints (e.g., CGO-free SQLite, zero root-secret leakage, 7-stage render order) or letting living specifications drift from code.

This ADR adopts the `adr-spec-architecture` split between permanent decisions (`docs/adr/`), living architecture/contracts (`docs/design/`, `docs/contracts/`), living capability specs (`openspec/specs/`), and in-flight changes (`openspec/changes/`) inside the Sigils repository.

## Decision

- **R1** All permanent architectural decisions live in `docs/adr/S-NNNN-<slug>.md` using sequential 4-digit IDs that are never reused; `docs/adr/README.md` MUST be generated exclusively by `scripts/gen-adr-index.sh docs/adr`.
- **R2** An `accepted` ADR MUST NEVER be edited except to set `Status: superseded` and `Superseded-by: S-NNNN` when adding its replacement ADR.
- **R3** Outside `docs/adr/`, only `accepted` ADRs may be cited (`S-NNNN Rn`), enforced by `scripts/check-adr-refs.sh`.
- **R4** Living specs in `openspec/specs/` MUST reflect current implemented behavior; planned work MUST be staged under `openspec/changes/<change-id>/` and archived into `openspec/specs/` in the same PR as the implementing code.

## Consequences

- Every architectural invariant has a single canonical rule ID cited directly in contracts, specs, proposals, and reviews.
- Rejected and withdrawn ADRs remain in `docs/adr/` with an `## Outcome` section so abandoned paths are not re-litigated.
- CI and local checks (`scripts/gen-adr-index.sh --check` and `scripts/check-adr-refs.sh .`) mechanically prevent stale indexes and broken or non-accepted ADR citations.
