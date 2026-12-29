# Process: from idea to merged change

Sigils follows a single-repo adaptation of `adr-spec-architecture` (`S-0010 R1`–`R4`).

```
 1. Draft                 2. Decide (ADR/Contract PR)  3. Implement (code PR)
 ────────────────────     ───────────────────────────  ──────────────────────────
 openspec/changes/<id>    reviewed & signed off first: code + spec delta, cites
 proposal, design,        one ADR per PR in docs/adr/  ACCEPTED ADRs only; fold
 tasks, spec deltas       merged as accepted |         deltas into openspec/specs/
                          rejected | withdrawn         before merge
```

## The split: decisions vs descriptions

| Kind | Written | Lives | Why there |
|------|---------|-------|-----------|
| **Decisions** (ADRs) | **Before** the code, in their own PR | `docs/adr/S-NNNN-*.md` | Permanent record of "why"; rejected/withdrawn ones are kept too |
| **System design & contracts** | Before the code that implements them | `docs/design/`, `docs/contracts/` | Shared source of truth for core + external plugins |
| **Living specs** | **In the same PR** as the code | `openspec/specs/<capability>/spec.md` | Observable behavior; must never disagree with code |
| **In-flight changes** | While planning/implementing | `openspec/changes/<change-id>/` | Proposal, mechanism/trade-offs, tasks, and spec deltas |

## What goes where

Answer top to bottom; the first "yes" decides.

| # | Question | If yes → |
|---|----------|----------|
| 1 | Does a change **contradict an accepted ADR rule**? | New ADR in `docs/adr/` that **supersedes** it, decided **before** the change (`S-0010 R2`) |
| 2 | Is it a **permanent rule a future change could break without knowing**? | `docs/adr/S-NNNN-<slug>.md` (`S-0010 R1`) |
| 3 | Does it describe **system boundaries or an API/plugin contract**? | `docs/design/` or `docs/contracts/` |
| 4 | Does it describe **what a capability does now (observable behavior)**? | `openspec/specs/<capability>/spec.md` via an OpenSpec change (`S-0010 R4`) |
| 5 | Is it **mechanism, trade-offs, or implementation slices** for a change? | `openspec/changes/<change-id>/{proposal,design,tasks}.md` |

## 1. Draft

Create `openspec/changes/<change-id>/`:

- `proposal.md`: why, what changes, non-goals, impact. Cite accepted ADRs by ID (`S-NNNN Rn`).
- `design.md`: mechanism, trade-offs, and rejected alternatives. Flag any decisions that need new ADRs.
- `tasks.md`: ordered, independently verifiable slices (see `docs/templates/subtask.md` when handing off a slice).
- `specs/<capability>/spec.md`: **delta** requirements (`ADDED` / `MODIFIED` / `REMOVED`) as `WHEN`/`THEN` scenarios using `docs/templates/spec.md`.

Read before drafting: `docs/adr/README.md`, `docs/design/system-overview.md`, relevant files in `docs/contracts/`, and affected `openspec/specs/<capability>/spec.md`.

## 2. Decide: ADR & contract PRs before code

Ask of each decision in `design.md`: *would this still be true and enforced after the feature ships, and could a future PR break it without knowing?* Only those become ADRs.

For each ADR:

1. Copy `docs/templates/adr.md` to `docs/adr/S-NNNN-<slug>.md` (next sequential 4-digit number; numbers are never reused).
2. If contradicting an accepted rule, set `Supersedes:` on the new ADR and update the old ADR's `Status: superseded` and `Superseded-by:`.
3. Every ADR PR merges with a final status: `accepted`, `rejected`, or `withdrawn`. Rejected and withdrawn ADRs MUST include `## Outcome`.
4. Before merging, optionally capture PR discussion below `<!-- adr-discussion:start -->` .. `<!-- adr-discussion:end -->`.
5. Run `scripts/gen-adr-index.sh docs/adr` to update `docs/adr/README.md`.

### Token-efficient reading

1. **Index (`docs/adr/README.md`)** — every accepted rule inline; read first.
2. **Decision body (`scripts/read-adr.sh <file>`)** — omits `<!-- adr-discussion:start -->` .. `<!-- adr-discussion:end -->`.
3. **Discussion archive (`scripts/read-adr.sh <file> --with-discussion`)** — read only when researching past debate, reopening a rejected/withdrawn ADR, or superseding an ADR.

## 3. Implement

Implement in a code PR that cites only `accepted` ADRs (`S-0010 R3`). Before merge, fold the spec deltas from `openspec/changes/<change-id>/specs/` into `openspec/specs/` and remove the change directory (`openspec archive <change-id>`).

## Enforcement

```sh
scripts/gen-adr-index.sh docs/adr --check
scripts/check-adr-refs.sh .
```

| Check | Script |
|-------|--------|
| ADR naming (`S-NNNN-<slug>.md`), valid status, `## Outcome` on rejected/withdrawn, `Superseded-by` on superseded, well-formed discussion archive markers | `scripts/check-adr-refs.sh .` |
| Every cited `S-NNNN Rn` exists and is `accepted` (outside `docs/adr/`) | `scripts/check-adr-refs.sh .` |
| `docs/adr/README.md` matches ADR files | `scripts/gen-adr-index.sh docs/adr --check` |
