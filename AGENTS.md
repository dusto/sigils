# AGENTS.md

## Architecture & docs

Sigils uses a single-repo adaptation of the `adr-spec-architecture` workflow
(see [docs/PROCESS.md](docs/PROCESS.md) and `S-0010 R1`–`R4`).

| What | Where |
|------|-------|
| ADRs (prefix `S`) | `docs/adr/S-NNNN-*.md` · index: `docs/adr/README.md` · cite `S-NNNN Rn` |
| System overview (living) | `docs/design/system-overview.md` |
| API & plugin contracts (living) | `docs/contracts/` |
| Process & templates | `docs/PROCESS.md`, `docs/templates/` |
| Living specs (current code) | `openspec/specs/<capability>/spec.md` |
| In-flight changes (planned work) | `openspec/changes/<change-id>/` |

## Before changing anything

1. Read `docs/adr/README.md`. Every **accepted** rule is a hard constraint.
   Rejected and withdrawn ADRs explain what was already considered; read them before
   proposing something similar.
2. **Do not burn tokens on ADR discussion archives.** The generated `docs/adr/README.md`
   index already lists every accepted rule inline. When you need an ADR's Context,
   Consequences, or Outcome, read **only above `<!-- adr-discussion:start -->`**
   (run `scripts/read-adr.sh <path>` or stop at the marker). Only read
   `## Discussion archive` (`scripts/read-adr.sh <path> --with-discussion`) when
   explicitly researching historical debate, reopening a rejected/withdrawn ADR,
   or writing a superseding ADR.
3. Read the relevant contract in `docs/contracts/` and the system overview in
   `docs/design/system-overview.md`.
4. Read the living spec for the capability in `openspec/specs/<capability>/spec.md`
   and any active change in `openspec/changes/<change-id>/`.

## Where things go

| You are writing… | Put it in… |
|------------------|------------|
| A permanent rule a future PR could break without knowing | `docs/adr/S-NNNN-<slug>.md` (its own PR, decided before code) |
| How Sigils components fit together now | `docs/design/system-overview.md` |
| Wire/API/plugin contract | `docs/contracts/<name>.md` |
| Observable behavior of current code | `openspec/specs/<capability>/spec.md` (via archiving an OpenSpec change) |
| Mechanism, trade-offs, alternatives, task slices | `openspec/changes/<change-id>/{proposal,design,tasks}.md` |

Most design decisions are **not** ADRs. Propose an ADR only when the rule will still
be enforced after the feature ships and a future change could break it without knowing.

## Hard rules

- **Never edit an accepted ADR**, except to set `Status: superseded` and
  `Superseded-by:` when adding its replacement (`S-0010 R2`).
- **Never contradict an accepted rule silently.** Stop and say so; it needs a
  superseding ADR decided first (`S-0010 R2`).
- **Cite rules by ID** (`S-NNNN Rn`). Outside `docs/adr/`, only `accepted` ADRs
  may be cited (`S-0010 R3`).
- **Behavior change ⇒ spec change in the same PR** (`S-0010 R4`).
- After changing any file in `docs/adr/`, regenerate the index with
  `scripts/gen-adr-index.sh docs/adr` (`S-0010 R1`).
- Never import external provider SDKs (cloud providers, CMDBs, Temporal) into Sigils core
  (`S-0008 R1`) and never pass root `secrets.Bundle` material to external executors
  (`S-0008 R3`).

## Verify

```sh
scripts/gen-adr-index.sh docs/adr --check
scripts/check-adr-refs.sh .
go test ./...
```

## Repo-specific notes

- Module path: `github.com/dusto/sigils`.
- Current code on `main` is v1 (`chi/v5` + `huma/v2` + `mattn/go-sqlite3` + Talos `v1.9.3`);
  the v2 rewrite is staged as five sequential OpenSpec changes under
  `openspec/changes/v2-phase1-foundation/` through `v2-phase5-plugins-upgrades/`.
- Archive each phase's OpenSpec change into `openspec/specs/` in the PR that completes it.
