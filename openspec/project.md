# Project context: Sigils

- **Role:** Talos Linux configuration control plane, inventory, short-lived credential minter, and node lifecycle orchestrator.
- **Constraints:** Accepted ADRs in `docs/adr/` (prefix `S`, index `docs/adr/README.md`). Cite by ID (`S-NNNN Rn`) in every proposal, design, and spec (`S-0010 R3`).
- **System overview & contracts:** `docs/design/system-overview.md` and `docs/contracts/` (`control-plane-v1.md`, `boot-http-v1.md`, `plugin-v1.md`).
- **Living specs:** `openspec/specs/<capability>/spec.md` — describes current implemented behavior (currently v1 baseline).
- **Planned changes:** `openspec/changes/<change-id>/` — staged as five sequential v2 phases (`v2-phase1-foundation` through `v2-phase5-plugins-upgrades`). Archive each change into `openspec/specs/` in the PR that implements it (`S-0010 R4`).
- **New permanent rules:** Add an ADR under `docs/adr/S-NNNN-<slug>.md` and regenerate `docs/adr/README.md` before writing code that depends on it (`S-0010 R1`, `S-0010 R2`).
