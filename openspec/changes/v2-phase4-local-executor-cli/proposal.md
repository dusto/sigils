# Proposal: Phase 4 — Local Executor, Day-0 Laptop Mode, CLI Overhaul & Build/CI

- Change ID: `v2-phase4-local-executor-cli`
- Respects: `S-0001 R3`, `S-0001 R4`, `S-0002 R1`, `S-0002 R2`, `S-0003 R1`, `S-0003 R2`, `S-0005 R3`, `S-0007 R1`, `S-0007 R2`, `S-0007 R3`, `S-0008 R2`, `S-0008 R3`
- Decided first: `S-0001`, `S-0002`, `S-0003`, `S-0005`, `S-0007`, `S-0008` (accepted)

## Why

Operators need a single static CGO-free binary capable of bootstrapping a management Kubernetes cluster from a laptop on Day 0 (`sigils server --bootstrap` + outbound Maintenance Mode push + `BootstrapCluster`), seamlessly migrating state from local SQLite into an in-cluster PostgreSQL Sigils deployment (`sigils state migrate`), reconciling post-boot Stage-2 configs directly against Talos nodes, and managing all v2 resources from a modern ConnectRPC CLI.

## What changes

- Implement the built-in in-process `local` executor (`internal/reconcile/local/`) backing `ExecutorPluginService`:
  - Outbound Maintenance Mode (`ApplyConfiguration --insecure`) provisioning.
  - `BootstrapCluster` (initial etcd bootstrap), `DecommissionMachine` (idempotent drain + etcd leave + Talos reset), and `MoveMachine` (guarded in-place Talos `Reset` → Maintenance Mode → `ApplyConfiguration`).
  - `apid:50000` reachability poller, `DryRun: true` pre-checks, `Mode: TRY` rollback timeouts for network patches, and `reconcile_policy` enforcement (`manual`, `auto_post_bootstrap`, `auto_no_reboot`, `auto`).
- Implement `sigils server --bootstrap` (loopback `127.0.0.1:9090`, optional boot HTTP disabled by default unless `--boot-http-listen` is set, auto-init local SQLite `./sigils.db` + PQC keypair `./sigils.key` + local bootstrap bearer token in `~/.config/sigils/config.yaml`).
- Implement `sigils state migrate --to <url>` (local `ExportState` → target `ImportState` over TLS 1.3 PQC, key re-encryption, zero `desired_config_hash` drift check).
- Rebuild `cmd/` on ConnectRPC clients (`server`, `state` (`export`/`import`/`migrate`/`rotate-key`), `login`, `topology`, `machine`, `pool`, `cluster`, `patch`, `label-rule`, `schematic`, `config`, `reconcile`/`apply`, `talosconfig`, `kubeconfig`, `exec-credential`, `auth`).
- Update `Makefile` (CGO-free multi-OS static builds, `buf generate`, `sqlc generate`, ADR checks), `Dockerfile`, `.github/workflows/release.yml`, and `README.md`.

## Non-goals

- External Temporal workflow executor bridge, external cloud provider / CMDB enricher plugin services, and failure-domain rolling Talos/Kubernetes upgrades (Phase 5: `v2-phase5-plugins-upgrades`).

## Impact

- New package: `internal/reconcile/local/`.
- Rebuilt packages/files: `cmd/*`, `Makefile`, `Dockerfile`, `.github/workflows/*`, `README.md`.
- Spec deltas: `reconciliation` (new), `bootstrap-migration` (new), `cli` (modified/added/removed v1 REST commands).
