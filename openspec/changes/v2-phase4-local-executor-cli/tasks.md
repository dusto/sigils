# Tasks: v2-phase4-local-executor-cli

1. [ ] Implement built-in `local` executor (`internal/reconcile/local/`) implementing `ExecutorPluginService`: Maintenance Mode `--insecure` push, `BootstrapCluster`, `DecommissionMachine` (drain + etcd leave + Talos reset), `MoveMachine` (guarded in-place reset + apply), `DryRun` pre-check, `TRY` rollback timeout, and `apid:50000` reachability poller (`S-0005 R3`, `S-0007 R2`, `S-0008 R2`).
2. [ ] Implement `sync_status` state machine and `reconcile_policy` controller (`manual`, `auto_post_bootstrap`, `auto_no_reboot`, `auto`) backed by the `operations` table (`S-0008 R2`).
3. [ ] Implement `sigils server --bootstrap` (strict `127.0.0.1:9090`, optional boot HTTP disabled unless `--boot-http-listen` is set, auto-init SQLite + PQC key + local bearer token in `~/.config/sigils/config.yaml`) (`S-0001 R3`, `S-0003 R2`, `S-0007 R1`).
4. [ ] Implement `sigils state migrate --to <url>` and `sigils state export/import` (transactional re-encrypting migration + zero `desired_config_hash` drift check) (`S-0001 R4`, `S-0007 R3`).
5. [ ] Rebuild `cmd/` on ConnectRPC clients: `login` (OIDC PKCE + Device Flow), `topology`, `machine`, `pool`, `cluster`, `patch`, `label-rule`, `schematic`, `config render/diff`, `reconcile`/`apply`, `talosconfig`, `kubeconfig`, `exec-credential`, and `auth` (`S-0003 R1`, `S-0009 R1`, `S-0009 R2`).
6. [ ] Update `Makefile` (`CGO_ENABLED=0`, `buf`, `sqlc`, `check` target running ADR checks), `Dockerfile`, `.github/workflows/release.yml`, and `README.md` (`S-0001 R3`, `S-0010 R1`).
7. [ ] Add integration tests covering `--bootstrap` startup, local executor `ApplyMachineConfig` (mock Talos apid), `reconcile_policy` transitions, `sigils state migrate` SQLite → target verification, and CLI `exec-credential` JSON output.
8. [ ] Archive `v2-phase4-local-executor-cli` deltas into `openspec/specs/` before merging Phase 4 (`S-0010 R4`).
