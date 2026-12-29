# Design: Phase 4 — Local Executor, Day-0 Laptop Mode, CLI Overhaul & Build/CI

## Decisions

1. **In-Process `local` Executor (`internal/reconcile/local/`).**
   - Implements the exact `ExecutorPluginService` interface used by the remote `grpc` executor client (`S-0008 R2`), selected via server config `executor: local | grpc`.
   - Uses `siderolabs/talos/pkg/machinery/client` with ephemeral 5m certs minted through `CredentialService` (or `--insecure` TLS for Talos Maintenance Mode) so even the local executor obeys the same credential lifecycle (`S-0002 R4`, `S-0008 R3`).
   - Maintains machine `sync_status` transitions: `pending_bootstrap` → `bootstrap_applied` → `out_of_sync` → `applying` → `in_sync` (or `apply_failed` with backoff).
   - Enforces `reconcile_policy` (per cluster, overridable per machine):
     - `manual`: marks `out_of_sync`, awaits explicit `ApplyMachineConfig` / `ReconcileCluster`.
     - `auto_post_bootstrap` *(default)*: polls `apid:50000` on `bootstrap_applied` nodes after enrichment completes, pushes Stage-2 full config, leaves Day-2 changes manual.
     - `auto_no_reboot`: runs Talos `DryRun: true`; auto-applies only if no reboot is required.
     - `auto`: continuous reconciliation respecting failure-domain concurrency limits.
   - Network-affecting applies support `Mode: TRY` with configurable rollback timeout (`try_timeout_seconds`) so bad rack/BGP/bond configs automatically revert.

2. **In-Place Cluster Moves & Decommissioning.**
   - `DecommissionMachine`: cordon/drain K8s node (when K8s API reachable), remove etcd member (for control plane), issue Talos `Reset` — idempotent so Terraform/Pulumi destroy hooks can retry safely (`S-0007 R2`).
   - `MoveMachine`: verifies `cluster_locked == false` and `managed_by == "sigils"` (unless `force=true`, `S-0005 R3`), runs `DecommissionMachine` leaving the node in Maintenance Mode, updates labels/cluster assignment transactionally, and pushes the new cluster's Stage-2 config outbound with `--insecure` — zero cloud instance delete/clean wait.

3. **Day-0 Local Bootstrap (`sigils server --bootstrap`) & `sigils state migrate`.**
   - `--bootstrap` forces ConnectRPC listen to `127.0.0.1:9090`, keeps the optional Boot HTTP listener disabled unless `--boot-http-listen` is explicitly set, auto-creates `./sigils.db` (pure-Go SQLite) + `./sigils.key` (ML-KEM-1024/AES-256), skips external OIDC, and generates a local bearer token written with `0600` perms to `~/.config/sigils/config.yaml` (`S-0001 R3`, `S-0007 R1`).
   - `sigils state migrate --to <url>`:
     1. Calls source `StateService.ExportState` (with target's ML-KEM-1024 public key or authenticated TLS 1.3 channel).
     2. Calls target `StateService.ImportState(dry_run=true)` and aborts if unexpected conflicts exist.
     3. Calls target `StateService.ImportState(dry_run=false)` (transactional DB write + re-encryption under target `KeyManager`).
     4. Compares `desired_config_hash` on source vs target for every machine (`ConfigService.RenderMachineConfig`) and reports zero-drift verification before prompting the operator to run `sigils login` and shred `./sigils.db` and `./sigils.key` (`S-0001 R4`, `S-0007 R3`).

4. **CLI Overhaul & CGO-Free Build.**
   - `cmd/` uses generated ConnectRPC clients (`connectrpc.com/connect`) with `~/.config/sigils/config.yaml` contexts (supporting OIDC PKCE + Device Flow via `sigils login`, bearer token, or mTLS client cert).
   - `Makefile` sets `CGO_ENABLED=0` for static Linux and macOS builds (`S-0001 R3`) and wires `make check` to run `go test ./...`, `scripts/gen-adr-index.sh docs/adr --check`, and `scripts/check-adr-refs.sh .`.

## Rejected Alternatives

- **Require Temporal even for Day-0 bootstrap:** Rejected because no Kubernetes cluster or Temporal server exists before bootstrapping the management cluster (`S-0007 R1`, `S-0008 R2`).
- **Copy SQLite file directly during state migration:** Rejected because production HA uses PostgreSQL and a different `KeyManager` master key (`S-0001 R4`, `S-0007 R3`).

## Risks

- Talos Maintenance Mode (`--insecure`) push relies on operator laptop routing to node management IPs (`:50000`); document clearly alongside Stage-1 `user_data` and PXE pull options (`S-0007 R2`).
