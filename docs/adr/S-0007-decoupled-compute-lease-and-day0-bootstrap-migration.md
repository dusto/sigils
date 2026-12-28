# S-0007: Decoupled compute leases and Day-0 local bootstrap with transactional state migration

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Bootstrapping a management Kubernetes cluster from scratch creates a chicken-and-egg problem: no PostgreSQL database, OIDC IdP, or in-cluster Sigils instance exists yet, and bare-metal or cloud instances generally cannot make inbound connections to an operator's laptop. Furthermore, coupling cluster membership to cloud instance creation forces slow reprovisioning/hardware-clean cycles when moving a server between clusters and risks scheduling a different physical server.

## Decision

- **R1** Provisioning MUST NOT require inbound network reachability from managed nodes to Sigils; `sigils server --bootstrap` MUST bind ConnectRPC strictly to `127.0.0.1`, keep the optional `/machineconfig` HTTP listener disabled by default unless explicitly enabled (`--boot-http-listen`), auto-initialize local SQLite + PQC keypair + local bearer token, and support outbound Talos Maintenance Mode (`ApplyConfiguration --insecure`) provisioning.
- **R2** Compute provisioning (Terraform/Pulumi/cloud APIs) MUST remain decoupled from cluster membership: nodes MAY boot cluster-agnostically (Talos Maintenance Mode, Stage-1 `user_data`, or static PXE pull URL) and move between clusters in place via Talos `Reset` + `ApplyConfiguration` without destroying compute leases.
- **R3** `sigils state migrate` MUST transfer state from the source server (e.g., laptop SQLite) to the target server (e.g., in-cluster PostgreSQL) via `ExportState` → `ImportState` over TLS 1.3 (`S-0002 R1`), re-encrypt every `secrets.Bundle` under the target `KeyManager` inside a single transaction (`S-0001 R4`), and verify zero `desired_config_hash` drift against the target before reporting success.

## Consequences

- Operators can bootstrap a production management cluster from a laptop with a single static binary and cleanly migrate control into the newly created cluster.
- Moving bare-metal or cloud instances between clusters takes one Talos reboot instead of a cloud delete/clean/re-allocate cycle, with zero wrong-server risk.
- `RenderBootstrapConfig` and `ApplyMachineConfig(insecure=true)` are first-class supported flows alongside PXE pull boot.
