# S-0008: gRPC plugin contracts for enrichers and executors with zero root-secret leakage

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Production infrastructure integrations (cloud providers, CMDBs) and durable multi-node workflows (Temporal rolling upgrades across failure domains, bare-metal POST waits, PDB drain retries) bring heavy third-party SDK dependencies and operational lifecycles that do not belong inside Sigils core. At the same time, delegating live node operations to Temporal or remote workers must never expose cluster root CAs (`secrets.Bundle`) in workflow payloads or event histories.

## Decision

- **R1** External infrastructure enrichers and live node operation executors MUST integrate exclusively through versioned ConnectRPC/gRPC contracts (`proto/sigils/plugin/v1/enricher.proto` and `executor.proto`) — either as standalone local plugin binaries over a Unix domain socket or as remote gRPC services; external provider SDKs (cloud providers, CMDBs, Temporal) MUST NOT be imported into Sigils core.
- **R2** Sigils core MUST include an in-process `local` executor implementing the same `ExecutorPluginService` contract as external executors (and MAY include zero-SDK, stdlib-only built-in enrichers such as HTTP/webhook, static file, and DNS) so Day-0 laptop bootstrap (`--bootstrap`) and homelab installs operate with zero external orchestrator.
- **R3** Root `secrets.Bundle` material and CA private keys MUST NEVER leave Sigils core or appear in `ExecutorPluginService` requests or external workflow histories. Remote workers MUST receive only resource IDs and operational intent, authenticate back to Sigils via mTLS or scoped service tokens, fetch rendered configs via `ConfigService`, mint short-lived (default 5m) ephemeral certificates in memory only via `CredentialService` (`S-0002 R4`), and report progress via `OperationsService.ReportOperationProgress`.

## Consequences

- Sigils core stays lean, fast to build, and free of cloud/CMDB/orchestrator dependency bloat.
- Temporal workflow histories contain only opaque IDs, config hashes, and step statuses — never private keys or root CAs.
- Operators can start with `executor: local` on Day 0 and switch to `executor: grpc` (Temporal) in production without changing domain logic or CLI commands.
