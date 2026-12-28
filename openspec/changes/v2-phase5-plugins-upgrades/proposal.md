# Proposal: Phase 5 — Temporal Executor Bridge, Provider Enricher Plugins & Rolling Upgrades

- Change ID: `v2-phase5-plugins-upgrades`
- Respects: `S-0002 R1`, `S-0002 R4`, `S-0004 R1`, `S-0004 R2`, `S-0004 R3`, `S-0006 R1`, `S-0007 R2`, `S-0008 R1`, `S-0008 R3`
- Decided first: `S-0002`, `S-0004`, `S-0006`, `S-0007`, `S-0008` (accepted)

## Why

Production bare-metal and cloud instance fleets require durable multi-node orchestration (surviving worker restarts, waiting on slow hardware POST/reboot cycles, retrying Kubernetes PDB drains, pausing for human approval signals) and automated inventory enrichment from cloud providers and CMDBs — without importing external provider or Temporal SDKs into Sigils core or leaking root `secrets.Bundle` CAs into workflow history.

## What changes

- Implement failure-domain-aware rolling `UpgradeTalos` and `UpgradeKubernetes` RPCs in `OperationsService`, coordinating upgrades across `TopologyNode` failure domains (e.g., `cab-pair`, `availability-zone`) with etcd and Talos health verification and streaming progress.
- Build a decoupled reference **Temporal Executor Bridge** standalone plugin binary implementing `sigils.plugin.v1.ExecutorPluginService` (runnable as a local subprocess plugin or remote gRPC service) for durable `ApplyMachineConfig`, `MoveMachine`, `DecommissionMachine`, `UpgradeTalos`, and `UpgradeKubernetes` workflows — strictly passing only resource IDs and intent, authenticating back to Sigils for rendered configs and 5m in-memory ephemeral certs, and reporting progress via `ReportOperationProgress`.
- Build decoupled reference **Cloud Instance** and **CMDB** standalone plugin binaries implementing `sigils.plugin.v1.EnricherPluginService` (runnable locally over a Unix socket or remotely over gRPC) to discover server placement (`site → cab-pair → cabinet` or `region → availability-zone`), multi-NIC MACs, BGP/VLAN/bond hardware facts, and cloud/CMDB identifiers.

## Non-goals

- Importing cloud provider, CMDB, or Temporal Go SDKs into Sigils core (`S-0008 R1`).
- Persisting cluster `secrets.Bundle` or CA private keys in Temporal payloads or event history (`S-0008 R3`).

## Impact

- Implements Phase 5 operations in `docs/contracts/control-plane-v1.md` and reference external plugin services conforming to `docs/contracts/plugin-v1.md`.
- Spec deltas: `upgrades` (new), `plugins` (added reference external plugin behaviors).
