## ADDED Requirements

### Requirement: Reference Temporal Executor Bridge with zero root-secret leakage
The reference Temporal executor plugin SHALL implement
`sigils.plugin.v1.ExecutorPluginService` outside Sigils core's module graph, run
durable workflows for node reconciliation, moves, decommissioning, and rolling
upgrades, authenticate back to Sigils via mTLS or scoped service token, mint 5-minute
ephemeral certs in activity memory only, and NEVER store `secrets.Bundle`, CA keys, or
client private keys in Temporal workflow inputs or event history.
(Constrained by: `S-0002 R1`, `S-0002 R4`, `S-0008 R1`, `S-0008 R3`)

#### Scenario: Workflow history contains zero secret material
- **WHEN** a Temporal `ApplyMachineConfig` or `UpgradeTalos` workflow completes
- **THEN** inspecting the Temporal workflow history shows only opaque IDs, config hashes, and step states — zero private keys or `secrets.Bundle` bytes

#### Scenario: Activity re-mints expired ephemeral cert after retry
- **WHEN** a bare-metal reboot wait exceeds 5 minutes and a follow-up activity runs
- **THEN** the activity mints a fresh 5-minute ephemeral cert from `CredentialService` in memory without failing on an expired cert

### Requirement: Reference Cloud Instance and CMDB Enricher plugins
The reference cloud instance and CMDB enricher plugins SHALL ship as standalone
plugin binaries implementing `sigils.plugin.v1.EnricherPluginService` outside Sigils
core's module graph (runnable locally over a Unix domain socket or remotely over
gRPC), resolving allocated bare-metal/VM identifiers, multi-NIC MACs,
hardware/network facts, and `site → cab-pair → cabinet` or
`region → availability-zone` topology paths.
(Constrained by: `S-0004 R1`, `S-0004 R2`, `S-0004 R3`, `S-0008 R1`)

#### Scenario: Chained cloud instance to CMDB enrichment
- **WHEN** a newly allocated cloud instance is enriched through `cloud-enricher` followed by `cmdb-enricher`
- **THEN** `provider_id`, multi-NIC `mac` addresses, `cmdb_device_id`, bond/VLAN/BGP `facts`, and `site → cab-pair → cabinet` placement are populated while `manual_labels` remain untouched
