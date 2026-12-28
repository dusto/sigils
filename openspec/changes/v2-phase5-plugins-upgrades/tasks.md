# Tasks: v2-phase5-plugins-upgrades

1. [ ] Implement `UpgradeTalos` and `UpgradeKubernetes` orchestration handlers in `OperationsService` with failure-domain partitioning over `TopologyNode` kinds (`cab-pair`, `availability-zone`), hardware `SchematicRule` installer resolution, and streaming `WatchOperation` events (`S-0004 R1`, `S-0006 R1`).
2. [ ] Build decoupled reference Temporal Executor Bridge module implementing `sigils.plugin.v1.ExecutorPluginService` (`StartOperation`, `GetOperationStatus`, `CancelOperation`, `WatchOperation`) with workflows for `ApplyMachineConfig`, `MoveMachine`, `DecommissionMachine`, `UpgradeTalos`, and `UpgradeKubernetes` (`S-0008 R1`, `S-0008 R3`).
3. [ ] Verify via Temporal test-suite workflow history inspection that zero `secrets.Bundle`, CA keys, or client private keys ever appear in workflow inputs, activity payloads, or history events, and that activities mint 5m ephemeral certs in memory only (`S-0002 R4`, `S-0008 R3`).
4. [ ] Build decoupled reference Cloud Instance `EnricherPluginService` plugin module + mock-API tests (`S-0004 R2`, `S-0008 R1`).
5. [ ] Build decoupled reference CMDB `EnricherPluginService` plugin module emitting `site → cab-pair → cabinet` topology paths and hardware/network facts + mock-API tests (`S-0004 R1`, `S-0004 R3`, `S-0008 R1`).
6. [ ] Add end-to-end integration test exercising cloud provider → CMDB chained enrichment → CEL `LabelRule`s → Stage-2 apply → failure-domain rolling upgrade against mock servers.
7. [ ] Archive `v2-phase5-plugins-upgrades` deltas into `openspec/specs/` before merging Phase 5 (`S-0010 R4`).
