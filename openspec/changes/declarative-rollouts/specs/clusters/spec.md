## MODIFIED Requirements

### Requirement: Cluster generation and import
When a cluster has assigned machines, `UpdateCluster` SHALL check each changed version against the lowest observed
version of the cluster's machines (machines being caught up excluded), falling back to the stored desired version
when nothing has been observed, and SHALL require that an SDK-valid Talos/Kubernetes order exists when both change.
Version edits SHALL be accepted while a rollout or upgrade is in progress; the active rollout is superseded.

#### Scenario: Version edits mid-rollout supersede the rollout
- **WHEN** `UpdateCluster` changes `talos_version` while a rollout on the cluster is progressing
- **THEN** the edit succeeds and the rollout becomes `superseded` after its in-flight wave

#### Scenario: Edit rejected when a required extension is absent
- **WHEN** `UpdateCluster` raises `talos_version` to `v1.14.9`, a machine's `SchematicRule` requires an extension, and the synced artifacts for `v1.14.9` do not list it
- **THEN** the edit fails with `CodeFailedPrecondition` (`missing_extension`) and nothing is persisted

### Requirement: Image Factory SchematicRules
A `SchematicRule` MAY declare the system `extensions` and `overlay` its schematic requires. Creating or updating a
rule SHALL fail with `CodeFailedPrecondition` (`missing_extension`) when synced artifact data for the desired Talos
version of an affected cluster proves a required artifact absent.

## REMOVED Requirements

### Scenario: Version edits wait for a running upgrade
Replaced by "Version edits mid-rollout supersede the rollout".
