## MODIFIED Requirements

### Requirement: Release inventory and defaults
Each Talos release SHALL record `artifacts_synced_at` whenever its artifact list is replaced by sync, the mirror
document, or a manual import, even when the list is empty. Only releases with that marker count as having artifact
data.

### Requirement: VersionService
`VersionService` SHALL additionally expose `ImportTalosArtifacts` (admin, audited) to record extensions and overlays
for a known Talos release, and `GetTalosRelease` SHALL return `artifacts_synced_at`.

#### Scenario: Import artifacts for a manual release
- **WHEN** an administrator imports an empty artifact list for manual release `v1.14.9`
- **THEN** `GetTalosRelease` reports `artifacts_synced_at` and no artifacts
