# clusters Specification

> Living spec: current v1 cluster management behavior on `main`. Updated by archiving
> OpenSpec changes (`S-0010 R4`).

## Purpose

Generate or import Talos v1.9 base cluster configurations (`controlplane`, `worker`,
`talosctl`) and associate hosts with a cluster.

## Requirements

### Requirement: Cluster generation and import
The service SHALL expose `POST /clusters/generate` to generate Talos v1.9 base
`controlplane`, `worker`, and `talosctl` configs (stored plaintext in `cluster_configs`),
and `POST /clusters` to import pre-existing configs after validating them with Talos
`configloader` / `clientconfig`.

#### Scenario: Generate a cluster
- **WHEN** a client sends `POST /clusters/generate` with `name`, `endpoint`, `kubernetesversion`, and `talosversion`
- **THEN** a cluster UUID is minted and base `controlplane`, `worker`, and `talosctl` configs are stored in SQLite

#### Scenario: Import invalid Talos config
- **WHEN** a client sends `POST /clusters` with a malformed controlplane, worker, or talosctl config
- **THEN** the service responds with HTTP `422` and rolls back the transaction

### Requirement: Cluster inspection and deletion
The service SHALL expose `GET /clusters`, `GET /clusters/{uuid}`, and
`DELETE /clusters/{uuid}`.

#### Scenario: Delete cluster
- **WHEN** a client sends `DELETE /clusters/{uuid}`
- **THEN** the cluster and its cascading `cluster_configs` and `host_clusters` links are deleted

### Requirement: Attach host to cluster
The service SHALL expose `POST /clusters/{cluster_uuid}/attach/{host_uuid}` to link a
host to a cluster in `host_clusters`.

#### Scenario: Attach host
- **WHEN** a client attaches a host UUID to a cluster UUID
- **THEN** a `host_clusters` association is recorded
