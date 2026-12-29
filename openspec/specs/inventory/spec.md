# inventory Specification

> Living spec: current v1 host inventory behavior on `main`. Updated by archiving
> OpenSpec changes (`S-0010 R4`).

## Purpose

Store bare-metal hosts with a single SMBIOS UUID, MAC address, FQDN, node type, and
profile associations in SQLite.

## Requirements

### Requirement: Host CRUD via REST API
The service SHALL expose `GET /hosts`, `GET /hosts/{uuid}`, `POST /hosts`, and
`DELETE /hosts/{uuid}` to create, inspect, list, and delete hosts stored in the
`hosts` table (`uuid`, `mac`, `fqdn`, `nodetype`).

#### Scenario: Register a bare-metal host
- **WHEN** a client sends `POST /hosts` with a valid SMBIOS `uuid`, `mac`, `fqdn`, and `nodetype` (`controlplane` or `worker`)
- **THEN** the host is persisted in SQLite and optionally linked to named profiles supplied in the request

#### Scenario: Delete a host
- **WHEN** a client sends `DELETE /hosts/{uuid}`
- **THEN** the host and its cascading `host_profiles` and `host_clusters` associations are removed

### Requirement: Attach profile to host
The service SHALL expose `POST /hosts/{host_uuid}/attach/{profile_name}` to associate
an existing profile with a host.

#### Scenario: Attach existing profile
- **WHEN** a client attaches an existing `profile_name` to a registered `host_uuid`
- **THEN** a row is inserted in `host_profiles`

#### Scenario: Attach unknown profile
- **WHEN** `profile_name` is empty or does not exist
- **THEN** the service responds with HTTP `422`
