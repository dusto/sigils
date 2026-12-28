# patching Specification

> Living spec: current v1 profile and patch behavior on `main`. Updated by archiving
> OpenSpec changes (`S-0010 R4`).

## Purpose

Group Talos strategic merge or JSON6902 patches into named `profiles` that can be
attached to hosts.

## Requirements

### Requirement: Profile CRUD via REST API
The service SHALL expose `GET /profiles`, `GET /profiles/{id}`, `POST /profiles`, and
`DELETE /profiles/{id}` storing profiles and their child patches (`nodetype`, `fqdn`,
`patch`) in SQLite.

#### Scenario: Create a profile with patches
- **WHEN** a client sends `POST /profiles` with a unique profile `name` and patch entries
- **THEN** the profile and its patches are persisted transactionally

#### Scenario: Attempt to delete an individual patch from a profile
- **WHEN** a client sends `DELETE /profiles/{id}?patch_id=<n>`
- **THEN** the service responds with HTTP `501 Not Implemented`
