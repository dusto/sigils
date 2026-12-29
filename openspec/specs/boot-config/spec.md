# boot-config Specification

> Living spec: current v1 boot machine-config delivery and HTTP listener behavior on
> `main`. Updated by archiving OpenSpec changes (`S-0010 R4`).

## Purpose

Serve patched Talos YAML machine configurations over HTTP for PXE-booting hosts and
expose Prometheus metrics alongside the REST API.

## Requirements

### Requirement: Machine configuration HTTP endpoint
The service SHALL expose `GET /machineconfig` on the main Huma/Chi HTTP port (`:8888`)
accepting `uuid`, `mac`, and `fqdn` query parameters and returning `application/yaml`
produced by applying attached profile patches to the host's cluster base config via
Talos `configpatcher`.

#### Scenario: Missing query parameters
- **WHEN** a client calls `GET /machineconfig` with no query parameters
- **THEN** the service responds with HTTP `400 Bad Request`

#### Scenario: Unknown host with AutoAdd enabled
- **WHEN** a booting host is not found in SQLite and `--auto_add` is enabled
- **THEN** the server attempts to insert the host with `nodetype = nodef` and returns HTTP `500`

### Requirement: OpenAPI documentation and Prometheus metrics
The service SHALL serve Scalar API documentation at `GET /docs` (and `/openapi.json`)
on `:8888`, and Prometheus metrics at `GET /metrics` on `:9001`.

#### Scenario: Scrape metrics
- **WHEN** Prometheus scrapes `:9001/metrics`
- **THEN** SQLite read/write DB pool collectors are exposed
