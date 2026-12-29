# cli Specification

> Living spec: current v1 CLI behavior on `main`. Updated by archiving OpenSpec changes
> (`S-0010 R4`).

## Purpose

Provide a Cobra-based `sigils` binary for running the v1 HTTP server and performing
basic REST API client operations.

## Requirements

### Requirement: Server subcommand
The CLI SHALL provide `sigils server` with flags for SQLite store path/filename, HTTP
port (`:8888`), metrics port (`:9001`), `--auto_add`, and `--openapi`.

#### Scenario: Print OpenAPI spec
- **WHEN** an operator runs `sigils server --openapi`
- **THEN** the OpenAPI specification YAML is written to stdout and the process exits

### Requirement: v1 REST client subcommands
The CLI SHALL provide `host`, `profile`, and `talosconfig` subcommands backed by the
`oapi-codegen` REST SDK (`sdk/sdk.go`).

#### Scenario: Invoke CLI help
- **WHEN** an operator runs `sigils --help`
- **THEN** `server`, `host`, `profile`, and `talosconfig` subcommands are listed
