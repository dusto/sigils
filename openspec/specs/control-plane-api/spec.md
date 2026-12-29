# Specification: control-plane-api

## Requirements

### Requirement: ConnectRPC control-plane server
The system SHALL serve all `sigils.v1` services defined in
`docs/contracts/control-plane-v1.md` on a dedicated ConnectRPC HTTP/2 listener
(default `:9090`) supporting gRPC, gRPC-Web, and Connect HTTP/JSON, with gRPC
reflection and health checks enabled. (Constrained by: `S-0002 R1`, `S-0003 R1`, `S-0003 R3`)

#### Scenario: Multi-protocol RPC invocation
- **WHEN** a client calls `ClusterService.ListClusters` using Connect JSON over HTTP/2 or a standard gRPC client
- **THEN** both clients receive an identical structured response

#### Scenario: Selector conflict error code
- **WHEN** a `MachineService` or `ClusterService` RPC violates the single-cluster invariant (`S-0005 R2`)
- **THEN** the ConnectRPC server returns `CodeFailedPrecondition`

### Requirement: Coordinated graceful shutdown
The system SHALL drain the ConnectRPC, Metrics, and (when enabled) Boot HTTP listeners
and close all database pools cleanly before exiting on `SIGINT` or `SIGTERM`.

#### Scenario: SIGTERM drains in-flight requests
- **WHEN** the server receives `SIGTERM` while an RPC is in flight
- **THEN** the in-flight RPC completes within the shutdown timeout, listeners stop accepting new connections, and the `Store` is closed before process exit
