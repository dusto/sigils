# Tasks: v2-phase2-connectrpc-api

1. [ ] Add `buf.yaml` and `buf.gen.yaml`; author `proto/sigils/v1/*.proto` and `proto/sigils/plugin/v1/{enricher,executor}.proto` matching `docs/contracts/control-plane-v1.md` and `docs/contracts/plugin-v1.md`; generate Go + ConnectRPC code (`S-0003 R1`, `S-0008 R1`).
2. [ ] Implement ConnectRPC control-plane server (`:9090`) with TLS 1.3 PQC / `h2c`, gRPC reflection, and health checks, wiring `TopologyService`, `MachineService`, `MachinePoolService`, `LabelRuleService`, `ClusterService`, `PatchService`, `SchematicService`, `ConfigService`, and `OperationsService` (`ReportOperationProgress`, `GetOperation`, `ListOperations`, `WatchOperation`) (`S-0002 R1`, `S-0003 R1`).
3. [ ] Implement `StateService` (`ExportState`, `ImportState` with `dry_run` + transactional `KeyManager` re-encryption, `RotateMasterKey`) (`S-0001 R4`, `S-0002 R2`, `S-0002 R3`, `S-0007 R3`).
4. [ ] Implement remote ConnectRPC/gRPC plugin clients for `EnricherPluginService` and `ExecutorPluginService` (`S-0008 R1`, `S-0008 R3`).
5. [ ] Implement optional minimal stdlib Boot HTTP server (disabled by default; configurable via `boot_http.enabled` / `--boot-http-listen` on `:8888`: multi-identifier & pool+token `GET /machineconfig`, `503 Retry-After`, CIDR allowlist, `/healthz`) and Prometheus metrics server (`:9001`) with proper coordinated graceful shutdown (`S-0003 R2`, `S-0004 R2`).
6. [ ] Remove Huma, Chi, `oapi-codegen`, `sdk/`, `docs/sigils-openapi.yaml`, and `API.md` from the repository and `go.mod` (`S-0003 R4`).
7. [ ] Add integration tests over `httptest` + temp SQLite covering ConnectRPC RPCs, mock gRPC enricher & executor plugins, Boot HTTP lookups/`503` handling, and end-to-end `ExportState` → `ImportState` migration with different `KeyManager` keys.
8. [ ] Archive `v2-phase2-connectrpc-api` deltas into `openspec/specs/` before merging Phase 2 (`S-0010 R4`).
