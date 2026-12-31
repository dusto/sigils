# Tasks: live-talos-integration-tests

Local-only: none of these slices add GitHub Actions jobs. Revisit CI after Slice 4 benchmarks.

## Slice 1: Cross-platform harness & single-node smoke

1. [x] `internal/talos/render.go`: derive `InContainer()` from `provider_type` (`container`/`docker`/`podman`) in
       `runtimeModeForProvider`, keeping `requiresInstall: false`; table-driven tests (`S-0006 R2`, `S-0011 R1`).
2. [x] `internal/talos/render.go`: pass a bare semver Kubernetes version to Talos `generate.NewInput` (a `v`-prefixed
       `cluster.kubernetes_version` previously rendered `ghcr.io/siderolabs/kubelet:vv1.x.y`, found by the live smoke
       test); table-driven regression test (`S-0006 R1`, `S-0011 R1`).
3. [x] `internal/talos/render.go`: merge projected labels into the Talos-generated `KubeNodeConfig` instead of
       replacing it (replacement dropped the control-plane `NoSchedule` taint and `nodeIP`); regression test
       (`S-0006 R4`, `S-0011 R1`).
4. [x] `internal/reconcile/local/client.go`: stop treating "Applied configuration without a reboot" (Talos v1.14 dry-run
       and NO_REBOOT replies) as reboot-required, which made `auto_no_reboot` never apply; table-driven test
       (`S-0008 R2`, `S-0011 R1`).
5. [x] `test/integration/talos/` harness: docker + podman CLI runtime (rootless detection, SELinux `label=disable`,
       cgroup delegation preflight), `bridge` + `portmap` network modes (Linux, macOS/Docker Desktop, WSL2), per-run
       labeled network, parallel launch, failure diagnostics, `SIGILS_IT_KEEP_ON_FAIL` (`S-0008 R1`).
6. [x] Real Sigils wiring (`server.New`, auth chain + RBAC + audit, `local.Executor` + live `TalosNodeClient`,
       `ReconcileController`, `EnricherRouter`) over ConnectRPC (`S-0008 R2`, `S-0009 R2`).
7. [x] Suite 1 `TestSingleNodeMaintenanceBootstrapAndDay2` + `make test-integration-smoke` (`S-0004 R1`, `S-0004 R3`,
       `S-0005 R1`, `S-0006 R4`, `S-0007 R1`, `S-0011 R3`).
8. [x] Verified on Linux docker (rootful) in both `bridge` and forced `portmap` modes.
9. [ ] Verify macOS/Docker Desktop and WSL2 (`portmap`), and rootful podman on Linux.
10. [ ] Rootless podman: Talos boots but nested `runc` fails (`nsexec: failed to update /proc/self/oom_score_adj:
       Permission denied`), so `apid` never starts. Investigate (userns/`oom_score_adj` limits), or have preflight skip
       with this diagnostic.

## Slice 2: Multi-node & enrichment chain

1. [x] Parameterize CP/worker counts (`SIGILS_IT_CP_COUNT`, `SIGILS_IT_WORKER_COUNT`); `controlplane_selector` vs
       `worker_selector` assignment over manual + enricher-supplied labels (`S-0005 R1`, `S-0005 R2`).
2. [x] Chained enrichers: `HTTPWebhookEnricher` (cloud metadata: address, NICs, instance type, `it-role`) →
       `StaticFileEnricher` (CMDB: `topology_path`, rack/asset facts) + CEL `LabelRule`s over `topology` and nested
       `facts` (`S-0008 R1`, `S-0008 R2`).
3. [x] Concurrent Maintenance apply to all nodes, `BootstrapCluster` on CP-1, all nodes `Ready` with expected names/labels.
4. [x] `OperationsService.ReconcileCluster` (`NO_REBOOT`) + `WatchOperation` across live nodes; no container restarts.
       Live applies finish before the stream subscribes, so per-machine results are asserted from `progress_json`.
5. [x] Core fix found by the live run: a per-machine `SUCCEEDED` report now records the applied hash as
       `desired_config_hash` (`ReconcileCluster` left machines `in_sync` with a stale desired hash); table-driven test
       (`S-0011 R1`).
6. [x] When `SIGILS_IT_CP_COUNT >= 3`: all control planes become etcd voters, `VerifyEtcdQuorumForDisruption` passes at
       full strength, rejects with one CP frozen (`<cli> pause`) while kube-apiserver stays up, recovers on unpause, and
       after `EtcdLeave` rejects 2-voter disruption.
7. [x] `make test-integration-multi` (1 CP + 2 workers) / `make test-integration-ha` (3 CP + 1 worker).

## Slice 3: Topology matrix & provisioning variants

1. [x] `TestTopologyPatchMatrixAndLabelPrecedence`: `site / cab-pair / cabinet` auto-vivified by enrichment,
       `topology_node` bindings with `include_descendants` true vs false, a `text/template` patch over
       `.Topology.Nodes` + `.Machine`, provenance in stage order (Stage 3 root → leaf), all asserted as live
       `v1.Node` annotations via `KubeNodeConfig` patches (`S-0004 R1`, `S-0006 R1`, `S-0006 R2`).
2. [x] Same suite: `MachinePool` + cluster + machine bindings prove Stage 4 < 6a < 6b on live nodes (`S-0006 R1`).
3. [x] Same suite: 5-tier effective labels (topology leaf over root, pool over topology, manual over auto) and a Day-2
       secondary link that outranks primary topology but not the pool, reconciled with `ReconcileCluster` and
       projected to `v1.Node` (`S-0004 R4`, `S-0006 R4`).
4. [x] `TestMultiClusterIsolationAndStateMigration`: two clusters sharing `site:it-dc1`; isolated bundles (cluster a's
       talosconfig fails x509 against cluster b), Stage 2 global vs Stage 5 cluster-scoped selector patches, and an
       overlapping-selector `CreateCluster` rejected `CodeFailedPrecondition` (`S-0005 R2`).
5. [x] `TestStagedUserDataAndBootHTTPProvisioning`: coarse Stage-1 `RenderBootstrapConfig` (`mark_bootstrap_applied`)
       booted via `USERDATA` with `bootstrap_only` applied and `post_enrich` deferred; `EnrichMachine` then the
       `auto_post_bootstrap` controller pushes Stage 2 → `in_sync` (`S-0006 R3`, `S-0007 R2`).
6. [x] Same suite: Boot HTTP lookup by `provider_id` answers `503 Retry-After: 5` while async enrichment is pending,
       then `200 application/yaml` with a matching `X-Sigils-Config-Hash`; the served config is applied to the live
       Maintenance Mode node (`S-0003 R2`).
7. [x] Live migration via `cmd.MigrateState` (`sigils state migrate`) into a second server with its own KeyManager
       (PostgreSQL target when `SIGILS_TEST_POSTGRES_DSN` is set and the source is SQLite): zero hash drift, and
       target-minted talosconfig/kubeconfig work against the live nodes (`S-0001 R2`, `S-0007 R3`).
8. [x] Opt-in `SIGILS_IT_INCLUDE_K8S_UPGRADE=1` `TestKubernetesUpgradeLive` (`v1.37.0 → v1.37.1` by default,
       `SIGILS_IT_K8S_UPGRADE_FROM`/`_TO`): kubelet reports the target, `cluster.kubernetes_version` advances, and the
       re-rendered config converges without a reboot. Bridge mode only (upgrade-k8s dials the in-network endpoint).

## Slice 4: Local benchmarking & documentation

1. [ ] Record wall-clock, peak RAM, and disk across docker/podman × Linux/macOS/WSL2 (from `Env.LogStats`).
2. [ ] Expand `test/integration/talos/README.md` with measured numbers and a CI recommendation.
3. [ ] Archive any remaining spec deltas into `openspec/specs/` and remove this change directory (`S-0010 R4`). (Slice 1's `patching` delta is already folded into `openspec/specs/patching/spec.md`.)
