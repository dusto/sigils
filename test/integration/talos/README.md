# Live Talos container integration tests

These opt-in tests drive a **real** Sigils control plane (ConnectRPC, auth/RBAC/audit, render pipeline, enrichers,
local executor, reconcile controller) against **real** Talos Linux containers (`PLATFORM=container`). They are local-only
and are never run by `go test ./...` or `make test`: every file carries `//go:build integration`.

Design and slice plan: [`openspec/changes/live-talos-integration-tests/`](../../../openspec/changes/live-talos-integration-tests/).

## Run

```sh
make test-integration-smoke      # 1 control plane: Maintenance Mode -> enrich -> apply -> bootstrap -> Day-2
make test-integration-multi      # 1 CP + 2 workers: webhook -> static enricher chain, selectors, ReconcileCluster
make test-integration-ha         # 3 CP + 1 worker: multi + etcd quorum guard (pause / unpause / EtcdLeave)
make test-integration-scenarios  # topology/pool/label precedence, multi-cluster isolation + state migrate, USERDATA + Boot HTTP
make test-integration-k8s-upgrade  # opt-in live UpgradeKubernetes (v1.37.0 -> v1.37.1 by default; bridge mode)
```

| Test | Nodes | Covers |
|------|-------|--------|
| `TestSingleNodeMaintenanceBootstrapAndDay2` | 1 CP | Maintenance Mode, enrich + CEL, apply, bootstrap, minted credentials + RBAC, Day-2 `auto_no_reboot`, CLI |
| `TestMultiNodeEnrichmentChainAndReconcile` | `CP_COUNT` + `WORKER_COUNT` | webhook → static enricher chain, selectors, `ReconcileCluster` + `WatchOperation`, etcd quorum guard (≥ 3 CP) |
| `TestTopologyPatchMatrixAndLabelPrecedence` | 1 CP + 2 W | `site / cab-pair / cabinet`, `include_descendants`, templates, Stage 4 < 6a < 6b, 5-tier labels, secondary links |
| `TestMultiClusterIsolationAndStateMigration` | 2 × 1 CP | isolated bundles, Stage 5 selector scoping, overlap rejection, `state migrate` with zero drift |
| `TestStagedUserDataAndBootHTTPProvisioning` | 1 CP + 2 W | Stage-1 `USERDATA` + `auto_post_bootstrap`, Boot HTTP `503 Retry-After` → `200` |
| `TestKubernetesUpgradeLive` (opt-in) | 1 CP | `UpgradeKubernetes` end to end, convergence without reboot |

`SIGILS_IT_CP_COUNT` / `SIGILS_IT_WORKER_COUNT` resize `TestMultiNode*` directly (HA checks run whenever there are
at least 3 control planes).

Equivalent:

```sh
CGO_ENABLED=0 go test -tags integration -count=1 -timeout 45m -v -run TestSingleNode ./test/integration/talos/
```

## Prerequisites

- `docker` or rootful `podman` with a cgroups v2 host (rootless podman: see below). Talos runs `--privileged`.
- Network access to `ghcr.io` (Talos image, plus kubelet/etcd/control-plane images pulled inside the container).
- Roughly 2 GiB of free RAM per control plane.

| Host | Runtime | Network mode (auto) | Notes |
|------|---------|---------------------|-------|
| Linux | docker / rootful podman | `bridge` | Sigils dials container bridge IPs directly. |
| Linux | rootless podman | `portmap` | **Not working yet.** Talos boots, but nested `runc` inside the container fails (`nsexec: failed to update /proc/self/oom_score_adj: Permission denied`), so `apid` never starts. Use rootful podman or docker. Preflight also requires cgroup v2 delegation of `cpu`, `memory`, `pids`. SELinux hosts get `--security-opt label=disable`. |
| macOS | Docker Desktop / podman machine | `portmap` | Containers live in a VM; apid/kube-apiserver are published on `127.0.0.1`. |
| Windows | WSL2 | `portmap` | Detected via `WSL_DISTRO_NAME` or `/proc/version`. |

## Verified

| Host | Runtime | Mode | Suite 1 |
|------|---------|------|---------|
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` | pass, ~100s (maintenance ready 2s, bootstrap → node Ready ~95s, ~700 MiB RSS) |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `portmap` (forced) | pass, ~100s |
| Linux (Fedora, cgroup v2) | podman rootless | `portmap` | fail: nested runc permission error (see above) |

| Host | Runtime | Mode | Suite | Result |
|------|---------|------|-------|--------|
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` | 2 multi (1 CP + 2 W) | pass, ~107s (nodes Ready 1.5–2m after bootstrap; CP ~750 MiB, workers ~250 MiB) |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` | 2 HA (3 CP + 1 W) | pass, ~80s (CPs 560–730 MiB, worker ~300 MiB) |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `portmap` (forced) | 2 multi (1 CP + 2 W) | pass, ~107s |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` / `portmap` | 3 topology matrix (1 CP + 2 W) | pass, ~107–140s (CP ~700 MiB, workers 300–430 MiB) |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` | 3 isolation + migrate (2 × 1 CP) | pass, ~105–127s; SQLite → SQLite and SQLite → PostgreSQL 17 |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` / `portmap` | 3 USERDATA + Boot HTTP (1 CP + 2 W) | pass, ~136s |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` | 3 K8s upgrade (opt-in, 1 CP) | pass, ~281s (`v1.37.0 → v1.37.1` took ~3m) |
| Linux (Fedora, cgroup v2) | docker 29 rootful | `bridge` | 1 smoke, `SIGILS_IT_STORE=postgres` | pass, ~109s |

## Knobs

| Variable | Default | Meaning |
|----------|---------|---------|
| `SIGILS_IT_TALOS_IMAGE` | `ghcr.io/siderolabs/talos:v1.14.9` | Talos image (pinned to the `go.mod` SDK version) |
| `SIGILS_IT_CONTAINER_CLI` | `auto` | `auto` (docker, then podman), `docker`, `podman` |
| `SIGILS_IT_NETWORK_MODE` | `auto` | `auto`, `bridge`, `portmap` |
| `SIGILS_IT_CP_COUNT` | `1` | Control-plane containers (multi-node suites) |
| `SIGILS_IT_WORKER_COUNT` | suite default | Worker containers (multi-node suites) |
| `SIGILS_IT_STORE` | `sqlite` | `sqlite` or `postgres` (uses `SIGILS_TEST_POSTGRES_DSN`; tables are **truncated**, so use a dedicated database) |
| `SIGILS_IT_KEEP_ON_FAIL` | unset | `1` keeps containers and the network after a failure for debugging |
| `SIGILS_IT_INCLUDE_K8S_UPGRADE` | unset | `1` enables the slow live `UpgradeKubernetes` test |
| `SIGILS_IT_K8S_UPGRADE_FROM` / `_TO` | `1.37.0` / Talos default (`1.37.1`) | Kubernetes versions for the upgrade test |
| `SIGILS_TEST_POSTGRES_DSN` (with `SIGILS_IT_STORE=sqlite`) | unset | Migration test imports into this PostgreSQL database (truncated) instead of a second SQLite |

## Debugging

On failure the test log includes the last 150 console lines of every Talos container. With `SIGILS_IT_KEEP_ON_FAIL=1`
the run's containers stay up (`docker ps --filter label=sigils.io/it-run=<run-id>`), and the log prints the cleanup
command. Every container and network is labeled `sigils.io/it-run=<run-id>`. To sweep aborted runs:

```sh
docker rm -fv $(docker ps -aq --filter label=sigils.io/it-run); docker network rm $(docker network ls -q --filter label=sigils.io/it-run)
```

## Out of scope

Talos `PLATFORM=container` has no install disk, bootloader, or kexec, so `UpgradeTalos` and `Reset` back into
Maintenance Mode (`MoveMachine`, `DecommissionMachine`) can't be exercised live. They stay covered by the fake-`NodeClient`
E2E tests in `internal/api/e2e_test.go` and `internal/reconcile/local/executor_test.go`.
