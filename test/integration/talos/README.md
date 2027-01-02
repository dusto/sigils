# Live Talos container integration tests

These opt-in tests drive a **real** Sigils control plane (ConnectRPC, auth/RBAC/audit, render pipeline, enrichers,
local executor, reconcile controller) against **real** Talos Linux containers (`PLATFORM=container`). They are local-only
and are never run by `go test ./...` or `make test`: every file carries `//go:build integration`.

Harness design, findings, and rejected alternatives: [`DESIGN.md`](DESIGN.md).

## Run

```sh
make test-integration-smoke      # 1 control plane: Maintenance Mode -> enrich -> apply -> bootstrap -> Day-2
make test-integration-multi      # 1 CP + 2 workers: webhook -> static enricher chain, selectors, ReconcileCluster
make test-integration-ha         # 3 CP + 1 worker: multi + etcd quorum guard (pause / unpause / EtcdLeave)
make test-integration-scenarios  # topology/pool/label precedence, multi-cluster isolation + state migrate, USERDATA + Boot HTTP
make test-integration-versions   # version policy, migration, local mirror and upgrade checks
make test-integration-rollouts   # declarative rollouts against a simulated Talos fleet (no containers)
make test-integration-k8s-upgrade  # opt-in live UpgradeKubernetes (v1.37.0 -> v1.37.1 by default; bridge mode)
make test-integration-bench      # smoke + multi + HA + scenarios, recording SIGILS_IT_BENCH results
```

| Test | Nodes | Covers |
|------|-------|--------|
| `TestSingleNodeMaintenanceBootstrapAndDay2` | 1 CP | SDK defaults verified against live Talos and kubelet, Maintenance Mode, enrich + CEL, apply, bootstrap, minted credentials + RBAC, Day-2 `auto_no_reboot`, CLI |
| `TestMultiNodeEnrichmentChainAndReconcile` | `CP_COUNT` + `WORKER_COUNT` | webhook → static enricher chain, selectors, `ReconcileCluster` + `WatchOperation`, etcd quorum guard (≥ 3 CP) |
| `TestTopologyPatchMatrixAndLabelPrecedence` | 1 CP + 2 W | `site / cab-pair / cabinet`, `include_descendants`, templates, Stage 4 < 6a < 6b, 5-tier labels, secondary links |
| `TestMultiClusterIsolationAndStateMigration` | 2 × 1 CP | isolated bundles, Stage 5 selector scoping, overlap rejection, manual release and pin migration with zero drift |
| `TestStagedUserDataAndBootHTTPProvisioning` | 1 CP + 2 W | Stage-1 `USERDATA` + `auto_post_bootstrap`, Boot HTTP `503 Retry-After` → `200` |
| `TestKubernetesUpgradeLive` (opt-in) | 1 CP | `CheckVersions`, bare target normalized by `UpgradeKubernetes`, convergence without reboot |
| `TestVersionMatrix*` | 0 | Authenticated control plane, stale pins, SDK ceiling on restore, minor skips, mirror sync, rate limiting and staggered PostgreSQL replicas |
| `TestRollout*` | 0 (simulated fleet) | Declarative rollouts end to end: nested site/rack limits, pre-failed node blocks then resumes, canary fallback → `aborted` + suppression, unreachable canary → `paused`, later-wave failure, maintenance window, supersede on desired change, minor-skip and `missing_extension` edit gates, `extension_data_missing` → import → resume, catch-up hops in one slot, `no_intermediate_release` → add-release → resume, Kubernetes-first ordering, no kubelet leak before the Kubernetes rollout, legacy `failure_domain_kind` order. Every step asserts `sigils_rollout_safety_violations_total == 0` and budget utilization ≤ 1 |

The rollout tests drive the real control plane (ConnectRPC, store, planner, rollout controller, local executor,
health observer, reconcile loop) against a simulated Talos fleet injected as the node client: the Talos container
platform cannot run OS upgrades, so live containers cannot exercise Talos rollouts. Live Kubernetes upgrades stay
covered by `TestKubernetesUpgradeLive`.

The version tests use an in-process control plane and a loopback HTTPS mirror with a temporary CA.
They run without a Talos container or access to public release sources.
For the two-replica case, set `SIGILS_IT_STORE=postgres` and `SIGILS_TEST_POSTGRES_DSN` to a dedicated
test database. The harness truncates its tables, including version history and defaults.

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

## Benchmarks

`make test-integration-bench` runs smoke, multi, HA, and scenarios in sequence. Each test logs one
`SIGILS_IT_BENCH {json}` line and appends it to `SIGILS_IT_BENCH_FILE` (default `./sigils-it-bench.jsonl`, gitignored).
The fields are wall time, phase timings, peak per-node and total RAM (a `<cli> stats` sample every 5s), and disk: writable
layers plus anonymous volumes on docker, where Talos keeps `/var` and its containerd images. Summarize with:

```sh
jq -r '[.test, "\(.control_planes)+\(.workers)", .wall_seconds, .peak_total_mib, .disk_mib] | @tsv' sigils-it-bench.jsonl
```

Measured on Linux (Fedora, cgroup v2, 48 vCPU / 62 GiB), docker 29.10 rootful, `bridge`, SQLite, Talos v1.14.9 /
Kubernetes v1.37.1, warm image cache:

| Test | Nodes (CP+W) | Wall | Peak RAM (total) | Peak RAM per node | Disk |
|------|--------------|------|------------------|-------------------|------|
| smoke | 1+0 | 102s | 722 MiB | CP 722 MiB | 869 MiB |
| multi | 1+2 | 107s | 1.22 GiB | CP 703, W 258–302 MiB | 1.56 GiB |
| HA | 3+1 | 131s | 2.19 GiB | CP 653–687, W 244 MiB | 2.62 GiB |
| topology matrix | 1+2 | 109s | 1.22 GiB | CP 747, W 248–258 MiB | 1.55 GiB |
| isolation + migrate | 2×(1+0) | 108s | 1.38 GiB | CP 704–718 MiB | 1.70 GiB |
| USERDATA + Boot HTTP | 1+2 | 129s | 1.19 GiB | CP 737, W 244–246 MiB | 1.55 GiB |
| K8s upgrade (opt-in) | 1+0 | 281s | ~740 MiB | CP ~740 MiB | — |

The whole `test-integration-bench` matrix takes about 12.5 minutes. Most of each run is Kubernetes start-up: Maintenance
Mode is ready in about 2s and configs apply in about 5–7s, while nodes take about 95–105s to go `Ready` after bootstrap. A
control plane needs about 0.75 GiB and a worker about 0.25–0.3 GiB, plus roughly 0.87 GiB of disk per control plane and
0.36 GiB per worker. A cold run adds the Talos image pull and, inside each node, the kubelet/etcd/control-plane image
pulls from `ghcr.io`/`registry.k8s.io`.

### CI recommendation

The suites stay local-only for now. If they are wired into CI later, a standard GitHub-hosted `ubuntu-latest` runner
(rootful docker, cgroup v2, 4 vCPU / 16 GiB) fits every suite, including HA at about 2.2 GiB:

- **Per pull request (path-filtered to `internal/talos`, `internal/reconcile`, `internal/api`, `test/integration`):**
  `test-integration-smoke` (about 2–3 min with pulls). It catches the class of bug fake `NodeClient` tests miss, such as
  an unbootable rendered config, a broken label projection, or apply/reboot classification.
- **Nightly:** `test-integration-multi`, `test-integration-ha`, `test-integration-scenarios`, with `SIGILS_IT_BENCH_FILE`
  uploaded as an artifact to track drift; plus `SIGILS_IT_STORE=postgres` against a service container.
- **Weekly or on Talos/Kubernetes bumps:** `test-integration-k8s-upgrade`.
- Pre-pull or cache `ghcr.io/siderolabs/talos:<version>`, set `SIGILS_IT_KEEP_ON_FAIL=0` (the default), and upload the
  failure log, which already contains the last 150 console lines per node.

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
| `SIGILS_IT_BENCH_FILE` | unset (`./sigils-it-bench.jsonl` via `make test-integration-bench`) | Append one JSON benchmark line per test; the test fails if the file cannot be written |
| `SIGILS_TEST_POSTGRES_DSN` (with `SIGILS_IT_STORE=sqlite`) | unset | Migration test imports into this PostgreSQL database (truncated) instead of a second SQLite |

## Debugging

On failure the test log includes the last 150 console lines of every Talos container. With `SIGILS_IT_KEEP_ON_FAIL=1`
the run's containers stay up (`docker ps --filter label=sigils.io/it-run=<run-id>`), and the log prints the cleanup
command. Every container and network is labeled `sigils.io/it-run=<run-id>`. To sweep aborted runs:

```sh
docker rm -fv $(docker ps -aq --filter label=sigils.io/it-run); docker network rm $(docker network ls -q --filter label=sigils.io/it-run)
```

## Known gaps

- **Untested hosts:** macOS (Docker Desktop / podman machine), WSL2, and rootful podman on Linux. The `portmap` mode
  they use is exercised on Linux via `SIGILS_IT_NETWORK_MODE=portmap`.
- **Rootless podman:** nested `runc` cannot write `oom_score_adj` (see the host table), so `apid` never starts. This
  looks like a user-namespace limit of the host, not a Sigils issue.
- **Control-plane scheduling:** Talos v1.14 expresses it as the absence of the control-plane taint, which a
  strategic-merge patch can't remove, and Sigils has no cluster option for it yet. No suite depends on it.
- **`WatchOperation` live events:** applies finish before the stream subscribes, so suites see the terminal snapshot and
  assert per-machine results from `progress_json`.

## Out of scope

Talos `PLATFORM=container` has no install disk, bootloader, or kexec, so `UpgradeTalos` and `Reset` back into
Maintenance Mode (`MoveMachine`, `DecommissionMachine`) can't be exercised live. They stay covered by the fake-`NodeClient`
E2E tests in `internal/api/e2e_test.go` and `internal/reconcile/local/executor_test.go`.
