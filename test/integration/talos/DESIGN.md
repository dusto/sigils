# Design: live Talos container integration tests

Archived from the `live-talos-integration-tests` OpenSpec change. The behavior changes it made to Sigils core are in the
living specs (`openspec/specs/patching`, `clusters`, `reconciliation`). This file keeps the harness mechanism, the
findings, and the alternatives that were rejected.

## Constraints

- Zero new `go.mod` dependencies (`S-0008 R1`): container orchestration shells out to the `docker`/`podman` CLI from
  build-tagged test code; Kubernetes assertions use a minimal REST client built from the Sigils-minted kubeconfig
  (`yaml.v3` + `net/http`) rather than promoting `client-go` to a direct dependency.
- Suites are standalone multi-step `Test*` functions because each step depends on live state from the previous one
  (`S-0011 R3`). Deterministic helpers in core keep table-driven tests (`S-0011 R1`).
- Default `go test ./...` / `make test` is unaffected: every harness and test file carries `//go:build integration`
  (only `doc.go` is untagged).

## Layout

| File | Purpose |
|------|---------|
| `config.go` | `SIGILS_IT_*` knobs (`TALOS_IMAGE`, `CONTAINER_CLI`, `NETWORK_MODE`, `CP_COUNT`, `WORKER_COUNT`, `STORE`, `KEEP_ON_FAIL`, `INCLUDE_K8S_UPGRADE`) |
| `bench.go` | Background `<cli> stats` sampler (peak RAM), disk usage, `SIGILS_IT_BENCH` JSON result per test |
| `runtime.go` | `ContainerRuntime`: docker/podman detection, preflight, `run`/`inspect`/`port`/`network`/`logs`/`pause`/`stats`/`rm`, label sweep |
| `env.go` | `Env`: per-run network, parallel node launch, address resolution per network mode, Maintenance readiness, failure diagnostics, cleanup |
| `sigils.go` | `StartSigils`: real `server.New` wiring mirroring `cmd/server.go` (`--executor local`) on an ephemeral loopback h2c port with a static admin bearer token; generated ConnectRPC clients |
| `flows.go` | Reusable steps: static inventory, metadata webhook, container-compat patch, concurrent Maintenance apply, credential minting, Talos/Kubernetes/etcd waits, bootstrap retry |
| `kube.go` | Minimal kube-apiserver client (node list, readiness, labels, annotations, kubelet version) |
| `*_test.go` | Suites |

## Container launch (`PLATFORM=container`)

Mirrors Talos's own docker provisioner (`pkg/provision/providers/docker`), minus `talosctl cluster create` config generation:

```
<cli> run -d --name sigils-it-<run>-<node> --hostname sigils-it-<run>-<node> --network sigils-it-<run> \
  --privileged --security-opt seccomp=unconfined [--security-opt label=disable  # podman] \
  --read-only -e PLATFORM=container [-e USERDATA=<b64>] \
  --tmpfs /run --tmpfs /system --tmpfs /tmp \
  -v /var -v /system/state -v /etc/cni -v /etc/kubernetes -v /usr/libexec/kubernetes -v /opt \
  [-p 127.0.0.1::50000 [-p 127.0.0.1::6443]  # portmap] \
  --label sigils.io/it-run=<run> ghcr.io/siderolabs/talos:v1.14.9
```

Without `USERDATA` the node enters Maintenance Mode on `apid:50000` within seconds (`S-0007 R1`, `S-0007 R2`). The
container hostname is deliberately the container name, so a Kubernetes node named after the Sigils machine proves the
synthesized `HostnameConfig` was applied.

## Host connectivity

- **`bridge`** (auto on native Linux rootful docker/podman): Sigils dials bridge IPs directly; `management_address` is the
  bare IP, and the cluster endpoint is `https://<cp-bridge-ip>:6443`.
- **`portmap`** (auto on macOS, Docker Desktop, WSL2, rootless podman): every node publishes `127.0.0.1::50000`, control
  planes also publish `127.0.0.1::6443`. `management_address` is `127.0.0.1:<port>` (already supported by
  `local.TalosNodeClient`). `Cluster.Endpoint` stays on the bridge IP so workers reach the control plane in-network, while
  `Cluster.KubeconfigAuth.ServerURL` points minted kubeconfigs at the mapped loopback port. `127.0.0.1` is added to
  `machine.certSANs` and `KubeAPIServerConfig.certExtraSANs` by the container-compat patch.

## `runtimeModeForProvider`

Talos `ValidateAsClient(mode)` requires a `validation.RuntimeMode`, which in `machinery@v1.14.9` gates only two checks:

1. `RequiresInstall()`: requires `install.disk` / `diskSelector` when `.machine.install` is present. Sigils keeps this
   `false` for every provider so configs render before a disk patch/selector is bound.
2. `InContainer()`: requires `hostDNS.enabled` and `hostDNS.forwardKubeDNSToHost` (in v1.14, the `ResolverConfig`
   document). Sigils enables both by default (`WithHostDNSForwardKubeDNSToHost(true)`).

Hardcoding `metal` therefore never broke containers. But it ignored the `providerType` argument and let a patch that
disables hostDNS on a container machine render "valid" and only fail on the node. `runtimeModeForProvider` now returns
`InContainer() == true` for `container`/`docker`/`podman`, so that mistake surfaces at render time. No other
provider-specific logic is added to core.

## Container-compat patch (Talos v1.14 multi-doc)

Bound by `label_selector` on `sigils.io/runtime=container`, an auto label suggested by the enricher (and excluded from
Kubernetes projection by the `sigils.io/` prefix rule, `S-0006 R4`):

```yaml
apiVersion: v1alpha1
kind: KubeletConfig
config:
  failSwapOn: false          # hosts with swap: Linux laptops, WSL2, Docker Desktop VMs
# portmap mode only:
# machine.certSANs: [127.0.0.1]
```

In portmap mode a second binding with `target_role: controlplane` adds `KubeAPIServerConfig.certExtraSANs: [127.0.0.1]`.
Talos rejects `KubeAPIServerConfig` on workers, so it can't share the all-nodes patch.

Findings about the Talos v1.14 multi-doc Kubernetes config:

- Setting the legacy v1alpha1 `.machine.kubelet` or `.cluster.allowSchedulingOnControlPlanes` fails Sigils render
  validation (`... is already set in v1alpha1 config`), because the base config already carries `KubeletConfig` /
  `KubeNodeConfig` documents. Patches must target the standalone documents.
- "Allow scheduling on control planes" is now the *absence* of the control-plane `NoSchedule` taint in `KubeNodeConfig`.
  A strategic-merge patch cannot delete a map key, and `cluster.gen_options_json` is not yet consumed by the renderer,
  so Sigils currently has no way to untaint single-node control planes. Node `Ready` doesn't need it, so the suites
  don't depend on it. A first-class cluster option is a candidate follow-up (not part of this change).

## Core bugs found by the live smoke test

- **Double-`v` Kubernetes images.** Talos `generate.NewInput` expects a bare semver and builds tags as `:v%s`, but
  Sigils passed `cluster.kubernetes_version` (conventionally `v1.37.1`) verbatim. The result was
  `ghcr.io/siderolabs/kubelet:vv1.37.1` (404), so kubelet never started. Stage 0 now strips a leading `v`.
- **`KubeNodeConfig` replaced instead of merged.** On Talos v1.14+, Stage 1 dropped the Talos-generated `KubeNodeConfig`
  and kept only its labels, which silently removed the control-plane `NoSchedule` taint (and `nodeIP` settings) from
  every machine with projected labels. Labels are now merged into a deep copy of the generated document.
- **`auto_no_reboot` never applied.** `TalosNodeClient.ApplyConfiguration` flagged any response mentioning "reboot" as
  reboot-required, but Talos v1.14 always answers NO_REBOOT dry runs with "Applied configuration without a reboot
  (skipped in dry-run)". Every live-applicable change was therefore left `out_of_sync`. Only `STAGED`/`REBOOT` modes or
  details that explicitly require a reboot now gate the apply.

None of these bugs was visible to fake-`NodeClient` tests, which never boot the rendered config.

## Core bug found by the multi-node suite

- **`in_sync` with a stale desired hash.** `ReconcileCluster` dispatches `APPLY_CONFIG` without re-rendering each
  machine, and a per-machine `SUCCEEDED` report only recorded `applied_config_hash`. After label edits, machines read
  `in_sync` while `desired_config_hash` still held the pre-change render, until the next controller sweep. A non-dry-run
  `SUCCEEDED` report now records the applied hash as desired too.

## Observing patches on live nodes

Patch precedence is asserted on the node, not only in the rendered YAML: each binding writes a distinct
`KubeNodeConfig.annotations` key (strategic merge into the generated document), which Talos projects onto `v1.Node`.
Stage 1 owns `labels`; patches only add `annotations`, so they never fight label projection. Notes from writing the
suites:

- Stage 3 orders topology bindings root → leaf (`depth ASC`) before `priority`, so a site binding precedes a cab-pair
  binding even with a higher `priority`.
- `RenderBootstrapConfig` is a coarse per-role config (synthetic machine, no FQDN), so it carries no `HostnameConfig`.
  A `USERDATA` node keeps the hostname its platform gives it, modelled by booting the container with the machine
  name as hostname, and the later Stage-2 `HostnameConfig` matches it.
- Live applies complete in well under a second, so `WatchOperation` usually subscribes after the operation is terminal and
  sends a single snapshot. Per-machine results are asserted from `progress_json.machine_states`.
- `UpgradeKubernetes` (Talos `upgrade-k8s` SDK) dials the in-network cluster endpoint from the Sigils host, so the live
  upgrade suite needs `bridge` mode.

## Sigils wiring

`StartSigils` reproduces `cmd/server.go` for `--executor local`: real store (SQLite in `t.TempDir()`, or PostgreSQL via
`SIGILS_TEST_POSTGRES_DSN` truncated per run), ephemeral `KeyManager`, CEL engine, `EnricherRouter` with built-in
enrichers, `auth.NewChain` with one static admin token, `auth.NewConnectInterceptor` (RBAC + audit), local executor with
the live `TalosNodeClient` reporting through `ReportOperationProgress`, and `server.New(...).Run`. The background
reconcile loop is not started. Tests call `ReconcileController.ReconcileMachineOnce` / `ReconcileAllOnce` to make sweeps
deterministic.

## Diagnostics & cleanup

On failure, `t.Cleanup` dumps the last 150 log lines of every container (Talos logs to the console) before
`<cli> rm -fv` + `<cli> network rm`. `SIGILS_IT_KEEP_ON_FAIL=1` keeps everything and prints the sweep command.
`Env.LogStats` records `<cli> stats` snapshots and phase timings at phase boundaries. A background sampler
(`bench.go`) polls `<cli> stats` every 5s for peak per-node and total RAM. At cleanup it sums the containers' writable
layers and (docker) anonymous volumes, where Talos keeps `/var`, including the containerd images for
kubelet/etcd/control plane. It then logs one `SIGILS_IT_BENCH {json}` line, appended to `SIGILS_IT_BENCH_FILE` when set.

## Rejected alternatives

- **`talosctl cluster create`**: generates its own configs and secrets, which would bypass the Sigils render pipeline
  under test.
- **Docker/Podman Go SDKs**: new `go.mod` dependencies (`S-0008 R1`) and two client stacks to maintain.
- **`client-go`**: would become a direct dependency. The node assertions need only `GET /api/v1/nodes`.
- **Hardcoding container patches in core**: violates provider-agnostic core (`S-0004 R1`).
