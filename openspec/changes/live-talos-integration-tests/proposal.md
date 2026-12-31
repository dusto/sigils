# Proposal: Live Talos container integration tests

- Change ID: `live-talos-integration-tests`
- Respects: `S-0001 R2`, `S-0004 R1`, `S-0004 R3`, `S-0004 R4`, `S-0005 R1`, `S-0005 R2`, `S-0006 R1`, `S-0006 R2`, `S-0006 R3`, `S-0006 R4`, `S-0007 R1`, `S-0007 R2`, `S-0007 R3`, `S-0008 R1`, `S-0008 R2`, `S-0009 R2`, `S-0011 R3`
- Decided first: no new ADR required (test-only harness plus a provider-aware render validation fix)

## Why

Every existing end-to-end test (`internal/api/e2e_test.go`, `internal/reconcile/local/*_test.go`) drives Sigils against a fake
`NodeClient`. Nothing currently proves that rendered configs boot real Talos, that outbound Maintenance Mode provisioning
and `BootstrapCluster` produce a working Kubernetes cluster, that minted credentials are accepted (and their RBAC enforced)
by live `apid` / kube-apiserver, or that `KubeNodeConfig` label projection and `auto_no_reboot` reconciliation take effect
on a live node.

## What changes

- New opt-in package `test/integration/talos/` gated by `//go:build integration`, so the default `go test ./...` /
  `make test` stays fast and offline.
- A thin harness that shells out to the `docker` or `podman` CLI (no container SDK, so zero new `go.mod` dependencies per
  `S-0008 R1`), launches Talos `PLATFORM=container` nodes on a per-run labeled bridge network, and supports `bridge`
  (native Linux rootful) and `portmap` (macOS/Docker Desktop, WSL2, rootless Podman) host connectivity.
- A real in-process Sigils (`server.New` + ConnectRPC + auth chain/RBAC/audit + `local.Executor` backed by the live
  `local.TalosNodeClient` + `local.ReconcileController` + `inventory.EnricherRouter`) driven only through generated
  ConnectRPC clients and the `sigils` CLI.
- Four suites (single-node smoke, multi-node + enrichment chain + HA etcd, topology/precedence matrix, provisioning
  variants), staged as the slices in `tasks.md`.
- `make test-integration-smoke` / `-multi` / `-ha` targets. Local-only: no GitHub Actions workflow changes until local
  benchmarks justify revisiting CI.
- `internal/talos/render.go`: `runtimeModeForProvider` derives Talos client-side `InContainer()` from the machine's
  `provider_type` (`container` / `docker` / `podman`) instead of hardcoding `metal` (see `design.md`). This is the only
  core behavior change. The live smoke test also uncovered three core bugs that are fixed here: a `v`-prefixed
  Kubernetes version rendered `kubelet:vv1.x.y` images, and label projection replaced (rather than merged into) the
  Talos-generated `KubeNodeConfig`, dropping the control-plane taint, and `auto_no_reboot` treated Talos's "applied
  without a reboot" dry-run reply as reboot-required, so it never applied anything.

## Non-goals

- OS upgrades (`UpgradeTalos`) and disk `Reset` back into Maintenance Mode: unsupported by Talos `PLATFORM=container`
  (no install disk, bootloader, or kexec). These stay covered by fake-`NodeClient` E2E tests, and could later get an
  optional QEMU/KVM VM tier.
- CI wiring (GitHub Actions) for live tests.
- Provider-specific runtime logic in Sigils core. Container host compatibility is expressed as ordinary label-selected
  `Patch`es (`S-0004 R1`).

## Impact

- New: `test/integration/talos/` (harness, suites, README), Makefile targets.
- Modified: `internal/talos/render.go` (`runtimeModeForProvider`, Kubernetes version normalization, `KubeNodeConfig`
  merge), `internal/reconcile/local/client.go` (reboot detection) + table-driven unit tests (`S-0011 R1`).
- Specs: `patching` (provider-aware render validation, Kubernetes version prefix normalization) `clusters`
  (`KubeNodeConfig` merge), and `reconciliation` (`auto_no_reboot` applies live-applicable changes). Folded into `openspec/specs/` in Slice 1 because the behavior ships there (`S-0010 R4`).
