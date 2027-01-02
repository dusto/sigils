# Specification: cli

## Requirements

### Requirement: ConnectRPC v2 CLI command suite
The CLI SHALL provide ConnectRPC-backed subcommands for `login` (OIDC PKCE and Device
Flow), `state` (`export`/`import`/`migrate`/`rotate-key`), `topology`, `machine`,
`pool`, `cluster`, `patch`, `label-rule`, `schematic`, `config` (`render`/`diff`),
`reconcile`/`apply`, `talosconfig`, `kubeconfig`, `exec-credential`, `auth`, and `versions`
(`list`, `check`, `default get`, `default set --pin|--latest`, `add-release`, `import-artifacts`, `release`, `sync`, `sync status`), `rollout plan`, and
`rollout` (`plan`, `get`, `list`, `watch`, `approve` (with `--machine` for a reprovision awaiting approval), `pause`, `resume`, `abort`, `retry`, `skip`),
`rollout-policy` (`create`/`get`/`list`/`update`/`delete`), `cluster hold|release`, and `upgrade talos|kubernetes`
(which start imperative rollouts; `--hold`, `--max-unavailable`, `--ignore-window`, `--policy`, `--policy-file`, and
the legacy `--failure-domain` / `--max-concurrency`, which default to unset so the cluster's policy applies).
`--cluster` accepts a cluster ID or name.
(Constrained by: `S-0003 R1`, `S-0007 R3`, `S-0009 R1`, `S-0009 R2`, `S-0014 R1`)

#### Scenario: Fetch cluster-configured OIDC kubeconfig
- **WHEN** an operator runs `sigils kubeconfig --cluster prod` for a cluster configured with OIDC/`exec` kubeconfig options
- **THEN** the CLI calls `CredentialService.GetKubeconfig` and writes a `kubeconfig` containing the cluster endpoint, public CA, and configured OIDC/`exec` auth options (with `--client-cert` opting into policy-gated `MintKubeconfig` for break-glass/bootstrap access)

#### Scenario: kubectl exec-credential auto-refresh
- **WHEN** `kubectl` invokes `sigils exec-credential --cluster mgmt`
- **THEN** the CLI calls `CredentialService.MintKubeconfig(format=EXEC_CREDENTIAL)` and prints valid `client.authentication.k8s.io/v1` `ExecCredential` JSON to stdout

#### Scenario: Render and diff machine configuration
- **WHEN** an operator runs `sigils config render <machine>` or `sigils config diff <machine>`
- **THEN** the CLI displays the rendered YAML (or diff), `desired_config_hash`, effective labels, resolved schematic, provenance trace, and any warnings

#### Scenario: Preview a rollout
- **WHEN** an operator runs `sigils rollout plan --cluster prod --talos v1.14.9`
- **THEN** the CLI prints waves, domains, hop chains, budget use, skipped machines, and violations without changing state

#### Scenario: Check an upgrade before running it
- **WHEN** an operator runs `sigils versions check --talos v1.14.9 --current-talos v1.13.5 --current-kubernetes v1.36.2`
- **THEN** the CLI calls `VersionService.CheckVersions` and prints each check's result, exiting non-zero if any check fails

### Requirement: CGO-free multi-platform static build
The build system SHALL compile `sigils` with `CGO_ENABLED=0` for Linux and macOS
targets without requiring a C compiler. (Constrained by: `S-0001 R3`)

#### Scenario: Static binary build
- **WHEN** `make build` runs with `CGO_ENABLED=0`
- **THEN** a self-contained static binary is produced with pure-Go SQLite and PostgreSQL support

### Requirement: Server subcommand
The CLI SHALL provide `sigils server` supporting SQLite and PostgreSQL backends,
ConnectRPC (`:9090`), optional separately bindable Boot HTTP (disabled by default;
enabled via `boot_http.enabled` / `--boot-http-listen`, default `:8888` when enabled),
Metrics and Kubernetes probe endpoints (`:9001`), `--bootstrap` Day-0 laptop mode,
`--tls-pqc-only`, `--tls-require-client-cert`, `executor: local | grpc`, Kubernetes
lifecycle flags (`--shutdown-timeout`, `--shutdown-delay`, `--reload-interval`), the Talos-only
health observer interval (`--health-probe-interval` / `reconcile.health_probe_interval`, default `1m`, `0` disables),
environment variable fallbacks (`SIGILS_POSTGRES_DSN`, `SIGILS_SERVER_CONFIG`,
`SIGILS_KEY_FILE`, `SIGILS_TLS_CERT`, `SIGILS_TLS_KEY`, `SIGILS_TLS_CLIENT_CA`),
and cross-platform `fsnotify` + Unix `SIGHUP` hot-reload.
(Constrained by: `S-0001 R2`, `S-0002 R1`, `S-0003 R2`, `S-0007 R1`, `S-0008 R2`, `S-0013 R1`, `S-0013 R2`, `S-0013 R3`)

#### Scenario: Production server startup with PostgreSQL
- **WHEN** `sigils server` starts with a PostgreSQL DSN (flag or `SIGILS_POSTGRES_DSN`) and TLS 1.3 cert/key (default Boot HTTP disabled)
- **THEN** ConnectRPC (`:9090`) and Metrics/Probes (`:9001`) start cleanly, Boot HTTP is not started unless explicitly enabled, `/healthz` and `/readyz` report healthy, and active listeners drain gracefully on `SIGTERM`

#### Scenario: Server startup with Boot HTTP enabled
- **WHEN** `sigils server` starts with `--boot-http-listen :8888` (or `boot_http.enabled: true`)
- **THEN** ConnectRPC (`:9090`), Boot HTTP (`:8888`), and Metrics/Probes (`:9001`) start cleanly and drain gracefully on `SIGTERM`
