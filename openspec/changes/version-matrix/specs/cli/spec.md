## MODIFIED Requirements

### Requirement: ConnectRPC v2 CLI command suite
The CLI SHALL provide ConnectRPC-backed subcommands for `login` (OIDC PKCE and Device
Flow), `state` (`export`/`import`/`migrate`/`rotate-key`), `topology`, `machine`,
`pool`, `cluster`, `patch`, `label-rule`, `schematic`, `config` (`render`/`diff`),
`reconcile`/`apply`, `talosconfig`, `kubeconfig`, `exec-credential`, `auth`, and `versions`
(`list`, `check`, `default get`, `default set --pin|--latest`, `add-release`, `release`, `sync`, `sync status`).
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

#### Scenario: Check an upgrade before running it
- **WHEN** an operator runs `sigils versions check --talos v1.14.9 --current-talos v1.13.5 --current-kubernetes v1.36.2`
- **THEN** the CLI calls `VersionService.CheckVersions` and prints each check's result, exiting non-zero if any check fails
