# S-0002: Post-quantum crypto-agile envelope encryption and TLS 1.3

- Status: accepted
- Date: 2026-12-26
- PR: —
- Sign-off: —
- Supersedes: —
- Superseded-by: —

## Context

Sigils v2 stores cluster `secrets.Bundle` root CAs, serves machine configurations containing cluster join material, exports state across environments during Day-0 state migration and DR, and mints Talos and Kubernetes client certificates. To align with CNSA 2.0, NIST FIPS 203/204, and NSA Advisory PP-26-4956 (Dec 2026) — and to mitigate Harvest-Now-Decrypt-Later (HNDL) attacks immediately — Sigils targets Go `1.26+` stdlib post-quantum cryptography while remaining crypto-agile at every boundary.

Upstream Talos `apid` and Kubernetes `kube-apiserver` currently require classical X.509 client certificates (`Ed25519` / `ECDSA P-384`); Sigils must mitigate that upstream constraint today and remain ready to switch when upstream enables ML-DSA X.509.

## Decision

- **R1** All network listeners and outbound client connections (ConnectRPC, HTTPS `/machineconfig`, plugin gRPC, PostgreSQL) MUST enforce TLS 1.3 minimum (`tls.VersionTLS13`) and prioritize hybrid PQC key exchange (`SecP384r1MLKEM1024` / `X25519MLKEM768` via Go `1.26+` stdlib), with an opt-in `--tls-pqc-only` strict mode; plaintext is allowed only on `127.0.0.1` in `--bootstrap` mode or explicit `h2c` behind an internal mesh.
- **R2** Every cluster `secrets.Bundle` and portable state export MUST be encrypted at rest behind a pluggable `KeyManager` interface using a self-describing crypto-agile envelope (`version`, `kem_alg`, `aead_alg`, `kdf_alg`, `key_id`, `wrapped_dek`, `nonce`, `ciphertext`) defaulting to ML-KEM-1024 (`crypto/hpke`) + AES-256-GCM + HKDF-SHA-384, supporting zero-downtime `RotateMasterKey`.
- **R3** Config hashes, state export checksums, and token digests MUST use SHA-384 or SHA-512 (with Argon2id for static/service bearer tokens); portable state exports MUST support optional ML-DSA-87 (FIPS 204) signatures.
- **R4** Cluster client certificate minting MUST go through a crypto-agile `CertSigner` interface enforcing short-lived ephemeral certificates (default 5m for automated workers, 15m–1h for human operators), preferring ECDSA P-384 + SHA-384 where supported, so upstream X.509 can transition to ML-DSA-87 without API changes.

## Consequences

- Requires Go `1.26+` in `go.mod` to use stdlib `crypto/mlkem`, `crypto/hpke`, and TLS 1.3 hybrid PQC defaults without third-party cryptographic dependencies.
- Offline `ExportState` / `ImportState` bundles require no shared raw symmetric KEK because DEKs are wrapped asymmetrically with ML-KEM-1024.
- Root CA material in `secrets.Bundle` stays PQC-protected at rest while ephemeral client certs minimize exposure until Talos and Kubernetes adopt ML-DSA X.509.
