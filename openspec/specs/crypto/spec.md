# Specification: crypto

## Requirements

### Requirement: PQC TLS 1.3 transport configuration
The system SHALL construct TLS configurations with `tls.VersionTLS13` minimum and
hybrid PQC key exchange (`SecP384r1MLKEM1024` / `X25519MLKEM768`) prioritized, and
SHALL support a strict `--tls-pqc-only` mode that rejects classical-only handshakes.
(Constrained by: `S-0002 R1`)

#### Scenario: Reject legacy TLS versions
- **WHEN** a client attempts a TLS 1.2 handshake against a Sigils TLS listener
- **THEN** the handshake is rejected

#### Scenario: Strict PQC mode
- **WHEN** `--tls-pqc-only` is enabled and a client offers only classical curves
- **THEN** the handshake is rejected

### Requirement: Zero-downtime TLS and mTLS hot-reload
The system SHALL reload file-backed server TLS keypairs, mTLS `ClientCAs`, and
`ClientAuth` policy dynamically via `tls.Config.GetConfigForClient` backed by an
atomically swapped immutable `*tls.Config` preserving TLS 1.3, hybrid PQC curves,
and `h2` ALPN, and SHALL retain the last-known-good `*tls.Config` on read, parse,
or key-mismatch errors.
(Constrained by: `S-0002 R1`, `S-0002 R3`, `S-0003 R1`, `S-0013 R2`)

#### Scenario: Rotate server certificate and mTLS client CA via symlink swap
- **WHEN** Kubernetes atomically swaps `..data` for mounted TLS cert/key and `client_ca_file`
- **THEN** new TLS 1.3 handshakes immediately present the rotated server certificate, accept clients signed by the new client CA, and reject clients signed only by the superseded client CA

#### Scenario: Corrupt certificate file retains last-known-good TLS config
- **WHEN** a malformed certificate or mismatched key is written to disk and reload runs
- **THEN** reload returns an error, increments `sigils_tls_reloads_total{result="error"}`, and subsequent TLS handshakes continue using the last-known-good certificate and client CA bundle

### Requirement: Crypto-agile PQC envelope encryption and key rotation
The system SHALL encrypt every `secrets.Bundle` and portable export through
`KeyManager` using a self-describing envelope defaulting to ML-KEM-1024 (`crypto/hpke`)
+ AES-256-GCM + HKDF-SHA-384, and SHALL support zero-downtime `RotateMasterKey`.
(Constrained by: `S-0002 R2`)

#### Scenario: Encrypt and decrypt cluster secrets bundle
- **WHEN** a cluster's `secrets.Bundle` is sealed and later unsealed by `KeyManager`
- **THEN** the stored ciphertext contains the self-describing envelope header (`version`, `kem_alg`, `aead_alg`, `kdf_alg`, `key_id`, `wrapped_dek`, `nonce`, `ciphertext`) and decrypts to the exact original bundle

#### Scenario: Master key rotation
- **WHEN** `RotateMasterKey` executes with a new active key ID
- **THEN** every cluster's wrapped DEK is re-wrapped under the new key without re-generating cluster CAs and old key material is no longer required for decryption

### Requirement: SHA-384/512 digests and optional ML-DSA-87 export signing
The system SHALL compute configuration hashes and state checksums with SHA-384 or
SHA-512, hash static/service bearer tokens with Argon2id/SHA-384, and support signing
and verifying portable state exports with ML-DSA-87.
(Constrained by: `S-0002 R3`)

#### Scenario: Tampered signed state export
- **WHEN** a byte in an ML-DSA-87 signed state export payload is modified
- **THEN** signature verification fails before any import begins

### Requirement: Crypto-agile short-lived CertSigner
The system SHALL mint offline Talos and Kubernetes client certificates through a
`CertSigner` interface enforcing caller-bounded short TTLs.
(Constrained by: `S-0002 R4`)

#### Scenario: Mint short-lived client cert
- **WHEN** `CertSigner` mints a Talos or Kubernetes client certificate for a principal, roles/groups, and TTL
- **THEN** the issued X.509 certificate carries `CN` = principal, `O` = roles/groups, `NotAfter - NotBefore` equal to the requested TTL, and validates against the cluster's root CA
