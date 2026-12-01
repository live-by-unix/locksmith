# Security model & notes

## Guarantees

- **Integrity**: every piece is SHA-256 verified (domain-separated) before
  assembly; every file is whole-file SHA-256 verified at completion; Merkle
  roots allow selective verification; manifests may be Ed25519-signed.
- **Confidentiality (swarm)**: optional AES-256-GCM content encryption keyed
  by a password-derived secret, AAD-bound to swarm/file/piece.
- **Confidentiality (transport)**: TLS 1.3 + AES-256-GCM session channel
  keyed by ephemeral X25519 + HKDF.
- **Authentication**: Ed25519 node identities; swarm-level auth for
  password/restricted modes.
- **Password handling**: Argon2id KDF; passwords come from flags/env/prompt,
  never written to disk, config, logs, or manifests (only wrapped keys are
  stored).
- **Storage**: SQLite state DB; identity key file is mode 0600.

## Threat-model caveats (honest)

- TLS uses self-signed certs with a no-verify client — it protects against
  passive observation, **not** active MITM. Real peer authentication is the
  Ed25519 handshake + swarm auth, which does bind identity.
- The admin API (`locksmith-core`) is bearer-token HTTP; run it on
  localhost or behind TLS-terminating proxy for remote use.
- Password mode protects content at rest in the swarm but a swarm member
  who joins legitimately can re-share pieces (same as any P2P system);
  restricted mode limits *who* can join, not redistribution.
- DHT/tracker/LAN discovery leak swarm participation metadata (swarm ids,
  IPs) to those networks — use password mode or disable discovery in
  sensitive deployments.
- `download_url` trusts TLS for transport; whole-file hash verification is
  only enforced when the user supplies `--hash`.

## Reporting

This is a private research codebase. Do not file public issues with
sensitive details.
