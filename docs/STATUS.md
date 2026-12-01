# Implementation status (honest)

Last updated: initial implementation pass.

## Implemented & tested

- `.smith` manifest format: create/inspect/verify/sign/password-protect/
  unlock, path validation, size limits.
- Crypto: SHA-256 (domain-separated piece hashes), Merkle tree+proofs,
  AES-256-GCM session + content layers, Argon2id password envelopes,
  Ed25519/X25519 identities persisted to `identity.key` (0600).
- Protocol: length-prefixed framing (64 MiB cap), JSON control messages,
  binary piece payloads, bitfields, caps/versioning.
- Peer transport: TCP + TLS 1.3, Ed25519/X25519 handshake, encrypted
  sessions, swarm auth (public/password/restricted), `PeerListener`,
  `connect_as_downloader`, PEX messages.
- Engine: download pipeline (scheduler → sources → verify → assemble),
  seeding, pause/resume/cancel/remove/restart, SQLite persistence +
  reconcile-on-boot, peer session registry.
- Scheduler: rarest-first, leases, endgame duplicates, per-source stats.
- HTTP: multi-mirror Range downloader, per-piece verify, health tracking.
- Discovery: LAN multicast (Ed25519-signed beacons), bencode tracker
  client + minimal server, PEX cache, minimal Kademlia DHT
  (UDP/JSON, no persistence/replication). Discovery is wired into the
  engine: LAN peers, tracker announces, and DHT get_peers/announce all
  feed the peer cache that download tasks poll.
- Bandwidth: token-bucket limiter enforcing `bandwidth.download_limit` /
  `upload_limit` engine-wide (download side throttles verified-piece
  throughput; upload side throttles seeder piece responses).
- Front-ends: full CLI, working ratatui TUI, GUI backend command layer,
  `locksmith-core` admin API (bearer auth, downloads/peers/swarms/seed).
- Tests: unit tests in crypto/protocol/manifest/storage/scheduler/http/
  peer; integration tests covering HTTP-mirror download, P2P seed→leecher
  download, password-protected swarm, engine lifecycle — all passing.

## Not implemented / partial

- **QUIC transport** — implemented via quinn (UDP, TLS 1.3, ALPN `lsmq`).
  `PeerListener::start_quic` shares the TCP port; download dialing tries
  QUIC first with automatic TCP+TLS fallback (`network.quic_enabled`).
- **GUI shell** — `locksmith-core` now serves a self-contained web
  dashboard at `/` (and `/app`): downloads with live progress + controls,
  swarm seeding, peer list, new-download form. Bearer-token auth on all
  `/api/v1/*` endpoints; the page prompts for the token once. A native
  Tauri shell remains future work.
- **DHT** — functional but minimal: in-memory only, no persistence, no
  iterative `announce` gossip beyond direct sends, no malicious-peer
  defenses (no bucket eviction on bad RPCs, no RTT tracking).
- **Tracker** — client + minimal in-memory server (wired into engine
  announce loops); no UDP tracker or scrape-only mode.
- **LAN discovery** — dual-stack IPv4+IPv6 multicast; beacons are
  Ed25519-signed and forged beacons are dropped.
- **DHT** — routing table + peer store persist to `dht_state.json`
  (60s atomic snapshots); still no replication/anti-attack hardening.
- **Multi-file HTTP mirrors** — `{path}` templating and base+relpath
  fallback only; no per-file mirror lists beyond that.
- **End-to-end encrypted restricted swarms** — restricted auth works, but
  there is no forward-secret re-keying or member revocation protocol.
- **Packaging** — no installers/pkgbuild/homebrew formula yet
  (`packaging/` is a placeholder).
- **CI** — workflow exists but has not been run on GitHub yet.
