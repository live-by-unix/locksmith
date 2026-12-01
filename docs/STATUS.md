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
  Covered by `quic_piece_transfer` E2E test (real QUIC session + piece
  fetch + hash verify).
- **GUI shell** — two shells: (1) `locksmith-core` web dashboard at `/`
  (live progress, controls, seeding, peers; bearer-token auth); (2) a
  Tauri 2 scaffold at `crates/locksmith-client-gui/src-tauri` driving the
  engine-backed `gui_*` commands — written but NOT yet compile-verified
  (requires system webkit + `cargo tauri dev` to build).
- **DHT** — functional but minimal: in-memory only, no persistence, no
  iterative `announce` gossip beyond direct sends, no malicious-peer
  defenses (no bucket eviction on bad RPCs, no RTT tracking).
- **Tracker** — client + minimal in-memory server (wired into engine
  announce loops); no UDP tracker or scrape-only mode.
- **LAN discovery** — dual-stack IPv4+IPv6 multicast; beacons are
  Ed25519-signed and forged beacons are dropped.
- **DHT** — routing table + peer store persist to `dht_state.json`;
  unresponsive nodes are evicted on RPC timeout and peer stores are
  bounded/deduped. Still no replication or RTT-based peer scoring.
- **Multi-file HTTP mirrors** — `{path}` templating and base+relpath
  fallback only; no per-file mirror lists beyond that.
- **End-to-end encrypted restricted swarms** — restricted auth works, but
  there is no forward-secret re-keying or member revocation protocol.
- **Packaging** — no installers/pkgbuild/homebrew formula yet
  (`packaging/` is a placeholder).
- **CI** — workflow exists but has not been run on GitHub yet.
