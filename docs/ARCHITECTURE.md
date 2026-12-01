# Architecture

Locksmith is a Cargo workspace. One `Engine` (`crates/locksmith-engine`) is the
single source of truth; every front-end (CLI, TUI, GUI backend, Core server)
is a thin shell over it.

```
apps/locksmith            CLI + TUI entrypoint
apps/locksmith-core       headless server (axum admin API)
apps/locksmith-demo       local demo website
crates/locksmith-engine   orchestration: downloads, seeds, peers, store
crates/locksmith-peer     TCP+TLS 1.3 transport, handshake, sessions, listener
crates/locksmith-protocol wire framing + JSON control messages
crates/locksmith-crypto   SHA-256, Merkle, AES-256-GCM, Argon2id, Ed25519/X25519
crates/locksmith-manifest .smith schema, create/verify/sign/protect
crates/locksmith-storage  SQLite piece/download state + crash recovery
crates/locksmith-scheduler piece allocation: rarest-first, leases, endgame
crates/locksmith-http     multi-mirror HTTP Range downloader w/ verify
crates/locksmith-discovery LAN multicast beacons
crates/locksmith-tracker  HTTP tracker client + minimal server
crates/locksmith-pex      peer-exchange cache/selection
crates/locksmith-dht      minimal Kademlia DHT (UDP/JSON)
crates/locksmith-api      admin API types + bearer auth
crates/locksmith-config   TOML config + env overrides
crates/locksmith-client-* CLI/TUI/GUI command layers
```

## Download pipeline

1. `Engine::download_smith` parses + (if needed) unlocks the `.smith`.
2. `start_download` creates the destination files at their final sizes,
   writes a `DownloadRecord` to SQLite, persists the manifest JSON for
   restart, and spawns the scheduler + worker pool.
3. `register_http_sources` attaches an `HttpSource` per file from
   `manifest.sources.http` (`{path}` placeholder or base-URL+relpath).
4. `peer_connector_loop` connects to `manifest.sources.peers` and peers
   cached in the store (fed by PEX/tracker/DHT/LAN discovery).
5. Workers ask the `PieceScheduler` for `(piece, source)` assignments —
   rarest-first, lease-bound, endgame duplicates near completion — fetch,
   verify the domain-separated piece hash, and `pwrite` at the file offset.
6. When the scheduler reports complete, `finish_download` re-hashes every
   whole file (SHA-256) before marking the download completed.

## Seeding

`Engine::seed_swarm` wraps the manifest's files in a `FileSwarmService`
(`SwarmService` impl) registered with the `PeerListener`. On inbound
connections the listener runs the handshake, then the swarm's `authorize`
(public / password / restricted-by-Ed25519-key) decides admission.
`fetch_piece_wire` reads the piece, verifies its hash, and applies content
encryption when enabled.

## Persistence & recovery

SQLite (`locksmith-storage`) holds download records, per-piece states
(missing/in-flight/verified/invalid), peer cache, and leases. On startup
`reconcile` re-hashes on-disk pieces and restores verified state; stale
leases expire. Identity (`identity.key`, Ed25519+X25519, mode 0600) persists
in the data dir so node ids are stable across restarts.

## Discovery

- **LAN**: UDP multicast beacons (`239.77.77.77:7846`) announcing
  node_id/listen/swarm ids (`locksmith-discovery`).
- **Tracker**: bencoded HTTP announce/scrape (`locksmith-tracker`), with a
  minimal server implementation for self-hosting/tests.
- **PEX**: `ControlMessage::Pex` lists are cached by `locksmith-pex` with
  TTL/dedupe and feed the peer connector.
- **DHT**: `locksmith-dht` — 256-bit XOR Kademlia over UDP/JSON with
  `find_node`, `get_peers`, `announce_peer` (info_hash = swarm id).
