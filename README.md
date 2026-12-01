# Locksmith

Locksmith is a decentralized, encrypted file-distribution ecosystem written in
Rust. It distributes files as content-addressed **pieces** described by signed
`.smith` manifests, fetched in parallel from HTTP mirrors and authenticated P2P
peers, with optional password protection and per-swarm access control.

**License:** GPL-3.0-only — see [LICENSE](LICENSE).

## What it does

- **`.smith` manifests** — JSON documents listing files, per-piece SHA-256
  hashes, a Merkle root, sources (HTTP mirrors, trackers, direct peers),
  access mode, and an optional Ed25519 signature.
- **Two-layer encryption** — every P2P piece can be wrapped in AES-256-GCM
  (content layer) inside an authenticated, encrypted session channel
  (transport layer: Ed25519 identity + X25519 ECDH + HKDF + AES-256-GCM).
- **Password protection** — Argon2id-derived key wraps the manifest and the
  swarm content key; passwords are never stored or logged.
- **Parallel piece scheduler** — rarest-first allocation, per-source leases,
  endgame duplicate requests, per-piece SHA-256 verification before assembly.
- **Multiple front-ends on one engine** — CLI (`locksmith`), TUI
  (`locksmith tui`), GUI backend crate (`locksmith-client-gui-lib`), and a
  headless server with an authenticated admin API (`locksmith-core`).
- **Peer discovery** — LAN multicast beacons, HTTP trackers (bencode
  announce/scrape), peer exchange (PEX), and a minimal Kademlia DHT.

## Quick start

```sh
cargo build --release

# create a swarm
./target/release/locksmith create --name docs ./guide.pdf --encrypt --sign \
    --http https://mirror.example.com/files/{path} -o guide.smith

# seed it (files must sit next to the manifest or pass --path)
./target/release/locksmith seed guide.smith

# download it elsewhere
./target/release/locksmith download guide.smith -d ./out

# inspect / verify / unlock
./target/release/locksmith inspect guide.smith
./target/release/locksmith verify guide.smith --path ./out/docs
./target/release/locksmith unlock protected.smith
```

Headless server:

```sh
./target/release/locksmith-core --api-addr 127.0.0.1:7845
# admin API: GET /health (open), everything else needs `Authorization: Bearer <token>`
```

Local demo site (no deployment):

```sh
./target/release/locksmith-demo   # http://127.0.0.1:8080
```

## Repository layout

- `crates/` — workspace libraries (`locksmith-{crypto,protocol,manifest,
  storage,http,scheduler,peer,engine,discovery,dht,tracker,pex,config,api,
  core,client-cli,client-tui,client-gui-lib}`)
- `apps/` — binaries: `locksmith` (CLI/TUI), `locksmith-core` (server),
  `locksmith-demo` (demo site)
- `integration-tests/` — engine-level E2E tests (HTTP mirror, P2P seed,
  password-protected swarm, lifecycle)
- `docs/` — architecture, protocol, security, configuration

## Status & known limitations

See [docs/STATUS.md](docs/STATUS.md) for an honest accounting of what is
implemented and what is not (e.g. QUIC transport is specified but not yet
implemented; TCP+TLS 1.3 is the production transport).
