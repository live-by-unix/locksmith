# Protocol

## Framing

Every message on a peer connection is a frame:

```
[u32 BE length][u8 type][payload(length-1 bytes)]
```

`MAX_FRAME_LEN` = 64 MiB. Binary piece payloads use type `PIECE` with body
`[u32 file_index][u64 piece_index][piece bytes]`; all control messages are
JSON under their own type bytes (see `locksmith-protocol`).

## Handshake & session crypto

1. TCP connect → TLS 1.3 (self-signed server cert, TOFU; real auth is at the
   protocol layer). QUIC is specified as an alternative transport but is
   **not yet implemented** — TCP+TLS is the only transport.
2. `Hello` exchange: protocol version, capabilities bitfield
   (`CAP_SESSION_ENCRYPTION`, `CAP_PEX`, …), Ed25519 public key.
3. X25519 ephemeral key exchange → HKDF → `SessionKeys`; when both sides
   advertise `CAP_SESSION_ENCRYPTION`, all subsequent frames are AES-256-GCM
   encrypted (`nonce||ciphertext||tag`).
4. `Auth` message: swarm id + access proof — public swarms need nothing,
   password swarms prove knowledge of the password-derived key,
   restricted swarms require an Ed25519 signature from an allow-listed key.
   Server replies `AuthResult`; rejection closes the session.
5. `Bitfield` per swarm file (LSB-first piece availability), then
   `Have`/`Request`/`Piece`/`Cancel`/`Pex` traffic.

## Piece integrity

- `piece_hash(piece)` = SHA-256(`"locksmith/piece/v1\0" || piece)` — domain
  separated so piece hashes can't be confused with file hashes.
- `file_hash` = plain SHA-256 of the whole file.
- Manifest binds `piece_hashes[]` + `merkle_root` per file; the manifest
  itself may carry an Ed25519 `signature` over canonical JSON.

## Content encryption (optional, per swarm)

When `manifest.encryption.enabled`, a random AES-256 key is wrapped by the
swarm password (Argon2id → KEK → AES-GCM envelope) and stored as
`wrapped_key_b64`. Seeds unwrap it; leechers derive it from the password.
Pieces are encrypted with an AAD binding `(swarm_id, file_index,
piece_index)` before hitting the wire, so ciphertext is swarm- and
position-bound. Transport encryption is always on top.

## Access modes

`public` — anyone may join. `password` — must know the swarm password.
`restricted` — must hold an Ed25519 key in `allowed_keys` (and sign the
auth challenge).

## Discovery protocols

- **LAN**: JSON beacon datagrams to `239.77.77.77:7846`, magic `LSM1`,
  ~10 s interval, TTL 1.
- **Tracker**: GET `<tracker>?info_hash=<hex swarm>&peer_id=<node>&port=…
  &uploaded=&downloaded=&left=&compact=1&event=…`; bencoded response
  `{interval, peers: <6-byte compact records>}`.
- **DHT**: JSON-over-UDP Kademlia — `ping/pong`, `find_node`, `get_peers`,
  `announce_peer`; node id = SHA-256(ed25519 pubkey); k=8, α=3, 256-bit XOR.
