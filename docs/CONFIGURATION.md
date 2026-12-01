# Configuration

`locksmith.toml` (default `~/.locksmith/locksmith.toml`, override with
`--config` or `$LOCKSMITH_CONFIG`). All fields have defaults; `LOCKSMITH_*`
env vars override the common ones.

```toml
[general]
data_directory = "~/.locksmith/data"
piece_size = 1048576          # 1 MiB; manifest-valid range 256 KiB–64 MiB
download_dir = "~/Downloads/locksmith"
max_downloads = 8
verify_signatures = true

[network]
listen_enabled = true
listen_addr = "0.0.0.0:7844"
tcp_tls_enabled = true
quic_enabled = false          # reserved; QUIC not implemented
tcp_fallback_enabled = true
lan_discovery_enabled = true
dht_enabled = true
pex_enabled = true
tracker_enabled = true
dht_bootstrap = ["router.bittorrent.com:6881"]
trackers = []
known_peers = []

[network.limits]
max_connections = 200
max_requests_per_peer = 4

[bandwidth]
download_limit = 0            # bytes/sec, 0 = unlimited
upload_limit = 0

[security]
verify_signatures = true
min_piece_size = 262144

[storage]
database = "locksmith.db"

[scheduler]
endgame_threshold = 4         # remaining pieces that trigger duplicate fetch
lease_secs = 60               # piece lease before reassignment
rarest_first = true
```

## Env overrides

`LOCKSMITH_CONFIG`, `LOCKSMITH_DATA_DIR` (via `--data-dir`),
`LOCKSMITH_PASSWORD` (swarm password for download/seed — preferred over
CLI flags for secrets), `LOCKSMITH_DHT`, `LOCKSMITH_LAN_DISCOVERY`.

## CLI surface

`locksmith create|download|seed|unseed|inspect|verify|unlock|sign|status|
peers|config|pause|resume|cancel|remove|search|tui|version` — see
`locksmith --help`. `--json` gives machine-readable output on most commands.
