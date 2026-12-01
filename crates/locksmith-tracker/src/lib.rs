//! locksmith-tracker: HTTP(S) tracker client (announce/scrape) speaking the
//! standard BitTorrent-style bencoded tracker protocol, plus helpers to run
//! a minimal tracker server for tests/self-hosting.
//!
//! Announce params: info_hash = swarm_id bytes, peer_id = node_id bytes,
//! port, event started|completed|stopped, left bytes. The response is a
//! bencoded dict `{interval, min interval, peers: <compact>}` where compact
//! peers are 6-byte `ipv4:port` records (IPv4 only; IPv6 peers are ignored).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// A peer announced by a tracker.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TrackerPeer {
    pub node_id: String,
    pub addr: String,
}

#[derive(Debug, Clone)]
pub struct AnnounceResult {
    pub interval: Duration,
    pub peers: Vec<TrackerPeer>,
}

/// Minimal bencode value.
#[derive(Debug, Clone, PartialEq)]
enum BVal {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BVal>),
    Dict(HashMap<Vec<u8>, BVal>),
}

struct BDec<'a>(&'a [u8], usize);

impl<'a> BDec<'a> {
    fn parse(&mut self) -> Result<BVal> {
        match *self.0.get(self.1).context("eof")? {
            b'i' => {
                self.1 += 1;
                let end = self.0[self.1..]
                    .iter()
                    .position(|&c| c == b'e')
                    .context("bad int")?
                    + self.1;
                let v: i64 = std::str::from_utf8(&self.0[self.1..end])?.parse()?;
                self.1 = end + 1;
                Ok(BVal::Int(v))
            }
            b'l' => {
                self.1 += 1;
                let mut items = Vec::new();
                while self.0[self.1] != b'e' {
                    items.push(self.parse()?);
                }
                self.1 += 1;
                Ok(BVal::List(items))
            }
            b'd' => {
                self.1 += 1;
                let mut map = HashMap::new();
                while self.0[self.1] != b'e' {
                    let k = self.parse()?;
                    let v = self.parse()?;
                    if let BVal::Bytes(kb) = k {
                        map.insert(kb, v);
                    }
                }
                self.1 += 1;
                Ok(BVal::Dict(map))
            }
            c if c.is_ascii_digit() => {
                let colon = self.0[self.1..]
                    .iter()
                    .position(|&c| c == b':')
                    .context("bad bytes")?
                    + self.1;
                let len: usize = std::str::from_utf8(&self.0[self.1..colon])?.parse()?;
                self.1 = colon + 1;
                let end = self.1 + len;
                let v = self.0[self.1..end].to_vec();
                self.1 = end;
                Ok(BVal::Bytes(v))
            }
            _ => anyhow::bail!("bad bencode"),
        }
    }
}

fn bdecode(data: &[u8]) -> Result<BVal> {
    let mut d = BDec(data, 0);
    d.parse()
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A tracker client for one (or more) tracker URLs.
pub struct TrackerClient {
    client: reqwest::Client,
    /// swarm_id hex -> peers announced for that swarm.
    peers: parking_lot::RwLock<HashMap<String, Vec<TrackerPeer>>>,
}

impl TrackerClient {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()?,
            peers: parking_lot::RwLock::new(HashMap::new()),
        })
    }

    /// Announce to `url` for `swarm_id`. Returns peers other than ourselves.
    #[allow(clippy::too_many_arguments)]
    pub async fn announce(
        &self,
        url: &str,
        swarm_id: &str,
        node_id: &str,
        listen_addr: SocketAddr,
        event: &str,
        downloaded: u64,
        left: u64,
    ) -> Result<AnnounceResult> {
        let info_hash = hex_encode_bytes(swarm_id.as_bytes());
        let peer_id = node_id.chars().take(20).collect::<String>();
        let query = format!(
            "info_hash={}&peer_id={}&port={}&uploaded=0&downloaded={}&left={}&compact=1&event={}&numwant=50",
            urlencode(&info_hash),
            urlencode(&peer_id),
            listen_addr.port(),
            downloaded,
            left,
            urlencode(event),
        );
        let sep = if url.contains('?') { '&' } else { '?' };
        let full = format!("{url}{sep}{query}");
        let resp = self.client.get(&full).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("tracker HTTP {}", resp.status());
        }
        let body = resp.bytes().await?;
        let val = bdecode(&body).context("bad tracker response")?;
        let BVal::Dict(map) = val else {
            anyhow::bail!("tracker response not a dict");
        };
        let interval = map
            .get(b"interval".as_slice())
            .and_then(|v| match v {
                BVal::Int(i) => Some(Duration::from_secs(*i as u64)),
                _ => None,
            })
            .unwrap_or(Duration::from_secs(1800));
        let mut peers = Vec::new();
        if let Some(BVal::Bytes(pb)) = map.get(&b"peers"[..]) {
            // compact peers: 6 bytes each ipv4+port
            for chunk in pb.chunks_exact(6) {
                let ip = std::net::Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                let port = u16::from_be_bytes([chunk[4], chunk[5]]);
                let addr: SocketAddr = format!("{ip}:{port}").parse()?;
                // we don't know peer node_id from compact format; use addr as id
                peers.push(TrackerPeer {
                    node_id: format!("trk-{ip}-{port}"),
                    addr: addr.to_string(),
                });
            }
        }
        // also accept dict-style peer lists (some trackers)
        if let Some(BVal::List(list)) = map.get(&b"peers"[..]) {
            for p in list {
                if let BVal::Dict(pd) = p {
                    let ip = pd.get(&b"ip"[..]).and_then(|v| match v {
                        BVal::Bytes(b) => Some(b.clone()),
                        _ => None,
                    });
                    let port = pd.get(&b"port"[..]).and_then(|v| match v {
                        BVal::Int(i) => Some(*i as u16),
                        _ => None,
                    });
                    if let (Some(ip), Some(port)) = (ip, port) {
                        let addr = format!("{}:{port}", String::from_utf8_lossy(&ip));
                        peers.push(TrackerPeer {
                            node_id: format!("trk-{addr}"),
                            addr,
                        });
                    }
                }
            }
        }
        // remember for swarm
        self.peers
            .write()
            .entry(swarm_id.to_string())
            .or_default()
            .extend(peers.clone());
        Ok(AnnounceResult { interval, peers })
    }

    /// Peers last announced for a swarm.
    pub fn peers_for(&self, swarm_id: &str) -> Vec<TrackerPeer> {
        self.peers.read().get(swarm_id).cloned().unwrap_or_default()
    }

    /// Announce lifecycle helper: announces started, then completed on drop of
    /// the guard? Keep it simple — caller drives events.
    pub async fn announce_lifecycle(
        &self,
        urls: &[String],
        swarm_id: &str,
        node_id: &str,
        listen_addr: SocketAddr,
        downloaded: u64,
        left: u64,
    ) -> Vec<TrackerPeer> {
        let mut all = Vec::new();
        for url in urls {
            match self
                .announce(
                    url,
                    swarm_id,
                    node_id,
                    listen_addr,
                    "started",
                    downloaded,
                    left,
                )
                .await
            {
                Ok(r) => {
                    debug!(%url, peers=r.peers.len(), "tracker announce ok");
                    all.extend(r.peers);
                }
                Err(e) => warn!(%url, error=%e, "tracker announce failed"),
            }
        }
        all
    }
}

fn hex_encode_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------- minimal tracker server (for tests / self-hosting) ----------

/// In-memory tracker state: swarm -> (peer_id -> peer info).
#[derive(Default)]
pub struct TrackerState {
    pub swarms: parking_lot::RwLock<HashMap<String, HashMap<String, TrackerPeerInfo>>>,
}

#[derive(Debug, Clone)]
pub struct TrackerPeerInfo {
    pub node_id: String,
    pub addr: String,
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
    pub event: String,
    pub last_seen: chrono::DateTime<chrono::Utc>,
}

/// Serve a minimal bencoded tracker on `addr`. Returns when the server stops.
pub async fn serve(state: std::sync::Arc<TrackerState>, addr: SocketAddr) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = vec![0u8; 65536];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = handle_tracker_request(&st, &req);
            let mut s = stream;
            let _ = s.write_all(resp.as_bytes()).await;
        });
    }
}

fn handle_tracker_request(state: &TrackerState, req: &str) -> String {
    // parse query string from request line
    let path = req.split_whitespace().nth(1).unwrap_or("/");
    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let params: HashMap<String, String> = query
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((urldecode(k), urldecode(v)))
        })
        .collect();
    let info_hash = params.get("info_hash").cloned().unwrap_or_default();
    let peer_id = params.get("peer_id").cloned().unwrap_or_default();
    let event = params
        .get("event")
        .cloned()
        .unwrap_or_else(|| "none".into());

    {
        let mut swarms = state.swarms.write();
        let peers = swarms.entry(info_hash.clone()).or_default();
        if event == "stopped" {
            peers.remove(&peer_id);
        } else {
            let port: u16 = params.get("port").and_then(|p| p.parse().ok()).unwrap_or(0);
            let ip = params
                .get("ip")
                .cloned()
                .unwrap_or_else(|| "127.0.0.1".into());
            peers.insert(
                peer_id.clone(),
                TrackerPeerInfo {
                    node_id: peer_id.clone(),
                    addr: format!("{ip}:{port}"),
                    port,
                    uploaded: params
                        .get("uploaded")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    downloaded: params
                        .get("downloaded")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    left: params.get("left").and_then(|v| v.parse().ok()).unwrap_or(0),
                    event: event.clone(),
                    last_seen: chrono::Utc::now(),
                },
            );
        }
    }

    // compact peers: exclude self
    let mut out = Vec::new();
    {
        let swarms = state.swarms.read();
        if let Some(peers) = swarms.get(&info_hash) {
            for (pid, p) in peers {
                if *pid == peer_id {
                    continue;
                }
                if let Ok(sa) = p.addr.parse::<SocketAddr>() {
                    if let std::net::IpAddr::V4(v4) = sa.ip() {
                        out.extend_from_slice(&v4.octets());
                        out.extend_from_slice(&sa.port().to_be_bytes());
                    }
                }
            }
        }
    }
    let peers_b = BVal::Bytes(out);
    let dict = BVal::Dict(HashMap::from([
        (b"interval".to_vec(), BVal::Int(1800)),
        (b"min interval".to_vec(), BVal::Int(300)),
        (b"peers".to_vec(), peers_b),
    ]));
    bencode(&dict)
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let h = u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'%');
                out.push(h);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn bencode(v: &BVal) -> String {
    match v {
        BVal::Int(i) => format!("i{i}e"),
        BVal::Bytes(b) => format!("{}:{}", b.len(), String::from_utf8_lossy(b)),
        BVal::List(items) => {
            let inner: String = items.iter().map(bencode).collect();
            format!("l{inner}e")
        }
        BVal::Dict(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort();
            let inner: String = keys
                .iter()
                .map(|k| format!("{}:{}", k.len(), String::from_utf8_lossy(k)) + &bencode(&map[*k]))
                .collect();
            format!("d{inner}e")
        }
    }
}
