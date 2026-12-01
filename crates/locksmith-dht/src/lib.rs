//! locksmith-dht: a minimal Kademlia DHT for swarm peer discovery.
//!
//! 256-bit node IDs (SHA-256 of the node's Ed25519 public key), XOR metric,
//! k-buckets (k=8), iterative `find_node` / `get_peers` lookups (alpha=3),
//! and `announce_peer` to publish `(info_hash=swarm_id, addr, port)` records.
//!
//! Wire protocol: newline-free JSON datagrams over UDP. Messages:
//!   ping / pong, find_node -> {nodes}, get_peers -> {peers, nodes},
//!   announce_peer (stored locally, gossiped via subsequent get_peers).
//! This is intentionally simple: no persistence, no replication beyond the
//! responding node's own peer store.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use dashmap::DashMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::debug;

pub const K: usize = 8;
pub const ALPHA: usize = 3;
pub const ID_BITS: usize = 256;
const RPC_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ROUNDS: usize = 8;

/// Derive a 256-bit DHT node id from an Ed25519 public key (hex or raw).
pub fn node_id_from_pubkey(pubkey_hex: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pubkey_hex.as_bytes());
    h.finalize().into()
}

/// XOR distance between two ids.
pub fn xor(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn cmp_dist(target: &[u8; 32], a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    xor(target, a).cmp(&xor(target, b))
}

/// A node on the DHT.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DhtNode {
    /// hex-encoded 32-byte id
    pub node_id: String,
    pub addr: String,
}

impl DhtNode {
    pub fn id_bytes(&self) -> Option<[u8; 32]> {
        hex_to_32(&self.node_id)
    }
    pub fn socket(&self) -> Option<SocketAddr> {
        self.addr.parse().ok()
    }
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// A stored peer record for an info_hash (swarm).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtPeer {
    pub node_id: String,
    pub addr: String,
    pub port: u16,
    pub ts: i64,
}

// ---------- wire messages ----------

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum Msg {
    Ping {
        node_id: String,
    },
    Pong {
        node_id: String,
    },
    FindNode {
        node_id: String,
        target: String,
    },
    FindNodeResp {
        nodes: Vec<DhtNode>,
    },
    GetPeers {
        node_id: String,
        info_hash: String,
    },
    GetPeersResp {
        peers: Vec<DhtPeer>,
        nodes: Vec<DhtNode>,
    },
    AnnouncePeer {
        node_id: String,
        info_hash: String,
        peer: DhtPeer,
    },
    Error {
        reason: String,
    },
}

// ---------- routing table ----------

struct Bucket {
    nodes: VecDeque<DhtNode>, // most-recent at back
}

impl Bucket {
    fn new() -> Self {
        Bucket {
            nodes: VecDeque::new(),
        }
    }
}

/// Kademlia routing table.
pub struct RoutingTable {
    /// our id bytes
    pub my_id: [u8; 32],
    /// 256 buckets; bucket i covers ids whose first differing bit from ours is i
    buckets: Vec<Bucket>,
}

impl RoutingTable {
    pub fn new(my_id: [u8; 32]) -> Self {
        RoutingTable {
            my_id,
            buckets: (0..ID_BITS).map(|_| Bucket::new()).collect(),
        }
    }

    fn bucket_index(&self, id: &[u8; 32]) -> usize {
        for (i, (a, b)) in self.my_id.iter().zip(id.iter()).enumerate() {
            let x = a ^ b;
            if x != 0 {
                return i * 8 + (7 - x.leading_zeros() as usize);
            }
        }
        ID_BITS - 1
    }

    /// Insert or refresh a node.
    pub fn insert(&mut self, node: DhtNode) {
        if node.node_id == hex32(&self.my_id) {
            return;
        }
        let Some(id) = node.id_bytes() else { return };
        let idx = self.bucket_index(&id);
        let b = &mut self.buckets[idx];
        if let Some(pos) = b.nodes.iter().position(|n| n.node_id == node.node_id) {
            b.nodes.remove(pos);
        }
        b.nodes.push_back(node);
        while b.nodes.len() > K {
            b.nodes.pop_front();
        }
    }

    /// k closest known nodes to `target`, sorted by distance.
    pub fn closest(&self, target: &[u8; 32], k: usize) -> Vec<DhtNode> {
        let mut all: Vec<DhtNode> = self
            .buckets
            .iter()
            .flat_map(|b| b.nodes.iter().cloned())
            .collect();
        all.sort_by(|a, b| {
            let (ia, ib) = (a.id_bytes(), b.id_bytes());
            match (ia, ib) {
                (Some(x), Some(y)) => cmp_dist(target, &x, &y),
                _ => std::cmp::Ordering::Equal,
            }
        });
        all.truncate(k);
        all
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(|b| b.nodes.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------- DHT node ----------

/// Events emitted by the DHT for the engine to consume.
#[derive(Debug)]
pub enum DhtEvent {
    /// Peers found for an info_hash (swarm_id).
    Peers {
        info_hash: String,
        peers: Vec<DhtPeer>,
    },
}

/// On-disk snapshot for DHT persistence.
#[derive(Debug, Serialize, Deserialize, Default)]
struct DhtSnapshot {
    nodes: Vec<DhtNode>,
    peers: std::collections::HashMap<String, Vec<DhtPeer>>,
}

/// A running DHT node.
pub struct Dht {
    socket: Arc<UdpSocket>,
    my_id_hex: String,
    routing: Arc<RwLock<RoutingTable>>,
    /// info_hash -> peers we stored via announce_peer
    peer_store: Arc<DashMap<String, Vec<DhtPeer>>>,
    pending: Arc<DashMap<String, tokio::sync::oneshot::Sender<Msg>>>,
    event_tx: mpsc::UnboundedSender<DhtEvent>,
    /// Optional path for periodic state snapshots (routing + peer store).
    persist_path: Option<std::path::PathBuf>,
}

impl Dht {
    /// Bind a UDP socket and start serving. `pubkey_hex` seeds our node id.
    pub async fn start(
        listen: SocketAddr,
        pubkey_hex: &str,
        persist_path: Option<std::path::PathBuf>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<DhtEvent>)> {
        let socket = UdpSocket::bind(listen).await?;
        let my_id = node_id_from_pubkey(pubkey_hex);
        let my_id_hex = hex32(&my_id);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let routing = Arc::new(RwLock::new(RoutingTable::new(my_id)));
        let peer_store: Arc<DashMap<String, Vec<DhtPeer>>> = Arc::new(DashMap::new());
        if let Some(path) = &persist_path {
            if let Ok(bytes) = std::fs::read(path) {
                if let Ok(snap) = serde_json::from_slice::<DhtSnapshot>(&bytes) {
                    for n in snap.nodes {
                        routing.write().insert(n);
                    }
                    for (k, v) in snap.peers {
                        peer_store.insert(k, v);
                    }
                }
            }
        }
        let dht = Dht {
            socket: Arc::new(socket),
            my_id_hex,
            routing,
            peer_store,
            pending: Arc::new(DashMap::new()),
            event_tx,
            persist_path,
        };
        dht.spawn_loop();
        dht.spawn_persister();
        Ok((dht, event_rx))
    }

    fn spawn_persister(&self) {
        if self.persist_path.is_none() {
            return;
        }
        // Safety: we only need the fields, clone them into the task.
        let routing = self.routing.clone();
        let peer_store = self.peer_store.clone();
        let path = self.persist_path.clone().unwrap();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                iv.tick().await;
                let nodes: Vec<DhtNode> = {
                    let r = routing.read();
                    r.buckets
                        .iter()
                        .flat_map(|b| b.nodes.iter().cloned())
                        .collect()
                };
                let peers: std::collections::HashMap<String, Vec<DhtPeer>> = peer_store
                    .iter()
                    .map(|e| (e.key().clone(), e.value().clone()))
                    .collect();
                let snap = DhtSnapshot { nodes, peers };
                if let Ok(bytes) = serde_json::to_vec(&snap) {
                    let tmp = path.with_extension("tmp");
                    if std::fs::write(&tmp, &bytes).is_ok() {
                        let _ = std::fs::rename(&tmp, &path);
                    }
                }
            }
        });
    }

    pub fn node_id(&self) -> &str {
        &self.my_id_hex
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.socket
            .local_addr()
            .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap())
    }

    pub fn routing_len(&self) -> usize {
        self.routing.read().len()
    }

    fn spawn_loop(&self) {
        let socket = self.socket.clone();
        let routing = self.routing.clone();
        let peer_store = self.peer_store.clone();
        let pending = self.pending.clone();
        let event_tx = self.event_tx.clone();
        let my_id_hex = self.my_id_hex.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let sock = socket.clone();
                let Ok((n, src)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let Ok(msg) = serde_json::from_slice::<Msg>(&buf[..n]) else {
                    continue;
                };
                let routing = routing.clone();
                let peer_store = peer_store.clone();
                let pending = pending.clone();
                let event_tx = event_tx.clone();
                let my_id_hex = my_id_hex.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_message(
                        &sock,
                        &routing,
                        &peer_store,
                        &pending,
                        &event_tx,
                        &my_id_hex,
                        src,
                        msg,
                    )
                    .await
                    {
                        debug!(error=%e, "dht message error");
                    }
                });
            }
        });
    }

    async fn rpc(&self, addr: SocketAddr, msg: &Msg, expect: fn(&Msg) -> bool) -> Result<Msg> {
        let id = uuid::Uuid::new_v4().to_string();
        // We match responses by content, not correlation id — protocol is
        // simple enough that a late response to an old query is harmless
        // because lookups dedupe by node id.
        let (tx, rx) = tokio::sync::oneshot::channel();
        // register under a synthetic key — for simplicity, timeouts only
        let key = format!("{}:{}", addr, id);
        self.pending.insert(key.clone(), tx);
        let data = serde_json::to_vec(msg)?;
        self.socket.send_to(&data, addr).await?;
        match tokio::time::timeout(RPC_TIMEOUT, rx).await {
            Ok(Ok(m)) if expect(&m) => {
                self.pending.remove(&key);
                Ok(m)
            }
            Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
                self.pending.remove(&key);
                // Evict the unresponsive node: it stays out of future
                // lookups until rediscovered via gossip.
                self.evict_by_addr(addr);
                anyhow::bail!("rpc timeout")
            }
        }
    }

    /// Remove any routing-table node whose socket address matches `addr`.
    fn evict_by_addr(&self, addr: SocketAddr) {
        let mut rt = self.routing.write();
        for b in rt.buckets.iter_mut() {
            b.nodes.retain(|n| n.socket() != Some(addr));
        }
    }

    /// Iterative find_node: returns up to `k` closest nodes to `target`.
    pub async fn find_node(&self, target_hex: &str) -> Result<Vec<DhtNode>> {
        let Some(target) = hex_to_32(target_hex) else {
            anyhow::bail!("bad target id");
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut frontier: Vec<DhtNode> = self.routing.read().closest(&target, ALPHA * 2);
        let mut result: Vec<DhtNode> = Vec::new();
        for _ in 0..MAX_ROUNDS {
            frontier.retain(|n| seen.insert(n.node_id.clone()));
            if frontier.is_empty() {
                break;
            }
            // pick alpha unqueried closest
            let batch: Vec<DhtNode> = frontier
                .iter()
                .filter(|n| !seen.contains(&format!("q{}", n.node_id)))
                .take(ALPHA)
                .cloned()
                .collect();
            if batch.is_empty() {
                break;
            }
            for n in &batch {
                seen.insert(format!("q{}", n.node_id));
                if let Some(addr) = n.socket() {
                    if let Ok(Msg::FindNodeResp { nodes }) = self
                        .rpc(
                            addr,
                            &Msg::FindNode {
                                node_id: self.my_id_hex.clone(),
                                target: target_hex.to_string(),
                            },
                            |m| matches!(m, Msg::FindNodeResp { .. }),
                        )
                        .await
                    {
                        for nn in nodes {
                            self.routing.write().insert(nn.clone());
                            result.push(nn);
                        }
                    }
                }
            }
            result.sort_by(|a, b| {
                let (ia, ib) = (a.id_bytes(), b.id_bytes());
                match (ia, ib) {
                    (Some(x), Some(y)) => cmp_dist(&target, &x, &y),
                    _ => std::cmp::Ordering::Equal,
                }
            });
            result.dedup_by(|a, b| a.node_id == b.node_id);
            result.truncate(K);
            frontier = self.routing.read().closest(&target, ALPHA * 2);
        }
        Ok(result)
    }

    /// Iterative get_peers for `info_hash` (hex swarm id or raw string hashed).
    /// Emits a DhtEvent::Peers when done.
    pub async fn get_peers(&self, info_hash_hex: &str) {
        let hash = if info_hash_hex.len() == 64 {
            info_hash_hex.to_string()
        } else {
            hex32(&Sha256::digest(info_hash_hex.as_bytes()).into())
        };
        // local store first
        if let Some(peers) = self.peer_store.get(&hash) {
            if !peers.is_empty() {
                let _ = self.event_tx.send(DhtEvent::Peers {
                    info_hash: info_hash_hex.to_string(),
                    peers: peers.clone(),
                });
            }
        }
        // iterative lookup over closest nodes to the info_hash
        let target = match hex_to_32(&hash) {
            Some(t) => t,
            None => return,
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut all_peers: Vec<DhtPeer> = Vec::new();
        let mut frontier = self.routing.read().closest(&target, ALPHA * 2);
        for _ in 0..MAX_ROUNDS {
            frontier.retain(|n| seen.insert(n.node_id.clone()));
            if frontier.is_empty() {
                break;
            }
            let batch: Vec<DhtNode> = frontier.iter().take(ALPHA).cloned().collect();
            if batch.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for n in batch {
                seen.insert(format!("q{}", n.node_id));
                if let Some(addr) = n.socket() {
                    if let Ok(Msg::GetPeersResp { peers, nodes }) = self
                        .rpc(
                            addr,
                            &Msg::GetPeers {
                                node_id: self.my_id_hex.clone(),
                                info_hash: hash.clone(),
                            },
                            |m| matches!(m, Msg::GetPeersResp { .. }),
                        )
                        .await
                    {
                        all_peers.extend(peers);
                        next.extend(nodes);
                    }
                }
            }
            for nn in next {
                self.routing.write().insert(nn.clone());
            }
            frontier = self.routing.read().closest(&target, ALPHA * 2);
        }
        // dedupe
        let mut uniq = HashSet::new();
        all_peers.retain(|p| uniq.insert(p.addr.clone()));
        let _ = self.event_tx.send(DhtEvent::Peers {
            info_hash: info_hash_hex.to_string(),
            peers: all_peers,
        });
    }

    /// Announce ourselves as a peer for `info_hash` to the K closest nodes.
    pub async fn announce_peer(&self, info_hash_hex: &str, listen: SocketAddr) {
        let hash = if info_hash_hex.len() == 64 {
            info_hash_hex.to_string()
        } else {
            hex32(&Sha256::digest(info_hash_hex.as_bytes()).into())
        };
        let peer = DhtPeer {
            node_id: self.my_id_hex.clone(),
            addr: listen.ip().to_string(),
            port: listen.port(),
            ts: chrono::Utc::now().timestamp(),
        };
        // store locally
        self.peer_store
            .entry(hash.clone())
            .or_default()
            .push(peer.clone());
        // send to closest nodes
        let target = match hex_to_32(&hash) {
            Some(t) => t,
            None => return,
        };
        let nodes = self.routing.read().closest(&target, K);
        for n in nodes {
            if let Some(addr) = n.socket() {
                let msg = Msg::AnnouncePeer {
                    node_id: self.my_id_hex.clone(),
                    info_hash: hash.clone(),
                    peer: peer.clone(),
                };
                let data = match serde_json::to_vec(&msg) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                let _ = self.socket.send_to(&data, addr).await;
            }
        }
    }

    /// Bootstrap with known nodes (addr strings "ip:port" or DhtNode list).
    /// Sends ping to each; responders get inserted into the routing table.
    pub async fn bootstrap(&self, addrs: &[String]) {
        for a in addrs {
            if let Ok(addr) = a.parse::<SocketAddr>() {
                let msg = Msg::Ping {
                    node_id: self.my_id_hex.clone(),
                };
                if let Ok(data) = serde_json::to_vec(&msg) {
                    let _ = self.socket.send_to(&data, addr).await;
                }
            }
        }
    }
}

/// Handle one inbound datagram.
#[allow(clippy::too_many_arguments)]
async fn handle_message(
    socket: &Arc<UdpSocket>,
    routing: &Arc<RwLock<RoutingTable>>,
    peer_store: &Arc<DashMap<String, Vec<DhtPeer>>>,
    pending: &Arc<DashMap<String, tokio::sync::oneshot::Sender<Msg>>>,
    _event_tx: &mpsc::UnboundedSender<DhtEvent>,
    my_id_hex: &str,
    src: SocketAddr,
    msg: Msg,
) -> Result<()> {
    // Learn sender if it told us its node_id.
    let sender_id = match &msg {
        Msg::Ping { node_id }
        | Msg::Pong { node_id }
        | Msg::FindNode { node_id, .. }
        | Msg::GetPeers { node_id, .. }
        | Msg::AnnouncePeer { node_id, .. } => Some(node_id.clone()),
        _ => None,
    };
    if let Some(nid) = sender_id {
        if let Some(id) = hex_to_32(&nid) {
            routing.write().insert(DhtNode {
                node_id: nid,
                addr: src.to_string(),
            });
            let _ = id;
        }
    }

    let reply = match msg {
        Msg::Ping { .. } => Some(Msg::Pong {
            node_id: my_id_hex.to_string(),
        }),
        Msg::FindNode { target, .. } => {
            let t = hex_to_32(&target).unwrap_or([0u8; 32]);
            let nodes = routing.read().closest(&t, K);
            Some(Msg::FindNodeResp { nodes })
        }
        Msg::GetPeers { info_hash, .. } => {
            let peers = peer_store
                .get(&info_hash)
                .map(|v| v.clone())
                .unwrap_or_default();
            let t = hex_to_32(&info_hash).unwrap_or([0u8; 32]);
            let nodes = routing.read().closest(&t, K);
            Some(Msg::GetPeersResp { peers, nodes })
        }
        Msg::AnnouncePeer {
            info_hash, peer, ..
        } => {
            // Bound stored peers per info_hash and dedupe by addr:port so
            // floods can't grow memory unboundedly.
            let mut entry = peer_store.entry(info_hash).or_default();
            if !entry
                .iter()
                .any(|p| p.addr == peer.addr && p.port == peer.port)
            {
                entry.push(peer);
            }
            if entry.len() > 100 {
                entry.remove(0);
            }
            None
        }
        Msg::Pong { .. } | Msg::FindNodeResp { .. } | Msg::GetPeersResp { .. } => {
            // response: deliver to a pending rpc waiter for this addr.
            let prefix = format!("{src}:");
            let key = pending
                .iter()
                .find(|e| e.key().starts_with(&prefix))
                .map(|e| e.key().clone());
            if let Some(k) = key {
                if let Some((_, tx)) = pending.remove(&k) {
                    let _ = tx.send(msg);
                }
            }
            None
        }
        Msg::Error { .. } => None,
    };

    if let Some(r) = reply {
        if let Ok(data) = serde_json::to_vec(&r) {
            socket.send_to(&data, src).await?;
        }
    }
    Ok(())
}

/// Spawn a background task that periodically re-announces all local swarms.
/// `swarm_provider` returns (info_hash_hex, listen_addr) pairs.
pub fn spawn_announcer<F, Fut>(dht: Arc<Dht>, interval: Duration, mut provider: F)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Vec<(String, SocketAddr)>> + Send,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            for (ih, addr) in provider().await {
                dht.announce_peer(&ih, addr).await;
            }
        }
    });
}
