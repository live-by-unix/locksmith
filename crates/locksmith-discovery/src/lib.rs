//! locksmith-discovery: LAN peer discovery via UDP multicast beacons.
//!
//! Nodes periodically announce `{node_id, listen_addr, swarms}` to a well-known
//! multicast group and listen for announcements from peers on the same LAN.
//! Discovered peers are returned as `DiscoveryEvent`s for the engine to connect.

use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Well-known multicast group/port for LAN discovery (IPv4).
pub const MULTICAST_ADDR: &str = "239.77.77.77:7846";
/// IPv6 link-local multicast equivalent.
pub const MULTICAST_ADDR_V6: &str = "[ff02::77:46]:7846";
const BEACON_INTERVAL: Duration = Duration::from_secs(10);
const GROUP_TTL: u32 = 1; // link-local only

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Beacon {
    /// Protocol magic + version.
    pub magic: u32,
    pub node_id: String,
    /// "ip:port" this node accepts P2P connections on.
    pub listen: String,
    /// Swarm ids this node seeds or is interested in.
    #[serde(default)]
    pub swarms: Vec<String>,
    /// Unix timestamp seconds.
    pub ts: i64,
    /// Ed25519 public key (hex) of the announcing node.
    #[serde(default)]
    pub pubkey: String,
    /// Ed25519 signature (hex) over `signing_payload`.
    #[serde(default)]
    pub sig: String,
}

/// Canonical bytes covered by the beacon signature.
pub fn beacon_payload(b: &Beacon) -> Vec<u8> {
    format!(
        "LSM1|{}|{}|{}|{}",
        b.node_id,
        b.listen,
        b.swarms.join(","),
        b.ts
    )
    .into_bytes()
}

pub const BEACON_MAGIC: u32 = 0x4c53_4d31; // "LSM1"

#[derive(Debug, Clone)]
pub enum DiscoveryEvent {
    /// A peer announced itself on the LAN.
    Peer {
        node_id: String,
        addr: SocketAddr,
        swarms: Vec<String>,
    },
    /// Our own beacon failed to send.
    SendFailed(String),
}

/// Start LAN discovery. Returns a receiver of peer announcements.
/// `local_swarms` is a closure returning the swarm ids we currently serve —
/// call `LanDiscovery::update_swarms` instead for dynamic updates.
pub async fn start(
    node_id: String,
    listen_addr: SocketAddr,
    swarms: Vec<String>,
    identity: std::sync::Arc<locksmith_crypto::Identity>,
) -> Result<(LanDiscovery, mpsc::UnboundedReceiver<DiscoveryEvent>)> {
    let (tx, rx) = mpsc::unbounded_channel();
    let disc = LanDiscovery {
        node_id,
        listen_addr,
        swarms: std::sync::Arc::new(parking_lot::RwLock::new(swarms)),
        identity,
        tx,
    };
    disc.spawn().await?;
    Ok((disc, rx))
}

pub struct LanDiscovery {
    node_id: String,
    listen_addr: SocketAddr,
    swarms: Arc<RwLock<Vec<String>>>,
    identity: std::sync::Arc<locksmith_crypto::Identity>,
    tx: mpsc::UnboundedSender<DiscoveryEvent>,
}

impl LanDiscovery {
    /// Update the swarm list announced in beacons.
    pub fn update_swarms(&self, swarms: Vec<String>) {
        *self.swarms.write() = swarms;
    }

    async fn spawn(&self) -> Result<()> {
        // IPv4 socket
        let bind4: SocketAddr = "0.0.0.0:0".parse()?;
        let sock4 = UdpSocket::bind(bind4).await?;
        sock4.set_broadcast(true)?;
        let mcast4: SocketAddr = MULTICAST_ADDR.parse()?;
        if let std::net::IpAddr::V4(v4) = mcast4.ip() {
            let _ = sock4.join_multicast_v4(v4, std::net::Ipv4Addr::UNSPECIFIED);
        }
        let _ = sock4.set_multicast_ttl_v4(GROUP_TTL);
        spawn_socket_tasks(
            Arc::new(sock4),
            mcast4,
            self.node_id.clone(),
            self.listen_addr,
            self.swarms.clone(),
            self.identity.clone(),
            self.tx.clone(),
        );

        // IPv6 socket (best-effort; ignored where IPv6 is unavailable)
        if let Ok(bind6) = "[::]:0".parse::<SocketAddr>() {
            if let Ok(sock6) = UdpSocket::bind(bind6).await {
                if let Ok(mcast6) = MULTICAST_ADDR_V6.parse::<SocketAddr>() {
                    if let std::net::IpAddr::V6(v6) = mcast6.ip() {
                        let _ = sock6.join_multicast_v6(&v6, 0);
                    }
                    // hop limit defaults are fine for link-local scope
                    spawn_socket_tasks(
                        Arc::new(sock6),
                        mcast6,
                        self.node_id.clone(),
                        self.listen_addr,
                        self.swarms.clone(),
                        self.identity.clone(),
                        self.tx.clone(),
                    );
                }
            }
        }
        Ok(())
    }
}

/// Receiver + beacon loops for one multicast socket.
#[allow(clippy::too_many_arguments)]
fn spawn_socket_tasks(
    sock: Arc<UdpSocket>,
    dest: SocketAddr,
    node_id: String,
    listen: SocketAddr,
    swarms_tx: Arc<RwLock<Vec<String>>>,
    identity: std::sync::Arc<locksmith_crypto::Identity>,
    tx: mpsc::UnboundedSender<DiscoveryEvent>,
) {
    // Receiver loop.
    {
        let sock = sock.clone();
        let tx = tx.clone();
        let my_id = node_id.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, _src)) => {
                        if let Ok(b) = serde_json::from_slice::<Beacon>(&buf[..n]) {
                            if b.magic != BEACON_MAGIC || b.node_id == my_id {
                                continue;
                            }
                            // Require a valid Ed25519 signature over the
                            // beacon payload; unsigned/forged beacons are
                            // dropped.
                            let ok = !b.sig.is_empty()
                                && !b.pubkey.is_empty()
                                && locksmith_crypto::identity::verify_signature(
                                    &b.pubkey,
                                    &beacon_payload(&b),
                                    &b.sig,
                                )
                                .unwrap_or(false);
                            if !ok {
                                continue;
                            }
                            if let Ok(addr) = b.listen.parse::<SocketAddr>() {
                                let _ = tx.send(DiscoveryEvent::Peer {
                                    node_id: b.node_id,
                                    addr,
                                    swarms: b.swarms,
                                });
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error=%e, "lan discovery recv error");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        });
    }

    // Beacon loop.
    tokio::spawn(async move {
        loop {
            let mut beacon = Beacon {
                magic: BEACON_MAGIC,
                node_id: node_id.clone(),
                listen: listen.to_string(),
                swarms: swarms_tx.read().clone(),
                ts: chrono::Utc::now().timestamp(),
                pubkey: String::new(),
                sig: String::new(),
            };
            beacon.pubkey = identity.public_key_hex();
            beacon.sig = identity.sign_hex(&beacon_payload(&beacon));
            if let Ok(data) = serde_json::to_vec(&beacon) {
                if let Err(e) = sock.send_to(&data, dest).await {
                    debug!(error=%e, "lan beacon send failed");
                }
            }
            tokio::time::sleep(BEACON_INTERVAL).await;
        }
    });
}
