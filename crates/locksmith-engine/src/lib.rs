//! Locksmith transfer engine.
//!
//! One engine powers the CLI, TUI, GUI, and Core. It owns:
//! - the SQLite store (piece state, recovery),
//! - the P2P listener and swarm registry (seeding side),
//! - download tasks (scheduler + sources + verification + assembly),
//! - peer discovery hooks (DHT/trackers/PEX/LAN feed peer addresses in).

mod download;
mod rate;
pub mod swarm;

pub use download::{DownloadHandle, DownloadStatus};
pub use rate::RateLimiter;
pub use swarm::FileSwarmService;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use dashmap::DashMap;
use download::reconcile_for_resume;
use locksmith_config::EngineConfig;
use locksmith_crypto::identity::load_or_create;
use locksmith_crypto::Identity;
use locksmith_dht::{Dht, DhtEvent};
use locksmith_peer::{PeerListener, PeerSession, SwarmService};
use locksmith_protocol::AccessMode;
use locksmith_storage::{DownloadState, Store};
use locksmith_tracker::TrackerClient;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Central engine handle. Cheap to clone (Arc inside).
#[derive(Clone)]
pub struct Engine {
    inner: Arc<EngineInner>,
}

struct EngineInner {
    config: EngineConfig,
    store: Arc<Store>,
    identity: Arc<Identity>,
    listener: Option<Arc<PeerListener>>,
    /// download_id -> handle
    downloads: DashMap<String, Arc<DownloadHandle>>,
    /// swarm_id -> seeding service
    seeds: DashMap<String, Arc<FileSwarmService>>,
    /// node identity public info
    node_id: String,
    /// peer sessions by node id (for PEX / status)
    peers: DashMap<String, Arc<PeerSession>>,
    /// events from all peer sessions
    #[allow(dead_code)]
    event_rx: tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<locksmith_peer::PeerEvent>>>,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    /// LAN discovery handle (for dynamic swarm announcements).
    lan: std::sync::Mutex<Option<locksmith_discovery::LanDiscovery>>,
    /// Kademlia DHT node, when enabled.
    dht: std::sync::Mutex<Option<Arc<Dht>>>,
    /// Tracker client (peer cache + announce helper).
    tracker: std::sync::Mutex<Option<Arc<TrackerClient>>>,
    /// engine-wide bandwidth limiter
    rate: Arc<RateLimiter>,
}

/// Resolve configured TLS cert/key paths (both must be set to take effect).
fn tls_paths(cfg: &EngineConfig) -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
    let c = cfg.network.tls_cert_file.trim();
    let k = cfg.network.tls_key_file.trim();
    if c.is_empty() || k.is_empty() {
        (None, None)
    } else {
        (Some(c.into()), Some(k.into()))
    }
}

impl Engine {
    /// Open (or create) the engine: storage, identity, listener.
    pub async fn open(config: EngineConfig) -> Result<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let store = Arc::new(Store::open(&config.storage_db_path())?);
        let identity = Arc::new(load_or_create(&config.data_dir)?);
        let node_id = locksmith_crypto::node_id_from_bytes(&locksmith_crypto::hex_decode(
            &identity.public_key_hex(),
        )?);

        let (session_tx, mut session_rx) = mpsc::unbounded_channel::<Arc<PeerSession>>();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<locksmith_peer::PeerEvent>();

        let listener = if config.network.listen_enabled {
            let addr: SocketAddr = config
                .network
                .listen_addr
                .parse()
                .context("bad listen_addr")?;
            let l = PeerListener::bind(
                addr,
                identity.clone(),
                config.network.tcp_tls_enabled,
                config.network.limits.max_connections,
                session_tx.clone(),
                event_tx.clone(),
                tls_paths(&config).0,
                tls_paths(&config).1,
            )
            .await
            .context("bind peer listener")?;
            info!(addr = %l.local_addr, "peer listener up");
            Some(Arc::new(l))
        } else {
            None
        };

        // QUIC listener shares the TCP listener's port (UDP namespace).
        if let Some(l) = &listener {
            if config.network.quic_enabled {
                let (cf, kf) = tls_paths(&config);
                match l.start_quic(cf, kf).await {
                    Ok(addr) => info!(%addr, "quic listener up"),
                    Err(e) => warn!(error=%e, "quic listener failed to start"),
                }
            }
        }

        let rate = RateLimiter::new(
            config.bandwidth.download_limit,
            config.bandwidth.upload_limit,
        );
        let engine = Self {
            inner: Arc::new(EngineInner {
                config,
                store,
                identity,
                listener,
                downloads: DashMap::new(),
                seeds: DashMap::new(),
                node_id,
                peers: DashMap::new(),
                event_rx: tokio::sync::Mutex::new(None),
                session_tx,
                lan: std::sync::Mutex::new(None),
                dht: std::sync::Mutex::new(None),
                tracker: std::sync::Mutex::new(None),
                rate,
            }),
        };

        // spawn session/event pumps
        let eng = engine.clone();
        tokio::spawn(async move {
            while let Some(session) = session_rx.recv().await {
                eng.inner
                    .peers
                    .insert(session.peer_node_id().to_string(), session);
            }
        });
        let eng2 = engine.clone();
        tokio::spawn(async move {
            while let Some(ev) = event_rx.recv().await {
                eng2.handle_peer_event(ev).await;
            }
        });

        engine.start_discovery().await;

        // resume active downloads from DB
        engine.resume_active_downloads().await?;
        Ok(engine)
    }

    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }
    pub fn identity(&self) -> &Arc<Identity> {
        &self.inner.identity
    }
    pub fn store(&self) -> &Arc<Store> {
        &self.inner.store
    }
    pub fn config(&self) -> &EngineConfig {
        &self.inner.config
    }
    pub fn listener_addr(&self) -> Option<SocketAddr> {
        self.inner.listener.as_ref().map(|l| l.local_addr)
    }
    pub fn session_sender(&self) -> mpsc::UnboundedSender<Arc<PeerSession>> {
        self.inner.session_tx.clone()
    }

    async fn handle_peer_event(&self, ev: locksmith_peer::PeerEvent) {
        use locksmith_peer::PeerEvent::*;
        match ev {
            Have { .. } => {}
            Pex { swarm_id, peers } => {
                // feed discovered peers into peer cache for future connects
                for p in peers {
                    let _ = self.inner.store.upsert_peer(&swarm_id, &p.addr, &p.node_id);
                }
            }
            Closed { reason } => {
                tracing::debug!(%reason, "peer closed");
                self.inner.peers.retain(|_, s| s.is_alive());
            }
            Authed { swarm_id } => {
                info!(%swarm_id, "peer authed");
            }
        }
    }

    /// List all downloads with live status.
    pub fn list_downloads(&self) -> Vec<DownloadStatus> {
        let mut out = Vec::new();
        for rec in self.inner.store.list_downloads().unwrap_or_default() {
            if let Some(h) = self.inner.downloads.get(&rec.id) {
                out.push(h.status());
            } else {
                out.push(DownloadStatus::from_record(&rec));
            }
        }
        out
    }

    pub fn get_download(&self, id: &str) -> Option<DownloadStatus> {
        if let Some(h) = self.inner.downloads.get(id) {
            return Some(h.status());
        }
        self.inner
            .store
            .get_download(id)
            .ok()
            .flatten()
            .map(|r| DownloadStatus::from_record(&r))
    }

    pub fn pause(&self, id: &str) -> Result<()> {
        if let Some(h) = self.inner.downloads.get(id) {
            h.pause();
        }
        self.inner
            .store
            .set_download_state(id, DownloadState::Paused)?;
        Ok(())
    }

    pub async fn resume(&self, id: &str) -> Result<()> {
        if let Some(h) = self.inner.downloads.get(id) {
            h.resume();
            self.inner
                .store
                .set_download_state(id, DownloadState::Active)?;
            return Ok(());
        }
        // not in memory: restart from DB record
        self.restart_download(id).await
    }

    pub async fn restart_download(&self, id: &str) -> Result<()> {
        let rec = self
            .inner
            .store
            .get_download(id)?
            .context("no such download")?;
        self.inner
            .store
            .set_download_state(id, DownloadState::Active)?;
        // rebuild runtime from persisted manifest JSON
        let mpath = self.data_dir().join("manifests").join(format!("{id}.json"));
        let bytes = std::fs::read(&mpath).context("manifest record missing; cannot resume")?;
        let manifest: locksmith_manifest::Manifest = serde_json::from_slice(&bytes)?;
        let runtime = Arc::new(download::ManifestRuntime::new(manifest, None)?);
        // reconcile piece states against disk
        let dest = PathBuf::from(&rec.dest_dir);
        reconcile_for_resume(self.store(), &rec, &dest);
        let handle = download::spawn_download_task_raw(self.clone(), rec, runtime).await?;
        self.inner.downloads.insert(id.to_string(), handle);
        Ok(())
    }

    pub fn cancel(&self, id: &str) -> Result<()> {
        if let Some((_, h)) = self.inner.downloads.remove(id) {
            h.cancel();
        }
        self.inner
            .store
            .set_download_state(id, DownloadState::Cancelled)?;
        Ok(())
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        self.cancel(id)?;
        self.inner.store.delete_download(id)?;
        Ok(())
    }

    /// Engine-wide bandwidth limiter (download/upload caps from config).
    pub fn rate_limiter(&self) -> Arc<RateLimiter> {
        self.inner.rate.clone()
    }

    /// DHT node handle, if enabled.
    pub fn dht(&self) -> Option<Arc<Dht>> {
        self.inner.dht.lock().unwrap().clone()
    }
    /// Tracker client, if enabled.
    pub fn tracker(&self) -> Option<Arc<TrackerClient>> {
        self.inner.tracker.lock().unwrap().clone()
    }

    /// Start LAN multicast discovery, the Kademlia DHT, and the tracker
    /// client according to `network.*` config. Discovery results feed the
    /// peer cache in the store, which download tasks poll for candidates.
    async fn start_discovery(&self) {
        let cfg = self.inner.config.network.clone();

        if cfg.tracker_enabled {
            match TrackerClient::new() {
                Ok(tc) => *self.inner.tracker.lock().unwrap() = Some(Arc::new(tc)),
                Err(e) => warn!(error=%e, "tracker client init failed"),
            }
        }

        if cfg.lan_discovery_enabled {
            if let Some(l) = &self.inner.listener {
                let swarms = self.seeded_swarms();
                match locksmith_discovery::start(
                    self.inner.node_id.clone(),
                    l.local_addr,
                    swarms,
                    self.inner.identity.clone(),
                )
                .await
                {
                    Ok((lan, mut rx)) => {
                        let eng = self.clone();
                        tokio::spawn(async move {
                            while let Some(ev) = rx.recv().await {
                                if let locksmith_discovery::DiscoveryEvent::Peer {
                                    node_id,
                                    addr,
                                    swarms,
                                } = ev
                                {
                                    for sid in swarms {
                                        if let Err(e) = eng.store().upsert_peer(
                                            &sid,
                                            &addr.to_string(),
                                            &node_id,
                                        ) {
                                            warn!(error=%e, "lan peer cache failed");
                                        }
                                    }
                                }
                            }
                        });
                        *self.inner.lan.lock().unwrap() = Some(lan);
                        info!("lan discovery started");
                    }
                    Err(e) => warn!(error=%e, "lan discovery failed to start"),
                }
            }
        }

        if cfg.dht_enabled {
            let bind: SocketAddr = "0.0.0.0:0".parse().unwrap();
            match Dht::start(
                bind,
                &self.inner.identity.public_key_hex(),
                Some(self.inner.config.data_dir.join("dht_state.json")),
            )
            .await
            {
                Ok((dht, mut rx)) => {
                    let dht = Arc::new(dht);
                    info!(node=%dht.node_id(), addr=%dht.listen_addr(), "dht started");
                    if !cfg.dht_bootstrap.is_empty() {
                        let boot = cfg.dht_bootstrap.clone();
                        let d = dht.clone();
                        tokio::spawn(async move { d.bootstrap(&boot).await });
                    }
                    let eng = self.clone();
                    tokio::spawn(async move {
                        while let Some(DhtEvent::Peers { info_hash, peers }) = rx.recv().await {
                            for p in peers {
                                let addr = format!("{}:{}", p.addr, p.port);
                                if let Err(e) =
                                    eng.store().upsert_peer(&info_hash, &addr, &p.node_id)
                                {
                                    warn!(error=%e, "dht peer cache failed");
                                }
                            }
                        }
                    });
                    *self.inner.dht.lock().unwrap() = Some(dht);
                }
                Err(e) => warn!(error=%e, "dht failed to start"),
            }
        }
    }

    /// Register a seeding swarm (files on local disk described by manifest).
    pub async fn seed_swarm(
        &self,
        manifest: locksmith_manifest::Manifest,
        base_dir: PathBuf,
        password: Option<String>,
    ) -> Result<String> {
        let service =
            FileSwarmService::new(manifest, base_dir, password, self.inner.identity.clone())?;
        let swarm_id = service.swarm_id().to_string();
        if let Some(l) = &self.inner.listener {
            l.add_swarm(service.clone());
        }
        service.set_rate_limiter(self.rate_limiter());
        self.inner.seeds.insert(swarm_id.clone(), service.clone());
        if let Some(lan) = self.inner.lan.lock().unwrap().as_ref() {
            lan.update_swarms(self.seeded_swarms());
        }
        if let (Some(dht), Some(addr)) = (self.dht(), self.listener_addr()) {
            let d = dht.clone();
            let sid = swarm_id.clone();
            tokio::spawn(async move { d.announce_peer(&sid, addr).await });
        }
        info!(%swarm_id, "seeding swarm registered");
        Ok(swarm_id)
    }

    pub fn unseed(&self, swarm_id: &str) {
        self.inner.seeds.remove(swarm_id);
        if let Some(l) = &self.inner.listener {
            l.remove_swarm(swarm_id);
        }
        if let Some(lan) = self.inner.lan.lock().unwrap().as_ref() {
            lan.update_swarms(self.seeded_swarms());
        }
    }

    pub fn seeded_swarms(&self) -> Vec<String> {
        self.inner.seeds.iter().map(|e| e.key().clone()).collect()
    }

    /// Access the swarm service for a swarm (used by core/tests).
    pub fn swarm_service(&self, swarm_id: &str) -> Option<Arc<dyn SwarmService>> {
        self.inner
            .seeds
            .get(swarm_id)
            .map(|e| e.value().clone() as Arc<dyn SwarmService>)
    }

    /// Manifest of a locally seeded swarm.
    pub fn swarm_manifest(&self, swarm_id: &str) -> Option<locksmith_manifest::Manifest> {
        self.inner
            .seeds
            .get(swarm_id)
            .map(|e| e.value().manifest().clone())
    }

    /// Known peers (from discovery/PEX/tracker caches).
    pub fn known_peers(&self, swarm_id: &str) -> Vec<(String, String)> {
        self.inner
            .store
            .peers_for_swarm(swarm_id, 200)
            .unwrap_or_default()
    }

    /// Connected peer sessions.
    pub fn connected_peers(&self) -> Vec<PeerInfo> {
        self.inner
            .peers
            .iter()
            .map(|e| {
                let s = e.value();
                PeerInfo {
                    node_id: s.peer_node_id().to_string(),
                    addr: s.peer_addr().to_string(),
                    swarm_id: s.swarm_id().map(|x| x.to_string()),
                    alive: s.is_alive(),
                }
            })
            .collect()
    }

    async fn resume_active_downloads(&self) -> Result<()> {
        // expire stale leases first
        let _ = self.inner.store.expire_leases();
        for rec in self.inner.store.list_downloads()? {
            match rec.state {
                DownloadState::Active => {
                    if let Err(e) = self.restart_download(&rec.id).await {
                        warn!(id=%rec.id,error=%e,"failed to resume download");
                    }
                }
                DownloadState::Paused => {
                    // reconcile piece states but don't start fetching
                    reconcile_record(&self.inner.store, &rec);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Register an externally-connected peer session (e.g. from discovery).
    pub fn register_peer_session(&self, session: Arc<PeerSession>) {
        self.inner
            .peers
            .insert(session.peer_node_id().to_string(), session);
    }

    pub fn peer_session(&self, node_id: &str) -> Option<Arc<PeerSession>> {
        self.inner.peers.get(node_id).map(|e| e.value().clone())
    }

    /// Shared HTTP client config helper for URL downloads.
    pub fn data_dir(&self) -> &Path {
        &self.inner.config.data_dir
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerInfo {
    pub node_id: String,
    pub addr: String,
    pub swarm_id: Option<String>,
    pub alive: bool,
}

/// Reconcile DB piece states with on-disk data on startup: verified pieces
/// are re-hashed; in-flight pieces revert to missing.
fn reconcile_record(store: &Store, rec: &locksmith_storage::DownloadRecord) {
    use locksmith_crypto::piece_hash;
    use locksmith_storage::PieceState;
    let base = PathBuf::from(&rec.dest_dir);
    for f in &rec.files {
        let file_path = base.join(&f.path);
        let data = match std::fs::read(&file_path) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for (pi, expected_hex) in f.piece_hashes.iter().enumerate() {
            let start = pi as u64 * rec.piece_size;
            let end = (start + rec.piece_size).min(f.size) as usize;
            let start = start as usize;
            if end > data.len() || start > data.len() {
                continue;
            }
            let piece = &data[start..end];
            let actual = locksmith_crypto::hex_encode(&piece_hash(piece));
            if actual == expected_hex.to_lowercase() {
                let _ =
                    store.force_piece_state(&rec.id, f.file_index, pi as u64, PieceState::Verified);
            }
        }
    }
    let _ = store.expire_leases();
}

/// Map protocol AccessMode to manifest AccessModeInfo for auth building.
pub fn access_mode_to_proto(m: &locksmith_manifest::AccessInfo) -> AccessMode {
    use locksmith_manifest::AccessModeInfo;
    match m.mode {
        AccessModeInfo::Public => AccessMode::Public,
        AccessModeInfo::Password => AccessMode::Password,
        AccessModeInfo::Restricted => AccessMode::Restricted,
    }
}
