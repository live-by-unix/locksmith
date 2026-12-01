//! Download task: scheduler-driven multi-source piece fetching, verification,
//! persistence, assembly, and crash recovery.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use dashmap::DashMap;
use locksmith_crypto::password::derive_kek;
use locksmith_crypto::session::{aes_gcm_decrypt, decrypt_piece};
use locksmith_crypto::{hex_encode, piece_hash};
use locksmith_http::HttpSource;
use locksmith_manifest::{Manifest, SmithDocument};
use locksmith_peer::{connect_as_downloader, PeerSession};
use locksmith_scheduler::{PieceKey, PieceScheduler, SchedulerConfig, SourceId};
use locksmith_storage::{DownloadRecord, DownloadState, FileRecord, PieceState, Store};
use tracing::{debug, info, warn};

use crate::swarm;
use crate::Engine;

/// Runtime manifest context for an active download (kept in memory so the
/// password never touches disk).
pub struct ManifestRuntime {
    pub manifest: Manifest,
    pub password: Option<String>,
    pub content_key: Option<[u8; 32]>,
}

impl ManifestRuntime {
    pub fn new(manifest: Manifest, password: Option<String>) -> Result<Self> {
        let mut content_key = None;
        if manifest.encryption.enabled {
            if let (Some(wrapped), Some(kdf)) = (
                &manifest.encryption.wrapped_key_b64,
                &manifest.encryption.kdf,
            ) {
                let pw = password
                    .clone()
                    .context("content-encrypted manifest requires password")?;
                let kek = derive_kek(&pw, kdf)?;
                let blob = base64_decode(wrapped)?;
                let kb = aes_gcm_decrypt(&kek, b"locksmith/content-key/v1", &blob)
                    .map_err(|_| anyhow::anyhow!("content key unwrap failed"))?;
                if kb.len() == 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&kb);
                    content_key = Some(k);
                }
            }
        }
        Ok(Self {
            manifest,
            password,
            content_key,
        })
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.decode(s)?)
}

/// A piece fetcher: HTTP source or peer session.
#[async_trait::async_trait]
trait PieceFetcher: Send + Sync {
    fn source_id(&self) -> SourceId;
    /// Fetch plaintext piece bytes (decrypted if needed). Verification of the
    /// piece hash is done by the worker.
    async fn fetch_plain(&self, file_index: u32, piece_index: u64) -> Result<Bytes>;
}

struct HttpFetcher {
    file_index: u32,
    source: Arc<HttpSource>,
}

#[async_trait::async_trait]
impl PieceFetcher for HttpFetcher {
    fn source_id(&self) -> SourceId {
        SourceId::Http(format!("http-f{}", self.file_index))
    }
    async fn fetch_plain(&self, file_index: u32, piece_index: u64) -> Result<Bytes> {
        debug_assert_eq!(file_index, self.file_index);
        Ok(self.source.fetch_piece(piece_index).await?)
    }
}

struct PeerFetcher {
    session: Arc<PeerSession>,
    content_key: Option<[u8; 32]>,
    swarm_id: String,
    piece_size: u64,
}

#[async_trait::async_trait]
impl PieceFetcher for PeerFetcher {
    fn source_id(&self) -> SourceId {
        SourceId::Peer(self.session.peer_node_id().to_string())
    }
    async fn fetch_plain(&self, file_index: u32, piece_index: u64) -> Result<Bytes> {
        let wire = self.session.request_piece(file_index, piece_index).await?;
        if let Some(key) = &self.content_key {
            let plain = decrypt_piece(
                key,
                self.swarm_id.as_bytes(),
                file_index,
                piece_index,
                self.piece_size,
                &wire,
            )
            .map_err(|e| anyhow::anyhow!("content decrypt failed: {e}"))?;
            Ok(Bytes::from(plain))
        } else {
            Ok(wire)
        }
    }
}

/// Handle to an active download.
pub struct DownloadHandle {
    pub id: String,
    pub swarm_id: String,
    pub name: String,
    pub dest_dir: PathBuf,
    scheduler: Arc<PieceScheduler>,
    runtime: Arc<ManifestRuntime>,
    store: Arc<Store>,
    paused: AtomicBool,
    cancelled: AtomicBool,
    verified_bytes: AtomicU64,
    total_bytes: AtomicU64,
    sources: Arc<DashMap<SourceId, Arc<dyn PieceFetcher>>>,
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// Serializable status snapshot for CLI/TUI/GUI.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DownloadStatus {
    pub id: String,
    pub swarm_id: String,
    pub name: String,
    pub state: String,
    pub dest_dir: String,
    pub total_bytes: u64,
    pub verified_bytes: u64,
    pub total_pieces: u64,
    pub completed_pieces: u64,
    pub remaining_pieces: u64,
    pub endgame: bool,
    pub sources: Vec<SourceStatus>,
    pub peers: usize,
    pub files: Vec<FileStatus>,
    pub created_at: String,
    pub speed_bps: f64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SourceStatus {
    pub id: String,
    pub kind: String,
    pub bytes: u64,
    pub requests_ok: u64,
    pub requests_failed: u64,
    pub avg_latency_ms: f64,
    pub score: f64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FileStatus {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub verified: bool,
}

impl DownloadHandle {
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Relaxed);
    }
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Relaxed);
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        if let Ok(mut g) = self.task.lock() {
            if let Some(t) = g.take() {
                t.abort();
            }
        }
    }
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> DownloadStatus {
        let counts = self.store.piece_state_counts(&self.id).unwrap_or_default();
        let verified: i64 = counts.get("verified").copied().unwrap_or(0);
        let completed = self.scheduler.completed_count() as u64;
        let total = self.scheduler_total();
        let remaining = self.scheduler.remaining();
        let sources = self
            .scheduler
            .source_stats()
            .into_iter()
            .map(|(id, st)| SourceStatus {
                id: id.label(),
                kind: match id {
                    SourceId::Http(_) => "http".into(),
                    SourceId::Peer(_) => "peer".into(),
                    SourceId::Core(_) => "core".into(),
                },
                bytes: st.bytes_downloaded,
                requests_ok: st.requests_ok,
                requests_failed: st.requests_failed,
                avg_latency_ms: st.avg_latency_ms,
                score: st.score,
            })
            .collect();
        let files = self
            .runtime
            .manifest
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| FileStatus {
                path: f.path.clone(),
                size: f.size,
                sha256: f.sha256.clone(),
                verified: file_verified(&self.store, &self.id, i as u32, &f.piece_hashes),
            })
            .collect();
        let state = if self.cancelled.load(Ordering::Relaxed) {
            "cancelled"
        } else if self.paused.load(Ordering::Relaxed) {
            "paused"
        } else if self.scheduler.is_complete() {
            "completed"
        } else {
            "active"
        };
        DownloadStatus {
            id: self.id.clone(),
            swarm_id: self.swarm_id.clone(),
            name: self.name.clone(),
            state: state.into(),
            dest_dir: self.dest_dir.display().to_string(),
            total_bytes: self.total_bytes.load(Ordering::Relaxed),
            verified_bytes: self.verified_bytes.load(Ordering::Relaxed),
            total_pieces: total,
            completed_pieces: completed.max(verified as u64),
            remaining_pieces: remaining,
            endgame: self.scheduler.endgame(),
            sources,
            peers: self
                .sources
                .iter()
                .filter(|s| matches!(s.key(), SourceId::Peer(_)))
                .count(),
            files,
            created_at: chrono::Utc::now().to_rfc3339(),
            speed_bps: 0.0,
        }
    }

    fn scheduler_total(&self) -> u64 {
        self.runtime
            .manifest
            .files
            .iter()
            .map(|f| {
                if f.size == 0 {
                    0
                } else {
                    f.size.div_ceil(self.runtime.manifest.piece_size)
                }
            })
            .sum()
    }
}

fn file_verified(store: &Store, id: &str, fi: u32, hashes: &[String]) -> bool {
    hashes.iter().enumerate().all(|(pi, _)| {
        store
            .pieces_by_state(id, PieceState::Verified)
            .map(|v| v.contains(&(fi, pi as u64)))
            .unwrap_or(false)
    })
}

impl DownloadStatus {
    pub fn from_record(rec: &DownloadRecord) -> Self {
        Self {
            id: rec.id.clone(),
            swarm_id: rec.swarm_id.clone(),
            name: rec.name.clone(),
            state: format!("{:?}", rec.state).to_lowercase(),
            dest_dir: rec.dest_dir.clone(),
            total_bytes: rec.total_bytes,
            verified_bytes: rec.verified_bytes,
            total_pieces: rec.files.iter().map(|f| f.piece_hashes.len() as u64).sum(),
            completed_pieces: 0,
            remaining_pieces: 0,
            endgame: false,
            sources: vec![],
            peers: 0,
            files: rec
                .files
                .iter()
                .map(|f| FileStatus {
                    path: f.path.clone(),
                    size: f.size,
                    sha256: f.sha256.clone(),
                    verified: false,
                })
                .collect(),
            created_at: rec.created_at.clone(),
            speed_bps: 0.0,
        }
    }
}

// ---------- spawn ----------

/// Create a download record + task from a manifest runtime.
pub async fn start_download(
    engine: &Engine,
    runtime: ManifestRuntime,
    dest_dir: PathBuf,
    resume: bool,
) -> Result<String> {
    let manifest = &runtime.manifest;
    // persist the (possibly protected) document for restart; for protected
    // docs we store the original envelope bytes passed by caller via kv.
    let id = uuid::Uuid::new_v4().to_string();
    let name = if manifest.name.is_empty() {
        "download".to_string()
    } else {
        manifest.name.clone()
    };
    let dest = dest_dir.join(&name);
    std::fs::create_dir_all(&dest)?;

    // pre-create files and set lengths
    for f in &manifest.files {
        let p = dest.join(&f.path);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if !p.exists() {
            let file = std::fs::File::create(&p)?;
            file.set_len(f.size)?;
        }
    }

    let files: Vec<FileRecord> = manifest
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| FileRecord {
            file_index: i as u32,
            path: f.path.clone(),
            size: f.size,
            sha256: f.sha256.clone(),
            piece_hashes: f.piece_hashes.clone(),
            merkle_root: f.merkle_root.clone(),
            executable: f.executable,
        })
        .collect();
    let total_bytes: u64 = manifest.files.iter().map(|f| f.size).sum();
    let manifest_bytes = serde_json::to_vec(manifest)?;
    let manifest_hash = hex_encode(&locksmith_crypto::sha256(&manifest_bytes));
    let now = chrono::Utc::now().to_rfc3339();

    let rec = DownloadRecord {
        id: id.clone(),
        swarm_id: manifest.swarm_id.clone(),
        manifest_hash,
        name: name.clone(),
        dest_dir: dest.display().to_string(),
        piece_size: manifest.piece_size,
        state: DownloadState::Active,
        created_at: now.clone(),
        updated_at: now,
        total_bytes,
        verified_bytes: 0,
        files,
        content_encrypted: manifest.encryption.enabled,
    };
    engine.store().create_download(&rec)?;

    // persist unlocked manifest JSON for resume (contains no secrets beyond
    // what downloaded files already imply; password itself is NOT stored).
    let mdir = engine.data_dir().join("manifests");
    std::fs::create_dir_all(&mdir)?;
    std::fs::write(mdir.join(format!("{id}.json")), &manifest_bytes)?;
    if resume {
        // restore verified piece states from disk
        reconcile(engine.store(), &rec, &dest);
    }

    let swarm_id = manifest.swarm_id.clone();
    let manifest_trackers = manifest.sources.trackers.clone();
    let runtime = Arc::new(runtime);
    let handle = spawn_download_task(engine.clone(), rec, runtime, resume).await?;
    engine.inner.downloads.insert(id.clone(), handle);
    spawn_discovery_tasks(engine.clone(), swarm_id, manifest_trackers);
    Ok(id)
}

/// Wire swarm-level discovery: periodic tracker announces (peers feed the
/// store cache) and DHT get_peers/announce_peer loops.
fn spawn_discovery_tasks(engine: Engine, swarm_id: String, trackers: Vec<String>) {
    let net = engine.config().network.clone();
    let listen = engine.listener_addr();

    if net.tracker_enabled {
        let urls = if trackers.is_empty() {
            net.trackers.clone()
        } else {
            trackers
        };
        if !urls.is_empty() {
            if let Some(tc) = engine.tracker() {
                let eng = engine.clone();
                let sid = swarm_id.clone();
                tokio::spawn(async move {
                    let mut iv = tokio::time::interval(std::time::Duration::from_secs(60));
                    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        iv.tick().await;
                        let Some(addr) = listen else { break };
                        let peers = tc
                            .announce_lifecycle(&urls, &sid, eng.node_id(), addr, 0, u64::MAX)
                            .await;
                        for p in peers {
                            if let Err(e) = eng.store().upsert_peer(&sid, &p.addr, &p.node_id) {
                                warn!(error=%e, "tracker peer cache failed");
                            }
                        }
                    }
                });
            }
        }
    }

    if net.dht_enabled {
        if let Some(dht) = engine.dht() {
            let sid = swarm_id.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(std::time::Duration::from_secs(120));
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    iv.tick().await;
                    dht.get_peers(&sid).await;
                    if let Some(addr) = listen {
                        dht.announce_peer(&sid, addr).await;
                    }
                }
            });
        }
    }
}

/// Rebuild a download task from its DB record + runtime (restart/resume).
pub(crate) async fn spawn_download_task_raw(
    engine: Engine,
    rec: DownloadRecord,
    runtime: Arc<ManifestRuntime>,
) -> Result<Arc<DownloadHandle>> {
    spawn_download_task(engine, rec, runtime, true).await
}

/// Re-verify pieces marked verified in DB against disk; fix mismatches.
/// (pub(crate) wrapper used by Engine::restart_download.)
pub(crate) fn reconcile_for_resume(store: &Store, rec: &DownloadRecord, dest: &Path) {
    reconcile(store, rec, dest)
}

/// Rebuild a download task from its DB record (restart/resume path).
pub async fn spawn_download_task(
    engine: Engine,
    rec: DownloadRecord,
    runtime: Arc<ManifestRuntime>,
    _resume: bool,
) -> Result<Arc<DownloadHandle>> {
    let piece_counts: Vec<u64> = rec
        .files
        .iter()
        .map(|f| f.piece_hashes.len() as u64)
        .collect();
    let sched_cfg = SchedulerConfig {
        max_requests_per_source: engine.config().network.limits.max_requests_per_peer,
        endgame_threshold: engine.config().scheduler.endgame_threshold,
        lease_secs: engine.config().scheduler.lease_secs,
        rarest_first: engine.config().scheduler.rarest_first,
    };
    let scheduler = Arc::new(PieceScheduler::new(piece_counts, sched_cfg));

    // Mark already-verified pieces complete in scheduler.
    for f in &rec.files {
        for (pi, _) in f.piece_hashes.iter().enumerate() {
            let key = PieceKey::new(f.file_index, pi as u64);
            if piece_is_verified_on_disk(engine.store(), &rec.id, f.file_index, pi as u64) {
                scheduler.mark_complete(key);
            }
        }
    }

    let handle = Arc::new(DownloadHandle {
        id: rec.id.clone(),
        swarm_id: rec.swarm_id.clone(),
        name: rec.name.clone(),
        dest_dir: PathBuf::from(&rec.dest_dir),
        scheduler: scheduler.clone(),
        runtime: runtime.clone(),
        store: engine.store().clone(),
        paused: AtomicBool::new(false),
        cancelled: AtomicBool::new(false),
        verified_bytes: AtomicU64::new(rec.verified_bytes),
        total_bytes: AtomicU64::new(rec.total_bytes),
        sources: Arc::new(DashMap::new()),
        task: std::sync::Mutex::new(None),
    });

    // HTTP sources per file
    register_http_sources(&engine, &handle, &runtime.manifest).await;

    // peer sources: connect to known peers + manifest peers
    let eng = engine.clone();
    let h = handle.clone();
    let rt = runtime.clone();
    tokio::spawn(async move {
        peer_connector_loop(eng, h, rt).await;
    });

    // worker pool
    let workers = 8usize;
    for _ in 0..workers {
        let h = handle.clone();
        let eng = engine.clone();
        tokio::spawn(async move {
            worker_loop(eng, h).await;
        });
    }

    // completion watcher
    let h = handle.clone();
    let eng = engine.clone();
    let watcher = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if h.cancelled.load(Ordering::Relaxed) {
                break;
            }
            if h.scheduler.is_complete() {
                match finish_download(&eng, &h).await {
                    Ok(()) => break,
                    Err(e) => {
                        warn!(id=%h.id,error=%e,"finish failed");
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
            }
            // expire leases periodically
            let _ = eng.store().expire_leases();
        }
    });
    *handle.task.lock().unwrap() = Some(watcher);

    Ok(handle)
}

fn piece_is_verified_on_disk(store: &Store, id: &str, fi: u32, pi: u64) -> bool {
    store
        .pieces_by_state(id, PieceState::Verified)
        .map(|v| v.contains(&(fi, pi)))
        .unwrap_or(false)
}

/// Re-verify pieces marked verified in DB against disk bytes; fix mismatches.
fn reconcile(store: &Store, rec: &DownloadRecord, dest: &Path) {
    use locksmith_crypto::piece_hash;
    for f in &rec.files {
        let path = dest.join(&f.path);
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for (pi, expected) in f.piece_hashes.iter().enumerate() {
            let start = pi as u64 * rec.piece_size;
            let end = (start + rec.piece_size).min(f.size);
            let (s, e) = (start as usize, end as usize);
            if s > data.len() || e > data.len() {
                let _ =
                    store.force_piece_state(&rec.id, f.file_index, pi as u64, PieceState::Missing);
                continue;
            }
            let actual = hex_encode(&piece_hash(&data[s..e]));
            if actual == expected.to_lowercase() {
                let _ =
                    store.force_piece_state(&rec.id, f.file_index, pi as u64, PieceState::Verified);
            } else {
                let _ =
                    store.force_piece_state(&rec.id, f.file_index, pi as u64, PieceState::Missing);
            }
        }
    }
    let _ = store.expire_leases();
}

async fn register_http_sources(engine: &Engine, handle: &Arc<DownloadHandle>, manifest: &Manifest) {
    let file_count = manifest.files.len();
    for (fi, f) in manifest.files.iter().enumerate() {
        let urls = map_http_urls(&manifest.sources.http, fi, file_count, &f.path);
        if urls.is_empty() {
            continue;
        }
        let mirrors = HttpSource::new(
            format!("http-f{fi}"),
            locksmith_http::HttpMirror::from_urls(
                &urls,
                &f.piece_hashes,
                manifest.piece_size,
                f.size,
                engine.config().network.limits.max_requests_per_peer.max(2),
            ),
        );
        if mirrors.mirror_count() == 0 {
            continue;
        }
        let source = Arc::new(HttpFetcher {
            file_index: fi as u32,
            source: Arc::new(mirrors),
        });
        let sid = source.source_id();
        // availability: only this file, all pieces
        let mut bitfields = vec![Vec::new(); file_count];
        let n = f.piece_hashes.len();
        bitfields[fi] = vec![0xFFu8; n.div_ceil(8)];
        // mask trailing bits beyond n
        if n % 8 != 0 {
            let last = bitfields[fi].len() - 1;
            bitfields[fi][last] = (1u8 << (n % 8)) - 1;
        }
        handle
            .scheduler
            .set_source_availability(sid.clone(), &bitfields);
        handle.sources.insert(sid, source);
        info!(download=%handle.id,file=%f.path,mirrors=urls.len(),"http source registered");
    }
}

/// Map manifest http sources to a per-file URL list:
/// - "{path}" placeholder is replaced with the file's relative path.
/// - With a single-file manifest the URL is used as-is.
/// - Otherwise the file path is appended to the base URL.
fn map_http_urls(
    sources: &[String],
    _file_index: usize,
    file_count: usize,
    rel_path: &str,
) -> Vec<String> {
    sources
        .iter()
        .map(|u| {
            if u.contains("{path}") {
                u.replace("{path}", rel_path)
            } else if file_count == 1 {
                u.clone()
            } else {
                format!("{}/{}", u.trim_end_matches('/'), rel_path)
            }
        })
        .collect()
}

/// Connect to peers for this download's swarm; loop over candidates.
async fn peer_connector_loop(
    engine: Engine,
    handle: Arc<DownloadHandle>,
    runtime: Arc<ManifestRuntime>,
) {
    let manifest = &runtime.manifest;
    // candidate addrs: manifest.sources.peers + store cache
    let mut candidates: Vec<String> = manifest.sources.peers.clone();
    candidates.extend(
        engine
            .known_peers(&manifest.swarm_id)
            .into_iter()
            .map(|(a, _)| a),
    );
    candidates.sort();
    candidates.dedup();

    let mut connected: std::collections::HashSet<String> = std::collections::HashSet::new();
    for addr in candidates {
        if handle.cancelled.load(Ordering::Relaxed) {
            break;
        }
        if connected.contains(&addr) {
            continue;
        }
        let Ok(sock) = addr.parse::<SocketAddr>() else {
            continue;
        };
        match connect_peer(&engine, &handle, &runtime, sock).await {
            Ok(node_id) => {
                connected.insert(addr);
                info!(download=%handle.id,peer=%node_id,"peer connected");
            }
            Err(e) => {
                debug!(addr=%addr,error=%e,"peer connect failed");
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // keep looping: periodically retry store peers (PEX/DHT may add more)
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        if handle.cancelled.load(Ordering::Relaxed) {
            break;
        }
        let peers = engine.known_peers(&manifest.swarm_id);
        for (addr, _node) in peers {
            if connected.contains(&addr) {
                continue;
            }
            let Ok(sock) = addr.parse::<SocketAddr>() else {
                continue;
            };
            if let Ok(nid) = connect_peer(&engine, &handle, &runtime, sock).await {
                connected.insert(addr);
                info!(download=%handle.id,peer=%nid,"peer connected");
            }
        }
    }
}

async fn connect_peer(
    engine: &Engine,
    handle: &Arc<DownloadHandle>,
    runtime: &Arc<ManifestRuntime>,
    addr: SocketAddr,
) -> Result<String> {
    let auth = swarm::build_auth(
        &runtime.manifest,
        runtime.password.as_deref(),
        engine.identity(),
    );
    let caps = locksmith_protocol::CAP_SESSION_ENCRYPTION | locksmith_protocol::CAP_PEX;
    let swarm_id = runtime.manifest.swarm_id.clone();
    let (session, mut events) = if engine.config().network.quic_enabled {
        match locksmith_peer::connect_as_quic(
            addr,
            engine.identity().clone(),
            &swarm_id,
            auth.clone(),
            caps,
        )
        .await
        {
            Ok(x) => x,
            Err(e) => {
                debug!(addr=%addr,error=%e,"quic connect failed, falling back to tcp");
                connect_as_downloader(addr, engine.identity().clone(), &swarm_id, auth, caps)
                    .await?
            }
        }
    } else {
        connect_as_downloader(addr, engine.identity().clone(), &swarm_id, auth, caps).await?
    };
    let node_id = session.peer_node_id().to_string();

    // register as scheduler source with peer's claimed bitfield
    let bf = session.peer_bitfield();
    handle
        .scheduler
        .set_source_availability(SourceId::Peer(node_id.clone()), &bf);

    let fetcher = Arc::new(PeerFetcher {
        session: session.clone(),
        content_key: runtime.content_key,
        swarm_id: runtime.manifest.swarm_id.clone(),
        piece_size: runtime.manifest.piece_size,
    });
    handle
        .sources
        .insert(SourceId::Peer(node_id.clone()), fetcher);

    // event pump
    let sched = handle.scheduler.clone();
    let store = engine.store().clone();
    let swarm_id = runtime.manifest.swarm_id.clone();
    let sess_addr = addr.to_string();
    let nid = node_id.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            use locksmith_peer::PeerEvent::*;
            match ev {
                Have {
                    file_index,
                    piece_index,
                } => {
                    sched.add_have(&SourceId::Peer(nid.clone()), file_index, piece_index);
                }
                Pex { peers, .. } => {
                    for p in peers {
                        let _ = store.upsert_peer(&swarm_id, &p.addr, &p.node_id);
                    }
                }
                Closed { .. } => {
                    sched.remove_source(&SourceId::Peer(nid.clone()));
                    break;
                }
                Authed { .. } => {}
            }
        }
        let _ = store.upsert_peer(&swarm_id, &sess_addr, &nid);
    });

    engine.register_peer_session(session);
    Ok(node_id)
}

/// Main worker loop: pull assignments, fetch, verify, persist.
async fn worker_loop(engine: Engine, handle: Arc<DownloadHandle>) {
    loop {
        if handle.cancelled.load(Ordering::Relaxed) {
            break;
        }
        if handle.paused.load(Ordering::Relaxed) {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            continue;
        }
        if handle.scheduler.is_complete() {
            break;
        }
        let Some((key, source)) = handle.scheduler.next_assignment() else {
            // nothing assignable: either all in-flight or no sources
            if handle.scheduler.source_count() == 0 {
                // no sources at all: wait for peers/http to appear
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            continue;
        };
        let Some(fetcher) = handle.sources.get(&source).map(|e| e.value().clone()) else {
            handle.scheduler.fail(key, &source);
            continue;
        };
        let t0 = std::time::Instant::now();
        match fetcher.fetch_plain(key.file_index, key.piece_index).await {
            Ok(plain) => {
                let latency = t0.elapsed().as_secs_f64() * 1000.0;
                match verify_and_store(&handle, key, &plain).await {
                    Ok(stored) => {
                        engine.rate_limiter().throttle_download(stored).await;
                        handle.scheduler.complete(key, &source, stored, latency);
                        let _ = engine.store().set_piece_state(
                            &handle.id,
                            key.file_index,
                            key.piece_index,
                            PieceState::Verified,
                            Some(&source.label()),
                            None,
                        );
                        handle.verified_bytes.fetch_add(stored, Ordering::Relaxed);
                        let _ = engine.store().update_verified_bytes(
                            &handle.id,
                            handle.verified_bytes.load(Ordering::Relaxed),
                        );
                    }
                    Err(e) => {
                        debug!(piece=?key,error=%e,"piece verify failed");
                        handle.scheduler.fail(key, &source);
                        let _ = engine.store().set_piece_state(
                            &handle.id,
                            key.file_index,
                            key.piece_index,
                            PieceState::Invalid,
                            Some(&source.label()),
                            None,
                        );
                    }
                }
            }
            Err(e) => {
                debug!(piece=?key,source=%source.label(),error=%e,"fetch failed");
                handle.scheduler.fail(key, &source);
            }
        }
    }
}

/// Verify piece hash and write to disk. Returns bytes stored.
async fn verify_and_store(
    handle: &Arc<DownloadHandle>,
    key: PieceKey,
    plain: &[u8],
) -> Result<u64> {
    let file = handle
        .runtime
        .manifest
        .files
        .get(key.file_index as usize)
        .context("bad file index")?;
    let expected_hex = file
        .piece_hashes
        .get(key.piece_index as usize)
        .context("bad piece index")?;
    let actual = hex_encode(&piece_hash(plain));
    if actual != expected_hex.to_lowercase() {
        anyhow::bail!("piece hash mismatch");
    }
    // write at offset
    let path = handle.dest_dir.join(&file.path);
    let offset = key.piece_index * handle.runtime.manifest.piece_size;
    write_piece_at(&path, offset, plain).await?;
    Ok(plain.len() as u64)
}

/// Write `data` at `offset` in `path` (portable pwrite).
async fn write_piece_at(path: &std::path::Path, offset: u64, data: &[u8]) -> Result<()> {
    let path = path.to_path_buf();
    let data = data.to_vec();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(&path)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&data)?;
        f.flush()?;
        Ok(())
    })
    .await??;
    Ok(())
}

/// Verify each file's whole-file SHA-256, then mark download completed.
async fn finish_download(engine: &Engine, handle: &Arc<DownloadHandle>) -> Result<()> {
    for f in &handle.runtime.manifest.files {
        let path = handle.dest_dir.join(&f.path);
        let data = tokio::fs::read(&path).await?;
        let actual = hex_encode(&locksmith_crypto::file_hash(&data));
        if actual != f.sha256.to_lowercase() {
            anyhow::bail!("file {} sha256 mismatch after assembly", f.path);
        }
        // set executable bit if needed
        #[cfg(unix)]
        if f.executable {
            use std::os::unix::fs::PermissionsExt;
            let mut perm = std::fs::metadata(&path)?.permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(&path, perm)?;
        }
    }
    engine
        .store()
        .set_download_state(&handle.id, DownloadState::Completed)?;
    info!(id=%handle.id,name=%handle.name,"download completed");
    Ok(())
}

// ---------- Engine public API for downloads ----------

impl Engine {
    /// Download from an already-parsed manifest (used by the admin API).
    pub async fn download_smith_manifest(
        &self,
        manifest: locksmith_manifest::Manifest,
        dest_dir: PathBuf,
        password: Option<String>,
    ) -> Result<String> {
        let runtime = ManifestRuntime::new(manifest, password)?;
        start_download(self, runtime, dest_dir, false).await
    }

    /// Download from a `.smith` file (path on disk). `password` unlocks
    /// protected manifests and is used for swarm auth/content keys.
    pub async fn download_smith(
        &self,
        smith_path: &std::path::Path,
        dest_dir: PathBuf,
        password: Option<String>,
    ) -> Result<String> {
        let doc = SmithDocument::from_file(smith_path)?;
        // verify outer signature when configured
        if self.config().security.verify_signatures && !doc.verify_signature()? {
            anyhow::bail!("manifest signature verification failed");
        }
        let (manifest, used_password) = match doc.kind.as_str() {
            "protected" => {
                let pw = password
                    .clone()
                    .context("manifest is password-protected; supply --password")?;
                let unlocked = doc.unlock(&pw)?;
                let m = unlocked.into_manifest()?;
                (m, Some(pw))
            }
            _ => (doc.into_manifest()?, password.clone()),
        };
        let runtime = ManifestRuntime::new(manifest, used_password)?;
        start_download(self, runtime, dest_dir, false).await
    }

    /// Download a single file from an HTTP(S) URL, optionally verifying a
    /// user-supplied whole-file SHA-256 (hex). Streams to disk while hashing.
    pub async fn download_url(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        dest_dir: PathBuf,
    ) -> Result<String> {
        use futures::StreamExt;
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncWriteExt;

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()?;
        let resp = client.get(url).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("HTTP {}", resp.status());
        }
        let _total = resp.content_length().unwrap_or(0);
        let name = url
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("download")
            .to_string();
        std::fs::create_dir_all(&dest_dir)?;
        let final_path = dest_dir.join(&name);
        let part_path = dest_dir.join(format!("{name}.part"));

        let mut file = tokio::fs::File::create(&part_path).await?;
        let mut hasher = Sha256::new();
        let piece_size = self.config().general.piece_size.max(256 * 1024);
        let mut piece_hashes: Vec<String> = Vec::new();
        let mut cur_piece = Vec::with_capacity(piece_size as usize);
        let mut written = 0u64;

        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            hasher.update(&chunk);
            written += chunk.len() as u64;
            // feed piece hasher
            let mut off = 0;
            while off < chunk.len() {
                let need = (piece_size as usize - cur_piece.len()).min(chunk.len() - off);
                cur_piece.extend_from_slice(&chunk[off..off + need]);
                off += need;
                if cur_piece.len() as u64 == piece_size {
                    piece_hashes.push(hex_encode(&piece_hash(&cur_piece)));
                    cur_piece.clear();
                }
            }
            file.write_all(&chunk).await?;
        }
        if !cur_piece.is_empty() {
            piece_hashes.push(hex_encode(&piece_hash(&cur_piece)));
        }
        file.flush().await?;
        drop(file);

        let actual = hex_encode(&hasher.finalize());
        if let Some(exp) = expected_sha256 {
            if actual != exp.to_lowercase() {
                let _ = tokio::fs::remove_file(&part_path).await;
                anyhow::bail!("sha256 mismatch: expected {exp}, got {actual}");
            }
        }
        tokio::fs::rename(&part_path, &final_path).await?;

        // build a synthetic manifest for the record
        let file_hashes: Vec<[u8; 32]> = piece_hashes
            .iter()
            .map(|h| {
                let b = locksmith_crypto::hex_decode(h).unwrap();
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                a
            })
            .collect();
        let merkle = locksmith_crypto::merkle_root(&file_hashes)
            .map(|r| hex_encode(&r))
            .unwrap_or_default();
        let manifest = Manifest {
            format: locksmith_manifest::FORMAT.into(),
            version: locksmith_manifest::SUPPORTED_VERSION,
            name: name.clone(),
            swarm_id: uuid::Uuid::new_v4().to_string(),
            piece_size,
            created_at: chrono::Utc::now().to_rfc3339(),
            files: vec![locksmith_manifest::ManifestFile {
                path: name.clone(),
                size: written,
                sha256: actual.clone(),
                piece_hashes,
                merkle_root: merkle,
                executable: false,
                mtime_unix: None,
            }],
            sources: Default::default(),
            encryption: Default::default(),
            access: Default::default(),
            publisher: None,
            signature: None,
            meta: Some(serde_json::json!({"origin": "url", "url": url})),
        };
        let runtime = ManifestRuntime::new(manifest, None)?;
        let id = start_download(self, runtime, dest_dir.clone(), false).await?;
        // it's a single HTTP-less file already on disk: mark all pieces verified
        if let Some(h) = self.inner.downloads.get(&id) {
            h.cancel();
        }
        self.store()
            .set_download_state(&id, DownloadState::Completed)?;
        Ok(id)
    }

    /// Connect to a peer for a given download's swarm (used by discovery).
    pub async fn connect_peer_for_download(&self, download_id: &str, addr: &str) -> Result<()> {
        let handle = self
            .inner
            .downloads
            .get(download_id)
            .map(|e| e.value().clone())
            .context("no such download")?;
        // rebuild runtime from stored manifest
        let mpath = self
            .data_dir()
            .join("manifests")
            .join(format!("{download_id}.json"));
        let bytes = std::fs::read(&mpath)?;
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        // password unknown on this path; protected manifests need the
        // in-memory handle's runtime — reuse it if present.
        let runtime = if let Some(h) = self.inner.downloads.get(download_id) {
            h.runtime.clone()
        } else {
            Arc::new(ManifestRuntime::new(manifest, None)?)
        };
        let sock: SocketAddr = addr.parse()?;
        connect_peer(self, &handle, &runtime, sock).await?;
        Ok(())
    }

    /// Connect to a peer for a seeded swarm (we are leeching from a seeder).
    /// Used when this node has the manifest but wants pieces from `addr`.
    pub async fn fetch_from_peer(
        &self,
        swarm_manifest: &Manifest,
        password: Option<String>,
        addr: &str,
    ) -> Result<Arc<PeerSession>> {
        let runtime = Arc::new(ManifestRuntime::new(swarm_manifest.clone(), password)?);
        let auth = swarm::build_auth(swarm_manifest, runtime.password.as_deref(), self.identity());
        let sock: SocketAddr = addr.parse()?;
        let (session, mut events) = connect_as_downloader(
            sock,
            self.identity().clone(),
            &swarm_manifest.swarm_id,
            auth,
            locksmith_protocol::CAP_SESSION_ENCRYPTION | locksmith_protocol::CAP_PEX,
        )
        .await?;
        self.register_peer_session(session.clone());
        let sess = session.clone();
        tokio::spawn(async move {
            while events.recv().await.is_some() {}
            let _ = sess;
        });
        Ok(session)
    }
}
