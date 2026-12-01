//! Integration tests: real engine-level end-to-end scenarios.
//!
//! - `http_mirror_download`: manifest + local HTTP mirror -> verified files.
//! - `p2p_seed_download`: seeder engine + leecher engine over localhost TCP/TLS.
//! - `password_protected_swarm`: Argon2id-protected manifest end-to-end.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use locksmith_config::{Config, EngineConfig};
use locksmith_engine::Engine;
use locksmith_manifest::{
    create_manifest, protect_document, verify_files_on_disk, AccessModeInfo, CreateOptions,
    SmithDocument,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("locksmith-test-{}-{}", tag, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn engine_cfg(data_dir: &Path, listen: &str) -> EngineConfig {
    let mut cfg = Config::default();
    cfg.general.data_directory = data_dir.display().to_string();
    cfg.network.listen_addr = listen.to_string();
    cfg.network.lan_discovery_enabled = false;
    cfg.network.dht_enabled = false;
    cfg.network.tracker_enabled = false;
    cfg.network.pex_enabled = false;
    EngineConfig::from_config(&cfg)
}

fn make_files(dir: &Path, specs: &[(&str, usize)]) -> Result<()> {
    for (name, size) in specs {
        let p = dir.join(name);
        if let Some(par) = p.parent() {
            std::fs::create_dir_all(par)?;
        }
        // deterministic pseudo-random content
        let mut data = Vec::with_capacity(*size);
        let mut x = 0x9e3779b9u32;
        while data.len() < *size {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.extend_from_slice(&x.to_le_bytes());
        }
        data.truncate(*size);
        std::fs::write(&p, &data)?;
    }
    Ok(())
}

/// Minimal HTTP/1.1 file server with Range support (for HttpMirror tests).
async fn serve_dir(dir: PathBuf) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let dir = dir.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .trim_start_matches('/');
                let file = dir.join(path);
                let Ok(data) = std::fs::read(&file) else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                };
                // parse Range header
                let mut range = None;
                for line in req.lines() {
                    if let Some(v) = line.strip_prefix("Range:") {
                        if let Some(spec) = v.trim().strip_prefix("bytes=") {
                            if let Some((s, e)) = spec.split_once('-') {
                                let start: u64 = s.parse().unwrap_or(0);
                                let end: u64 = if e.is_empty() {
                                    data.len() as u64 - 1
                                } else {
                                    e.parse::<u64>().unwrap_or(data.len() as u64 - 1)
                                };
                                range = Some((start, end.min(data.len() as u64 - 1)));
                            }
                        }
                    }
                }
                match range {
                    Some((s, e)) if s <= e => {
                        let body = &data[s as usize..=e as usize];
                        let head = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            body.len(), s, e, data.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    }
                    _ => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock.write_all(&data).await;
                    }
                }
            });
        }
    });
    Ok(addr)
}

async fn wait_done(engine: &Engine, id: &str, timeout: Duration) -> Result<()> {
    let start = std::time::Instant::now();
    loop {
        if let Some(s) = engine.get_download(id) {
            match s.state.as_str() {
                "completed" => return Ok(()),
                "failed" | "cancelled" => anyhow::bail!("download {}", s.state),
                _ => {}
            }
        }
        if start.elapsed() > timeout {
            if let Some(s) = engine.get_download(id) {
                anyhow::bail!(
                    "timeout: state={} pieces={}/{}",
                    s.state,
                    s.completed_pieces,
                    s.total_pieces
                );
            }
            anyhow::bail!("timeout waiting for download {id}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn manifest_opts(http: Vec<String>, peers: Vec<String>) -> CreateOptions {
    CreateOptions {
        piece_size: 256 * 1024, // minimum manifest piece size
        name: Some("test-swarm".into()),
        password: None,
        encrypt_content: false,
        access: AccessModeInfo::Public,
        allowed_keys: vec![],
        sources: locksmith_manifest::Sources {
            http,
            trackers: vec![],
            peers,
        },
        sign: false,
        meta: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_mirror_download() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let src = tmpdir("http-src");
    let data = tmpdir("http-data");
    let dest = tmpdir("http-dest");
    let mirror_root = tmpdir("http-mirror");

    make_files(&src, &[("a.bin", 200_000), ("dir/b.bin", 150_000)])?;
    // mirror serves the same files
    // manifest paths are flat file names (inputs were files, not dirs)
    std::fs::copy(src.join("a.bin"), mirror_root.join("a.bin"))?;
    std::fs::copy(src.join("dir/b.bin"), mirror_root.join("b.bin"))?;

    let addr = serve_dir(mirror_root).await?;
    let base = format!("http://{addr}");

    let manifest = create_manifest(
        &[src.join("a.bin"), src.join("dir/b.bin")],
        &manifest_opts(vec![format!("{base}/{{path}}")], vec![]),
    )?;
    let doc = SmithDocument::plain(manifest.clone());
    let smith = tmpdir("http-smith").join("test.smith");
    doc.write_to(&smith)?;

    let engine = Engine::open(engine_cfg(&data, "127.0.0.1:0")).await?;
    let id = engine.download_smith(&smith, dest.clone(), None).await?;
    wait_done(&engine, &id, Duration::from_secs(60)).await?;

    // verify against manifest
    let download_dir = dest.join("test-swarm");
    let errors = verify_files_on_disk(&manifest, &download_dir)?;
    assert!(errors.is_empty(), "verify errors: {errors:?}");
    assert_eq!(
        std::fs::read(download_dir.join("a.bin"))?,
        std::fs::read(src.join("a.bin"))?
    );
    assert_eq!(
        std::fs::read(download_dir.join("b.bin"))?,
        std::fs::read(src.join("dir/b.bin"))?
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2p_seed_download() -> Result<()> {
    let seed_files = tmpdir("p2p-seed-files");
    let seed_data = tmpdir("p2p-seed-data");
    let leecher_data = tmpdir("p2p-leecher-data");
    let leecher_dest = tmpdir("p2p-leecher-dest");

    make_files(&seed_files, &[("big.bin", 400_000), ("small.txt", 50_000)])?;
    let manifest = create_manifest(
        &[seed_files.join("big.bin"), seed_files.join("small.txt")],
        &manifest_opts(vec![], vec![]),
    )?;

    // seeder engine
    let seeder = Engine::open(engine_cfg(&seed_data, "127.0.0.1:0")).await?;
    let swarm_id = seeder
        .seed_swarm(manifest.clone(), seed_files.clone(), None)
        .await?;
    let seeder_addr = seeder.listener_addr().context("seeder has no listener")?;

    // manifest with peer hint for the leecher
    let mut m2 = manifest.clone();
    m2.sources.peers = vec![seeder_addr.to_string()];
    let doc = SmithDocument::plain(m2);
    let smith = tmpdir("p2p-smith").join("test.smith");
    doc.write_to(&smith)?;

    // leecher engine
    let leecher = Engine::open(engine_cfg(&leecher_data, "127.0.0.1:0")).await?;
    let id = leecher
        .download_smith(&smith, leecher_dest.clone(), None)
        .await?;
    wait_done(&leecher, &id, Duration::from_secs(90)).await?;

    let download_dir = leecher_dest.join("test-swarm");
    let errors = verify_files_on_disk(&manifest, &download_dir)?;
    assert!(errors.is_empty(), "verify errors: {errors:?}");
    assert_eq!(
        std::fs::read(download_dir.join("big.bin"))?,
        std::fs::read(seed_files.join("big.bin"))?
    );

    // cleanup
    leecher.cancel(&id).ok();
    seeder.unseed(&swarm_id);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_protected_manifest() -> Result<()> {
    let src = tmpdir("pw-src");
    let data = tmpdir("pw-data");
    let dest = tmpdir("pw-dest");
    make_files(&src, &[("secret.bin", 100_000)])?;

    let mut opts = manifest_opts(vec![], vec![]);
    opts.password = Some("hunter2".into());
    opts.access = AccessModeInfo::Password;
    let manifest = create_manifest(&[src.join("secret.bin")], &opts)?;
    let doc = protect_document(&manifest, "hunter2")?;
    let smith = tmpdir("pw-smith").join("protected.smith");
    doc.write_to(&smith)?;

    // wrong password must fail
    let engine = Engine::open(engine_cfg(&data, "127.0.0.1:0")).await?;
    assert!(engine
        .download_smith(&smith, dest.clone(), Some("wrong".into()))
        .await
        .is_err());

    // right password works (HTTP-less swarm with no peers will stall, so use
    // a local HTTP mirror instead)
    let mirror_root = tmpdir("pw-mirror");
    std::fs::copy(src.join("secret.bin"), mirror_root.join("secret.bin"))?;
    let addr = serve_dir(mirror_root).await?;
    let mut opts2 = manifest_opts(vec![format!("http://{addr}/{{path}}")], vec![]);
    opts2.password = Some("hunter2".into());
    let manifest2 = create_manifest(&[src.join("secret.bin")], &opts2)?;
    let doc2 = protect_document(&manifest2, "hunter2")?;
    let smith2 = tmpdir("pw-smith2").join("protected.smith");
    doc2.write_to(&smith2)?;

    let id = engine
        .download_smith(&smith2, dest.clone(), Some("hunter2".into()))
        .await?;
    wait_done(&engine, &id, Duration::from_secs(60)).await?;
    let download_dir = dest.join("test-swarm");
    let errors = verify_files_on_disk(&manifest2, &download_dir)?;
    assert!(errors.is_empty(), "verify errors: {errors:?}");
    Ok(())
}

/// Smoke: engine opens, lists empty, state persists across reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_lifecycle() -> Result<()> {
    let data = tmpdir("lc-data");
    let e1 = Engine::open(engine_cfg(&data, "127.0.0.1:0")).await?;
    assert!(!e1.node_id().is_empty());
    assert!(e1.listener_addr().is_some());
    let nid = e1.node_id().to_string();
    drop(e1);

    let e2 = Engine::open(engine_cfg(&data, "127.0.0.1:0")).await?;
    assert_eq!(e2.node_id(), nid, "identity must persist across restarts");
    assert_eq!(e2.list_downloads().len(), 0);
    Ok(())
}

/// Deterministic QUIC transport test: real QUIC session (no TCP fallback)
/// between a PeerListener QUIC endpoint and connect_as_quic, then an actual
/// piece request/response over the QUIC stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_piece_transfer() -> Result<()> {
    use locksmith_crypto::identity::load_or_create;
    use locksmith_engine::{swarm::build_auth, FileSwarmService};
    use locksmith_peer::{connect_as_quic, PeerListener};
    use std::sync::Arc;
    use tokio::sync::mpsc;

    let files_dir = tmpdir("quic-files");
    let seed_dir = tmpdir("quic-seed");
    let client_dir = tmpdir("quic-client");
    make_files(&files_dir, &[("payload.bin", 300_000)])?;
    let manifest = create_manifest(
        &[files_dir.join("payload.bin")],
        &manifest_opts(vec![], vec![]),
    )?;

    // seeder side: listener + swarm service + QUIC endpoint
    let seeder_id = Arc::new(load_or_create(&seed_dir)?);
    let svc = FileSwarmService::new(manifest.clone(), files_dir.clone(), None, seeder_id.clone())?;
    let (stx, mut srx) = mpsc::unbounded_channel();
    let (etx, mut erx) = mpsc::unbounded_channel();
    let listener = PeerListener::bind(
        "127.0.0.1:0".parse()?,
        seeder_id.clone(),
        false,
        8,
        stx,
        etx,
        None,
        None,
    )
    .await?;
    listener.add_swarm(svc);
    listener.start_quic(None, None).await?;

    // drain session/event channels in background
    tokio::spawn(async move { while srx.recv().await.is_some() {} });
    tokio::spawn(async move { while erx.recv().await.is_some() {} });

    // client side: QUIC dial + swarm auth + piece fetch
    let client_id = Arc::new(load_or_create(&client_dir)?);
    let auth = build_auth(&manifest, None, &client_id);
    let (session, events) = connect_as_quic(
        listener.local_addr,
        client_id,
        &manifest.swarm_id,
        auth,
        locksmith_protocol::CAP_SESSION_ENCRYPTION | locksmith_protocol::CAP_PEX,
    )
    .await?;
    assert!(!session.peer_node_id().is_empty());
    assert!(session.encrypted(), "session encryption not negotiated");

    // fetch piece 0 of file 0 over QUIC and verify its hash
    let piece = tokio::time::timeout(Duration::from_secs(15), session.request_piece(0, 0))
        .await
        .context("piece request timed out")??;
    let got = hex::encode(locksmith_crypto::piece_hash(&piece));
    assert_eq!(
        got, manifest.files[0].piece_hashes[0],
        "QUIC piece hash mismatch"
    );

    // (Authed events are emitted on the seeder side; the piece hash check
    // above already proves the full QUIC session path end-to-end.)
    drop(events);
    Ok(())
}
