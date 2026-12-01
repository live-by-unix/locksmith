//! locksmith-demo: local demo website for Locksmith.
//!
//! Serves a self-contained HTML page on 127.0.0.1 that demonstrates the
//! real engine: create a swarm from generated files, then download it back
//! through the engine and verify. No deployment — local only.

use anyhow::Result;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

use locksmith_config::{Config, EngineConfig};
use locksmith_engine::Engine;
use locksmith_manifest::{
    create_manifest, verify_files_on_disk, AccessModeInfo, CreateOptions, SmithDocument,
};

const INDEX_HTML: &str = r##"<!doctype html>
<html><head><meta charset="utf-8"><title>Locksmith Demo</title>
<style>
body{font-family:system-ui;max-width:760px;margin:2rem auto;padding:0 1rem;background:#0f1115;color:#e6e6e6}
h1{color:#7fd1ff} code{background:#1c2230;padding:.1em .4em;border-radius:4px}
button{background:#2b62c4;color:#fff;border:0;padding:.5em 1em;border-radius:6px;cursor:pointer}
pre{background:#161b26;padding:1em;border-radius:8px;overflow:auto;white-space:pre-wrap}
.ok{color:#6fdc8c}.err{color:#ff7b72}
</style></head><body>
<h1>Locksmith — decentralized file distribution</h1>
<p>This page drives the <b>real</b> Locksmith engine locally: it generates files,
builds a <code>.smith</code> manifest, seeds the swarm, downloads it back through
the piece scheduler, and verifies SHA-256 of every file.</p>
<p>Node id: <code id="nid">…</code></p>
<button onclick="run()">Run end-to-end demo</button>
<pre id="out">click the button…</pre>
<script>
const out=(t,c)=>{const e=document.getElementById('out');e.textContent+=t+'\n';e.className=c||''};
async function run(){
 document.getElementById('out').textContent='';
 try{
  const r=await fetch('/api/demo/run',{method:'POST'}).then(r=>r.json());
  out('created swarm: '+r.swarm_id,'ok');
  out('files: '+r.files.map(f=>f.path+' ('+f.size+' B)').join(', '));
  out('download id: '+r.download_id);
  out('pieces: '+r.completed_pieces+'/'+r.total_pieces,'ok');
  out('verify: '+(r.verify_errors.length?r.verify_errors.join('; '):'ALL FILES VERIFIED'),'ok');
 }catch(e){out('ERROR: '+e,'err');}
}
fetch('/api/status').then(r=>r.json()).then(s=>document.getElementById('nid').textContent=s.node_id).catch(()=>{});
</script></body></html>"##;

struct DemoState {
    engine: Mutex<Option<Engine>>,
    workdir: PathBuf,
}

#[derive(Deserialize)]
struct RunRequest {}

#[tokio::main]
async fn main() -> Result<()> {
    let addr: SocketAddr = std::env::var("LOCKSMITH_DEMO_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()?;

    let workdir = std::env::temp_dir().join("locksmith-demo");
    std::fs::create_dir_all(&workdir)?;

    let mut cfg = Config::default();
    cfg.general.data_directory = workdir.join("data").display().to_string();
    cfg.network.listen_addr = "127.0.0.1:0".into();
    let _ecfg = EngineConfig::from_config(&cfg);

    let state = Arc::new(DemoState {
        engine: Mutex::new(None),
        workdir,
    });
    let app = Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route("/api/status", get(status))
        .route("/api/demo/run", post(run_demo))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("locksmith-demo listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn engine(state: &DemoState) -> Result<Engine> {
    let mut g = state.engine.lock().await;
    if g.is_none() {
        let mut cfg = Config::default();
        cfg.general.data_directory = state.workdir.join("data").display().to_string();
        cfg.network.listen_addr = "127.0.0.1:0".into();
        *g = Some(Engine::open(EngineConfig::from_config(&cfg)).await?);
    }
    Ok(g.as_ref().unwrap().clone())
}

async fn status(
    axum::extract::State(state): axum::extract::State<Arc<DemoState>>,
) -> Json<serde_json::Value> {
    match engine(&state).await {
        Ok(e) => Json(serde_json::json!({"node_id": e.node_id()})),
        Err(e) => Json(serde_json::json!({"error": e.to_string()})),
    }
}

async fn run_demo(
    axum::extract::State(state): axum::extract::State<Arc<DemoState>>,
    Json(_req): Json<RunRequest>,
) -> Json<serde_json::Value> {
    match demo_inner(&state).await {
        Ok(v) => Json(v),
        Err(e) => Json(serde_json::json!({"error": format!("{e:#}") })),
    }
}

async fn demo_inner(state: &DemoState) -> Result<serde_json::Value> {
    let e = engine(state).await?;
    let run = state.workdir.join(format!("run-{}", uuid::Uuid::new_v4()));
    let files_dir = run.join("files");
    let dest = run.join("download");
    std::fs::create_dir_all(&files_dir)?;
    std::fs::create_dir_all(&dest)?;

    // generate 3 deterministic files
    let mut inputs = Vec::new();
    let mut file_infos = Vec::new();
    for (i, (name, size)) in [
        ("alpha.txt", 300_000usize),
        ("beta.bin", 500_000),
        ("gamma.md", 120_000),
    ]
    .iter()
    .enumerate()
    {
        let p = files_dir.join(name);
        let mut data = Vec::with_capacity(*size);
        let mut x = 0x1234_5678u32.wrapping_add(i as u32);
        while data.len() < *size {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.extend_from_slice(&x.to_le_bytes());
        }
        data.truncate(*size);
        std::fs::write(&p, &data)?;
        inputs.push(p.clone());
        file_infos.push(serde_json::json!({"path": name, "size": size}));
    }

    let manifest = create_manifest(
        &inputs,
        &CreateOptions {
            piece_size: 256 * 1024,
            name: Some("demo-swarm".into()),
            password: None,
            encrypt_content: false,
            access: AccessModeInfo::Public,
            allowed_keys: vec![],
            sources: Default::default(),
            sign: false,
            meta: None,
        },
    )?;

    let swarm_id = e
        .seed_swarm(manifest.clone(), files_dir.clone(), None)
        .await?;

    // A second engine acts as the leecher; it fetches pieces from the
    // seeder's P2P listener — the real end-to-end path.
    // Download verification: create a *second* engine acting as leecher.
    let mut cfg2 = Config::default();
    cfg2.general.data_directory = run.join("leecher-data").display().to_string();
    cfg2.network.listen_addr = "127.0.0.1:0".into();
    let leecher = Engine::open(EngineConfig::from_config(&cfg2)).await?;

    // point leecher at seeder via manifest peer hint
    let seeder_addr = e.listener_addr().map(|a| a.to_string());
    let mut m3 = manifest.clone();
    if let Some(a) = &seeder_addr {
        m3.sources.peers = vec![a.clone()];
    }
    let doc = SmithDocument::plain(m3.clone());
    let smith = run.join("demo.smith");
    doc.write_to(&smith)?;

    let id = leecher.download_smith(&smith, dest.clone(), None).await?;
    // wait for completion (bounded)
    let start = std::time::Instant::now();
    loop {
        if let Some(s) = leecher.get_download(&id) {
            if s.state == "completed" {
                break;
            }
            if s.state == "failed" || s.state == "cancelled" {
                anyhow::bail!("download {}", s.state);
            }
        }
        if start.elapsed() > std::time::Duration::from_secs(60) {
            anyhow::bail!("demo download timed out");
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let s = leecher.get_download(&id).unwrap();
    let errors = verify_files_on_disk(&manifest, &dest.join("demo-swarm"))?;

    Ok(serde_json::json!({
        "swarm_id": swarm_id,
        "seeder_addr": seeder_addr,
        "download_id": id,
        "completed_pieces": s.completed_pieces,
        "total_pieces": s.total_pieces,
        "files": file_infos,
        "verify_errors": errors,
    }))
}
