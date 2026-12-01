//! locksmith-core: headless distribution server.
//!
//! Runs the engine plus an authenticated admin HTTP API (axum) for remote
//! management: status, downloads, peers, swarms, seeding.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::Html;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::watch;

use locksmith_api::{
    require_auth, AdminToken, ApiError, DownloadView, Health, PeerView, StartDownloadRequest,
    SwarmView,
};
use locksmith_config::EngineConfig;
use locksmith_engine::Engine;

/// Shared server state.
#[derive(Clone)]
pub struct CoreState {
    pub engine: Engine,
    pub token: AdminToken,
    pub started: Instant,
}

/// Configuration for the core server.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub engine: EngineConfig,
    /// Admin API listen address (e.g. 127.0.0.1:7845).
    pub api_addr: SocketAddr,
    /// Bearer token for the admin API. If None a random token is generated
    /// and logged at startup.
    pub api_token: Option<String>,
}

impl Default for CoreConfig {
    fn default() -> Self {
        CoreConfig {
            engine: EngineConfig::from_config(&locksmith_config::Config::default()),
            api_addr: "127.0.0.1:7845".parse().unwrap(),
            api_token: None,
        }
    }
}

/// A running core server. Drop or call `shutdown` to stop.
pub struct CoreServer {
    pub state: CoreState,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    pub api_addr: SocketAddr,
}

impl CoreServer {
    /// Open the engine and bind the admin API.
    pub async fn start(cfg: CoreConfig) -> Result<Self> {
        let engine = Engine::open(cfg.engine.clone()).await?;
        let token = AdminToken(cfg.api_token.unwrap_or_else(|| {
            use sha2::Digest;
            let mut h = sha2::Sha256::new();
            h.update(uuid::Uuid::new_v4().to_string().as_bytes());
            h.update(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
                    .to_le_bytes(),
            );
            hex::encode(h.finalize())[..32].to_string()
        }));
        let state = CoreState {
            engine,
            token: token.clone(),
            started: Instant::now(),
        };

        let app = build_router(state.clone());
        let listener = TcpListener::bind(cfg.api_addr)
            .await
            .with_context(|| format!("bind admin api {}", cfg.api_addr))?;
        let api_addr = listener.local_addr()?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.changed().await;
                })
                .await
                .ok();
        });
        tracing::info!(%api_addr, "locksmith-core admin api listening");
        Ok(CoreServer {
            state,
            shutdown_tx,
            task,
            api_addr,
        })
    }

    /// Convenience: print the admin token (generated or configured).
    pub fn api_token(&self) -> &str {
        &self.state.token.0
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

fn build_router(state: CoreState) -> Router {
    let token = state.token.clone();
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/status", get(status))
        .route(
            "/api/v1/downloads",
            get(list_downloads).post(start_download),
        )
        .route(
            "/api/v1/downloads/{id}",
            get(get_download)
                .delete(remove_download)
                .patch(control_download),
        )
        .route("/api/v1/peers", get(list_peers))
        .route("/api/v1/swarms", get(list_swarms).post(seed_swarm))
        .route("/api/v1/swarms/{id}", delete(unseed_swarm))
        .route("/api/v1/connect", post(connect_peer))
        .layer(axum::middleware::from_fn_with_state(token, require_auth))
        // Web dashboard (GUI shell). Added after the auth layer so the page
        // itself loads without credentials; all /api calls still require
        // the bearer token, which the page prompts for once.
        .route("/", get(dashboard))
        .route("/app", get(dashboard))
        .with_state(state)
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}

fn err(e: anyhow::Error) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ApiError {
            error: format!("{e:#}"),
        }),
    )
        .into_response()
}

fn not_found(what: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(ApiError {
            error: format!("{what} not found"),
        }),
    )
        .into_response()
}

async fn health(State(s): State<CoreState>) -> Json<Health> {
    Json(Health {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        node_id: s.engine.node_id().to_string(),
        uptime_secs: s.started.elapsed().as_secs(),
    })
}

async fn status(State(s): State<CoreState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "node_id": s.engine.node_id(),
        "downloads": s.engine.list_downloads().len(),
        "peers": s.engine.connected_peers().len(),
        "swarms": s.engine.seeded_swarms(),
        "listen": s.engine.listener_addr().map(|a| a.to_string()),
    }))
}

fn download_view(d: &locksmith_engine::DownloadStatus) -> DownloadView {
    DownloadView {
        id: d.id.clone(),
        swarm_id: d.swarm_id.clone(),
        name: d.name.clone(),
        state: d.state.clone(),
        verified_bytes: d.verified_bytes,
        total_bytes: d.total_bytes,
        completed_pieces: d.completed_pieces,
        total_pieces: d.total_pieces,
    }
}

async fn list_downloads(State(s): State<CoreState>) -> Json<Vec<DownloadView>> {
    Json(
        s.engine
            .list_downloads()
            .iter()
            .map(download_view)
            .collect(),
    )
}

async fn start_download(
    State(s): State<CoreState>,
    Json(req): Json<StartDownloadRequest>,
) -> Response {
    let dest = req
        .dest
        .map(PathBuf::from)
        .unwrap_or_else(|| s.engine.config().default_download_dir());
    let src = req.source.clone();
    let pw = req.password.clone();
    let engine = s.engine.clone();
    let result = if src.starts_with("http://") || src.starts_with("https://") {
        engine.download_url(&src, None, dest).await
    } else {
        let path = PathBuf::from(&src);
        let Some(doc) = locksmith_manifest::SmithDocument::from_file(&path)
            .map_err(|e| err(e.into()))
            .ok()
        else {
            return err(anyhow::anyhow!("cannot read manifest {src}")).into_response();
        };
        let doc = match doc.kind.as_str() {
            "protected" => match pw.clone() {
                Some(p) => match doc.unlock(&p) {
                    Ok(d) => d,
                    Err(e) => return err(e.into()).into_response(),
                },
                None => return err(anyhow::anyhow!("password required")).into_response(),
            },
            _ => doc,
        };
        let m = match doc.into_manifest() {
            Ok(m) => m,
            Err(e) => return err(e.into()).into_response(),
        };
        engine.download_smith_manifest(m, dest, pw).await
    };
    match result {
        Ok(id) => (StatusCode::ACCEPTED, Json(serde_json::json!({"id": id}))).into_response(),
        Err(e) => err(e).into_response(),
    }
}

async fn get_download(State(s): State<CoreState>, AxPath(id): AxPath<String>) -> Response {
    match s.engine.get_download(&id) {
        Some(d) => Json(serde_json::to_value(download_view(&d)).unwrap()).into_response(),
        None => not_found("download"),
    }
}

#[derive(Deserialize)]
struct ControlBody {
    action: String,
}

async fn control_download(
    State(s): State<CoreState>,
    AxPath(id): AxPath<String>,
    Json(body): Json<ControlBody>,
) -> Response {
    let r = match body.action.as_str() {
        "pause" => s.engine.pause(&id),
        "resume" => s.engine.resume(&id).await.map(|_| ()),
        "cancel" => s.engine.cancel(&id),
        _ => return err(anyhow::anyhow!("unknown action")).into_response(),
    };
    match r {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(e).into_response(),
    }
}

async fn remove_download(State(s): State<CoreState>, AxPath(id): AxPath<String>) -> Response {
    match s.engine.remove(&id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(e).into_response(),
    }
}

async fn list_peers(State(s): State<CoreState>) -> Json<Vec<PeerView>> {
    Json(
        s.engine
            .connected_peers()
            .into_iter()
            .map(|p| PeerView {
                node_id: p.node_id,
                addr: p.addr,
                swarm_id: p.swarm_id,
                alive: p.alive,
            })
            .collect(),
    )
}

async fn list_swarms(State(s): State<CoreState>) -> Json<Vec<SwarmView>> {
    let mut out = Vec::new();
    for swarm_id in s.engine.seeded_swarms() {
        if let Some(m) = s.engine.swarm_manifest(&swarm_id) {
            out.push(SwarmView {
                swarm_id: swarm_id.clone(),
                name: m.name.clone(),
                files: m.files.len(),
                total_bytes: m.files.iter().map(|f| f.size).sum(),
                piece_size: m.piece_size,
            });
        }
    }
    Json(out)
}

#[derive(Deserialize)]
pub struct SeedRequest {
    /// Path to a .smith manifest on this server.
    pub manifest: String,
    /// Directory containing the files (default: manifest's dir).
    pub base_dir: Option<String>,
    pub password: Option<String>,
}

async fn seed_swarm(State(s): State<CoreState>, Json(req): Json<SeedRequest>) -> Response {
    let mpath = PathBuf::from(&req.manifest);
    let doc = match locksmith_manifest::SmithDocument::from_file(&mpath) {
        Ok(d) => d,
        Err(e) => return err(e.into()).into_response(),
    };
    let doc = match doc.kind.as_str() {
        "protected" => match req.password.clone() {
            Some(p) => match doc.unlock(&p) {
                Ok(d) => d,
                Err(e) => return err(e.into()).into_response(),
            },
            None => return err(anyhow::anyhow!("password required")).into_response(),
        },
        _ => doc,
    };
    let m = match doc.into_manifest() {
        Ok(m) => m,
        Err(e) => return err(e.into()).into_response(),
    };
    let base = req
        .base_dir
        .map(PathBuf::from)
        .or_else(|| mpath.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    match s.engine.seed_swarm(m, base, req.password).await {
        Ok(id) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"swarm_id": id})),
        )
            .into_response(),
        Err(e) => err(e).into_response(),
    }
}

async fn unseed_swarm(State(s): State<CoreState>, AxPath(id): AxPath<String>) -> Response {
    s.engine.unseed(&id);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
pub struct ConnectRequest {
    /// Download id to attach the peer to.
    pub download_id: String,
    /// host:port of the peer.
    pub addr: String,
}

async fn connect_peer(State(s): State<CoreState>, Json(req): Json<ConnectRequest>) -> Response {
    match s
        .engine
        .connect_peer_for_download(&req.download_id, &req.addr)
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(e).into_response(),
    }
}
