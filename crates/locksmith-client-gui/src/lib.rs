//! locksmith-client-gui-lib: backend command layer for the GUI.
//!
//! Framework-agnostic async functions returning serde_json values; the
//! Tauri (or other) shell calls these. Every function drives the real
//! engine — status is never simulated.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::PathBuf;
use tokio::sync::RwLock;

use locksmith_config::EngineConfig;
use locksmith_engine::Engine;
use locksmith_manifest::SmithDocument;

/// Shared GUI backend state.
pub struct GuiBackend {
    engine: RwLock<Option<Engine>>,
    config: EngineConfig,
}

impl GuiBackend {
    pub fn new(config: EngineConfig) -> Self {
        GuiBackend {
            engine: RwLock::new(None),
            config,
        }
    }

    async fn engine(&self) -> Result<Engine> {
        let guard = self.engine.read().await;
        guard.as_ref().cloned().context("engine not started")
    }

    /// Start the engine (idempotent).
    pub async fn start(&self) -> Result<serde_json::Value> {
        let mut guard = self.engine.write().await;
        if guard.is_none() {
            *guard = Some(Engine::open(self.config.clone()).await?);
        }
        let e = guard.as_ref().unwrap();
        Ok(serde_json::json!({
            "node_id": e.node_id(),
            "listen": e.listener_addr().map(|a| a.to_string()),
        }))
    }

    pub async fn shutdown(&self) {
        *self.engine.write().await = None;
    }

    /// GET /status — downloads + peers summary.
    pub async fn status(&self) -> Result<serde_json::Value> {
        let e = self.engine().await?;
        Ok(serde_json::json!({
            "node_id": e.node_id(),
            "downloads": e.list_downloads(),
            "peers": e.connected_peers(),
            "swarms": e.seeded_swarms(),
        }))
    }

    /// POST /download {source, dest?, password?}
    pub async fn download(&self, req: DownloadRequest) -> Result<serde_json::Value> {
        let e = self.engine().await?;
        let dest = req
            .dest
            .unwrap_or_else(|| e.config().default_download_dir());
        let source = req.source.clone();
        let pw = req.password.clone();
        let id = if source.starts_with("http://") || source.starts_with("https://") {
            e.download_url(&source, req.hash.as_deref(), dest).await?
        } else {
            e.download_smith(std::path::Path::new(&source), dest, pw)
                .await?
        };
        Ok(serde_json::json!({"id": id}))
    }

    /// POST /seed {manifest, base_dir?, password?}
    pub async fn seed(&self, req: SeedRequest) -> Result<serde_json::Value> {
        let e = self.engine().await?;
        let doc = SmithDocument::from_file(std::path::Path::new(&req.manifest))?;
        let (m, pw) = match doc.kind.as_str() {
            "protected" => {
                let p = req.password.clone().context("password required")?;
                (doc.unlock(&p)?.into_manifest()?, Some(p))
            }
            _ => (doc.into_manifest()?, req.password.clone()),
        };
        let base = req.base_dir.unwrap_or_else(|| {
            PathBuf::from(&req.manifest)
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default()
        });
        let swarm = e.seed_swarm(m, base, pw).await?;
        Ok(serde_json::json!({"swarm_id": swarm}))
    }

    pub async fn unseed(&self, swarm_id: &str) -> Result<()> {
        self.engine().await?.unseed(swarm_id);
        Ok(())
    }

    pub async fn pause(&self, id: &str) -> Result<()> {
        self.engine().await?.pause(id)
    }

    pub async fn resume(&self, id: &str) -> Result<()> {
        self.engine().await?.resume(id).await
    }

    pub async fn cancel(&self, id: &str) -> Result<()> {
        self.engine().await?.cancel(id)
    }

    pub async fn remove(&self, id: &str) -> Result<()> {
        self.engine().await?.remove(id)
    }

    pub async fn inspect(
        &self,
        manifest: &str,
        password: Option<String>,
    ) -> Result<serde_json::Value> {
        let doc = SmithDocument::from_file(std::path::Path::new(manifest))?;
        match doc.kind.as_str() {
            "protected" => {
                let p = password.context("password required")?;
                let m = doc.unlock(&p)?.into_manifest()?;
                Ok(serde_json::to_value(&m)?)
            }
            _ => Ok(serde_json::to_value(&doc.into_manifest()?)?),
        }
    }

    /// Connect an extra peer to a running download.
    pub async fn connect_peer(&self, download_id: &str, addr: &str) -> Result<()> {
        self.engine()
            .await?
            .connect_peer_for_download(download_id, addr)
            .await
    }
}

#[derive(Debug, Deserialize)]
pub struct DownloadRequest {
    pub source: String,
    pub dest: Option<PathBuf>,
    pub password: Option<String>,
    pub hash: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SeedRequest {
    pub manifest: String,
    pub base_dir: Option<PathBuf>,
    pub password: Option<String>,
}

/// Tauri command wrappers (thin; keep serde_json boundary).
pub mod commands {
    use super::*;
    use std::sync::Arc as StdArc;

    pub async fn gui_start(state: StdArc<RwLock<GuiBackend>>) -> Result<serde_json::Value> {
        state.read().await.start().await
    }

    pub async fn gui_status(state: StdArc<RwLock<GuiBackend>>) -> Result<serde_json::Value> {
        state.read().await.status().await
    }

    pub async fn gui_download(
        state: StdArc<RwLock<GuiBackend>>,
        req: DownloadRequest,
    ) -> Result<serde_json::Value> {
        state.read().await.download(req).await
    }

    pub async fn gui_seed(
        state: StdArc<RwLock<GuiBackend>>,
        req: SeedRequest,
    ) -> Result<serde_json::Value> {
        state.read().await.seed(req).await
    }

    pub async fn gui_pause(state: StdArc<RwLock<GuiBackend>>, id: String) -> Result<()> {
        state.read().await.pause(&id).await
    }

    pub async fn gui_resume(state: StdArc<RwLock<GuiBackend>>, id: String) -> Result<()> {
        state.read().await.resume(&id).await
    }

    pub async fn gui_cancel(state: StdArc<RwLock<GuiBackend>>, id: String) -> Result<()> {
        state.read().await.cancel(&id).await
    }

    pub async fn gui_remove(state: StdArc<RwLock<GuiBackend>>, id: String) -> Result<()> {
        state.read().await.remove(&id).await
    }

    pub async fn gui_inspect(
        state: StdArc<RwLock<GuiBackend>>,
        manifest: String,
        password: Option<String>,
    ) -> Result<serde_json::Value> {
        state.read().await.inspect(&manifest, password).await
    }

    pub async fn gui_connect(
        state: StdArc<RwLock<GuiBackend>>,
        download_id: String,
        addr: String,
    ) -> Result<()> {
        state.read().await.connect_peer(&download_id, &addr).await
    }
}
