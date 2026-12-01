//! Tauri 2 shell for Locksmith. All logic lives in
//! `locksmith-client-gui-lib` (engine-backed commands); this file only
//! wires managed state and the command table.

use std::sync::Arc;

use locksmith_client_gui_lib::commands;
use locksmith_client_gui_lib::GuiBackend;
use locksmith_config::{Config, EngineConfig};
use tokio::sync::RwLock;

type Shared = Arc<RwLock<GuiBackend>>;

#[tauri::command]
async fn gui_start(state: tauri::State<'_, Shared>) -> Result<serde_json::Value, String> {
    commands::gui_start(state.inner().clone()).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_status(state: tauri::State<'_, Shared>) -> Result<serde_json::Value, String> {
    commands::gui_status(state.inner().clone()).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_download(
    state: tauri::State<'_, Shared>,
    req: locksmith_client_gui_lib::DownloadRequest,
) -> Result<serde_json::Value, String> {
    commands::gui_download(state.inner().clone(), req).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_seed(
    state: tauri::State<'_, Shared>,
    req: locksmith_client_gui_lib::SeedRequest,
) -> Result<serde_json::Value, String> {
    commands::gui_seed(state.inner().clone(), req).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_pause(state: tauri::State<'_, Shared>, id: String) -> Result<(), String> {
    commands::gui_pause(state.inner().clone(), id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_resume(state: tauri::State<'_, Shared>, id: String) -> Result<(), String> {
    commands::gui_resume(state.inner().clone(), id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_cancel(state: tauri::State<'_, Shared>, id: String) -> Result<(), String> {
    commands::gui_cancel(state.inner().clone(), id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_remove(state: tauri::State<'_, Shared>, id: String) -> Result<(), String> {
    commands::gui_remove(state.inner().clone(), id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_inspect(
    state: tauri::State<'_, Shared>,
    manifest: String,
    password: Option<String>,
) -> Result<serde_json::Value, String> {
    commands::gui_inspect(state.inner().clone(), manifest, password)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn gui_connect(
    state: tauri::State<'_, Shared>,
    download_id: String,
    addr: String,
) -> Result<(), String> {
    commands::gui_connect(state.inner().clone(), download_id, addr)
        .await
        .map_err(|e| e.to_string())
}

fn default_engine_config() -> EngineConfig {
    let path = dirs_next_config_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("locksmith")
        .join("config.toml");
    let cfg = Config::load(&path).unwrap_or_default();
    EngineConfig::from_config(&cfg)
}

fn dirs_next_config_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let backend: Shared = Arc::new(RwLock::new(GuiBackend::new(default_engine_config())));
    tauri::Builder::default()
        .manage(backend)
        .invoke_handler(tauri::generate_handler![
            gui_start,
            gui_status,
            gui_download,
            gui_seed,
            gui_pause,
            gui_resume,
            gui_cancel,
            gui_remove,
            gui_inspect,
            gui_connect,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
