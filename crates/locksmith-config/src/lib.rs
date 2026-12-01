//! `locksmith.toml` configuration: schema, defaults, validation, env overrides.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("toml parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("toml serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, ConfigError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_data_dir")]
    pub data_directory: String,
    #[serde(default = "default_piece_size")]
    pub piece_size: u64,
    #[serde(default = "default_max_downloads")]
    pub max_downloads: usize,
    #[serde(default)]
    pub download_dir: Option<String>,
}

fn default_data_dir() -> String {
    "~/.locksmith".into()
}
fn default_piece_size() -> u64 {
    1024 * 1024
}
fn default_max_downloads() -> usize {
    8
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            data_directory: default_data_dir(),
            piece_size: default_piece_size(),
            max_downloads: default_max_downloads(),
            download_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default = "default_true")]
    pub quic_enabled: bool,
    #[serde(default = "default_true")]
    pub tcp_fallback_enabled: bool,
    #[serde(default = "default_true")]
    pub tcp_tls_enabled: bool,
    #[serde(default = "default_true")]
    pub lan_discovery_enabled: bool,
    #[serde(default = "default_true")]
    pub dht_enabled: bool,
    #[serde(default = "default_true")]
    pub pex_enabled: bool,
    #[serde(default = "default_true")]
    pub tracker_enabled: bool,
    #[serde(default = "default_true")]
    pub listen_enabled: bool,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub dht_bootstrap: Vec<String>,
    #[serde(default)]
    pub trackers: Vec<String>,
    #[serde(default)]
    pub known_peers: Vec<String>,
    #[serde(default)]
    pub limits: NetworkLimits,
}

fn default_true() -> bool {
    true
}
fn default_listen_addr() -> String {
    "0.0.0.0:0".into()
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            quic_enabled: true,
            tcp_fallback_enabled: true,
            tcp_tls_enabled: true,
            lan_discovery_enabled: true,
            dht_enabled: true,
            pex_enabled: true,
            tracker_enabled: true,
            listen_enabled: true,
            listen_addr: default_listen_addr(),
            dht_bootstrap: vec![],
            trackers: vec![],
            known_peers: vec![],
            limits: NetworkLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkLimits {
    #[serde(default = "default_max_conn")]
    pub max_connections: usize,
    #[serde(default = "default_max_conn_peer")]
    pub max_connections_per_peer: usize,
    #[serde(default = "default_max_req_peer")]
    pub max_requests_per_peer: usize,
    #[serde(default)]
    pub max_peers_per_swarm: usize,
}

fn default_max_conn() -> usize {
    200
}
fn default_max_conn_peer() -> usize {
    4
}
fn default_max_req_peer() -> usize {
    4
}

impl Default for NetworkLimits {
    fn default() -> Self {
        Self {
            max_connections: default_max_conn(),
            max_connections_per_peer: default_max_conn_peer(),
            max_requests_per_peer: default_max_req_peer(),
            max_peers_per_swarm: 50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthConfig {
    /// Bytes/sec; 0 = unlimited.
    #[serde(default)]
    pub download_limit: u64,
    #[serde(default)]
    pub upload_limit: u64,
}

impl Default for BandwidthConfig {
    fn default() -> Self {
        Self { download_limit: 0, upload_limit: 0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_true")]
    pub require_tls: bool,
    #[serde(default = "default_true")]
    pub verify_signatures: bool,
    #[serde(default = "default_true")]
    pub allow_public_swarms: bool,
    #[serde(default = "default_true")]
    pub allow_password_swarms: bool,
    #[serde(default = "default_true")]
    pub allow_restricted_swarms: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            require_tls: true,
            verify_signatures: true,
            allow_public_swarms: true,
            allow_password_swarms: true,
            allow_restricted_swarms: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_db")]
    pub database: String,
    #[serde(default = "default_true")]
    pub preserve_verified_pieces: bool,
    /// Re-hash verified pieces from disk on startup (slower, safer).
    #[serde(default = "default_true")]
    pub reverify_on_startup: bool,
}

fn default_db() -> String {
    "locksmith.db".into()
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            database: default_db(),
            preserve_verified_pieces: true,
            reverify_on_startup: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_admin_addr")]
    pub admin_listen: String,
    /// Admin API token (generated on first run if absent, stored in data dir).
    #[serde(default)]
    pub admin_token: Option<String>,
}

fn default_admin_addr() -> String {
    "127.0.0.1:7365".into()
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            admin_listen: default_admin_addr(),
            admin_token: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerConfigFile {
    #[serde(default = "default_req_per_source")]
    pub max_requests_per_source: usize,
    #[serde(default = "default_endgame")]
    pub endgame_threshold: usize,
    #[serde(default = "default_lease")]
    pub lease_secs: i64,
    #[serde(default = "default_true")]
    pub rarest_first: bool,
}

fn default_req_per_source() -> usize {
    4
}
fn default_endgame() -> usize {
    8
}
fn default_lease() -> i64 {
    120
}

impl Default for SchedulerConfigFile {
    fn default() -> Self {
        Self {
            max_requests_per_source: default_req_per_source(),
            endgame_threshold: default_endgame(),
            lease_secs: default_lease(),
            rarest_first: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub bandwidth: BandwidthConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub core: CoreConfig,
    #[serde(default)]
    pub scheduler: SchedulerConfigFile,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            network: NetworkConfig::default(),
            bandwidth: BandwidthConfig::default(),
            security: SecurityConfig::default(),
            storage: StorageConfig::default(),
            core: CoreConfig::default(),
            scheduler: SchedulerConfigFile::default(),
        }
    }
}

impl Config {
    /// Load from a TOML file, applying env overrides (LOCKSMITH_*).
    pub fn load(path: &PathBuf) -> Result<Self> {
        let text = if path.exists() {
            std::fs::read_to_string(path)?
        } else {
            String::new()
        };
        let mut cfg: Config = if text.trim().is_empty() {
            Config::default()
        } else {
            toml::from_str(&text)?
        };
        cfg.apply_env();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load with defaults when file missing.
    pub fn load_or_default(path: &PathBuf) -> Result<Self> {
        Self::load(path)
    }

    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("LOCKSMITH_DATA_DIR") {
            self.general.data_directory = v;
        }
        if let Ok(v) = std::env::var("LOCKSMITH_LISTEN_ADDR") {
            self.network.listen_addr = v;
        }
        if let Ok(v) = std::env::var("LOCKSMITH_DOWNLOAD_LIMIT") {
            if let Ok(n) = v.parse() {
                self.bandwidth.download_limit = n;
            }
        }
        if let Ok(v) = std::env::var("LOCKSMITH_UPLOAD_LIMIT") {
            if let Ok(n) = v.parse() {
                self.bandwidth.upload_limit = n;
            }
        }
        if let Ok(v) = std::env::var("LOCKSMITH_DHT") {
            self.network.dht_enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("LOCKSMITH_LAN_DISCOVERY") {
            self.network.lan_discovery_enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.general.piece_size < 64 * 1024 {
            return Err(ConfigError::Invalid("piece_size below 64 KiB".into()));
        }
        if self.network.limits.max_requests_per_peer == 0 {
            return Err(ConfigError::Invalid("max_requests_per_peer must be > 0".into()));
        }
        Ok(())
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

/// Expand `~` in a path string.
pub fn expand_tilde(s: &str) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(s)
}

/// Engine-facing flattened config.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    pub storage: StorageConfig,
    pub network: NetworkConfig,
    pub bandwidth: BandwidthConfig,
    pub security: SecurityConfig,
    pub scheduler: SchedulerConfigFile,
    pub general: GeneralConfig,
}

impl EngineConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            data_dir: expand_tilde(&cfg.general.data_directory),
            storage: cfg.storage.clone(),
            network: cfg.network.clone(),
            bandwidth: cfg.bandwidth.clone(),
            security: cfg.security.clone(),
            scheduler: cfg.scheduler.clone(),
            general: cfg.general.clone(),
        }
    }

    pub fn storage_db_path(&self) -> PathBuf {
        self.data_dir.join(&self.storage.database)
    }

    pub fn default_download_dir(&self) -> PathBuf {
        self.general
            .download_dir
            .as_ref()
            .map(|s| expand_tilde(s))
            .unwrap_or_else(|| self.data_dir.join("downloads"))
    }
}
