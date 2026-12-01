//! Locksmith Client CLI: command implementations shared by the `locksmith`
//! binary. All commands drive the real engine — no simulated state.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use locksmith_config::{Config, EngineConfig};
use locksmith_engine::Engine;
use locksmith_manifest::AccessModeInfo;
use locksmith_manifest::{
    create_manifest, protect_document, sign_document, verify_files_on_disk, CreateOptions,
    SmithDocument,
};

#[derive(Parser)]
#[command(name = "locksmith", version, about = "Locksmith — decentralized encrypted file distribution", long_about = None)]
pub struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Path to locksmith.toml (default: $LOCKSMITH_CONFIG or ~/.locksmith/locksmith.toml).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,

    /// Data directory override.
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Download a .smith manifest or an HTTP(S) URL.
    Download {
        /// Path to .smith file or http(s):// URL.
        source: String,
        /// Whole-file SHA-256 (hex) for URL downloads.
        #[arg(long)]
        hash: Option<String>,
        /// Destination directory.
        #[arg(long, short)]
        dest: Option<PathBuf>,
        /// Swarm password (prefer LOCKSMITH_PASSWORD env or prompt).
        #[arg(long)]
        password: Option<String>,
    },
    /// Create a .smith manifest for files or folders.
    Create {
        /// Files or directories to include.
        inputs: Vec<PathBuf>,
        /// Output .smith path (default: <name>.smith).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Piece size in bytes (default 1 MiB).
        #[arg(long)]
        piece_size: Option<u64>,
        /// Swarm name.
        #[arg(long)]
        name: Option<String>,
        /// Password-protect the manifest and swarm (prompts if not given).
        #[arg(long)]
        password: bool,
        /// Enable AES-256-GCM content encryption for P2P pieces.
        #[arg(long)]
        encrypt: bool,
        /// Access mode: public|password|restricted.
        #[arg(long, default_value = "public")]
        access: String,
        /// Ed25519 public key allowed to join (repeatable; for restricted).
        #[arg(long = "allow-key")]
        allowed_keys: Vec<String>,
        /// HTTP mirror URL (repeatable).
        #[arg(long = "http")]
        http: Vec<String>,
        /// Tracker URL (repeatable).
        #[arg(long = "tracker")]
        trackers: Vec<String>,
        /// Sign the manifest with the local Ed25519 identity.
        #[arg(long)]
        sign: bool,
    },
    /// Seed a swarm from a .smith manifest and local files.
    Seed {
        /// Path to .smith manifest.
        manifest: PathBuf,
        /// Directory containing the files (default: manifest's directory).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Swarm password.
        #[arg(long)]
        password: Option<String>,
    },
    /// Stop seeding a swarm.
    Unseed {
        /// Swarm id.
        swarm: String,
    },
    /// Inspect a .smith manifest.
    Inspect {
        /// Path to .smith file.
        manifest: PathBuf,
        /// Password for protected manifests.
        #[arg(long)]
        password: Option<String>,
    },
    /// Verify files on disk against a manifest.
    Verify {
        /// Path to .smith file.
        manifest: PathBuf,
        /// Base directory containing the files.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Password for protected manifests.
        #[arg(long)]
        password: Option<String>,
    },
    /// Unlock a password-protected .smith into a plain .smith.
    Unlock {
        /// Path to protected .smith.
        manifest: PathBuf,
        /// Output path (default: <name>.unlocked.smith).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Password (prefer env LOCKSMITH_PASSWORD or prompt).
        #[arg(long)]
        password: Option<String>,
    },
    /// Sign a .smith manifest with the local identity.
    Sign {
        /// Path to .smith file.
        manifest: PathBuf,
        /// Password for protected manifests.
        #[arg(long)]
        password: Option<String>,
    },
    /// List downloads.
    Status {
        /// Show one download in detail.
        id: Option<String>,
    },
    /// List known/connected peers.
    Peers {
        /// Filter by swarm id.
        swarm: Option<String>,
    },
    /// Show or edit configuration.
    Config {
        /// Print effective config.
        #[arg(long)]
        show: bool,
        /// Set a key (section.key=value).
        #[arg(long)]
        set: Option<String>,
    },
    /// Pause a download.
    Pause { id: String },
    /// Resume a download.
    Resume {
        id: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Cancel a download.
    Cancel { id: String },
    /// Remove a download record.
    Remove { id: String },
    /// Show peers/sources for a download ("search" for more sources).
    Search { id: String },
    /// Launch the terminal UI.
    Tui,
    /// Print version.
    Version,
}

pub fn config_path(cli: &Cli) -> PathBuf {
    if let Some(p) = &cli.config {
        return p.clone();
    }
    if let Ok(p) = std::env::var("LOCKSMITH_CONFIG") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".locksmith")
        .join("locksmith.toml")
}

/// Helper: resolve password from flag, env, or interactive prompt.
pub fn resolve_password(flag: Option<String>, what: &str) -> Result<Option<String>> {
    if let Some(p) = flag {
        return Ok(Some(p));
    }
    if let Ok(p) = std::env::var("LOCKSMITH_PASSWORD") {
        if !p.is_empty() {
            return Ok(Some(p));
        }
    }
    // interactive prompt (hidden input) when tty
    if atty_stdin() {
        let pw = rpassword::prompt_password(format!("{what} password: "))?;
        if pw.is_empty() {
            anyhow::bail!("empty password");
        }
        return Ok(Some(pw));
    }
    Ok(None)
}

fn atty_stdin() -> bool {
    #[cfg(unix)]
    {
        libc_isatty()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn libc_isatty() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdin())
}

pub async fn run(cli: Cli) -> Result<i32> {
    let json = cli.json;
    let cfg_path = config_path(&cli);
    let cli_data_dir = cli.data_dir.clone();
    match cli.command {
        Commands::Create {
            inputs,
            out,
            piece_size,
            name,
            password,
            encrypt,
            access,
            allowed_keys,
            http,
            trackers,
            sign,
        } => {
            if inputs.is_empty() {
                anyhow::bail!("no inputs");
            }
            let access_mode = match access.as_str() {
                "public" => AccessModeInfo::Public,
                "password" => AccessModeInfo::Password,
                "restricted" => AccessModeInfo::Restricted,
                other => anyhow::bail!("bad access mode {other}"),
            };
            let pw = if password {
                Some(resolve_password(None, "swarm")?.context("password required")?)
            } else {
                None
            };
            let opts = CreateOptions {
                piece_size: piece_size.unwrap_or(1024 * 1024),
                name,
                password: pw.clone(),
                encrypt_content: encrypt,
                access: access_mode.clone(),
                allowed_keys,
                sources: locksmith_manifest::Sources {
                    http,
                    trackers,
                    peers: vec![],
                },
                sign: false,
                meta: None,
            };
            let manifest = create_manifest(&inputs, &opts)?;
            // A password always protects the document envelope; access=password
            // additionally requires it for swarm auth.
            let doc = if let Some(pw_str) = &pw {
                protect_document(&manifest, pw_str)?
            } else {
                SmithDocument::plain(manifest)
            };
            let mut doc = doc;
            if sign {
                let data_dir = std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."));
                let dd = data_dir.join(".locksmith");
                sign_document(&mut doc, &dd)?;
            }
            let out_path = out.unwrap_or_else(|| {
                PathBuf::from(format!(
                    "{}.smith",
                    doc.manifest()
                        .map(|m| m.name.clone())
                        .unwrap_or_else(|_| "swarm".into())
                ))
            });
            doc.write_to(&out_path)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": true, "path": out_path, "kind": doc.kind})
                );
            } else {
                println!("created {} (kind={})", out_path.display(), doc.kind);
            }
            Ok(0)
        }
        Commands::Download {
            source,
            hash,
            dest,
            password,
        } => {
            let (engine, ecfg) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            let dest_dir = dest.unwrap_or_else(|| ecfg.default_download_dir());
            let pw = resolve_password(password, "swarm")?;
            let id = if source.starts_with("http://") || source.starts_with("https://") {
                engine
                    .download_url(&source, hash.as_deref(), dest_dir)
                    .await?
            } else {
                engine
                    .download_smith(Path::new(&source), dest_dir, pw)
                    .await?
            };
            // wait for completion (bounded)
            let id = wait_for_download(&engine, &id, std::time::Duration::from_secs(600)).await?;
            if json {
                if let Some(s) = engine.get_download(&id) {
                    println!("{}", serde_json::to_string_pretty(&s)?);
                }
            } else {
                println!("download {id} completed");
            }
            Ok(0)
        }
        Commands::Seed {
            manifest,
            path,
            password,
        } => {
            let (engine, _ecfg) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            let doc = SmithDocument::from_file(&manifest)?;
            let pw = resolve_password(password, "swarm")?;
            let (m, used_pw) = unlock_doc(doc, pw.clone())?;
            let base = path.unwrap_or_else(|| {
                manifest
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let swarm_id = engine.seed_swarm(m, base, used_pw).await?;
            println!("seeding swarm {swarm_id}");
            // run until ctrl-c
            tokio::signal::ctrl_c().await.ok();
            engine.unseed(&swarm_id);
            Ok(0)
        }
        Commands::Unseed { swarm } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            engine.unseed(&swarm);
            println!("unseeded {swarm}");
            Ok(0)
        }
        Commands::Inspect { manifest, password } => {
            let doc = SmithDocument::from_file(&manifest)?;
            let pw = resolve_password(password, "manifest")?;
            match doc.kind.as_str() {
                "protected" => {
                    let pw = pw.context("password required")?;
                    let unlocked = doc.unlock(&pw)?;
                    let m = unlocked.into_manifest()?;
                    print_manifest(&m, json);
                }
                _ => {
                    let m = doc.into_manifest()?;
                    print_manifest(&m, json);
                }
            }
            Ok(0)
        }
        Commands::Verify {
            manifest,
            path,
            password,
        } => {
            let doc = SmithDocument::from_file(&manifest)?;
            let pw = resolve_password(password, "manifest")?;
            let (m, _) = unlock_doc(doc, pw)?;
            let base = path.unwrap_or_else(|| {
                manifest
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let errors = verify_files_on_disk(&m, &base)?;
            if errors.is_empty() {
                println!("OK: all files verified");
                Ok(0)
            } else {
                for e in &errors {
                    eprintln!("FAIL: {e}");
                }
                Ok(1)
            }
        }
        Commands::Unlock {
            manifest,
            out,
            password,
        } => {
            let doc = SmithDocument::from_file(&manifest)?;
            let pw = resolve_password(password, "manifest")?;
            let out_path = out.unwrap_or_else(|| manifest.with_extension("unlocked.smith"));
            let unlocked = match doc.kind.as_str() {
                "protected" => {
                    let pw = pw.context("password required")?;
                    doc.unlock(&pw)?
                }
                _ => anyhow::bail!("manifest is not protected"),
            };
            unlocked.write_to(&out_path)?;
            println!("unlocked -> {}", out_path.display());
            Ok(0)
        }
        Commands::Sign { manifest, password } => {
            let mut doc = SmithDocument::from_file(&manifest)?;
            let pw = resolve_password(password, "manifest")?;
            if doc.kind == "protected" {
                let pw = pw.context("password required to sign protected manifest")?;
                doc = doc.unlock(&pw)?;
            }
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("."));
            sign_document(&mut doc, &home.join(".locksmith"))?;
            doc.write_to(&manifest)?;
            println!("signed {}", manifest.display());
            Ok(0)
        }
        Commands::Status { id } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            if let Some(id) = id {
                match engine.get_download(&id) {
                    Some(s) => print_status(&s, json),
                    None => anyhow::bail!("no such download {id}"),
                }
            } else {
                let list = engine.list_downloads();
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    for s in &list {
                        println!(
                            "{}  {:<10} {:>12} / {:<12} {} ({})",
                            s.id, s.state, s.verified_bytes, s.total_bytes, s.name, s.dest_dir
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::Peers { swarm } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            let peers = engine.connected_peers();
            let filtered: Vec<_> = peers
                .into_iter()
                .filter(|p| {
                    swarm
                        .as_ref()
                        .map(|s| p.swarm_id.as_deref() == Some(s.as_str()))
                        .unwrap_or(true)
                })
                .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&filtered)?);
            } else {
                for p in &filtered {
                    println!(
                        "{}  {}  swarm={:?} alive={}",
                        p.node_id, p.addr, p.swarm_id, p.alive
                    );
                }
            }
            Ok(0)
        }
        Commands::Config { show, set } => {
            let path = cfg_path.clone();
            let mut cfg = Config::load_or_default(&path)?;
            if let Some(kv) = set {
                apply_config_set(&mut cfg, &kv)?;
                std::fs::create_dir_all(path.parent().unwrap())?;
                std::fs::write(&path, cfg.to_toml()?)?;
                println!("updated {path:?}");
            } else if show {
                println!("{}", cfg.to_toml()?);
            } else {
                println!("config: {}", path.display());
                println!("{}", cfg.to_toml()?);
            }
            Ok(0)
        }
        Commands::Pause { id } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            engine.pause(&id)?;
            println!("paused {id}");
            Ok(0)
        }
        Commands::Resume { id, password } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            // if handle exists, just resume; else restart from record
            let _ = resolve_password(password, "swarm")?;
            engine.resume(&id).await?;
            println!("resumed {id}");
            Ok(0)
        }
        Commands::Cancel { id } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            engine.cancel(&id)?;
            println!("cancelled {id}");
            Ok(0)
        }
        Commands::Remove { id } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            engine.remove(&id)?;
            println!("removed {id}");
            Ok(0)
        }
        Commands::Search { id } => {
            let (engine, _) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            let s = engine.get_download(&id).context("no such download")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                println!("swarm {} sources:", s.swarm_id);
                for src in &s.sources {
                    println!(
                        "  {} {} bytes={} ok={} fail={} lat={:.0}ms score={:.2}",
                        src.kind,
                        src.id,
                        src.bytes,
                        src.requests_ok,
                        src.requests_failed,
                        src.avg_latency_ms,
                        src.score
                    );
                }
                println!("peers: {}", s.peers);
                println!(
                    "progress: {}/{} pieces ({}%)",
                    s.completed_pieces,
                    s.total_pieces,
                    s.completed_pieces.saturating_mul(100) / s.total_pieces.max(1)
                );
            }
            Ok(0)
        }
        Commands::Tui => {
            let (engine, ecfg) = open_engine(&cfg_path, cli_data_dir.as_ref()).await?;
            locksmith_client_tui::run(engine, ecfg).await?;
            Ok(0)
        }
        Commands::Version => {
            println!("locksmith {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
    }
}

async fn open_engine(
    cfg_path: &PathBuf,
    data_dir: Option<&PathBuf>,
) -> Result<(Engine, EngineConfig)> {
    let cfg = Config::load_or_default(cfg_path)?;
    let mut ecfg = EngineConfig::from_config(&cfg);
    if let Some(d) = data_dir {
        ecfg.data_dir = d.clone();
    }
    let engine = Engine::open(ecfg.clone()).await?;
    Ok((engine, ecfg))
}

fn unlock_doc(
    doc: SmithDocument,
    pw: Option<String>,
) -> Result<(locksmith_manifest::Manifest, Option<String>)> {
    match doc.kind.as_str() {
        "protected" => {
            let pw = pw.context("password required")?;
            let m = doc.unlock(&pw)?.into_manifest()?;
            Ok((m, Some(pw)))
        }
        _ => Ok((doc.into_manifest()?, pw)),
    }
}

fn print_manifest(m: &locksmith_manifest::Manifest, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(m).unwrap());
    } else {
        println!("name: {}", m.name);
        println!("swarm: {}", m.swarm_id);
        println!("piece_size: {}", m.piece_size);
        println!("files: {}", m.files.len());
        for f in &m.files {
            println!(
                "  {:>12}  {} pieces={} sha256={}",
                f.size,
                f.path,
                f.piece_hashes.len(),
                &f.sha256[..16]
            );
        }
        println!(
            "sources: http={} trackers={}",
            m.sources.http.len(),
            m.sources.trackers.len()
        );
        println!(
            "access: {:?} encryption={}",
            m.access.mode, m.encryption.enabled
        );
    }
}

fn print_status(s: &locksmith_engine::DownloadStatus, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(s).unwrap());
        return;
    }
    println!("{} {}", s.id, s.name);
    println!(
        "  state={} progress={}/{} pieces ({} bytes/{} bytes)",
        s.state, s.completed_pieces, s.total_pieces, s.verified_bytes, s.total_bytes
    );
    for src in &s.sources {
        println!(
            "  src {:<10} bytes={} ok={} fail={}",
            src.id, src.bytes, src.requests_ok, src.requests_failed
        );
    }
}

async fn wait_for_download(
    engine: &Engine,
    id: &str,
    timeout: std::time::Duration,
) -> Result<String> {
    let start = std::time::Instant::now();
    loop {
        if let Some(s) = engine.get_download(id) {
            match s.state.as_str() {
                "completed" => return Ok(id.to_string()),
                "failed" | "cancelled" => anyhow::bail!("download {id} {}", s.state),
                _ => {}
            }
        }
        if start.elapsed() > timeout {
            anyhow::bail!("download {id} timed out");
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

fn apply_config_set(cfg: &mut Config, kv: &str) -> Result<()> {
    let (key, value) = kv.split_once('=').context("expected key=value")?;
    let parts: Vec<&str> = key.split('.').collect();
    match parts.as_slice() {
        ["general", "piece_size"] => cfg.general.piece_size = value.parse()?,
        ["general", "max_downloads"] => cfg.general.max_downloads = value.parse()?,
        ["network", "dht_enabled"] => cfg.network.dht_enabled = value == "true" || value == "1",
        ["network", "lan_discovery_enabled"] => {
            cfg.network.lan_discovery_enabled = value == "true" || value == "1"
        }
        ["network", "listen_addr"] => cfg.network.listen_addr = value.to_string(),
        ["bandwidth", "download_limit"] => cfg.bandwidth.download_limit = value.parse()?,
        ["bandwidth", "upload_limit"] => cfg.bandwidth.upload_limit = value.parse()?,
        _ => anyhow::bail!("unknown config key {key}"),
    }
    Ok(())
}
