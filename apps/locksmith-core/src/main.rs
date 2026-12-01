use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use locksmith_config::{Config, EngineConfig};
use locksmith_core::{CoreConfig, CoreServer};

#[derive(Parser)]
#[command(
    name = "locksmith-core",
    about = "Locksmith headless distribution server"
)]
struct Args {
    /// Path to locksmith.toml.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Admin API listen address.
    #[arg(long, default_value = "127.0.0.1:7845")]
    api_addr: SocketAddr,
    /// Admin API bearer token (generated and logged if omitted).
    #[arg(long)]
    api_token: Option<String>,
    /// Data directory override.
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "locksmith=info".into()),
        )
        .init();

    let args = Args::parse();
    let cfg_path = args
        .config
        .clone()
        .or_else(|| std::env::var("LOCKSMITH_CONFIG").ok().map(PathBuf::from))
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
                .join(".locksmith")
                .join("locksmith.toml")
        });
    let cfg = Config::load_or_default(&cfg_path)?;
    let mut ecfg = EngineConfig::from_config(&cfg);
    if let Some(d) = &args.data_dir {
        ecfg.data_dir = d.clone();
    }

    let server = CoreServer::start(CoreConfig {
        engine: ecfg,
        api_addr: args.api_addr,
        api_token: args.api_token,
    })
    .await?;

    eprintln!("locksmith-core {}", env!("CARGO_PKG_VERSION"));
    eprintln!("node_id: {}", server.state.engine.node_id());
    eprintln!("admin api: http://{}", server.api_addr);
    eprintln!("api token: {}", server.api_token());
    eprintln!("press Ctrl-C to stop");

    tokio::signal::ctrl_c().await?;
    server.shutdown().await;
    Ok(())
}
