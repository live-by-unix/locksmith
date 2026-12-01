use clap::Parser;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "locksmith=info".into()),
        )
        .init();

    let cli = locksmith_client_cli::Cli::parse();
    match locksmith_client_cli::run(cli).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("locksmith: {e:#}");
            std::process::exit(1);
        }
    }
}
