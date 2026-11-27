use clap::Parser;
use dmutex::{NodeConfig, Server};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "dmutex cluster node")]
struct Args {
    /// Path to the node's TOML config.
    #[arg(short, long)]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let cfg = NodeConfig::load(&args.config)?;
    let handle = Server::start(cfg).await?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
        _ = handle.wait() => {}
    }
    handle.shutdown();
    Ok(())
}
