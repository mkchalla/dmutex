use anyhow::Result;
use clap::{Parser, Subcommand};
use dmutex::{Client, ClientConfig, LockLease};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "dmutex command-line client (mutual TLS)")]
struct Args {
    /// Comma-separated node addresses, e.g. 127.0.0.1:7001,127.0.0.1:7002
    #[arg(long, env = "DMUTEX_NODES", value_delimiter = ',')]
    nodes: Vec<String>,
    #[arg(long, env = "DMUTEX_CA")]
    ca: PathBuf,
    #[arg(long, env = "DMUTEX_CERT")]
    cert: PathBuf,
    #[arg(long, env = "DMUTEX_KEY")]
    key: PathBuf,
    /// Session id; owner identity is "<cert CN>/<session>". Needed to release/renew later.
    #[arg(long, env = "DMUTEX_SESSION", default_value = "cli")]
    session: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Acquire a lock (optionally waiting for it).
    Acquire { lock: String, #[arg(long, default_value_t = 30_000)] ttl_ms: u64, #[arg(long, default_value_t = 0)] wait_ms: u64 },
    /// Release a lock using its fencing token.
    Release { lock: String, #[arg(long)] token: u64 },
    /// Extend a held lock's lease.
    Renew { lock: String, #[arg(long)] token: u64, #[arg(long, default_value_t = 30_000)] ttl_ms: u64 },
    /// Show the current holder of a lock (linearizable read).
    Get { lock: String },
    /// Acquire, hold for a duration while auto-renewing, then release.
    Hold { lock: String, #[arg(long, default_value_t = 10_000)] for_ms: u64, #[arg(long, default_value_t = 3_000)] ttl_ms: u64, #[arg(long, default_value_t = 60_000)] wait_ms: u64 },
    /// Show the Raft status of every node.
    Status,
}

#[tokio::main]
async fn main() -> Result<()> {
    let a = Args::parse();
    let mut cfg = ClientConfig::new(a.nodes.clone(), a.ca, a.cert, a.key);
    cfg.session = Some(a.session);
    let c = Client::new(cfg)?;
    match a.cmd {
        Cmd::Acquire { lock, ttl_ms, wait_ms } => {
            let ttl = Duration::from_millis(ttl_ms);
            let lease = if wait_ms == 0 { c.try_acquire(&lock, ttl).await? } else { Some(c.acquire(&lock, ttl, Duration::from_millis(wait_ms)).await?) };
            match lease {
                Some(l) => println!("acquired {} token={} expires_at_ms={}", l.lock, l.token, l.expires_at_ms),
                None => {
                    let info = c.get(&lock).await?;
                    println!("busy: held by {:?}", info.map(|i| i.owner));
                    std::process::exit(2);
                }
            }
        }
        Cmd::Release { lock, token } => println!("{}", if c.release_token(&lock, token).await? { "released" } else { "not held" }),
        Cmd::Renew { lock, token, ttl_ms } => {
            let mut l = LockLease { lock, token, expires_at_ms: 0 };
            if c.renew(&mut l, Duration::from_millis(ttl_ms)).await? { println!("renewed expires_at_ms={}", l.expires_at_ms) } else { println!("not held"); std::process::exit(2) }
        }
        Cmd::Get { lock } => match c.get(&lock).await? {
            Some(i) => println!("{lock}: owner={} token={} expires_at_ms={}", i.owner, i.token, i.expires_at_ms),
            None => println!("{lock}: free"),
        },
        Cmd::Hold { lock, for_ms, ttl_ms, wait_ms } => {
            let ttl = Duration::from_millis(ttl_ms);
            let mut l = c.acquire(&lock, ttl, Duration::from_millis(wait_ms)).await?;
            println!("acquired {} token={}", l.lock, l.token);
            let end = tokio::time::Instant::now() + Duration::from_millis(for_ms);
            while tokio::time::Instant::now() < end {
                tokio::time::sleep(ttl / 3).await;
                if !c.renew(&mut l, ttl).await? { anyhow::bail!("lost lock {}", l.lock); }
            }
            c.release(&l).await?;
            println!("released {}", l.lock);
        }
        Cmd::Status => for n in &a.nodes {
            match c.node_status(n).await {
                Ok(s) => println!("{n}: node={} role={} term={} leader={:?} commit={} applied={} last_log={} locks={}",
                    s.node_id, s.role, s.term, s.leader, s.commit_index, s.last_applied, s.last_log_index, s.locks),
                Err(e) => println!("{n}: DOWN ({e:#})"),
            }
        },
    }
    Ok(())
}
