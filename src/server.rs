//! Network server: accepts mTLS connections and dispatches Raft and client requests.

use crate::config::NodeConfig;
use crate::crypto::Cipher;
use crate::raft::Raft;
use crate::state_machine::Command;
use crate::tls;
use crate::wire::{read_frame, write_frame, ClientRequest, ClientResponse, Request, Response};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

const MIN_TTL_MS: u64 = 100;
const MAX_TTL_MS: u64 = 24 * 3600 * 1000;
const MAX_NAME: usize = 512;
const PROPOSE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Server;

pub struct ServerHandle {
    pub raft: Arc<Raft>,
    pub local_addr: SocketAddr,
    cancel: CancellationToken,
}

impl ServerHandle {
    /// Stop all tasks (listener, connections, Raft timers). Simulates a node crash.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
    pub async fn wait(&self) {
        self.cancel.cancelled().await
    }
}

struct Ctx {
    raft: Arc<Raft>,
    /// Certificate CN -> peer node id. Only these identities may send Raft RPCs.
    peer_names: HashMap<String, u64>,
}

impl Server {
    pub async fn start(cfg: NodeConfig) -> Result<ServerHandle> {
        let listener = TcpListener::bind(&cfg.listen).await.with_context(|| format!("binding {}", cfg.listen))?;
        Self::start_with_listener(cfg, listener).await
    }

    pub async fn start_with_listener(cfg: NodeConfig, listener: TcpListener) -> Result<ServerHandle> {
        let cipher = Cipher::from_key_file(&cfg.master_key_file)?;
        let acceptor = tls::acceptor(&cfg.tls.ca, &cfg.tls.cert, &cfg.tls.key)?;
        let connector = tls::connector(&cfg.tls.ca, &cfg.tls.cert, &cfg.tls.key)?;
        let cancel = CancellationToken::new();
        let raft = Raft::new(&cfg, cipher, connector, cancel.clone())?;
        raft.start();
        let ctx = Arc::new(Ctx {
            raft: raft.clone(),
            peer_names: cfg.peers.iter().map(|p| (p.name.clone(), p.id)).collect(),
        });
        let local_addr = listener.local_addr()?;
        tracing::info!(node = cfg.node_id, %local_addr, "listening (mTLS)");
        let c = cancel.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, remote) = tokio::select! {
                    _ = c.cancelled() => return,
                    r = listener.accept() => match r {
                        Ok(x) => x,
                        Err(e) => { tracing::warn!("accept: {e}"); continue; }
                    },
                };
                let (ctx, acceptor, c) = (ctx.clone(), acceptor.clone(), c.clone());
                tokio::spawn(async move {
                    tokio::select! {
                        _ = c.cancelled() => {}
                        r = serve_conn(ctx, acceptor, tcp) => if let Err(e) = r {
                            tracing::debug!(%remote, "connection closed: {e:#}");
                        }
                    }
                });
            }
        });
        Ok(ServerHandle { raft, local_addr, cancel })
    }
}

async fn serve_conn(ctx: Arc<Ctx>, acceptor: TlsAcceptor, tcp: TcpStream) -> Result<()> {
    tcp.set_nodelay(true)?;
    let mut tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp))
        .await
        .context("tls handshake timeout")?
        .context("tls handshake")?;
    let identity = {
        let (_, conn) = tls.get_ref();
        let cert = conn.peer_certificates().and_then(|c| c.first()).context("no client certificate")?;
        tls::common_name(cert)?
    };
    let peer_id = ctx.peer_names.get(&identity).copied();
    loop {
        let req: Request = match read_frame(&mut tls).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };
        let resp = match req {
            Request::Raft(r) => match peer_id {
                Some(id) if r.sender() == id => Response::Raft(ctx.raft.handle(id, r)),
                _ => {
                    tracing::warn!(%identity, "rejected raft rpc from non-peer identity");
                    Response::Error("unauthorized: certificate is not a cluster peer".into())
                }
            },
            Request::Client(c) => Response::Client(handle_client(&ctx, &identity, c).await),
        };
        write_frame(&mut tls, &resp).await?;
    }
}

fn validate(lock: &str, session: &str) -> Option<ClientResponse> {
    if lock.is_empty() || lock.len() > MAX_NAME || session.len() > MAX_NAME {
        return Some(ClientResponse::Unavailable("invalid lock or session name".into()));
    }
    None
}

async fn handle_client(ctx: &Ctx, identity: &str, req: ClientRequest) -> ClientResponse {
    // Owner identity is bound to the authenticated certificate CN.
    let owner = |session: &str| format!("{identity}/{session}");
    let cmd = match req {
        ClientRequest::Status => return ClientResponse::Status(ctx.raft.status()),
        ClientRequest::Acquire { lock, session, ttl_ms } => {
            if let Some(e) = validate(&lock, &session) { return e; }
            Command::Acquire { owner: owner(&session), lock, ttl_ms: ttl_ms.clamp(MIN_TTL_MS, MAX_TTL_MS) }
        }
        ClientRequest::Release { lock, session, token } => {
            if let Some(e) = validate(&lock, &session) { return e; }
            Command::Release { owner: owner(&session), lock, token }
        }
        ClientRequest::Renew { lock, session, token, ttl_ms } => {
            if let Some(e) = validate(&lock, &session) { return e; }
            Command::Renew { owner: owner(&session), lock, token, ttl_ms: ttl_ms.clamp(MIN_TTL_MS, MAX_TTL_MS) }
        }
        ClientRequest::Get { lock } => {
            if let Some(e) = validate(&lock, "") { return e; }
            Command::Get { lock } // goes through the log => linearizable read
        }
    };
    ctx.raft.propose(cmd, PROPOSE_TIMEOUT).await
}
