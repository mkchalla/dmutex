//! Client library. Discovers the leader, follows redirects and fails over
//! automatically when nodes go down.

use crate::state_machine::LockInfo;
use crate::tls;
use crate::wire::{read_frame, write_frame, ClientRequest, ClientResponse, NodeStatus, Request, Response};
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub nodes: Vec<String>,
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Distinguishes multiple lock holders that share one certificate.
    pub session: Option<String>,
    pub request_timeout: Duration,
    /// Give up after this long trying to reach a leader.
    pub failover_timeout: Duration,
}

impl ClientConfig {
    pub fn new(nodes: Vec<String>, ca: PathBuf, cert: PathBuf, key: PathBuf) -> Self {
        Self { nodes, ca, cert, key, session: None,
               request_timeout: Duration::from_secs(8), failover_timeout: Duration::from_secs(15) }
    }
}

/// A held lock. `token` is a fencing token: pass it to the protected resource and
/// have it reject any token lower than the highest it has seen.
#[derive(Clone, Debug, PartialEq)]
pub struct LockLease {
    pub lock: String,
    pub token: u64,
    pub expires_at_ms: u64,
}

struct Conn {
    addr: String,
    stream: TlsStream<TcpStream>,
}

pub struct Client {
    cfg: ClientConfig,
    session: String,
    connector: TlsConnector,
    state: Mutex<(Option<Conn>, Option<String>, usize)>, // (conn, leader hint, round-robin idx)
}

impl Client {
    pub fn new(cfg: ClientConfig) -> Result<Self> {
        if cfg.nodes.is_empty() {
            bail!("no cluster nodes configured");
        }
        let connector = tls::connector(&cfg.ca, &cfg.cert, &cfg.key)?;
        let session = cfg.session.clone().unwrap_or_else(|| {
            let mut b = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut b);
            hex::encode(b)
        });
        Ok(Self { cfg, session, connector, state: Mutex::new((None, None, 0)) })
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    async fn connect(&self, addr: &str) -> Result<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        Ok(self.connector.connect(tls::server_name(addr)?, tcp).await?)
    }

    async fn roundtrip(&self, st: &mut (Option<Conn>, Option<String>, usize), req: &ClientRequest) -> Result<ClientResponse> {
        let target = match (&st.0, &st.1) {
            (Some(c), _) => c.addr.clone(),
            (None, Some(h)) => h.clone(),
            (None, None) => self.cfg.nodes[st.2 % self.cfg.nodes.len()].clone(),
        };
        let res = tokio::time::timeout(self.cfg.request_timeout, async {
            if st.0.as_ref().is_none_or(|c| c.addr != target) {
                st.0 = Some(Conn { addr: target.clone(), stream: self.connect(&target).await? });
            }
            let s = &mut st.0.as_mut().unwrap().stream;
            write_frame(s, &Request::Client(req.clone())).await?;
            match read_frame::<_, Response>(s).await? {
                Response::Client(r) => Ok(r),
                Response::Error(e) => Err(anyhow!("server error: {e}")),
                Response::Raft(_) => Err(anyhow!("unexpected raft response")),
            }
        })
        .await
        .map_err(|_| anyhow!("request to {target} timed out"))
        .and_then(|r| r);
        if res.is_err() {
            st.0 = None;
        }
        res
    }

    /// Send a request to the leader, following redirects and retrying on failure.
    pub async fn request(&self, req: ClientRequest) -> Result<ClientResponse> {
        let deadline = tokio::time::Instant::now() + self.cfg.failover_timeout;
        let mut st = self.state.lock().await;
        let mut backoff = Duration::from_millis(50);
        let mut last_err = anyhow!("no attempt made");
        loop {
            match self.roundtrip(&mut st, &req).await {
                Ok(ClientResponse::NotLeader { leader: Some(l) }) if st.0.as_ref().is_none_or(|c| c.addr != l) => {
                    st.0 = None;
                    st.1 = Some(l);
                    continue;
                }
                Ok(ClientResponse::NotLeader { .. }) => last_err = anyhow!("no leader elected yet"),
                Ok(ClientResponse::Unavailable(m)) => last_err = anyhow!("unavailable: {m}"),
                Ok(r) => {
                    if let Some(c) = &st.0 {
                        st.1 = Some(c.addr.clone());
                    }
                    return Ok(r);
                }
                Err(e) => last_err = e,
            }
            // Try another node.
            st.0 = None;
            st.1 = None;
            st.2 += 1;
            if tokio::time::Instant::now() + backoff > deadline {
                return Err(last_err.context("cluster unavailable"));
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_millis(500));
        }
    }

    /// Try once to acquire. `Ok(None)` if someone else holds it.
    pub async fn try_acquire(&self, lock: &str, ttl: Duration) -> Result<Option<LockLease>> {
        let r = self.request(ClientRequest::Acquire {
            lock: lock.into(), session: self.session.clone(), ttl_ms: ttl.as_millis() as u64,
        }).await?;
        match r {
            ClientResponse::Acquired { token, expires_at_ms } => Ok(Some(LockLease { lock: lock.into(), token, expires_at_ms })),
            ClientResponse::Held { .. } => Ok(None),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Block (polling) until the lock is acquired or `wait` elapses.
    pub async fn acquire(&self, lock: &str, ttl: Duration, wait: Duration) -> Result<LockLease> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(l) = self.try_acquire(lock, ttl).await? {
                return Ok(l);
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("timed out waiting for lock {lock}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn renew(&self, lease: &mut LockLease, ttl: Duration) -> Result<bool> {
        let r = self.request(ClientRequest::Renew {
            lock: lease.lock.clone(), session: self.session.clone(), token: lease.token, ttl_ms: ttl.as_millis() as u64,
        }).await?;
        match r {
            ClientResponse::Renewed { expires_at_ms } => { lease.expires_at_ms = expires_at_ms; Ok(true) }
            ClientResponse::NotHeld => Ok(false),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Release. Returns false if the lease was no longer held (expired / wrong token).
    pub async fn release(&self, lease: &LockLease) -> Result<bool> {
        self.release_token(&lease.lock, lease.token).await
    }

    pub async fn release_token(&self, lock: &str, token: u64) -> Result<bool> {
        let r = self.request(ClientRequest::Release { lock: lock.into(), session: self.session.clone(), token }).await?;
        match r {
            ClientResponse::Released => Ok(true),
            ClientResponse::NotHeld => Ok(false),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    pub async fn get(&self, lock: &str) -> Result<Option<LockInfo>> {
        match self.request(ClientRequest::Get { lock: lock.into() }).await? {
            ClientResponse::Info(i) => Ok(i),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Status of one specific node (no leader redirect).
    pub async fn node_status(&self, addr: &str) -> Result<NodeStatus> {
        let mut st = (None, Some(addr.to_string()), 0);
        match self.roundtrip(&mut st, &ClientRequest::Status).await? {
            ClientResponse::Status(s) => Ok(s),
            other => bail!("unexpected response: {other:?}"),
        }
    }
}
