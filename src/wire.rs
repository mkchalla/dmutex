//! Wire protocol: length-prefixed bincode frames over mutual TLS.

use crate::raft::{RaftRequest, RaftResponse};
use crate::state_machine::LockInfo;
use anyhow::{bail, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 64 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Raft(RaftRequest),
    Client(ClientRequest),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Response {
    Raft(RaftResponse),
    Client(ClientResponse),
    Error(String),
}

/// Lock owner identity is `<certificate CN>/<session>`; the CN part is taken from
/// the authenticated TLS session, never from the request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClientRequest {
    Acquire { lock: String, session: String, ttl_ms: u64 },
    Release { lock: String, session: String, token: u64 },
    Renew { lock: String, session: String, token: u64, ttl_ms: u64 },
    Get { lock: String },
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ClientResponse {
    /// `token` is a fencing token: strictly increasing across all acquisitions.
    Acquired { token: u64, expires_at_ms: u64 },
    Held { holder: String, expires_at_ms: u64 },
    Released,
    Renewed { expires_at_ms: u64 },
    NotHeld,
    Info(Option<LockInfo>),
    NotLeader { leader: Option<String> },
    Status(NodeStatus),
    Unavailable(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeStatus {
    pub node_id: u64,
    pub role: String,
    pub term: u64,
    pub leader: Option<u64>,
    pub leader_addr: Option<String>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub last_log_index: u64,
    pub locks: usize,
}

pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<()> {
    let buf = bincode::serialize(msg)?;
    if buf.len() > MAX_FRAME {
        bail!("frame too large");
    }
    w.write_all(&(buf.len() as u32).to_be_bytes()).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        bail!("frame too large: {len}");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(bincode::deserialize(&buf)?)
}
