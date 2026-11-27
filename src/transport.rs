//! Outbound mTLS connections to peers, one persistent connection per peer.

use crate::tls;
use crate::wire::{read_frame, write_frame, Request, Response};
use anyhow::{anyhow, Result};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub struct PeerClient {
    addr: String,
    connector: TlsConnector,
    timeout: Duration,
    conn: Mutex<Option<TlsStream<TcpStream>>>,
}

impl PeerClient {
    pub fn new(addr: String, connector: TlsConnector, timeout: Duration) -> Self {
        Self { addr, connector, timeout, conn: Mutex::new(None) }
    }

    pub async fn call(&self, req: &Request) -> Result<Response> {
        let mut guard = self.conn.lock().await;
        let res = tokio::time::timeout(self.timeout, async {
            if guard.is_none() {
                let tcp = TcpStream::connect(&self.addr).await?;
                tcp.set_nodelay(true)?;
                let tls = self.connector.connect(tls::server_name(&self.addr)?, tcp).await?;
                *guard = Some(tls);
            }
            let s = guard.as_mut().unwrap();
            write_frame(s, req).await?;
            read_frame::<_, Response>(s).await
        })
        .await
        .map_err(|_| anyhow!("rpc to {} timed out", self.addr))
        .and_then(|r| r);
        if res.is_err() {
            *guard = None; // reconnect next time
        }
        res
    }
}
