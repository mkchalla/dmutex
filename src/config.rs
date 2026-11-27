use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsConfig {
    /// PEM bundle of the cluster CA that signs node and client certificates.
    pub ca: PathBuf,
    /// This node's certificate (must have both serverAuth and clientAuth EKU).
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerConfig {
    pub id: u64,
    /// `host:port`. The host part is used for TLS server-name verification.
    pub addr: String,
    /// Expected certificate Common Name of this peer.
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_id: u64,
    /// Certificate CN of this node (other nodes list it as a peer `name`).
    pub name: String,
    pub listen: String,
    /// Address advertised to clients for leader redirects (defaults to `listen`).
    #[serde(default)]
    pub advertise: Option<String>,
    pub data_dir: PathBuf,
    /// File holding the 32-byte hex master key for encryption at rest.
    pub master_key_file: PathBuf,
    pub tls: TlsConfig,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub raft: RaftTuning,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RaftTuning {
    pub heartbeat_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub rpc_timeout_ms: u64,
    /// Take a snapshot and compact the log after this many applied entries.
    pub snapshot_threshold: u64,
    pub max_entries_per_append: usize,
}

impl Default for RaftTuning {
    fn default() -> Self {
        Self {
            heartbeat_ms: 75,
            election_timeout_min_ms: 400,
            election_timeout_max_ms: 800,
            rpc_timeout_ms: 1000,
            snapshot_threshold: 2000,
            max_entries_per_append: 256,
        }
    }
}

impl NodeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: NodeConfig = toml::from_str(&text).context("parsing config")?;
        anyhow::ensure!(
            cfg.peers.iter().all(|p| p.id != cfg.node_id),
            "peers must not include this node"
        );
        Ok(cfg)
    }

    pub fn advertise_addr(&self) -> String {
        self.advertise.clone().unwrap_or_else(|| self.listen.clone())
    }
}
