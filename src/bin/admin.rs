use anyhow::Result;
use clap::{Parser, Subcommand};
use dmutex::certs::{write_secret, Ca};
use dmutex::config::{NodeConfig, PeerConfig, RaftTuning, TlsConfig};
use dmutex::crypto::generate_master_key_hex;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "dmutex admin: certificates, encryption keys, cluster bootstrap")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new cluster CA (ca.pem, ca.key).
    GenCa { #[arg(long)] out: PathBuf, #[arg(long, default_value = "dmutex-ca")] cn: String },
    /// Issue a node (server+client) or client certificate signed by the CA.
    Issue {
        #[arg(long)] ca_dir: PathBuf,
        #[arg(long)] cn: String,
        /// Subject alternative names (DNS or IP), comma-separated. Required for nodes.
        #[arg(long, value_delimiter = ',')] san: Vec<String>,
        /// Issue a node certificate (adds serverAuth).
        #[arg(long)] node: bool,
        #[arg(long)] out: PathBuf,
    },
    /// Generate a 256-bit master key for encryption at rest.
    GenKey { #[arg(long)] out: PathBuf },
    /// Generate CA, node certs, master keys, configs and a client cert for a local cluster.
    InitCluster {
        #[arg(long, default_value_t = 3)] nodes: u64,
        #[arg(long, default_value = "127.0.0.1")] host: String,
        #[arg(long, default_value_t = 7001)] base_port: u16,
        #[arg(long, default_value = "cluster")] out: PathBuf,
        /// Client certificate CNs to issue.
        #[arg(long, value_delimiter = ',', default_value = "client")] clients: Vec<String>,
    },
}

fn main() -> Result<()> {
    match Args::parse().cmd {
        Cmd::GenCa { out, cn } => {
            fs::create_dir_all(&out)?;
            let ca = Ca::generate(&cn)?;
            fs::write(out.join("ca.pem"), ca.cert_pem())?;
            write_secret(&out.join("ca.key"), &ca.key_pem())?;
            println!("wrote {}/ca.pem and ca.key", out.display());
        }
        Cmd::Issue { ca_dir, cn, san, node, out } => {
            fs::create_dir_all(&out)?;
            let ca = Ca::load(&ca_dir.join("ca.pem"), &ca_dir.join("ca.key"))?;
            let i = ca.issue(&cn, &san, node)?;
            fs::write(out.join(format!("{cn}.pem")), i.cert_pem)?;
            write_secret(&out.join(format!("{cn}.key")), &i.key_pem)?;
            println!("wrote {0}/{cn}.pem and {0}/{cn}.key", out.display());
        }
        Cmd::GenKey { out } => {
            write_secret(&out, &generate_master_key_hex())?;
            println!("wrote master key to {}", out.display());
        }
        Cmd::InitCluster { nodes, host, base_port, out, clients } => {
            let (certs, keys) = (out.join("certs"), out.join("keys"));
            fs::create_dir_all(&certs)?;
            fs::create_dir_all(&keys)?;
            let out = fs::canonicalize(&out)?;
            let (certs, keys) = (out.join("certs"), out.join("keys"));
            let ca = Ca::generate("dmutex-ca")?;
            fs::write(certs.join("ca.pem"), ca.cert_pem())?;
            write_secret(&certs.join("ca.key"), &ca.key_pem())?;
            let all: Vec<PeerConfig> = (1..=nodes)
                .map(|i| PeerConfig { id: i, addr: format!("{host}:{}", base_port + i as u16 - 1), name: format!("node{i}") })
                .collect();
            for p in &all {
                let i = ca.issue(&p.name, &[host.clone(), "localhost".into(), p.name.clone()], true)?;
                fs::write(certs.join(format!("{}.pem", p.name)), i.cert_pem)?;
                write_secret(&certs.join(format!("{}.key", p.name)), &i.key_pem)?;
                let mk = keys.join(format!("{}.master.key", p.name));
                write_secret(&mk, &generate_master_key_hex())?;
                let cfg = NodeConfig {
                    node_id: p.id,
                    name: p.name.clone(),
                    listen: p.addr.clone(),
                    advertise: None,
                    data_dir: out.join("data").join(&p.name),
                    master_key_file: mk,
                    tls: TlsConfig {
                        ca: certs.join("ca.pem"),
                        cert: certs.join(format!("{}.pem", p.name)),
                        key: certs.join(format!("{}.key", p.name)),
                    },
                    peers: all.iter().filter(|q| q.id != p.id).cloned().collect(),
                    raft: RaftTuning::default(),
                };
                fs::write(out.join(format!("{}.toml", p.name)), toml::to_string_pretty(&cfg)?)?;
            }
            for c in &clients {
                let i = ca.issue(c, &[], false)?;
                fs::write(certs.join(format!("{c}.pem")), i.cert_pem)?;
                write_secret(&certs.join(format!("{c}.key")), &i.key_pem)?;
            }
            println!("cluster bootstrapped in {}", out.display());
            println!("  configs: {}", all.iter().map(|p| format!("{}.toml", p.name)).collect::<Vec<_>>().join(", "));
            println!("  nodes:   {}", all.iter().map(|p| p.addr.clone()).collect::<Vec<_>>().join(","));
            println!("NOTE: keep certs/ca.key offline; it is only needed to issue new certificates.");
        }
    }
    Ok(())
}
