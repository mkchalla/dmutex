//! dmutex — a highly-available distributed mutex service.
//!
//! * **Consensus / HA**: a Raft implementation ([`raft`]) replicates every lock
//!   operation to a majority of nodes before it is acknowledged, so the cluster
//!   tolerates the loss of `(n-1)/2` nodes without losing or duplicating locks.
//! * **Authentication**: every connection (node↔node and client↔node) is
//!   mutual TLS ([`tls`]). Only certificates signed by the cluster CA are
//!   accepted; Raft RPCs are only accepted from certificates whose CN is a
//!   configured peer, and a lock's owner identity is bound to the client's
//!   certificate CN.
//! * **Encryption at rest**: the Raft log, hard state and snapshots are sealed
//!   with AES-256-GCM using a key derived (HKDF-SHA256) from a per-node master
//!   key ([`crypto`], [`storage`]).

pub mod certs;
pub mod client;
pub mod config;
pub mod crypto;
pub mod raft;
pub mod server;
pub mod state_machine;
pub mod storage;
pub mod tls;
pub mod transport;
pub mod wire;

pub use client::{Client, ClientConfig, LockLease};
pub use config::NodeConfig;
pub use server::{Server, ServerHandle};
