# dmutex

A highly-available **distributed mutex** service in Rust.

- **Multi-node HA** — a built-in Raft implementation replicates every lock operation to a
  majority before acknowledging it. A cluster of `2f+1` nodes survives `f` node failures
  without losing or duplicating locks. Includes leader election, log replication,
  snapshots + log compaction, InstallSnapshot for lagging nodes, leader stickiness and
  check-quorum.
- **TLS certificate authentication** — every connection (node↔node and client↔node) is
  TLS 1.3 with *mutual* authentication against the cluster CA.
  - Raft RPCs are accepted only from certificates whose CN is a configured peer.
  - A lock's owner is `"<client cert CN>/<session>"`; the CN comes from the verified TLS
    session, so a client can never release or renew another identity's lock.
- **Encryption at rest** — the Raft log, hard state and snapshots are sealed with
  **AES-256-GCM** (fresh random nonce per record, per-file AAD). The data key is derived
  with HKDF-SHA256 from a per-node 256-bit master key. Tampering, a wrong key or a torn
  write is detected by the authentication tag.
- **Lock semantics** — leases with TTL, renew, release, linearizable `get`, idempotent
  re-acquire (safe client retries), and **fencing tokens** (strictly increasing; the Raft
  log index of the acquiring entry).

## Quick start

```bash
scripts/run-cluster.sh                 # builds, bootstraps certs/keys/configs, starts 3 nodes
export DMUTEX_NODES=127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003
export DMUTEX_CA=cluster/certs/ca.pem DMUTEX_CERT=cluster/certs/alice.pem DMUTEX_KEY=cluster/certs/alice.key

target/release/dmutex-cli status
target/release/dmutex-cli acquire payroll --ttl-ms 60000      # -> token=N
target/release/dmutex-cli get payroll
target/release/dmutex-cli release payroll --token N
target/release/dmutex-cli hold payroll --for-ms 10000         # acquire, auto-renew, release
scripts/run-cluster.sh stop
```

Kill the leader (`kill $(cat cluster/node2.pid)`) and the lock remains held; a new leader
is elected in under a second and clients fail over automatically.

## Binaries

| binary | purpose |
|---|---|
| `dmutex-server --config node1.toml` | a cluster node |
| `dmutex-cli` | client: `acquire`, `release`, `renew`, `get`, `hold`, `status` |
| `dmutex-admin` | `init-cluster`, `gen-ca`, `issue`, `gen-key` |

Issue more certs from an existing CA:

```bash
dmutex-admin issue --ca-dir cluster/certs --cn node4 --san 10.0.0.4,node4.internal --node --out certs/
dmutex-admin issue --ca-dir cluster/certs --cn billing-service --out certs/
dmutex-admin gen-key --out keys/node4.master.key
```

## Library usage

```rust
use dmutex::{Client, ClientConfig};
use std::time::Duration;

let client = Client::new(ClientConfig::new(nodes, ca, cert, key))?;
let mut lease = client.acquire("payroll", Duration::from_secs(30), Duration::from_secs(10)).await?;
// ... pass lease.token to the protected resource as a fencing token ...
client.renew(&mut lease, Duration::from_secs(30)).await?;
client.release(&lease).await?;
```

## Node configuration

```toml
node_id = 1
name = "node1"                 # must equal this node's certificate CN
listen = "10.0.0.1:7001"
data_dir = "/var/lib/dmutex"
master_key_file = "/etc/dmutex/master.key"   # 64 hex chars, mode 0600

[tls]
ca = "/etc/dmutex/ca.pem"
cert = "/etc/dmutex/node1.pem"  # needs serverAuth + clientAuth EKU, SAN = listen host
key = "/etc/dmutex/node1.key"

[[peers]]
id = 2
addr = "10.0.0.2:7001"
name = "node2"

[[peers]]
id = 3
addr = "10.0.0.3:7001"
name = "node3"

[raft]                          # optional; defaults shown
heartbeat_ms = 75
election_timeout_min_ms = 400
election_timeout_max_ms = 800
rpc_timeout_ms = 1000
snapshot_threshold = 2000
max_entries_per_append = 256
```

## Architecture

```
client ──mTLS──▶ any node ──(NotLeader redirect)──▶ leader
                                                    │ append to encrypted log, fsync
                                                    ├──mTLS AppendEntries──▶ follower (fsync)
                                                    └──mTLS AppendEntries──▶ follower (fsync)
                                       majority ack ⇒ commit ⇒ apply to lock table ⇒ reply
```

| module | responsibility |
|---|---|
| `raft.rs` | consensus: election, replication, commit, snapshots |
| `state_machine.rs` | deterministic lock table (leases, fencing tokens) |
| `storage.rs` / `crypto.rs` | encrypted durable log / hard state / snapshot |
| `tls.rs` / `transport.rs` | mTLS config, peer connections, identity extraction |
| `server.rs` | connection handling, authorization, client request dispatch |
| `client.rs` | leader discovery, redirects, failover, retries |

## Safety notes

- **Leases depend on clocks.** Expiry is evaluated deterministically on all replicas using
  the leader's timestamp at proposal time, and the state machine's clock never goes
  backwards. Keep nodes NTP-synced, and treat a lock as lost locally *before* its TTL
  ends. For real safety against paused clients, **use fencing tokens** at the protected
  resource.
- **Membership is static** (from the config files). Adding/removing nodes requires a
  coordinated config change and restart; joint-consensus reconfiguration is not
  implemented.
- **Key management:** master keys and TLS private keys are plain files (mode 0600). In
  production, deliver them from a KMS/secret manager. Keep `ca.key` offline.
- Certificate revocation (CRL/OCSP) is not checked. Use short-lived certificates.
- Encryption at rest protects confidentiality and integrity of each record. It cannot
  detect an attacker *rolling back* the whole directory to an older copy.

## Tests

```bash
cargo test
```

Integration tests run real 3-node clusters in-process. They cover mutual exclusion, leader
failover, owner binding to cert CN, fencing token ordering, lease expiry, rejection of
untrusted CAs and of non-peer Raft RPCs, no plaintext on disk, the wrong-key failure,
full-cluster restart recovery, and snapshot catch-up for a lagging node.
