use dmutex::certs::{write_secret, Ca};
use dmutex::config::{NodeConfig, PeerConfig, RaftTuning, TlsConfig};
use dmutex::crypto::{generate_master_key_hex, Cipher};
use dmutex::raft::Role;
use dmutex::storage::Storage;
use dmutex::{Client, ClientConfig, Server, ServerHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpListener;

struct Cluster {
    dir: tempfile::TempDir,
    cfgs: Vec<NodeConfig>,
    nodes: Vec<Option<ServerHandle>>,
}

fn tuning(snapshot_threshold: u64) -> RaftTuning {
    RaftTuning { heartbeat_ms: 40, election_timeout_min_ms: 200, election_timeout_max_ms: 400, rpc_timeout_ms: 500, snapshot_threshold, max_entries_per_append: 64 }
}

impl Cluster {
    async fn new(n: u64, snapshot_threshold: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let ca = Ca::generate("test-ca").unwrap();
        std::fs::write(d.join("ca.pem"), ca.cert_pem()).unwrap();
        let mut listeners = Vec::new();
        for _ in 0..n {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        let peers: Vec<PeerConfig> = (1..=n)
            .map(|i| PeerConfig { id: i, addr: listeners[i as usize - 1].local_addr().unwrap().to_string(), name: format!("node{i}") })
            .collect();
        let mut cfgs = Vec::new();
        for p in &peers {
            let leaf = ca.issue(&p.name, &["127.0.0.1".into(), "localhost".into()], true).unwrap();
            std::fs::write(d.join(format!("{}.pem", p.name)), leaf.cert_pem).unwrap();
            write_secret(&d.join(format!("{}.key", p.name)), &leaf.key_pem).unwrap();
            write_secret(&d.join(format!("{}.mk", p.name)), &generate_master_key_hex()).unwrap();
            cfgs.push(NodeConfig {
                node_id: p.id,
                name: p.name.clone(),
                listen: p.addr.clone(),
                advertise: None,
                data_dir: d.join("data").join(&p.name),
                master_key_file: d.join(format!("{}.mk", p.name)),
                tls: TlsConfig { ca: d.join("ca.pem"), cert: d.join(format!("{}.pem", p.name)), key: d.join(format!("{}.key", p.name)) },
                peers: peers.iter().filter(|q| q.id != p.id).cloned().collect(),
                raft: tuning(snapshot_threshold),
            });
        }
        for c in ["alice", "bob"] {
            let leaf = ca.issue(c, &[], false).unwrap();
            std::fs::write(d.join(format!("{c}.pem")), leaf.cert_pem).unwrap();
            write_secret(&d.join(format!("{c}.key")), &leaf.key_pem).unwrap();
        }
        let mut nodes = Vec::new();
        for (cfg, l) in cfgs.iter().zip(listeners) {
            nodes.push(Some(Server::start_with_listener(cfg.clone(), l).await.unwrap()));
        }
        Self { dir, cfgs, nodes }
    }

    fn path(&self, f: &str) -> PathBuf {
        self.dir.path().join(f)
    }

    fn client(&self, who: &str) -> Client {
        let nodes = self.cfgs.iter().map(|c| c.listen.clone()).collect();
        Client::new(ClientConfig::new(nodes, self.path("ca.pem"), self.path(&format!("{who}.pem")), self.path(&format!("{who}.key")))).unwrap()
    }

    async fn leader(&self) -> usize {
        for _ in 0..200 {
            let leaders: Vec<usize> = self.nodes.iter().enumerate()
                .filter(|(_, n)| n.as_ref().is_some_and(|h| h.raft.role() == Role::Leader))
                .map(|(i, _)| i).collect();
            if leaders.len() == 1 {
                return leaders[0];
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no single leader elected");
    }

    fn kill(&mut self, i: usize) {
        if let Some(h) = self.nodes[i].take() {
            h.shutdown();
        }
    }

    async fn restart(&mut self, i: usize) {
        for _ in 0..50 {
            match Server::start(self.cfgs[i].clone()).await {
                Ok(h) => { self.nodes[i] = Some(h); return; }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        panic!("could not restart node {i}");
    }
}

const TTL: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mutual_exclusion_and_leader_failover() {
    let mut c = Cluster::new(3, 10_000).await;
    let (alice, bob) = (c.client("alice"), c.client("bob"));

    let mut lease = alice.try_acquire("orders", TTL).await.unwrap().expect("alice gets lock");
    assert!(bob.try_acquire("orders", TTL).await.unwrap().is_none(), "bob must be excluded");

    // Kill the leader: the lock must survive on the remaining majority.
    let leader = c.leader().await;
    c.kill(leader);
    let new_leader = c.leader().await;
    assert_ne!(leader, new_leader);

    assert!(bob.try_acquire("orders", TTL).await.unwrap().is_none(), "still excluded after failover");
    let info = bob.get("orders").await.unwrap().expect("lock replicated");
    assert!(info.owner.starts_with("alice/"), "owner bound to cert CN: {}", info.owner);
    assert_eq!(info.token, lease.token);

    // Bob cannot release Alice's lock even with the right token (identity comes from the certificate).
    assert!(!bob.release_token("orders", lease.token).await.unwrap());

    assert!(alice.renew(&mut lease, TTL).await.unwrap());
    assert!(alice.release(&lease).await.unwrap());
    let bl = bob.try_acquire("orders", TTL).await.unwrap().expect("bob gets lock after release");
    assert!(bl.token > lease.token, "fencing tokens increase");

    // Bring the old leader back; it catches up and the cluster still agrees.
    c.restart(leader).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let st = c.nodes[leader].as_ref().unwrap().raft.status();
    assert_eq!(st.locks, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lease_expiry_hands_lock_over() {
    let c = Cluster::new(3, 10_000).await;
    let (alice, bob) = (c.client("alice"), c.client("bob"));
    let a = alice.try_acquire("job", Duration::from_millis(300)).await.unwrap().unwrap();
    let b = bob.acquire("job", TTL, Duration::from_secs(5)).await.unwrap();
    assert!(b.token > a.token);
    let mut a2 = a.clone();
    assert!(!alice.renew(&mut a2, TTL).await.unwrap(), "expired holder can't renew");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_untrusted_certificates() {
    let c = Cluster::new(3, 10_000).await;
    // A client whose cert is signed by a different CA cannot talk to the cluster.
    let rogue_ca = Ca::generate("rogue").unwrap();
    let leaf = rogue_ca.issue("mallory", &[], false).unwrap();
    std::fs::write(c.path("mallory.pem"), leaf.cert_pem).unwrap();
    write_secret(&c.path("mallory.key"), &leaf.key_pem).unwrap();
    let mut cfg = ClientConfig::new(vec![c.cfgs[0].listen.clone()], c.path("ca.pem"), c.path("mallory.pem"), c.path("mallory.key"));
    cfg.failover_timeout = Duration::from_millis(500);
    let mallory = Client::new(cfg).unwrap();
    assert!(mallory.try_acquire("x", TTL).await.is_err());

    // A valid *client* certificate may not impersonate a node by sending Raft RPCs.
    use dmutex::raft::RaftRequest;
    use dmutex::wire::{read_frame, write_frame, Request, Response};
    let conn = dmutex::tls::connector(&c.path("ca.pem"), &c.path("alice.pem"), &c.path("alice.key")).unwrap();
    let tcp = tokio::net::TcpStream::connect(&c.cfgs[0].listen).await.unwrap();
    let mut s = conn.connect(dmutex::tls::server_name(&c.cfgs[0].listen).unwrap(), tcp).await.unwrap();
    write_frame(&mut s, &Request::Raft(RaftRequest::Vote { term: 999, candidate: 2, last_index: 999, last_term: 999 })).await.unwrap();
    let r: Response = read_frame(&mut s).await.unwrap();
    assert!(matches!(r, Response::Error(_)), "got {r:?}");
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn scan_dir(p: &Path, needle: &[u8]) -> bool {
    std::fs::read_dir(p).unwrap().flatten().any(|e| contains(&std::fs::read(e.path()).unwrap(), needle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_is_encrypted_at_rest_and_survives_full_restart() {
    let mut c = Cluster::new(3, 5).await; // tiny threshold => snapshots are written too
    let alice = c.client("alice");
    for i in 0..10 {
        alice.try_acquire(&format!("secret-lock-{i}"), TTL).await.unwrap().unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for cfg in &c.cfgs {
        assert!(cfg.data_dir.join("snapshot.enc").exists());
        assert!(!scan_dir(&cfg.data_dir, b"secret-lock"), "plaintext lock name found on disk");
        assert!(!scan_dir(&cfg.data_dir, b"alice"), "plaintext owner found on disk");
    }
    // Wrong master key cannot open the data.
    let wrong = Cipher::from_master_key(&[0u8; 32]).unwrap();
    assert!(Storage::open(&c.cfgs[0].data_dir, wrong).is_err());

    // Full cluster restart: state is recovered from the encrypted files.
    for i in 0..3 { c.kill(i); }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..3 { c.restart(i).await; }
    let bob = c.client("bob");
    for i in 0..10 {
        let info = bob.get(&format!("secret-lock-{i}")).await.unwrap().expect("lock recovered");
        assert!(info.owner.starts_with("alice/"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lagging_node_catches_up_via_snapshot() {
    let mut c = Cluster::new(3, 20).await;
    let alice = c.client("alice");
    let leader = c.leader().await;
    let lagger = (leader + 1) % 3;
    c.kill(lagger);
    for i in 0..60 {
        let l = alice.try_acquire(&format!("l{i}"), TTL).await.unwrap().unwrap();
        if i % 2 == 0 { alice.release(&l).await.unwrap(); }
    }
    c.restart(lagger).await;
    let target = c.nodes[c.leader().await].as_ref().unwrap().raft.status().last_applied;
    for _ in 0..100 {
        let st = c.nodes[lagger].as_ref().unwrap().raft.status();
        if st.last_applied >= target && st.locks == 30 { return; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("lagging node did not catch up: {:?}", c.nodes[lagger].as_ref().unwrap().raft.status());
}
