//! A compact Raft implementation (leader election, log replication, snapshots
//! with log compaction, leader stickiness and check-quorum).
//!
//! All mutable state lives in [`Inner`] behind a single mutex that is never held
//! across an `.await`; network I/O happens outside the lock.

use crate::config::{NodeConfig, PeerConfig, RaftTuning};
use crate::crypto::Cipher;
use crate::state_machine::{Command, StateMachine};
use crate::storage::{Snapshot, Storage};
use crate::transport::PeerClient;
use crate::wire::{ClientResponse, NodeStatus, Request, Response};
use anyhow::Result;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{oneshot, Notify};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardState {
    pub term: u64,
    pub voted_for: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub index: u64,
    pub term: u64,
    /// Leader wall-clock time at proposal; drives deterministic lease expiry.
    pub ts_ms: u64,
    pub cmd: Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RaftRequest {
    Vote { term: u64, candidate: u64, last_index: u64, last_term: u64 },
    Append { term: u64, leader: u64, prev_index: u64, prev_term: u64, entries: Vec<Entry>, commit: u64 },
    InstallSnapshot { term: u64, leader: u64, snapshot: Snapshot },
}

impl RaftRequest {
    pub fn sender(&self) -> u64 {
        match self {
            RaftRequest::Vote { candidate, .. } => *candidate,
            RaftRequest::Append { leader, .. } | RaftRequest::InstallSnapshot { leader, .. } => *leader,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RaftResponse {
    Vote { term: u64, granted: bool },
    /// On failure `hint_next` is the index the leader should try next.
    Append { term: u64, success: bool, match_index: u64, hint_next: u64 },
    InstallSnapshot { term: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

struct Inner {
    hs: HardState,
    role: Role,
    leader: Option<u64>,
    snap: Snapshot,
    log: Vec<Entry>,
    commit: u64,
    applied: u64,
    sm: StateMachine,
    next: HashMap<u64, u64>,
    matched: HashMap<u64, u64>,
    last_ack: HashMap<u64, Instant>,
    votes: HashSet<u64>,
    deadline: Instant,
    last_heard: Option<Instant>,
    became_leader: Instant,
    waiters: HashMap<u64, (u64, oneshot::Sender<ClientResponse>)>,
    storage: Storage,
}

pub struct Raft {
    id: u64,
    peers: Vec<PeerConfig>,
    addrs: HashMap<u64, String>,
    tuning: RaftTuning,
    inner: Mutex<Inner>,
    clients: HashMap<u64, PeerClient>,
    notifies: HashMap<u64, Notify>,
    cancel: CancellationToken,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Persistence failure means we can no longer honour Raft's durability promises.
fn fatal(e: anyhow::Error) -> ! {
    tracing::error!("fatal storage error: {e:#}");
    eprintln!("dmutex: fatal storage error: {e:#}");
    std::process::exit(70);
}

impl Inner {
    fn last_index(&self) -> u64 {
        self.log.last().map_or(self.snap.last_index, |e| e.index)
    }
    fn last_term(&self) -> u64 {
        self.log.last().map_or(self.snap.last_term, |e| e.term)
    }
    fn term_at(&self, i: u64) -> Option<u64> {
        if i == self.snap.last_index {
            return Some(self.snap.last_term);
        }
        if i < self.snap.last_index || i > self.last_index() {
            return None;
        }
        Some(self.log[(i - self.snap.last_index - 1) as usize].term)
    }
    fn persist_hs(&self) {
        self.storage.save_hard_state(&self.hs).unwrap_or_else(|e| fatal(e));
    }
}

impl Raft {
    pub fn new(cfg: &NodeConfig, cipher: Cipher, connector: TlsConnector, cancel: CancellationToken) -> Result<Arc<Self>> {
        let (storage, loaded) = Storage::open(&cfg.data_dir, cipher)?;
        let snap = loaded.snapshot.unwrap_or(Snapshot { last_index: 0, last_term: 0, data: Vec::new() });
        let sm: StateMachine = if snap.data.is_empty() { StateMachine::default() } else { bincode::deserialize(&snap.data)? };
        tracing::info!(
            node = cfg.node_id, term = loaded.hard.term, snapshot = snap.last_index,
            entries = loaded.entries.len(), "recovered encrypted state"
        );
        let tuning = cfg.raft.clone();
        let rpc_timeout = Duration::from_millis(tuning.rpc_timeout_ms);
        let mut addrs: HashMap<u64, String> = cfg.peers.iter().map(|p| (p.id, p.addr.clone())).collect();
        addrs.insert(cfg.node_id, cfg.advertise_addr());
        let inner = Inner {
            hs: loaded.hard,
            role: Role::Follower,
            leader: None,
            commit: snap.last_index,
            applied: snap.last_index,
            snap,
            log: loaded.entries,
            sm,
            next: HashMap::new(),
            matched: HashMap::new(),
            last_ack: HashMap::new(),
            votes: HashSet::new(),
            deadline: Instant::now(),
            last_heard: None,
            became_leader: Instant::now(),
            waiters: HashMap::new(),
            storage,
        };
        let raft = Arc::new(Self {
            id: cfg.node_id,
            peers: cfg.peers.clone(),
            addrs,
            clients: cfg.peers.iter()
                .map(|p| (p.id, PeerClient::new(p.addr.clone(), connector.clone(), rpc_timeout)))
                .collect(),
            notifies: cfg.peers.iter().map(|p| (p.id, Notify::new())).collect(),
            tuning,
            inner: Mutex::new(inner),
            cancel,
        });
        {
            let mut g = raft.lock();
            raft.reset_election_timer(&mut g);
        }
        Ok(raft)
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn quorum(&self) -> usize {
        let cluster_size = self.peers.len() + 1;
        cluster_size / 2 + 1
    }

    fn reset_election_timer(&self, g: &mut Inner) {
        let ms = rand::thread_rng().gen_range(self.tuning.election_timeout_min_ms..=self.tuning.election_timeout_max_ms);
        g.deadline = Instant::now() + Duration::from_millis(ms);
    }

    /// Spawn the background ticker and per-peer replication loops.
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move { me.tick_loop().await });
        for p in &self.peers {
            let me = self.clone();
            let id = p.id;
            tokio::spawn(async move { me.peer_loop(id).await });
        }
    }

    fn wake_peers(&self) {
        for n in self.notifies.values() {
            n.notify_one();
        }
    }

    // ------------------------------------------------------------------ roles

    fn become_follower(&self, g: &mut Inner, term: u64, leader: Option<u64>) {
        if term > g.hs.term {
            g.hs.term = term;
            g.hs.voted_for = None;
            g.persist_hs();
        }
        if g.role != Role::Follower {
            tracing::info!(node = self.id, term, "stepping down to follower");
        }
        g.role = Role::Follower;
        g.leader = leader;
        // Pending proposals may or may not commit; clients retry (acquire is idempotent per owner).
        let hint = leader.and_then(|l| self.addrs.get(&l).cloned());
        for (_, (_, tx)) in g.waiters.drain() {
            let _ = tx.send(ClientResponse::NotLeader { leader: hint.clone() });
        }
    }

    fn become_leader(&self, g: &mut Inner) {
        tracing::info!(node = self.id, term = g.hs.term, "became leader");
        g.role = Role::Leader;
        g.leader = Some(self.id);
        g.became_leader = Instant::now();
        let next = g.last_index() + 1;
        for p in &self.peers {
            g.next.insert(p.id, next);
            g.matched.insert(p.id, 0);
        }
        g.last_ack.clear();
        // A no-op in the new term lets us commit entries from previous terms.
        let entry = Entry { index: next, term: g.hs.term, ts_ms: now_ms(), cmd: Command::Noop };
        g.storage.append(std::slice::from_ref(&entry)).unwrap_or_else(|e| fatal(e));
        g.log.push(entry);
        self.advance_commit(g);
        self.wake_peers();
    }

    // --------------------------------------------------------------- election

    async fn tick_loop(self: Arc<Self>) {
        let mut iv = tokio::time::interval(Duration::from_millis(20));
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = iv.tick() => {}
            }
            let start = {
                let mut g = self.lock();
                let now = Instant::now();
                match g.role {
                    Role::Leader => {
                        // check-quorum: step down if a majority hasn't acknowledged us recently
                        let window = Duration::from_millis(self.tuning.election_timeout_max_ms);
                        if now.duration_since(g.became_leader) > window {
                            let recent = g.last_ack.values().filter(|t| now.duration_since(**t) < window).count();
                            if recent + 1 < self.quorum() {
                                tracing::warn!(node = self.id, "lost contact with quorum");
                                let term = g.hs.term;
                                self.become_follower(&mut g, term, None);
                                self.reset_election_timer(&mut g);
                            }
                        }
                        false
                    }
                    _ => now >= g.deadline,
                }
            };
            if start {
                self.start_election();
            }
        }
    }

    fn start_election(self: &Arc<Self>) {
        let req = {
            let mut g = self.lock();
            g.hs.term += 1;
            g.hs.voted_for = Some(self.id);
            g.persist_hs();
            g.role = Role::Candidate;
            g.leader = None;
            g.votes = HashSet::from([self.id]);
            self.reset_election_timer(&mut g);
            tracing::debug!(node = self.id, term = g.hs.term, "starting election");
            if g.votes.len() >= self.quorum() {
                self.become_leader(&mut g);
                return;
            }
            RaftRequest::Vote { term: g.hs.term, candidate: self.id, last_index: g.last_index(), last_term: g.last_term() }
        };
        let term = match &req { RaftRequest::Vote { term, .. } => *term, _ => unreachable!() };
        for p in &self.peers {
            let me = self.clone();
            let req = Request::Raft(req.clone());
            let pid = p.id;
            tokio::spawn(async move {
                let Ok(Response::Raft(RaftResponse::Vote { term: rt, granted })) = me.clients[&pid].call(&req).await else { return };
                let mut g = me.lock();
                if rt > g.hs.term {
                    me.become_follower(&mut g, rt, None);
                    me.reset_election_timer(&mut g);
                    return;
                }
                if g.role == Role::Candidate && g.hs.term == term && granted {
                    g.votes.insert(pid);
                    if g.votes.len() >= me.quorum() {
                        me.become_leader(&mut g);
                    }
                }
            });
        }
    }

    // ------------------------------------------------------------ replication

    async fn peer_loop(self: Arc<Self>, peer: u64) {
        let hb = Duration::from_millis(self.tuning.heartbeat_ms);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = self.notifies[&peer].notified() => {}
                _ = tokio::time::sleep(hb) => {}
            }
            while self.replicate_once(peer).await {
                if self.cancel.is_cancelled() {
                    return;
                }
            }
        }
    }

    /// Send one AppendEntries/InstallSnapshot. Returns true if more work is pending.
    async fn replicate_once(&self, peer: u64) -> bool {
        let (req, term, snap_index) = {
            let g = self.lock();
            if g.role != Role::Leader {
                return false;
            }
            let next = g.next[&peer];
            if next <= g.snap.last_index {
                (RaftRequest::InstallSnapshot { term: g.hs.term, leader: self.id, snapshot: g.snap.clone() },
                 g.hs.term, g.snap.last_index)
            } else {
                let prev_index = next - 1;
                let start = (next - g.snap.last_index - 1) as usize;
                let end = (start + self.tuning.max_entries_per_append).min(g.log.len());
                (RaftRequest::Append {
                    term: g.hs.term,
                    leader: self.id,
                    prev_index,
                    prev_term: g.term_at(prev_index).unwrap_or(0),
                    entries: g.log[start..end].to_vec(),
                    commit: g.commit,
                }, g.hs.term, 0)
            }
        };
        let resp = match self.clients[&peer].call(&Request::Raft(req)).await {
            Ok(Response::Raft(r)) => r,
            Ok(other) => {
                tracing::warn!(peer, "unexpected response: {other:?}");
                return false;
            }
            Err(e) => {
                tracing::debug!(peer, "replication rpc failed: {e:#}");
                return false;
            }
        };
        let mut g = self.lock();
        let rterm = match &resp {
            RaftResponse::Append { term, .. } | RaftResponse::InstallSnapshot { term } | RaftResponse::Vote { term, .. } => *term,
        };
        if rterm > g.hs.term {
            self.become_follower(&mut g, rterm, None);
            self.reset_election_timer(&mut g);
            return false;
        }
        if g.role != Role::Leader || g.hs.term != term {
            return false;
        }
        g.last_ack.insert(peer, Instant::now());
        match resp {
            RaftResponse::Append { success: true, match_index, .. } => {
                let m = g.matched[&peer].max(match_index);
                g.matched.insert(peer, m);
                g.next.insert(peer, m + 1);
                self.advance_commit(&mut g);
                m < g.last_index()
            }
            RaftResponse::Append { success: false, hint_next, .. } => {
                let cur = g.next[&peer];
                g.next.insert(peer, hint_next.min(cur.saturating_sub(1)).max(1));
                true
            }
            RaftResponse::InstallSnapshot { .. } => {
                let m = g.matched[&peer].max(snap_index);
                g.matched.insert(peer, m);
                g.next.insert(peer, m + 1);
                self.advance_commit(&mut g);
                m < g.last_index()
            }
            RaftResponse::Vote { .. } => false,
        }
    }

    fn advance_commit(&self, g: &mut Inner) {
        let q = self.quorum();
        let mut n = g.last_index();
        while n > g.commit {
            if g.term_at(n) == Some(g.hs.term) {
                let acks = 1 + g.matched.values().filter(|m| **m >= n).count();
                if acks >= q {
                    g.commit = n;
                    break;
                }
            } else {
                break; // only entries from the current term are committed by counting
            }
            n -= 1;
        }
        self.apply_committed(g);
    }

    fn apply_committed(&self, g: &mut Inner) {
        while g.applied < g.commit {
            let idx = g.applied + 1;
            let e = g.log[(idx - g.snap.last_index - 1) as usize].clone();
            let result = g.sm.apply(e.index, e.ts_ms, &e.cmd);
            g.applied = idx;
            if let Some((term, tx)) = g.waiters.remove(&idx) {
                let _ = tx.send(if term == e.term { result } else { ClientResponse::NotLeader { leader: None } });
            }
        }
        self.maybe_snapshot(g);
    }

    fn maybe_snapshot(&self, g: &mut Inner) {
        if g.applied - g.snap.last_index < self.tuning.snapshot_threshold {
            return;
        }
        g.sm.purge_expired();
        let last_index = g.applied;
        let snap = Snapshot {
            last_index,
            last_term: g.term_at(last_index).unwrap_or(0),
            data: bincode::serialize(&g.sm).expect("serialize state machine"),
        };
        g.storage.save_snapshot(&snap).unwrap_or_else(|e| fatal(e));
        g.log.retain(|e| e.index > last_index);
        g.snap = snap;
        let log = std::mem::take(&mut g.log);
        g.storage.rewrite_log(&log).unwrap_or_else(|e| fatal(e));
        g.log = log;
        tracing::info!(node = self.id, last_index, "snapshot taken, log compacted");
    }

    // ------------------------------------------------------------ rpc handling

    /// Handle an RPC from authenticated peer `from`.
    pub fn handle(&self, from: u64, req: RaftRequest) -> RaftResponse {
        let mut g = self.lock();
        match req {
            RaftRequest::Vote { term, candidate, last_index, last_term } => {
                // Leader stickiness: ignore disruptive candidates while we have a live leader.
                let min_to = Duration::from_millis(self.tuning.election_timeout_min_ms);
                let leader_alive = match g.role {
                    Role::Leader => true,
                    _ => g.leader.is_some() && g.last_heard.is_some_and(|t| t.elapsed() < min_to),
                };
                if leader_alive && term > g.hs.term {
                    return RaftResponse::Vote { term: g.hs.term, granted: false };
                }
                if term > g.hs.term {
                    self.become_follower(&mut g, term, None);
                }
                let up_to_date = last_term > g.last_term() || (last_term == g.last_term() && last_index >= g.last_index());
                let grant = term == g.hs.term
                    && g.hs.voted_for.is_none_or(|v| v == candidate)
                    && up_to_date;
                if grant {
                    g.hs.voted_for = Some(candidate);
                    g.persist_hs();
                    self.reset_election_timer(&mut g);
                }
                RaftResponse::Vote { term: g.hs.term, granted: grant }
            }
            RaftRequest::Append { term, leader, prev_index, prev_term, entries, commit } => {
                if term < g.hs.term {
                    return RaftResponse::Append { term: g.hs.term, success: false, match_index: 0, hint_next: g.last_index() + 1 };
                }
                self.become_follower(&mut g, term, Some(leader));
                g.last_heard = Some(Instant::now());
                self.reset_election_timer(&mut g);
                let _ = from;

                let (mut prev_index, mut prev_term, mut entries) = (prev_index, prev_term, entries);
                if prev_index < g.snap.last_index {
                    // Prefix already covered by our (committed) snapshot.
                    let si = g.snap.last_index;
                    entries.retain(|e| e.index > si);
                    prev_index = si;
                    prev_term = g.snap.last_term;
                }
                if prev_index > g.last_index() {
                    return RaftResponse::Append { term: g.hs.term, success: false, match_index: 0, hint_next: g.last_index() + 1 };
                }
                if let Some(t) = g.term_at(prev_index).filter(|t| *t != prev_term) {
                    // Skip back over the whole conflicting term.
                    let mut i = prev_index;
                    while i > g.snap.last_index + 1 && g.term_at(i - 1) == Some(t) {
                        i -= 1;
                    }
                    return RaftResponse::Append { term: g.hs.term, success: false, match_index: 0, hint_next: i.max(g.snap.last_index + 1) };
                }
                let match_index = prev_index + entries.len() as u64;
                let mut truncated = false;
                let mut appended = Vec::new();
                for e in entries {
                    if e.index <= g.last_index() {
                        if g.term_at(e.index) == Some(e.term) {
                            continue;
                        }
                        let keep = (e.index - g.snap.last_index - 1) as usize;
                        g.log.truncate(keep);
                        truncated = true;
                    }
                    appended.push(e.clone());
                    g.log.push(e);
                }
                let res = if truncated {
                    let log = g.log.clone();
                    g.storage.rewrite_log(&log)
                } else {
                    g.storage.append(&appended)
                };
                res.unwrap_or_else(|e| fatal(e));
                if commit > g.commit {
                    g.commit = commit.min(match_index).max(g.commit);
                    self.apply_committed(&mut g);
                }
                RaftResponse::Append { term: g.hs.term, success: true, match_index, hint_next: 0 }
            }
            RaftRequest::InstallSnapshot { term, leader, snapshot } => {
                if term < g.hs.term {
                    return RaftResponse::InstallSnapshot { term: g.hs.term };
                }
                self.become_follower(&mut g, term, Some(leader));
                g.last_heard = Some(Instant::now());
                self.reset_election_timer(&mut g);
                if snapshot.last_index <= g.snap.last_index || snapshot.last_index <= g.applied {
                    return RaftResponse::InstallSnapshot { term: g.hs.term };
                }
                let sm: StateMachine = match bincode::deserialize(&snapshot.data) {
                    Ok(sm) => sm,
                    Err(e) => {
                        tracing::error!("bad snapshot from leader: {e}");
                        return RaftResponse::InstallSnapshot { term: g.hs.term };
                    }
                };
                if g.term_at(snapshot.last_index) == Some(snapshot.last_term) {
                    let li = snapshot.last_index;
                    g.log.retain(|e| e.index > li);
                } else {
                    g.log.clear();
                }
                g.storage.save_snapshot(&snapshot).unwrap_or_else(|e| fatal(e));
                let log = g.log.clone();
                g.storage.rewrite_log(&log).unwrap_or_else(|e| fatal(e));
                g.sm = sm;
                g.applied = snapshot.last_index;
                g.commit = g.commit.max(snapshot.last_index);
                g.snap = snapshot;
                tracing::info!(node = self.id, index = g.snap.last_index, "installed snapshot from leader");
                self.apply_committed(&mut g);
                RaftResponse::InstallSnapshot { term: g.hs.term }
            }
        }
    }

    // ---------------------------------------------------------------- clients

    /// Replicate a command and wait until it is committed and applied.
    pub async fn propose(&self, cmd: Command, timeout: Duration) -> ClientResponse {
        let rx = {
            let mut g = self.lock();
            if g.role != Role::Leader {
                return ClientResponse::NotLeader { leader: g.leader.and_then(|l| self.addrs.get(&l).cloned()) };
            }
            let index = g.last_index() + 1;
            let entry = Entry { index, term: g.hs.term, ts_ms: now_ms(), cmd };
            g.storage.append(std::slice::from_ref(&entry)).unwrap_or_else(|e| fatal(e));
            g.log.push(entry);
            let (tx, rx) = oneshot::channel();
            let term = g.hs.term;
            g.waiters.insert(index, (term, tx));
            self.advance_commit(&mut g); // single-node clusters commit immediately
            rx
        };
        self.wake_peers();
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => ClientResponse::Unavailable("proposal dropped".into()),
            Err(_) => ClientResponse::Unavailable("timed out waiting for quorum".into()),
        }
    }

    pub fn status(&self) -> NodeStatus {
        let g = self.lock();
        NodeStatus {
            node_id: self.id,
            role: format!("{:?}", g.role),
            term: g.hs.term,
            leader: g.leader,
            leader_addr: g.leader.and_then(|l| self.addrs.get(&l).cloned()),
            commit_index: g.commit,
            last_applied: g.applied,
            last_log_index: g.last_index(),
            locks: g.sm.locks.values().filter(|l| l.expires_at_ms > g.sm.now_ms).count(),
        }
    }

    pub fn role(&self) -> Role {
        self.lock().role
    }
}
