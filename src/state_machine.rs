//! The replicated lock table. Applied identically on every node, in log order.
//!
//! Time is deterministic: each command carries the leader's wall-clock timestamp
//! and the state machine's notion of "now" is the max timestamp seen so far, so
//! every replica agrees on which leases have expired.

use crate::wire::ClientResponse;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Command {
    Noop,
    Acquire { lock: String, owner: String, ttl_ms: u64 },
    Release { lock: String, owner: String, token: u64 },
    Renew { lock: String, owner: String, token: u64, ttl_ms: u64 },
    Get { lock: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LockInfo {
    pub owner: String,
    pub token: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StateMachine {
    pub locks: BTreeMap<String, LockInfo>,
    pub now_ms: u64,
}

impl StateMachine {
    fn live(&self, lock: &str) -> Option<&LockInfo> {
        self.locks.get(lock).filter(|l| l.expires_at_ms > self.now_ms)
    }

    /// Apply a committed command. `index` is the log index, used as fencing token.
    pub fn apply(&mut self, index: u64, ts_ms: u64, cmd: &Command) -> ClientResponse {
        self.now_ms = self.now_ms.max(ts_ms);
        let now = self.now_ms;
        match cmd {
            Command::Noop => ClientResponse::Released,
            Command::Acquire { lock, owner, ttl_ms } => match self.live(lock).cloned() {
                Some(l) if &l.owner != owner => ClientResponse::Held {
                    holder: l.owner,
                    expires_at_ms: l.expires_at_ms,
                },
                Some(l) => {
                    // Re-acquire by the same owner (e.g. a client retry) is idempotent.
                    let exp = now + ttl_ms;
                    self.locks.get_mut(lock).unwrap().expires_at_ms = exp;
                    ClientResponse::Acquired { token: l.token, expires_at_ms: exp }
                }
                None => {
                    let exp = now + ttl_ms;
                    self.locks.insert(
                        lock.clone(),
                        LockInfo { owner: owner.clone(), token: index, expires_at_ms: exp },
                    );
                    ClientResponse::Acquired { token: index, expires_at_ms: exp }
                }
            },
            Command::Release { lock, owner, token } => match self.locks.get(lock) {
                Some(l) if &l.owner == owner && l.token == *token => {
                    self.locks.remove(lock);
                    ClientResponse::Released
                }
                _ => ClientResponse::NotHeld,
            },
            Command::Renew { lock, owner, token, ttl_ms } => match self.live(lock) {
                Some(l) if &l.owner == owner && l.token == *token => {
                    let exp = now + ttl_ms;
                    self.locks.get_mut(lock).unwrap().expires_at_ms = exp;
                    ClientResponse::Renewed { expires_at_ms: exp }
                }
                _ => ClientResponse::NotHeld,
            },
            Command::Get { lock } => ClientResponse::Info(self.live(lock).cloned()),
        }
    }

    /// Drop expired leases (they are already invisible); keeps snapshots small.
    pub fn purge_expired(&mut self) {
        let now = self.now_ms;
        self.locks.retain(|_, l| l.expires_at_ms > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acq(lock: &str, owner: &str, ttl: u64) -> Command {
        Command::Acquire { lock: lock.into(), owner: owner.into(), ttl_ms: ttl }
    }

    #[test]
    fn mutual_exclusion_expiry_and_fencing() {
        let mut sm = StateMachine::default();
        assert_eq!(sm.apply(1, 1000, &acq("a", "x", 100)),
            ClientResponse::Acquired { token: 1, expires_at_ms: 1100 });
        assert!(matches!(sm.apply(2, 1050, &acq("a", "y", 100)), ClientResponse::Held { .. }));
        // same owner retry is idempotent
        assert!(matches!(sm.apply(3, 1060, &acq("a", "x", 100)), ClientResponse::Acquired { token: 1, .. }));
        // wrong token cannot release
        assert_eq!(sm.apply(4, 1070, &Command::Release { lock: "a".into(), owner: "x".into(), token: 9 }),
            ClientResponse::NotHeld);
        // after expiry, another owner gets a strictly larger fencing token
        assert!(matches!(sm.apply(5, 2000, &acq("a", "y", 100)), ClientResponse::Acquired { token: 5, .. }));
        // old holder can no longer renew
        assert_eq!(sm.apply(6, 2001, &Command::Renew { lock: "a".into(), owner: "x".into(), token: 1, ttl_ms: 10 }),
            ClientResponse::NotHeld);
        // clock never goes backwards
        sm.apply(7, 10, &Command::Noop);
        assert_eq!(sm.now_ms, 2001);
    }
}
