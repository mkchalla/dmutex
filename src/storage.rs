//! Durable, encrypted Raft storage.
//!
//! Files in the data directory (every byte is AES-256-GCM sealed):
//! * `hardstate.enc` — current term + vote (atomically replaced)
//! * `snapshot.enc`  — compacted state machine (atomically replaced)
//! * `log.enc`       — append-only sequence of `[u32 len][sealed entry]` records
//!
//! A torn write at the tail of the log (crash mid-append) is detected by the
//! AEAD tag and truncated on recovery.

use crate::crypto::Cipher;
use crate::raft::{Entry, HardState};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const AAD_HARD: &[u8] = b"dmutex/hardstate/v1";
const AAD_SNAP: &[u8] = b"dmutex/snapshot/v1";
const AAD_LOG: &[u8] = b"dmutex/log/v1";
const MAX_RECORD: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub last_index: u64,
    pub last_term: u64,
    /// Serialized state machine.
    pub data: Vec<u8>,
}

pub struct Loaded {
    pub hard: HardState,
    pub snapshot: Option<Snapshot>,
    pub entries: Vec<Entry>,
}

pub struct Storage {
    dir: PathBuf,
    cipher: Cipher,
    log: File,
}

impl Storage {
    pub fn open(dir: &Path, cipher: Cipher) -> Result<(Self, Loaded)> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let hard = match read_opt(&dir.join("hardstate.enc"))? {
            Some(b) => bincode::deserialize(&cipher.open(AAD_HARD, &b).context("hardstate")?)?,
            None => HardState::default(),
        };
        let snapshot: Option<Snapshot> = match read_opt(&dir.join("snapshot.enc"))? {
            Some(b) => Some(bincode::deserialize(&cipher.open(AAD_SNAP, &b).context("snapshot")?)?),
            None => None,
        };
        let snap_idx = snapshot.as_ref().map_or(0, |s| s.last_index);

        let log_path = dir.join("log.enc");
        let mut entries: Vec<Entry> = Vec::new();
        let mut valid_len: u64 = 0;
        if let Some(raw) = read_opt(&log_path)? {
            let mut pos = 0usize;
            while pos + 4 <= raw.len() {
                let len = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                if len > MAX_RECORD || pos + 4 + len > raw.len() {
                    break; // torn tail
                }
                let rec = &raw[pos + 4..pos + 4 + len];
                let plain = match cipher.open(AAD_LOG, rec) {
                    Ok(p) => p,
                    Err(e) if pos + 4 + len == raw.len() => {
                        tracing::warn!("dropping corrupt final log record: {e}");
                        break;
                    }
                    Err(e) => bail!("log record at byte {pos} failed authentication: {e}"),
                };
                let entry: Entry = bincode::deserialize(&plain)?;
                pos += 4 + len;
                valid_len = pos as u64;
                if entry.index <= snap_idx {
                    continue;
                }
                let expected = entries.last().map_or(snap_idx + 1, |e| e.index + 1);
                if entry.index != expected {
                    bail!("log is not contiguous: expected index {expected}, found {}", entry.index);
                }
                entries.push(entry);
            }
        }
        let log = OpenOptions::new().create(true).append(true).open(&log_path)?;
        if log.metadata()?.len() != valid_len {
            log.set_len(valid_len)?;
            log.sync_all()?;
        }
        Ok((
            Self { dir: dir.to_path_buf(), cipher, log },
            Loaded { hard, snapshot, entries },
        ))
    }

    pub fn save_hard_state(&self, hs: &HardState) -> Result<()> {
        let sealed = self.cipher.seal(AAD_HARD, &bincode::serialize(hs)?)?;
        atomic_write(&self.dir.join("hardstate.enc"), &sealed)
    }

    pub fn save_snapshot(&self, snap: &Snapshot) -> Result<()> {
        let sealed = self.cipher.seal(AAD_SNAP, &bincode::serialize(snap)?)?;
        atomic_write(&self.dir.join("snapshot.enc"), &sealed)
    }

    fn encode(&self, entries: &[Entry]) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        for e in entries {
            let sealed = self.cipher.seal(AAD_LOG, &bincode::serialize(e)?)?;
            buf.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
            buf.extend_from_slice(&sealed);
        }
        Ok(buf)
    }

    /// Append entries and fsync before returning.
    pub fn append(&mut self, entries: &[Entry]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let buf = self.encode(entries)?;
        self.log.write_all(&buf)?;
        self.log.sync_data()?;
        Ok(())
    }

    /// Atomically replace the whole log (used on truncation and compaction).
    pub fn rewrite_log(&mut self, entries: &[Entry]) -> Result<()> {
        let path = self.dir.join("log.enc");
        atomic_write(&path, &self.encode(entries)?)?;
        self.log = OpenOptions::new().append(true).open(&path)?;
        Ok(())
    }
}

fn read_opt(p: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(p) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

