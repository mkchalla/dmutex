//! Authenticated encryption for data at rest (AES-256-GCM, HKDF-SHA256 key derivation).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use std::path::Path;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HKDF_SALT: &[u8] = b"dmutex-storage-salt-v1";
const HKDF_INFO: &[u8] = b"dmutex-storage-aes256gcm-v1";

/// Seals and opens storage records. Each record gets a fresh random 96-bit nonce
/// and is bound to a context string (AAD) so records cannot be swapped between files.
pub struct Cipher {
    aead: Aes256Gcm,
}

impl Cipher {
    /// Derive the data-encryption key from a 32-byte master key.
    pub fn from_master_key(master: &[u8]) -> Result<Self> {
        if master.len() != KEY_LEN {
            bail!("master key must be {KEY_LEN} bytes, got {}", master.len());
        }
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), master);
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(HKDF_INFO, dek.as_mut())
            .map_err(|_| anyhow!("hkdf expand failed"))?;
        let aead = Aes256Gcm::new_from_slice(dek.as_ref()).map_err(|_| anyhow!("bad key"))?;
        Ok(Self { aead })
    }

    /// Load a master key from a file containing 64 hex characters.
    pub fn from_key_file(path: &Path) -> Result<Self> {
        let text = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading master key {}", path.display()))?,
        );
        let key = Zeroizing::new(hex::decode(text.trim()).context("master key must be hex")?);
        Self::from_master_key(&key)
    }

    /// Returns `nonce || ciphertext+tag`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = self
            .aead
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .map_err(|_| anyhow!("encryption failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + 16 {
            bail!("ciphertext too short");
        }
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        self.aead
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| anyhow!("decryption failed: wrong master key or corrupted/tampered data"))
    }
}

/// Generate a fresh random master key, hex encoded.
pub fn generate_master_key_hex() -> String {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    rand::thread_rng().fill_bytes(k.as_mut());
    hex::encode(k.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let c = Cipher::from_master_key(&[7u8; 32]).unwrap();
        let s = c.seal(b"ctx", b"hello").unwrap();
        assert_eq!(c.open(b"ctx", &s).unwrap(), b"hello");
        assert!(c.open(b"other", &s).is_err());
        let mut t = s.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(c.open(b"ctx", &t).is_err());
        let wrong = Cipher::from_master_key(&[8u8; 32]).unwrap();
        assert!(wrong.open(b"ctx", &s).is_err());
    }
}
