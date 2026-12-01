//! Reading version-1 files (lockDown v0.1): Argon2id, then XChaCha20-Poly1305 inside AES-256-GCM-SIV, password
//! only. Kept for exactly two jobs: upgrading an existing v0.1 vault to Paranoid, and importing old exports.
//! **Read-only**: the app can't write this format any more (PARANOID.md 5). A writer exists only in tests, to
//! make v1 files to upgrade from.
//!
//! ```text
//! "LOCKDOWN" | version u8 = 1 | header length u32 LE | header JSON {kdf, salt}
//!            | wrapped length u32 LE | wrapped vault key | body
//! ```

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{derive_root, open, subkey, Key, KdfParams};
use crate::{read_u32, unpad, Error, VaultData, B64, MAGIC};

pub(crate) const VERSION: u8 = 1;

#[derive(Serialize, Deserialize)]
struct Header {
    kdf: KdfParams,
    salt: String,
}

/// Opens a v1 vault or export with its password and returns what's inside.
pub(crate) fn open_v1(b: &[u8], password: &[u8]) -> Result<VaultData, Error> {
    if b.len() < 13 || &b[..8] != MAGIC || b[8] != VERSION {
        return Err(Error::Format("not a version 1 lockDown file"));
    }
    let hlen = read_u32(b, 9)?;
    let hend = 13usize.checked_add(hlen).filter(|&e| e <= b.len() && hlen <= 4096).ok_or(Error::Format("bad header"))?;
    let header: Header = serde_json::from_slice(&b[13..hend]).map_err(|_| Error::Format("bad header"))?;
    header.kdf.check()?;
    let wlen = read_u32(b, hend)?;
    let wend = (hend + 4).checked_add(wlen).filter(|&e| e <= b.len()).ok_or(Error::Format("file is cut short"))?;
    let salt: [u8; 32] = B64
        .decode(&header.salt)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Format("bad salt"))?;
    let kek = subkey(&*derive_root(password, &salt, &header.kdf)?, b"key encryption key");
    let vk = open(&kek, &b[..hend], &b[hend + 4..wend])?;
    let vault_key: Key = Zeroizing::new(vk.as_slice().try_into().map_err(|_| Error::Tampered)?);
    let padded = open(&subkey(&vault_key, b"vault body"), &b[..wend], &b[wend..])?;
    unpad(&padded)
}

/// Tests only: writes a v1 file exactly as lockDown v0.1 did, to test the upgrade and old-export import.
#[cfg(test)]
pub(crate) fn write_v1(data: &VaultData, password: &[u8], kdf: KdfParams) -> Vec<u8> {
    use crate::crypto::{random_bytes, random_key, seal};
    let mut salt = [0u8; 32];
    random_bytes(&mut salt);
    let kek = subkey(&*derive_root(password, &salt, &kdf).unwrap(), b"key encryption key");
    let vault_key = random_key();
    let header = serde_json::to_vec(&Header { kdf, salt: B64.encode(salt) }).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    let wrapped = seal(&kek, &out, vault_key.as_ref());
    out.extend_from_slice(&(wrapped.len() as u32).to_le_bytes());
    out.extend_from_slice(&wrapped);
    let body = seal(&subkey(&vault_key, b"vault body"), &out, &crate::pad(data));
    out.extend_from_slice(&body);
    out
}
