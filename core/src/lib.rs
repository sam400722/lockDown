//! lockDown's core: the vault file format, the items it holds, and moving them between devices.
//! The desktop app and the Android app both run exactly this code.
//!
//! # File format (`.lockdown`), identical on every device
//!
//! ```text
//! "LOCKDOWN" | version u8 = 1 | header length u32 LE | header JSON {kdf, salt}
//!            | wrapped length u32 LE | wrapped vault key | body
//! ```
//!
//! * root key   = Argon2id(master password, salt, kdf)
//! * KEK        = HKDF(root key, "key encryption key")
//! * wrapped    = seal(KEK, everything before it, vault key)      -- changing the password re-wraps only this
//! * body       = seal(HKDF(vault key, "vault body"), everything before it, padded JSON of the items)
//!
//! Every byte of the file is authenticated: the header (including the Argon2 settings) by both seals, so a
//! file can't be quietly downgraded. The body is padded to a size bucket so its length doesn't give away how
//! many items it holds. Names, URLs and notes are all inside the body; nothing about the items is readable.
//! An export is simply a vault file under its own password, so the same code reads both.

pub mod crypto;
pub mod paranoid;
pub mod cascade;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use crypto::KdfParams;
use crypto::{derive_root, open, random_bytes, random_key, seal, subkey, Key};

const MAGIC: &[u8; 8] = b"LOCKDOWN";
const VERSION: u8 = 1;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("wrong password")]
    WrongKey,
    #[error("the file was changed or damaged")]
    Tampered,
    #[error("not a lockDown file: {0}")]
    Format(&'static str),
    #[error("no such item")]
    NotFound,
    /// The file opened, but it is older than one this device has already seen: someone may have put back an
    /// old copy (with old passwords, or items you deleted).
    #[error("this vault file is older than the one last opened on this device (save {found}, expected {expected} or later); it may have been replaced with an old copy")]
    RolledBack { found: u64, expected: u64 },
}

// ---------------------------------------------------------------------------------------------- items

/// One labelled value of an item, e.g. "Password". Secret fields are hidden in lists until revealed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub secret: bool,
}

/// A login, note or identity. `kind` is "login", "note" or "identity"; the fields say the rest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize)]
pub struct Item {
    #[serde(default)]
    pub id: String,
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
    /// A deleted item is kept as an empty tombstone so the deletion carries over when merging an export.
    #[serde(default)]
    pub deleted: bool,
}

/// Everything inside the encrypted body. Wiped from memory when dropped.
#[derive(Clone, Debug, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultData {
    pub items: Vec<Item>,
    /// Random id of this vault, so a device can tell its own vault's history apart from a different vault.
    /// Empty in files from v0.1.1 and earlier; filled in when they are opened.
    #[serde(default)]
    pub vault_id: String,
    /// Goes up by one on every save. Encrypted and authenticated with the items, so it can't be edited.
    #[serde(default)]
    pub generation: u64,
}

/// What a device remembers about the newest copy of a vault it has opened, for [`Vault::check_rollback`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub vault_id: String,
    pub generation: u64,
}

/// What an import changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MergeReport {
    pub added: usize,
    pub updated: usize,
    pub deleted: usize,
    pub unchanged: usize,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_id() -> String {
    let mut b = [0u8; 16];
    random_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------- the vault

/// An unlocked vault: the keys and the decrypted items, all wiped from memory when it is dropped (locked).
pub struct Vault {
    kdf: KdfParams,
    salt: [u8; 32],
    kek: Key,
    vault_key: Key,
    data: VaultData,
    /// Opened from a file without a vault id (v0.1.1 or older): save it soon so the id sticks.
    upgraded: bool,
}

#[derive(Serialize, Deserialize)]
struct Header {
    kdf: KdfParams,
    salt: String,
}

impl Vault {
    /// A new, empty vault under `password`.
    pub fn create(password: &[u8], kdf: KdfParams) -> Result<Vault, Error> {
        let mut salt = [0u8; 32];
        random_bytes(&mut salt);
        let kek = subkey(&*derive_root(password, &salt, &kdf)?, b"key encryption key");
        let data = VaultData { items: Vec::new(), vault_id: new_id(), generation: 0 };
        Ok(Vault { kdf, salt, kek, vault_key: random_key(), data, upgraded: false })
    }

    /// Reads the Argon2 settings of a file without the password, e.g. to warn that unlocking will be slow.
    pub fn peek_kdf(bytes: &[u8]) -> Result<KdfParams, Error> {
        Ok(parse(bytes)?.header.kdf)
    }

    /// Unlocks a vault (or export) file.
    pub fn open(bytes: &[u8], password: &[u8]) -> Result<Vault, Error> {
        let f = parse(bytes)?;
        let salt: [u8; 32] = B64
            .decode(&f.header.salt)
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::Format("bad salt"))?;
        let kek = subkey(&*derive_root(password, &salt, &f.header.kdf)?, b"key encryption key");
        let vk = open(&kek, f.wrap_aad, f.wrapped)?;
        let vault_key: Key = Zeroizing::new(vk.as_slice().try_into().map_err(|_| Error::Tampered)?);
        let padded = open(&subkey(&vault_key, b"vault body"), f.body_aad, f.body)?;
        let mut data = unpad(&padded)?;
        let upgraded = data.vault_id.is_empty();
        if upgraded {
            data.vault_id = new_id();
        }
        Ok(Vault { kdf: f.header.kdf, salt, kek, vault_key, data, upgraded })
    }

    /// The encrypted file, ready to write to disk. Fresh nonces every time.
    pub fn to_bytes(&self) -> Vec<u8> {
        let header = serde_json::to_vec(&Header { kdf: self.kdf, salt: B64.encode(self.salt) }).expect("header JSON");
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&header);
        let wrapped = seal(&self.kek, &out, self.vault_key.as_ref());
        out.extend_from_slice(&(wrapped.len() as u32).to_le_bytes());
        out.extend_from_slice(&wrapped);
        let body = seal(&subkey(&self.vault_key, b"vault body"), &out, &pad(&self.data));
        out.extend_from_slice(&body);
        out
    }

    /// The next version of the file: bumps the save counter, then encrypts. Use this to save over the vault.
    pub fn next_bytes(&mut self) -> Vec<u8> {
        self.data.generation += 1;
        self.upgraded = false;
        self.to_bytes()
    }

    pub fn kdf(&self) -> KdfParams {
        self.kdf
    }

    /// Whether this vault came from an older file without an id and should be saved to record one.
    pub fn needs_save(&self) -> bool {
        self.upgraded
    }

    /// What a device should remember after opening or saving this vault.
    pub fn seen(&self) -> Seen {
        Seen { vault_id: self.data.vault_id.clone(), generation: self.data.generation }
    }

    /// Rollback check: refuses a file older than the newest copy of the same vault this device has opened.
    /// A different vault (another id) passes; it has its own password and history.
    ///
    /// Honest limit: the device's memory lives next to the vault, so someone who can replace both files (or
    /// delete the memory) gets past this. It catches an old vault file put back on its own: a stale synced copy,
    /// an old backup, a tool that only swaps that one file. A hardware counter is the real fix (RESEARCH.md).
    pub fn check_rollback(&self, seen: Option<&Seen>) -> Result<(), Error> {
        match seen {
            Some(s) if s.vault_id == self.data.vault_id && self.data.generation < s.generation => {
                Err(Error::RolledBack { found: self.data.generation, expected: s.generation })
            }
            _ => Ok(()),
        }
    }

    /// New master password (and optionally new Argon2 settings). Also replaces the vault key with a fresh random
    /// one, so the next save re-encrypts everything under keys that have nothing to do with the old ones: someone
    /// who ever got hold of the old vault key (or the old password) can't read anything saved after the change.
    pub fn change_password(&mut self, new_password: &[u8], kdf: KdfParams) -> Result<(), Error> {
        let mut salt = [0u8; 32];
        random_bytes(&mut salt);
        self.kek = subkey(&*derive_root(new_password, &salt, &kdf)?, b"key encryption key");
        self.salt = salt;
        self.kdf = kdf;
        self.vault_key = random_key(); // the old key is wiped as it's dropped
        Ok(())
    }

    // ------------------------------------------------------------------ items

    /// Items that aren't deleted, favourites first, then by title.
    pub fn items(&self) -> Vec<&Item> {
        let mut v: Vec<&Item> = self.data.items.iter().filter(|i| !i.deleted).collect();
        v.sort_by(|a, b| b.favorite.cmp(&a.favorite).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        v
    }

    pub fn get(&self, id: &str) -> Option<&Item> {
        self.data.items.iter().find(|i| i.id == id && !i.deleted)
    }

    /// Adds a new item (empty id) or replaces the one with the same id. Returns its id.
    pub fn upsert(&mut self, mut item: Item) -> Result<String, Error> {
        let now = now_ms();
        item.modified = now;
        item.deleted = false;
        if item.id.is_empty() {
            item.id = new_id();
            item.created = now;
            let id = item.id.clone();
            self.data.items.push(item);
            return Ok(id);
        }
        let slot = self.data.items.iter_mut().find(|i| i.id == item.id && !i.deleted).ok_or(Error::NotFound)?;
        item.created = slot.created;
        let id = item.id.clone();
        *slot = item;
        Ok(id)
    }

    /// Deletes an item, wiping its contents and keeping only a tombstone.
    pub fn delete(&mut self, id: &str) -> Result<(), Error> {
        let slot = self.data.items.iter_mut().find(|i| i.id == id && !i.deleted).ok_or(Error::NotFound)?;
        slot.title.zeroize();
        slot.fields.zeroize();
        slot.favorite = false;
        slot.deleted = true;
        slot.modified = now_ms();
        Ok(())
    }

    // ------------------------------------------------------------------ moving between devices

    /// An export file of every item (and deletion) under its own password and fresh keys, for another device.
    pub fn export(&self, password: &[u8], kdf: KdfParams) -> Result<Vec<u8>, Error> {
        let mut v = Vault::create(password, kdf)?;
        v.data.items = self.data.items.clone();
        Ok(v.to_bytes())
    }

    /// Merges an export (or another vault file) into this vault. For an item on both sides, the more recently
    /// changed copy wins, so importing back and forth never loses an edit. Deletions carry over.
    pub fn import(&mut self, bytes: &[u8], password: &[u8]) -> Result<MergeReport, Error> {
        let other = Vault::open(bytes, password)?;
        Ok(self.merge(&other.data))
    }

    fn merge(&mut self, other: &VaultData) -> MergeReport {
        let mut r = MergeReport::default();
        for inc in &other.items {
            match self.data.items.iter_mut().find(|i| i.id == inc.id) {
                None if inc.deleted => r.unchanged += 1,
                None => {
                    self.data.items.push(inc.clone());
                    r.added += 1;
                }
                Some(cur) if inc.modified > cur.modified => {
                    if inc.deleted && !cur.deleted { r.deleted += 1 } else { r.updated += 1 }
                    *cur = inc.clone();
                }
                Some(_) => r.unchanged += 1,
            }
        }
        r
    }
}

// ---------------------------------------------------------------------------------------------- parsing & padding

struct Parsed<'a> {
    header: Header,
    wrap_aad: &'a [u8],
    wrapped: &'a [u8],
    body_aad: &'a [u8],
    body: &'a [u8],
}

fn read_u32(b: &[u8], at: usize) -> Result<usize, Error> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()) as usize)
        .ok_or(Error::Format("file is cut short"))
}

fn parse(b: &[u8]) -> Result<Parsed<'_>, Error> {
    if b.len() < 9 || &b[..8] != MAGIC {
        return Err(Error::Format("missing LOCKDOWN marker"));
    }
    if b[8] != VERSION {
        return Err(Error::Format("made by a newer version of lockDown"));
    }
    let hlen = read_u32(b, 9)?;
    let hend = 13usize.checked_add(hlen).filter(|&e| e <= b.len() && hlen <= 4096).ok_or(Error::Format("bad header"))?;
    let header: Header = serde_json::from_slice(&b[13..hend]).map_err(|_| Error::Format("bad header"))?;
    header.kdf.check()?;
    let wlen = read_u32(b, hend)?;
    let wend = (hend + 4).checked_add(wlen).filter(|&e| e <= b.len()).ok_or(Error::Format("file is cut short"))?;
    Ok(Parsed { header, wrap_aad: &b[..hend], wrapped: &b[hend + 4..wend], body_aad: &b[..wend], body: &b[wend..] })
}

/// JSON of the items, prefixed with its length and zero-padded to a size bucket: powers of two from 4 KiB to
/// 1 MiB, then whole MiB. The plaintext buffer is wiped after sealing.
fn pad(data: &VaultData) -> Zeroizing<Vec<u8>> {
    let json = Zeroizing::new(serde_json::to_vec(data).expect("items JSON"));
    let need = json.len() + 8;
    let size = if need <= 1 << 20 { need.next_power_of_two().max(4096) } else { need.div_ceil(1 << 20) << 20 };
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&(json.len() as u64).to_le_bytes());
    out.extend_from_slice(&json);
    out.resize(size, 0);
    out
}

fn unpad(p: &[u8]) -> Result<VaultData, Error> {
    let len = p.get(..8).map(|s| u64::from_le_bytes(s.try_into().unwrap()) as usize).ok_or(Error::Tampered)?;
    let json = p.get(8..8usize.saturating_add(len)).ok_or(Error::Tampered)?;
    serde_json::from_slice(json).map_err(|_| Error::Format("unreadable items"))
}

// ---------------------------------------------------------------------------------------------- passwords

/// A random password of `len` characters (8..=128) with lower, upper and digits, plus symbols if asked; at
/// least one of each class. Uses rejection sampling, so every character is uniformly likely.
pub fn generate_password(len: usize, symbols: bool) -> Zeroizing<String> {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_=+?";
    let len = len.clamp(8, 128);
    let mut set = Vec::new();
    let mut classes: Vec<&[u8]> = vec![LOWER, UPPER, DIGIT];
    if symbols {
        classes.push(SYM);
    }
    for c in &classes {
        set.extend_from_slice(c);
    }
    let pick = |set: &[u8]| -> u8 {
        let limit = 256 - (256 % set.len());
        loop {
            let mut b = [0u8; 1];
            random_bytes(&mut b);
            if (b[0] as usize) < limit {
                return set[b[0] as usize % set.len()];
            }
        }
    };
    loop {
        let pw: Zeroizing<Vec<u8>> = Zeroizing::new((0..len).map(|_| pick(&set)).collect());
        if classes.iter().all(|c| pw.iter().any(|ch| c.contains(ch))) {
            return Zeroizing::new(String::from_utf8(pw.to_vec()).expect("ascii"));
        }
    }
}

#[cfg(test)]
mod tests;
