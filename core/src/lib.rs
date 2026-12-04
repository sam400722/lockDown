//! lockDown's core: the vault file format, the items it holds, and moving them between devices.
//! The desktop app and the Android app both run exactly this code.
//!
//! # File format (`.lockdown`, version 3: Paranoid), identical on every device. See PARANOID.md.
//!
//! ```text
//! "LOCKDOWN" | version u8 = 3 | header length u32 LE | header JSON
//!            | wrapped length u32 LE | sealed vault key | sealed body
//! ```
//!
//! * KEK roots  = Argon2id(password) and scrypt(password), each mixed with the key file   (paranoid.rs)
//! * wrapped    = seal(KEK roots, everything before it, 64-byte random vault key)         (cascade.rs)
//! * body       = seal(roots from the vault key, everything before it, padded JSON of the items)
//!
//! Every seal is four layers (AES-256-GCM-SIV from AWS-LC, XChaCha20-Poly1305, Serpent-256, Threefish-1024)
//! under independent keys, plus a key commitment and an HMAC-SHA3-512. Every byte of the file is authenticated,
//! including the header with all its settings, so a file can't be quietly downgraded. The body is padded to a
//! size bucket so its length doesn't give away how many items it holds. An export is a vault file under its own
//! password and the same key file, so the same code reads both.
//!
//! Paranoid is the only format the app writes. Version 2 (v0.2.0) differs only in what the seals' inner layers
//! authenticate (cascade.rs, `Format`); it is read and re-saved as version 3. Version 1 (lockDown v0.1) is read by
//! `legacy.rs` only, to upgrade old vaults and import old exports.

pub mod cascade;
pub mod crypto;
mod legacy;
pub mod memory;
pub mod paranoid;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use cascade::Format;
pub use crypto::KdfParams;
use crypto::random_bytes;
use memory::Protected;
pub use paranoid::{decode_key_file, encode_key_file, key_file_fingerprint, new_key_file, KeyFile, ScryptParams, KEY_FILE_LEN};
use paranoid::{KdfSettings, Roots};

pub(crate) const MAGIC: &[u8; 8] = b"LOCKDOWN";
/// The version this code writes.
const VERSION: u8 = 3;
/// v0.2.0's Paranoid files: read, then re-saved as [`VERSION`].
const VERSION_2: u8 = 2;
pub(crate) const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The only layer list a version 2 or 3 file may name (PARANOID.md 5). Anything else is refused.
const LAYERS: [&str; 4] = ["aes-256-gcm-siv", "xchacha20-poly1305", "serpent-256-ctr", "threefish-1024-ctr"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("wrong password or key file")]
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

/// Only password fields are secret: hidden until revealed, never sent with the item list, and kept encrypted in
/// memory while the vault is unlocked. Decided from the field's name, so the rule holds whatever a caller sends and
/// for items made by older versions.
pub fn is_secret_name(name: &str) -> bool {
    name.to_lowercase().contains("password")
}

/// One labelled value of an item, e.g. "Password". Secret fields are hidden in lists until revealed.
///
/// Inside an unlocked [`Vault`], a secret field's `value` is empty and the value is held in `sealed`, encrypted in
/// memory (memory.rs); [`Vault::secret`] decrypts one when it's needed. `sealed` is never serialized.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub secret: bool,
    #[serde(skip)]
    #[zeroize(skip)]
    pub(crate) sealed: Option<Protected>,
}

impl Field {
    pub fn new(name: impl Into<String>, value: impl Into<String>, secret: bool) -> Field {
        Field { name: name.into(), value: value.into(), secret, sealed: None }
    }

    /// Whether this secret field holds a value (sealed in memory, or not yet sealed).
    pub fn has_value(&self) -> bool {
        self.sealed.as_ref().is_some_and(|p| !p.is_empty()) || !self.value.is_empty()
    }
}

/// Marks secret fields by name and seals their values in memory. A non-empty `value` always wins (it's a new
/// value); an empty one keeps what is already sealed.
fn seal_item(item: &mut Item) {
    for f in &mut item.fields {
        f.secret = is_secret_name(&f.name);
        if f.secret {
            if !f.value.is_empty() || f.sealed.is_none() {
                f.sealed = Some(Protected::new(f.value.as_bytes()));
                f.value.zeroize();
            }
        } else if let Some(p) = f.sealed.take() {
            f.value = p.open_string().to_string();
        }
    }
}

fn seal_all(data: &mut VaultData) {
    data.items.iter_mut().for_each(seal_item);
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
    /// The domain email aliases are made on ([`generate_alias`]), such as `yourname.anonaddy.com`. Kept in the
    /// encrypted body because it names the user's alias account. Left out of the file while empty, so a vault that
    /// never uses aliases is written exactly as before.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alias_domain: String,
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

fn new_salt() -> [u8; 32] {
    let mut s = [0u8; 32];
    random_bytes(&mut s);
    s
}

// ---------------------------------------------------------------------------------------------- settings

/// How hard unlocking is: Argon2id and scrypt settings, stored (authenticated) in every file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kdf {
    pub argon2: KdfParams,
    pub scrypt: ScryptParams,
}

impl Kdf {
    /// Desktop: Argon2id 1 GiB + scrypt 512 MiB, 2.25 s on the RTX 5080 PC (measured 2026-11-30).
    pub const DESKTOP: Kdf = Kdf { argon2: KdfParams::DESKTOP, scrypt: ScryptParams::DESKTOP };
    /// Phones: Argon2id 256 MiB + scrypt 128 MiB.
    pub const MOBILE: Kdf = Kdf { argon2: KdfParams::MOBILE, scrypt: ScryptParams::MOBILE };
    /// Tiny settings for tests only.
    pub const TEST: Kdf = Kdf { argon2: KdfParams::TEST, scrypt: ScryptParams::TEST };
}

/// The format version this code writes (3). [`file_version`] can also return 2 (v0.2.0, Paranoid, re-saved on
/// open) or 1 (lockDown v0.1, which needs upgrading with a key file).
pub const CURRENT_VERSION: u8 = VERSION;

/// Which format a file is in: 3 (current), 2 (v0.2.0, Paranoid) or 1 (lockDown v0.1, which needs upgrading).
pub fn file_version(bytes: &[u8]) -> Result<u8, Error> {
    if bytes.len() < 9 || &bytes[..8] != MAGIC {
        return Err(Error::Format("missing LOCKDOWN marker"));
    }
    match bytes[8] {
        legacy::VERSION | VERSION_2 | VERSION => Ok(bytes[8]),
        _ => Err(Error::Format("made by a newer version of lockDown")),
    }
}

// ---------------------------------------------------------------------------------------------- the vault

/// An unlocked vault: the keys, the key file and the items, all wiped from memory when it is dropped (locked).
/// The keys, the key file and every password are kept encrypted in memory (memory.rs) and decrypted only while
/// used: the keys while saving, a password while it is revealed or copied.
pub struct Vault {
    kdf: Kdf,
    salt_a: [u8; 32],
    salt_b: [u8; 32],
    key_file: Protected,
    /// The two KEK roots ([`Roots::to_bytes`]).
    kek: Protected,
    /// The 64-byte vault key.
    vault_key: Protected,
    data: VaultData,
    /// Opened from an older file (v1, or without a vault id): save it soon so the upgrade sticks.
    needs_save: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    mode: String,
    layers: Vec<String>,
    ld1: bool,
    argon2: KdfParams,
    scrypt: ScryptParams,
    salt_a: String,
    salt_b: String,
    factor: String,
}

fn random_vault_key() -> Protected {
    let mut k = Zeroizing::new([0u8; 64]);
    random_bytes(k.as_mut());
    Protected::new(k.as_ref())
}

fn protect_roots(r: Roots) -> Protected {
    Protected::new(r.to_bytes().as_ref())
}

impl Vault {
    /// A new, empty vault under `password` and `key_file`.
    pub fn create(password: &[u8], key_file: &[u8; KEY_FILE_LEN], kdf: Kdf) -> Result<Vault, Error> {
        let data = VaultData { items: Vec::new(), vault_id: new_id(), generation: 0, alias_domain: String::new() };
        Vault::with_data(password, key_file, kdf, data)
    }

    /// Fresh salts and a fresh vault key around existing items.
    fn with_data(password: &[u8], key_file: &[u8; KEY_FILE_LEN], kdf: Kdf, mut data: VaultData) -> Result<Vault, Error> {
        let (salt_a, salt_b) = (new_salt(), new_salt());
        let s = KdfSettings { argon2: &kdf.argon2, salt_a: &salt_a, scrypt: &kdf.scrypt, salt_b: &salt_b };
        let kek = protect_roots(Roots::from_password(password, key_file, s)?);
        seal_all(&mut data);
        Ok(Vault {
            kdf,
            salt_a,
            salt_b,
            key_file: Protected::new(key_file),
            kek,
            vault_key: random_vault_key(),
            data,
            needs_save: false,
        })
    }

    /// Unlocks a vault (or export) file. A version 1 file (lockDown v0.1, password only) is opened with the
    /// password and upgraded in memory: it gets this key file and fresh Paranoid keys made with `upgrade_kdf`,
    /// and [`Vault::needs_save`] says so until it's saved.
    pub fn open(bytes: &[u8], password: &[u8], key_file: &[u8; KEY_FILE_LEN], upgrade_kdf: Kdf) -> Result<Vault, Error> {
        if file_version(bytes)? == legacy::VERSION {
            let mut data = legacy::open_v1(bytes, password)?;
            if data.vault_id.is_empty() {
                data.vault_id = new_id();
            }
            let mut v = Vault::with_data(password, key_file, upgrade_kdf, data)?;
            v.needs_save = true;
            return Ok(v);
        }
        let f = parse(bytes)?;
        let kek = Roots::from_password(
            password,
            key_file,
            KdfSettings { argon2: &f.kdf.argon2, salt_a: &f.salt_a, scrypt: &f.kdf.scrypt, salt_b: &f.salt_b },
        )?;
        let vk = cascade::open(&kek, f.wrap_aad, f.wrapped, f.format)?;
        let vault_key: Zeroizing<[u8; 64]> = Zeroizing::new(vk.as_slice().try_into().map_err(|_| Error::Tampered)?);
        let padded = cascade::open(&Roots::from_vault_key(&vault_key), f.body_aad, f.body, f.format)?;
        let mut data = unpad(&padded)?;
        drop(padded); // the plaintext body is wiped here; from now on passwords exist only sealed
        seal_all(&mut data);
        let missing_id = data.vault_id.is_empty();
        if missing_id {
            data.vault_id = new_id();
        }
        // A version 2 file is saved again straight away, so it becomes version 3.
        let needs_save = missing_id || f.format != cascade::Format::V3;
        Ok(Vault {
            kdf: f.kdf,
            salt_a: f.salt_a,
            salt_b: f.salt_b,
            key_file: Protected::new(key_file),
            kek: protect_roots(kek),
            vault_key: Protected::new(vault_key.as_ref()),
            data,
            needs_save,
        })
    }

    /// The encrypted file, ready to write to disk. Fresh nonces every time.
    pub fn to_bytes(&self) -> Vec<u8> {
        let header = Header {
            mode: "paranoid".into(),
            layers: LAYERS.iter().map(|s| s.to_string()).collect(),
            ld1: false,
            argon2: self.kdf.argon2,
            scrypt: self.kdf.scrypt,
            salt_a: B64.encode(self.salt_a),
            salt_b: B64.encode(self.salt_b),
            factor: "keyfile".into(),
        };
        let header = serde_json::to_vec(&header).expect("header JSON");
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(&header);
        // The keys and the passwords are decrypted only for this, and wiped as they go out of scope.
        let vault_key = self.vault_key.open_array::<64>();
        let wrapped = cascade::seal(&Roots::from_bytes(&self.kek.open_array()), &out, vault_key.as_ref());
        out.extend_from_slice(&(wrapped.len() as u32).to_le_bytes());
        out.extend_from_slice(&wrapped);
        let body = cascade::seal(&Roots::from_vault_key(&vault_key), &out, &pad(&self.plain_data()));
        out.extend_from_slice(&body);
        out
    }

    /// The items with every password decrypted, for writing the file. Wiped when dropped.
    fn plain_data(&self) -> VaultData {
        let mut d = self.data.clone();
        for f in d.items.iter_mut().flat_map(|i| i.fields.iter_mut()) {
            if let Some(p) = f.sealed.take() {
                f.value = p.open_string().to_string();
            }
        }
        d
    }

    /// Tests only: the file as v0.2.0 wrote it (version 2), to test reading and upgrading it.
    #[cfg(test)]
    pub(crate) fn to_bytes_v2(&self) -> Vec<u8> {
        let mut out = self.to_bytes();
        out.truncate(read_u32(&out, 9).unwrap() + 13);
        out[8] = VERSION_2;
        let vault_key = self.vault_key.open_array::<64>();
        let wrapped = cascade::seal_v2(&Roots::from_bytes(&self.kek.open_array()), &out, vault_key.as_ref());
        out.extend_from_slice(&(wrapped.len() as u32).to_le_bytes());
        out.extend_from_slice(&wrapped);
        let body = cascade::seal_v2(&Roots::from_vault_key(&vault_key), &out, &pad(&self.plain_data()));
        out.extend_from_slice(&body);
        out
    }

    /// The next version of the file: bumps the save counter, then encrypts. Use this to save over the vault.
    pub fn next_bytes(&mut self) -> Vec<u8> {
        self.data.generation += 1;
        self.needs_save = false;
        self.to_bytes()
    }

    pub fn kdf(&self) -> Kdf {
        self.kdf
    }

    /// The key file this vault is bound to, for saving a second copy of it. Wiped when dropped.
    pub fn key_file(&self) -> KeyFile {
        self.key_file.open_array()
    }

    /// Whether this vault came from an older file (v1 or v2, or without an id) and should be saved now.
    pub fn needs_save(&self) -> bool {
        self.needs_save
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

    /// New master password (and optionally new settings). Also replaces the vault key with a fresh random one, so
    /// the next save re-encrypts everything under keys that have nothing to do with the old ones: someone who
    /// ever got hold of the old vault key (or the old password) can't read anything saved after the change.
    /// The key file stays the same.
    pub fn change_password(&mut self, new_password: &[u8], kdf: Kdf) -> Result<(), Error> {
        let (salt_a, salt_b) = (new_salt(), new_salt());
        let s = KdfSettings { argon2: &kdf.argon2, salt_a: &salt_a, scrypt: &kdf.scrypt, salt_b: &salt_b };
        self.kek = protect_roots(Roots::from_password(new_password, &self.key_file(), s)?);
        self.salt_a = salt_a;
        self.salt_b = salt_b;
        self.kdf = kdf;
        self.vault_key = random_vault_key(); // the old key is wiped as it's dropped
        Ok(())
    }

    // ------------------------------------------------------------------ items

    /// One field's value, decrypted for this moment only (a password is sealed in memory otherwise). `None` if
    /// there is no such item or field.
    pub fn secret(&self, id: &str, field: usize) -> Option<Zeroizing<String>> {
        let f = self.get(id)?.fields.get(field)?;
        Some(match &f.sealed {
            Some(p) => p.open_string(),
            None => Zeroizing::new(f.value.clone()),
        })
    }

    /// Items that aren't deleted, favourites first, then by title. Passwords in them are empty (sealed); use
    /// [`Vault::secret`] for one.
    pub fn items(&self) -> Vec<&Item> {
        let mut v: Vec<&Item> = self.data.items.iter().filter(|i| !i.deleted).collect();
        v.sort_by(|a, b| b.favorite.cmp(&a.favorite).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        v
    }

    pub fn get(&self, id: &str) -> Option<&Item> {
        self.data.items.iter().find(|i| i.id == id && !i.deleted)
    }

    /// Adds a new item (empty id) or replaces the one with the same id. Returns its id.
    ///
    /// A password field sent with an empty value keeps the password the item already has (the n-th field of that
    /// name keeps the n-th one's), so a form never needs to see a password to save the rest of the item. A new
    /// value replaces it; to remove a password, remove the field.
    pub fn upsert(&mut self, mut item: Item) -> Result<String, Error> {
        let now = now_ms();
        item.modified = now;
        item.deleted = false;
        if let Some(old) = self.get(&item.id) {
            let mut names: Vec<String> = Vec::new();
            for f in item.fields.iter_mut() {
                let k = names.iter().filter(|n| **n == f.name).count(); // this is the k-th field of its name
                names.push(f.name.clone());
                if is_secret_name(&f.name) && f.value.is_empty() && f.sealed.is_none() {
                    if let Some(prev) = old.fields.iter().filter(|g| g.name == f.name).nth(k) {
                        f.sealed = prev.sealed.clone();
                    }
                }
            }
        }
        seal_item(&mut item);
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

    /// The domain email aliases are made on; empty until the user sets one.
    pub fn alias_domain(&self) -> &str {
        &self.data.alias_domain
    }

    /// Sets (or, with an empty string, clears) the alias domain. Returns it as stored: trimmed, lowercased,
    /// without a leading `@`. Refuses anything that isn't a plain domain name.
    pub fn set_alias_domain(&mut self, domain: &str) -> Result<String, AliasError> {
        let d = if domain.trim().is_empty() { String::new() } else { normalize_alias_domain(domain)? };
        self.data.alias_domain = d.clone();
        Ok(d)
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

    /// An export file of every item (and deletion) under its own password, the **same key file** (PARANOID.md
    /// 7.3) and fresh keys, for another device.
    pub fn export(&self, password: &[u8]) -> Result<Vec<u8>, Error> {
        let data = VaultData {
            items: self.data.items.clone(),
            vault_id: new_id(),
            generation: 0,
            alias_domain: self.data.alias_domain.clone(),
        };
        Ok(Vault::with_data(password, &self.key_file(), self.kdf, data)?.to_bytes())
    }

    /// Merges an export (or another vault file) into this vault. A Paranoid export needs this vault's key file;
    /// an old v0.1 export opens with its password alone. For an item on both sides, the more recently changed copy
    /// wins, so importing back and forth never loses an edit. Deletions carry over.
    pub fn import(&mut self, bytes: &[u8], password: &[u8]) -> Result<MergeReport, Error> {
        let mut data = if file_version(bytes)? == legacy::VERSION {
            legacy::open_v1(bytes, password)?
        } else {
            let other = Vault::open(bytes, password, &self.key_file(), self.kdf)?;
            other.data.clone()
        };
        seal_all(&mut data);
        // The alias domain comes along when this vault has none yet; an existing one is never overwritten.
        if self.data.alias_domain.is_empty() && !data.alias_domain.is_empty() {
            self.data.alias_domain = data.alias_domain.clone();
        }
        Ok(self.merge(&data))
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
    format: cascade::Format,
    kdf: Kdf,
    salt_a: [u8; 32],
    salt_b: [u8; 32],
    wrap_aad: &'a [u8],
    wrapped: &'a [u8],
    body_aad: &'a [u8],
    body: &'a [u8],
}

pub(crate) fn read_u32(b: &[u8], at: usize) -> Result<usize, Error> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()) as usize)
        .ok_or(Error::Format("file is cut short"))
}

fn salt(s: &str) -> Result<[u8; 32], Error> {
    B64.decode(s).ok().and_then(|s| s.try_into().ok()).ok_or(Error::Format("bad salt"))
}

/// Reads a version 2 or 3 file's layout and header, refusing anything that isn't exactly Paranoid as specified:
/// other layers, LD-1, another factor, or unreasonable settings (PARANOID.md 5). Cheap: runs before the KDFs.
fn parse(b: &[u8]) -> Result<Parsed<'_>, Error> {
    let format = match file_version(b)? {
        VERSION => cascade::Format::V3,
        VERSION_2 => cascade::Format::V2,
        _ => return Err(Error::Format("not a Paranoid lockDown file")),
    };
    let hlen = read_u32(b, 9)?;
    let hend = 13usize.checked_add(hlen).filter(|&e| e <= b.len() && hlen <= 4096).ok_or(Error::Format("bad header"))?;
    let h: Header = serde_json::from_slice(&b[13..hend]).map_err(|_| Error::Format("bad header"))?;
    if h.mode != "paranoid" || h.layers != LAYERS || h.ld1 || h.factor != "keyfile" {
        return Err(Error::Format("unsupported encryption settings"));
    }
    h.argon2.check()?;
    h.scrypt.check()?;
    let wlen = read_u32(b, hend)?;
    let wend = (hend + 4).checked_add(wlen).filter(|&e| e <= b.len()).ok_or(Error::Format("file is cut short"))?;
    Ok(Parsed {
        format,
        kdf: Kdf { argon2: h.argon2, scrypt: h.scrypt },
        salt_a: salt(&h.salt_a)?,
        salt_b: salt(&h.salt_b)?,
        wrap_aad: &b[..hend],
        wrapped: &b[hend + 4..wend],
        body_aad: &b[..wend],
        body: &b[wend..],
    })
}

/// JSON of the items, prefixed with its length and zero-padded to a size bucket: powers of two from 4 KiB to
/// 1 MiB, then whole MiB. The plaintext buffer is wiped after sealing.
///
/// The JSON is measured first and then written once, straight into a buffer of its final size: a growing buffer
/// would leave unwiped copies of the passwords behind every time it moved.
pub(crate) fn pad(data: &VaultData) -> Zeroizing<Vec<u8>> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, data).expect("items JSON");
    let need = count.0 + 8;
    let size = if need <= 1 << 20 { need.next_power_of_two().max(4096) } else { need.div_ceil(1 << 20) << 20 };
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&(count.0 as u64).to_le_bytes());
    serde_json::to_writer(&mut *out, data).expect("items JSON");
    debug_assert_eq!(out.capacity(), size, "the buffer moved");
    out.resize(size, 0);
    out
}

pub(crate) fn unpad(p: &[u8]) -> Result<VaultData, Error> {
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

// ---------------------------------------------------------------------------------------------- email aliases

/// Why an alias couldn't be made.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AliasError {
    #[error("set your alias domain first")]
    NoDomain,
    #[error("that isn't a domain name: use something like yourname.anonaddy.com or your own domain")]
    BadDomain,
    /// A domain the alias service shares between all its users, such as `anonaddy.me`: new addresses on it can
    /// only be made on the service's website, never on the fly.
    #[error("the domain {0} is shared by everyone on the service, so new aliases can't be made on it. Use your own username domain instead, like yourname.{0} (on addy.io it's on the Usernames page)")]
    SharedDomain(String),
}

/// Domains alias services share between all their users. Addresses on them are made one at a time on the service's
/// website (or through its API); mail to an address nobody made there is refused, so lockDown can't use them.
const SHARED_ALIAS_DOMAINS: &[&str] = &[
    "anonaddy.com", "anonaddy.me", "addy.io", "addymail.com", "4wrd.cc", "mailer.me", "spamfree.me", // addy.io
    "simplelogin.com", "simplelogin.co", "simplelogin.fr", "aleeas.com", "slmails.com", "silomails.com", "slmail.me", // SimpleLogin
    "passmail.net", "passmail.com", "passinbox.com", "passfwd.com", // Proton Pass
    "duck.com", "mozmail.com", // DuckDuckGo, Firefox Relay
];

/// Trims, lowercases and checks an alias domain: two or more dot-separated labels of letters, digits and inner
/// hyphens, 63 characters or fewer each, 253 in all, ending in a letter label (a top-level domain).
///
/// A whole address is accepted too (someone pasting one of their aliases): its domain is used. A domain the service
/// shares between all its users is refused with [`AliasError::SharedDomain`], since aliases can't be made on it.
pub fn normalize_alias_domain(domain: &str) -> Result<String, AliasError> {
    let d = domain.trim().trim_start_matches('@');
    let d = d.rsplit_once('@').map_or(d, |(_, after)| after);
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    if SHARED_ALIAS_DOMAINS.contains(&d.as_str()) {
        return Err(AliasError::SharedDomain(d));
    }
    let labels: Vec<&str> = d.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let tld_ok = labels.last().is_some_and(|t| t.len() >= 2 && t.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
    if d.len() > 253 || labels.len() < 2 || !labels.iter().all(label_ok) || !tld_ok {
        return Err(AliasError::BadDomain);
    }
    Ok(d)
}

/// A short, lowercase name for the site an alias is for, from its web address or title: `https://www.github.com/x`
/// gives `github`, `accounts.google.co.uk` gives `google`, "My Bank" gives `mybank`. Empty if nothing usable.
pub fn alias_site_name(hint: &str) -> String {
    let h = hint.trim().to_ascii_lowercase();
    let h = h.split("://").last().unwrap_or("");
    let host = h.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("");
    let looks_like_host = host.contains('.') && !host.contains(' ');
    let word = if looks_like_host {
        let mut labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
        labels.pop(); // the top-level domain
        // A two-part public suffix such as .co.uk or .com.au.
        if labels.len() >= 2 && matches!(*labels.last().unwrap(), "co" | "com" | "org" | "net" | "ac" | "gov" | "edu" | "ne" | "or") {
            labels.pop();
        }
        labels.last().copied().unwrap_or("").to_string()
    } else {
        h.to_string()
    };
    word.chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect()
}

/// A new email alias on `domain`: `<site>.<6 random characters>@domain`, or 10 random characters when there's no
/// site name. The site name tells you who used or sold the address; the random part (30 bits or more) keeps the
/// address from being guessed. The alias service creates the alias when its first email arrives, so nothing is
/// sent anywhere to make it.
pub fn generate_alias(hint: &str, domain: &str) -> Result<String, AliasError> {
    if domain.trim().is_empty() {
        return Err(AliasError::NoDomain);
    }
    let domain = normalize_alias_domain(domain)?;
    // 32 characters with no look-alikes (0/o, 1/l): five bits each, so no character is likelier than another.
    const SET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let random = |n: usize| -> String {
        let mut b = vec![0u8; n];
        random_bytes(&mut b);
        b.iter().map(|x| SET[(*x as usize) % 32] as char).collect()
    };
    let site = alias_site_name(hint);
    let local = if site.is_empty() { random(10) } else { format!("{site}.{}", random(6)) };
    Ok(format!("{local}@{domain}"))
}

#[cfg(test)]
mod tests;
