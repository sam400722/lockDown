//! The commands the lockDown window calls. All crypto happens in `lockdown-core`; this layer keeps the one
//! unlocked vault in memory and saves it to disk after every change. **No password ever reaches the page as
//! text** (secure.rs): password boxes send keystrokes to Rust and commands take the box's slot name; a password
//! the user asks to see is drawn here and sent as pixels; copying goes straight from Rust to the clipboard, out of
//! clipboard history, and is cleared again after 30 seconds.
//!
//! Every vault is Paranoid (PARANOID.md) and needs its key file. The key file's bytes never pass through the page:
//! the page only handles its *path*, and Rust reads and writes the file itself.

mod bait;
mod harden;
#[cfg(target_os = "android")]
mod phone;
mod secure;
#[cfg(target_os = "linux")]
mod sleep;
#[cfg(windows)]
#[path = "sleep_windows.rs"]
mod sleep;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use lockdown_core::{
    decode_key_file, encode_key_file, file_version, generate_alias, generate_password, is_secret_name, key_file_fingerprint, new_key_file, Item,
    Kdf, KeyFile, MergeReport, Seen, Vault, CURRENT_VERSION, KEY_FILE_LEN,
};
use lockdown_core::{check_words, key_file_to_words, split_words, words_to_key_file, WordsCheck};
use serde::{Deserialize, Serialize};
use bait::Bait;
use secure::{Bitmap, InputState, Inputs};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

const CLIPBOARD_CLEAR_SECS: u64 = 30;
const KEY_FILE_EXT: &str = "ldkey";

struct AppState {
    /// The app's data folder: the vault, its backup, `vault.seen` and `keyfile.json` live here.
    dir: PathBuf,
    path: PathBuf,
    /// A second folder on this PC (Windows: the *local*, non-roaming app data, while `dir` is roaming), holding
    /// another record of the newest save seen, so restoring or syncing `dir` alone can't roll the vault back.
    local_dir: PathBuf,
    vault: Mutex<Option<Vault>>,
    /// The key file the vault was unlocked with: a third save record is kept next to it (often on a USB stick).
    key_path: Mutex<Option<PathBuf>>,
    /// What's typed in the password boxes, by slot (secure.rs).
    inputs: Inputs,
    /// Until when the master password counts as just typed, for what hands out the key file (a copy, or its
    /// recovery words): set by [`confirm_master_password`] and briefly by creating a vault, cleared on lock.
    confirmed_until: Mutex<Option<std::time::Instant>>,
    /// When Rust locks the vault by itself if the page hasn't said the user is still there ([`still_here`]).
    lock_at: Mutex<Option<Deadline>>,
}

/// The page locks after 5 minutes idle or 1 minute in the background, but its timers can stop (Android pauses a
/// background app's page; a hung page runs nothing), so Rust keeps its own deadline a little later than the page's
/// and locks by itself when it passes. Both clocks are kept: the monotonic one ignores clock changes, the wall one
/// keeps counting while the computer sleeps (Linux's monotonic clock doesn't).
const IDLE_SECS: u64 = 5 * 60;
const HIDDEN_SECS: u64 = 60;
const BACKSTOP_SLACK_SECS: u64 = 15;

#[derive(Clone, Copy)]
struct Deadline {
    mono: std::time::Instant,
    wall: std::time::SystemTime,
}

impl Deadline {
    fn after(secs: u64) -> Self {
        let d = std::time::Duration::from_secs(secs + BACKSTOP_SLACK_SECS);
        Deadline { mono: std::time::Instant::now() + d, wall: std::time::SystemTime::now() + d }
    }
    fn passed(&self) -> bool {
        std::time::Instant::now() >= self.mono || std::time::SystemTime::now() >= self.wall
    }
}

fn set_lock_at(s: &AppState, secs: u64) {
    if let Ok(mut l) = s.lock_at.lock() {
        *l = Some(Deadline::after(secs));
    }
}

/// The page says the user is still there (typed, clicked; at most every few seconds), or that the app went to the
/// background (`hidden`), which shortens the deadline to a minute.
#[tauri::command]
fn still_here(s: State<AppState>, hidden: bool) {
    if s.vault.lock().map(|g| g.is_some()).unwrap_or(false) {
        set_lock_at(&s, if hidden { HIDDEN_SECS } else { IDLE_SECS });
    }
}

/// Every few seconds: locks the vault if its deadline passed, and tells the page so it shows the lock screen.
fn watch_idle(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let s = app.state::<AppState>();
        let due = s.lock_at.lock().map(|l| l.map(|d| d.passed()).unwrap_or(false)).unwrap_or(false);
        if due && s.vault.lock().map(|g| g.is_some()).unwrap_or(false) {
            lock_now(&app, &s);
            let _ = app.emit("vault-locked", ());
        }
    });
}

/// Android: checks every second, while a vault is open, whether the screen went off or the phone locked, and locks
/// the vault if so: the phone's counterpart of locking before sleep and on a locked session (sleep.rs).
#[cfg(target_os = "android")]
fn watch_phone(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let s = app.state::<AppState>();
        let open = s.vault.lock().map(|g| g.is_some()).unwrap_or(false);
        // Asked even while locked, so a screen-off from before the unlock isn't held over to lock it straight away.
        if phone::should_lock(&app) && open {
            lock_now(&app, &s);
            let _ = app.emit("vault-locked", ());
        }
    });
}

/// Android: the apps that can read the screen and keystrokes through accessibility (the lock screen warns).
/// Empty elsewhere.
#[tauri::command]
async fn screen_readers(app: AppHandle) -> Res<serde_json::Value> {
    #[cfg(target_os = "android")]
    {
        serde_json::to_value(phone::screen_readers(&app)?).map_err(err)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(serde_json::json!({ "apps": [], "shielded": false }))
    }
}

/// How long a typed master password lets the key file be shown or copied.
const CONFIRM_SECS: u64 = 60;

fn grant_confirmed(s: &AppState, secs: u64) -> Res<()> {
    *s.confirmed_until.lock().map_err(err)? = Some(std::time::Instant::now() + std::time::Duration::from_secs(secs));
    Ok(())
}

/// Refuses unless the master password was typed again within the last [`CONFIRM_SECS`]: someone at an unlocked
/// computer can't walk off with the key file or its words without knowing the password.
fn require_confirmed(s: &AppState) -> Res<()> {
    match *s.confirmed_until.lock().map_err(err)? {
        Some(t) if std::time::Instant::now() < t => Ok(()),
        _ => Err("type your master password again first".into()),
    }
}

type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Key-derivation strength for new vaults and exports made on this device.
fn kdf() -> Kdf {
    if cfg!(any(target_os = "android", target_os = "ios")) { Kdf::MOBILE } else { Kdf::DESKTOP }
}

/// Runs slow work (Argon2id and scrypt take a couple of seconds by design) off the UI thread.
async fn blocking<T: Send + 'static>(app: AppHandle, f: impl FnOnce(&AppState, &AppHandle) -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(move || f(&app.state::<AppState>(), &app)).await.map_err(err)?
}

fn bak_path(path: &Path) -> PathBuf {
    path.with_extension("lockdown.bak")
}

// ---------------------------------------------------------------------------------------------- reading files

/// The most lockDown reads from a key file (a real one is 50 bytes).
const MAX_KEY_FILE: u64 = 4 << 10;
/// The most it reads from a vault, backup or export: far past any real vault, short of exhausting memory.
const MAX_VAULT_FILE: u64 = 256 << 20;
/// The most it reads from its own small files (save records, settings, the key-file memo, wrong tries).
const MAX_SMALL_FILE: u64 = 1 << 20;

/// Reads a file only if it's an ordinary file of at most `max` bytes. Key files are looked for on every drive
/// plugged in, so whatever is there is untrusted: a pipe or device named `*.ldkey` would block a plain read forever,
/// and a huge file would fill memory.
///
/// The checks are made on the file once it's open, not on its name beforehand: between a check by name and the
/// open, whoever controls the drive could swap the file for a pipe or a link to something else.
fn read_capped(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind, Read as _};
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    // Linux and Android: opening a pipe nobody writes to would itself wait forever; O_NONBLOCK returns at once
    // (and changes nothing for an ordinary file).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NONBLOCK);
    let file = o.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(ErrorKind::InvalidInput, "not an ordinary file"));
    }
    if meta.len() > max {
        return Err(Error::new(ErrorKind::InvalidData, "file too big"));
    }
    let mut out = Vec::with_capacity(meta.len() as usize);
    file.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(Error::new(ErrorKind::InvalidData, "file too big"));
    }
    Ok(out)
}

/// The vault file (or its backup), capped.
fn read_vault(path: &Path) -> Res<Vec<u8>> {
    read_capped(path, MAX_VAULT_FILE).map_err(err)
}

// ---------------------------------------------------------------------------------------------- private files

/// Writes a file only its owner can read or change (Unix: mode 0600; Windows: an access list with only the user,
/// see harden.rs `private_path`). Used for everything lockDown writes: the vault and its temporary file, rollback
/// records, the key-file memo and settings. A file system without permissions (a FAT USB stick) just ignores it.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    make_private(path); // the mode above only applies to a new file
    f.write_all(bytes)
}

/// Makes an existing file owner-only (Unix 0600) or folder owner-only (0700; on Windows what's inside inherits it).
/// Best effort: a file system without permissions refuses, and that's fine.
fn make_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    let _ = harden::private_path(path);
    #[cfg(not(any(unix, windows)))]
    let _ = path;
}

/// At start-up: the data folder and everything directly in it become owner-only, so files written by older
/// versions (readable by every account on the PC) are tightened too.
fn make_folder_private(dir: &Path) {
    make_private(dir);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            make_private(&e.path());
        }
    }
}

/// Whether two paths are on the same drive (Unix: the same device; Windows: the same drive letter). A key file on
/// the vault's own drive protects nothing against someone who copies that drive.
fn same_drive(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        matches!((std::fs::metadata(a), std::fs::metadata(b)), (Ok(x), Ok(y)) if x.dev() == y.dev())
    }
    #[cfg(windows)]
    {
        let drive = |p: &Path| std::fs::canonicalize(p).ok().and_then(|c| c.components().next().map(|d| d.as_os_str().to_ascii_lowercase()));
        matches!((drive(a), drive(b)), (Some(x), Some(y)) if x == y)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (a, b);
        false
    }
}

// ---------------------------------------------------------------------------------------------- rollback records
//
// The newest save of each vault this device has seen is recorded in up to three places, and the rollback check
// uses the highest (RESEARCH.md 4, "rollback"):
//
// 1. `vault.seen` next to the vault;
// 2. `vaults.seen` in a second folder on this PC (the local app data; the vault lives in the roaming one);
// 3. `<key file>.ldseen` next to the key file, usually on a USB stick.
//
// Putting back an old vault now needs all three put back (or deleted) together, the USB stick included. Records
// only ever go up.
//
// Each file holds a list of sealed records ([`Seen::seal`]): one opens only with its vault's id, which is only inside
// the vault. The list is padded with random filler to at least [`SEEN_MIN`] and shuffled on every write. So a record
// file doesn't say how many vaults this device opens, which would give a decoy away (PARANOID.md 7.6). Versions
// before 0.5 wrote plain {vault id, save number} records; they're read, and sealed at the next write.

/// Record 1: next to the vault.
fn seen_path(path: &Path) -> PathBuf {
    path.with_extension("seen")
}

/// Record 3: next to the key file.
fn key_seen_path(key_file: &Path) -> PathBuf {
    key_file.with_extension("ldseen")
}

/// Every record file for this vault, the key file's if it's known.
fn seen_files(s: &AppState, key_file: Option<&Path>) -> Vec<PathBuf> {
    let mut v = vec![seen_path(&s.path), s.local_dir.join("vaults.seen")];
    v.extend(key_file.map(key_seen_path));
    v
}

/// The fewest records a file holds: the rest is filler.
const SEEN_MIN: usize = 8;

/// One entry of a record file.
enum Record {
    Sealed(String),
    /// Written by versions before 0.5.
    Plain(Seen),
}

/// The records in one file. Older versions wrote plain records, and before that a single one, not a list.
fn read_seen_file(p: &Path) -> Vec<Record> {
    let Ok(b) = read_capped(p, MAX_SMALL_FILE) else { return Vec::new() };
    let items = match serde_json::from_slice::<serde_json::Value>(&b) {
        Ok(serde_json::Value::Array(a)) => a,
        Ok(one) => vec![one],
        Err(_) => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|x| match x {
            serde_json::Value::String(r) => Some(Record::Sealed(r)),
            other => serde_json::from_value::<Seen>(other).ok().map(Record::Plain),
        })
        .collect()
}

/// The save number in `r` if it is vault `id`'s.
fn generation_in(r: &Record, id: &str) -> Option<u64> {
    match r {
        Record::Sealed(r) => Seen::open(r, id),
        Record::Plain(p) => (p.vault_id == id).then_some(p.generation),
    }
}

/// The newest save of vault `id` recorded in any of `files`.
fn newest_seen(files: &[PathBuf], id: &str) -> Option<Seen> {
    let newest = files.iter().flat_map(|f| read_seen_file(f)).filter_map(|r| generation_in(&r, id)).max()?;
    Some(Seen { vault_id: id.to_string(), generation: newest })
}

/// Raises the record for this vault in one file (never lowers it), keeping other records unchanged.
///
/// A vault with no record yet takes the place of a random entry once the file is full, so the list never grows
/// when a decoy is first opened. The entry may be filler, or (less likely) another vault's record: that vault then
/// has one record fewer, and is told there's no record of it only if it has lost all three.
fn write_seen_file(p: &Path, now: &Seen) -> Res<()> {
    let list = read_seen_file(p);
    let mine = list.iter().filter_map(|r| generation_in(r, &now.vault_id)).max();
    let newest = mine.unwrap_or(0).max(now.generation);
    let mut out: Vec<String> = list
        .into_iter()
        .filter(|r| generation_in(r, &now.vault_id).is_none())
        .map(|r| match r {
            Record::Sealed(r) => r,
            Record::Plain(p) => p.seal(),
        })
        .collect();
    if mine.is_none() && out.len() >= SEEN_MIN {
        let mut b = [0u8; 4];
        lockdown_core::crypto::random_bytes(&mut b);
        out.swap_remove(u32::from_le_bytes(b) as usize % out.len());
    }
    out.push(Seen { vault_id: now.vault_id.clone(), generation: newest }.seal());
    while out.len() < SEEN_MIN {
        out.push(Seen::filler());
    }
    shuffle(&mut out);
    write_private(p, &serde_json::to_vec(&out).map_err(err)?).map_err(err)
}

/// Puts `v` in a random order (Fisher-Yates), so where a record sits doesn't say which vault was saved last.
fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 4];
        lockdown_core::crypto::random_bytes(&mut b);
        v.swap(i, u32::from_le_bytes(b) as usize % (i + 1));
    }
}

/// Records the vault's current save everywhere. The record next to the vault must succeed (as before); the
/// others are best effort, since the USB stick may have been unplugged or be read-only.
fn record_seen(files: &[PathBuf], v: &Vault) -> Res<()> {
    let now = v.seen();
    for (i, f) in files.iter().enumerate() {
        let r = write_seen_file(f, &now);
        if i == 0 {
            r?;
        }
    }
    Ok(())
}

/// The rollback check against every record. Also says whether there was no record at all of a vault that has
/// been saved before: not refused (it may just have been moved to this PC), but worth telling the user.
fn check_rollback(files: &[PathBuf], v: &Vault) -> Res<Option<String>> {
    let seen = newest_seen(files, &v.seen().vault_id);
    v.check_rollback(seen.as_ref()).map_err(err)?;
    Ok((seen.is_none() && v.seen().generation > 1).then(|| {
        "This PC has no record of this vault yet. If you didn't just copy it here, make sure it's your newest copy.".into()
    }))
}

/// Writes the next version of the vault safely: to a temporary file first, keeping the previous version as
/// `.bak`, so a crash or full disk mid-write can never leave you with a broken vault. Then records the new save
/// number in every rollback record.
fn save(s: &AppState, v: &mut Vault) -> Res<()> {
    let path = &s.path;
    let tmp = path.with_extension("lockdown.tmp");
    write_private(&tmp, &v.next_bytes()).map_err(err)?;
    if path.exists() {
        std::fs::copy(path, bak_path(path)).map_err(err)?;
    }
    std::fs::rename(&tmp, path).map_err(err)?;
    let key_path = s.key_path.lock().map_err(err)?.clone();
    record_seen(&seen_files(s, key_path.as_deref()), v)
}

/// Saves, then makes the backup a copy of the new file too. Used whenever the old file must not survive: after a
/// password change (it would open with the old password) and after the upgrade from v0.1 (it would open without
/// the key file). Honest limit: SSDs and file systems can keep old blocks around; overwriting doesn't erase them.
fn save_replacing_backup(s: &AppState, v: &mut Vault) -> Res<()> {
    save(s, v)?;
    std::fs::copy(&s.path, bak_path(&s.path)).map_err(err)?;
    Ok(())
}

fn with_vault<T>(s: &AppState, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
    let mut g = s.vault.lock().map_err(err)?;
    let v = g.as_mut().ok_or("locked")?;
    f(v)
}

// ---------------------------------------------------------------------------------------------- the key file

/// What the desktop remembers about the key file (PARANOID.md 7.2): where it was, and a one-way fingerprint to
/// recognise it elsewhere. Never its contents.
#[derive(Serialize, Deserialize)]
struct KeyFileMemo {
    path: String,
    fingerprint: String,
}

fn memo_path(dir: &Path) -> PathBuf {
    dir.join("keyfile.json")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn remember_key_file(dir: &Path, path: &Path, kf: &[u8; KEY_FILE_LEN]) -> Res<()> {
    let memo = KeyFileMemo { path: path.to_string_lossy().into_owned(), fingerprint: hex(&key_file_fingerprint(kf)) };
    write_private(&memo_path(dir), &serde_json::to_vec(&memo).map_err(err)?).map_err(err)
}

fn read_key_file(path: &Path) -> Res<KeyFile> {
    let bytes = Zeroizing::new(read_capped(path, MAX_KEY_FILE).map_err(|_| format!("can't read the key file at {}", path.display()))?);
    decode_key_file(&bytes).map_err(err)
}

// Where a key file is. Desktop: a path. Android: a `content://` link from the system's file picker or save sheet,
// or `PHONE_COPY`, the phone's own Keystore-protected copy (phone.rs; PARANOID.md 2).

/// The page's name for the phone's own copy of the key file.
const PHONE_COPY: &str = "phone";
/// The phone's copy of the key file, Keystore-encrypted, in the data folder (Android only).
const PHONE_KEY_FILE: &str = "keyfile.phone";

fn is_link(at: &str) -> bool {
    at.starts_with("content://") || at.starts_with("file://")
}

/// Reads the key file wherever it is.
fn load_key_file(app: &AppHandle, s: &AppState, at: &str) -> Res<KeyFile> {
    #[cfg(target_os = "android")]
    {
        if at == PHONE_COPY {
            return phone::load_key_file(app, &s.dir);
        }
        if is_link(at) {
            return phone::read_link(app, at);
        }
    }
    let _ = (app, s);
    let kf = read_key_file(Path::new(at))?;
    make_private(Path::new(at)); // a key file saved by an older version may be readable by every account
    Ok(kf)
}

/// Writes a new key file where the user chose (never over an existing file on the desktop; on Android the save
/// sheet has just made the empty file the link points to).
fn store_new_key_file(app: &AppHandle, s: &AppState, at: &str, kf: &[u8; KEY_FILE_LEN]) -> Res<()> {
    #[cfg(target_os = "android")]
    if is_link(at) {
        return phone::write_link(app, at, kf);
    }
    let _ = app;
    write_key_file(&s.dir, Path::new(at), kf)
}

/// After a create, unlock or upgrade worked: the desktop remembers where the key file is; a phone keeps its own
/// Keystore-protected copy, so later unlocks don't need the file.
fn keep_key_file(app: &AppHandle, s: &AppState, at: &str, kf: &[u8; KEY_FILE_LEN]) -> Res<()> {
    #[cfg(target_os = "android")]
    {
        if at != PHONE_COPY {
            phone::store_key_file(app, &s.dir, kf)?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        remember_key_file(&s.dir, Path::new(at), kf)
    }
}

/// Where rollback record 3 can go: next to the key file, if it's a file in a folder (not a link or the phone copy).
fn key_record_path(at: &str) -> Option<PathBuf> {
    (!is_link(at) && at != PHONE_COPY).then(|| PathBuf::from(at))
}

/// Finds the key file: the remembered path if the file there still matches, otherwise any `*.ldkey` in the top
/// folder of another drive (USB sticks and the like) whose fingerprint matches. Updates the memory when it finds
/// it somewhere new.
fn find_key_file(dir: &Path) -> Option<PathBuf> {
    let memo: KeyFileMemo = serde_json::from_slice(&read_capped(&memo_path(dir), MAX_SMALL_FILE).ok()?).ok()?;
    let matches = |p: &Path| read_key_file(p).map(|kf| hex(&key_file_fingerprint(&kf)) == memo.fingerprint).unwrap_or(false);
    let remembered = PathBuf::from(&memo.path);
    if matches(&remembered) {
        return Some(remembered);
    }
    for root in other_drive_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x.eq_ignore_ascii_case(KEY_FILE_EXT)) && matches(&p) {
                if let Ok(kf) = read_key_file(&p) {
                    let _ = remember_key_file(dir, &p, &kf);
                }
                return Some(p);
            }
        }
    }
    None
}

/// Top folders of drives other than the system drive: on Windows D: to Z:; on Linux whatever is mounted under
/// `/run/media/<user>` (udisks, most desktops), `/media/<user>`, `/media` and `/mnt`; elsewhere none yet.
fn other_drive_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_uppercase();
        return ('D'..='Z')
            .map(|c| format!("{c}:"))
            .filter(|d| *d != system)
            .map(|d| PathBuf::from(format!("{d}\\")))
            .filter(|p| p.exists())
            .collect();
    }
    if cfg!(target_os = "linux") {
        let user = std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).unwrap_or_default();
        let mut parents = Vec::new();
        if !user.is_empty() {
            parents.push(PathBuf::from("/run/media").join(&user));
            parents.push(PathBuf::from("/media").join(&user));
        }
        parents.push(PathBuf::from("/media"));
        parents.push(PathBuf::from("/mnt"));
        let mut roots: Vec<PathBuf> = Vec::new();
        for parent in parents {
            let Ok(entries) = std::fs::read_dir(&parent) else { continue };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() && !roots.contains(&p) {
                    roots.push(p);
                }
            }
        }
        return roots;
    }
    Vec::new()
}

/// Refuses to put a key file inside the app's own data folder, next to the vault, where it would protect nothing.
fn check_key_location(dir: &Path, chosen: &Path) -> Res<()> {
    let parent = chosen.parent().ok_or("pick a folder for the key file")?;
    let parent = std::fs::canonicalize(parent).map_err(|_| "that folder doesn't exist".to_string())?;
    let data = std::fs::canonicalize(dir).map_err(err)?;
    if parent.starts_with(&data) {
        return Err("don't keep the key file next to the vault: pick another place, like a USB stick".into());
    }
    Ok(())
}

/// Writes a key file where the user chose, never over an existing file, and reads it back to check it.
fn write_key_file(dir: &Path, path: &Path, kf: &[u8; KEY_FILE_LEN]) -> Res<()> {
    check_key_location(dir, path)?;
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o
        .open(path)
        .map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists {
            "a file with that name is already there; pick another name so no key file gets overwritten".to_string()
        } else {
            format!("can't write the key file there: {e}")
        })?;
    #[cfg(windows)]
    make_private(path); // before anything is written (the Unix mode above applies at creation)
    f.write_all(&encode_key_file(kf)).map_err(err)?;
    f.sync_all().map_err(err)?;
    drop(f);
    if *read_key_file(path)? != *kf {
        return Err("the key file didn't read back correctly; try another place".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------- lock & unlock

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    exists: bool,
    /// 3 (or 2, from v0.2.0) for a Paranoid vault, 1 for a lockDown v0.1 vault that must be upgraded, 0 for none.
    version: u8,
    unlocked: bool,
    mobile: bool,
    /// Whether the window can be hidden from screenshots here (Windows); the page hides the switch otherwise.
    capture_guard: bool,
    /// Linux: the window runs on X11 (an X11 session, or XWayland), where any program can read every keystroke.
    x11: bool,
    /// Linux: code was forced into lockDown at start (`LD_PRELOAD` that survived a fresh start).
    injected: bool,
    /// Linux: other programs running as the user can read the page's process (Yama `ptrace_scope` is 0).
    ptrace_open: bool,
    /// Where the key file was found, if it was.
    key_file: Option<String>,
    /// Debug builds only: a folder where tests have the key file made without the save dialog.
    test_key_dir: Option<String>,
}

/// Linux: whether lockDown's window is on X11. On X11 every program can read every keystroke and the screen (the
/// protocol has no isolation between apps), so a keylogger needs no special rights. Wayland isolates apps from each
/// other. GTK uses Wayland when `WAYLAND_DISPLAY` is set, unless `GDK_BACKEND` puts x11 first; on XWayland the
/// window is an X11 window, and other X11 programs can read keys typed into it.
fn on_x11() -> bool {
    #[cfg(target_os = "linux")]
    {
        x11_from(std::env::var("WAYLAND_DISPLAY").ok().as_deref(), std::env::var("GDK_BACKEND").ok().as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    false
}

/// Linux: a library forced in with `LD_PRELOAD` (or `LD_AUDIT`) was still in lockDown after it started again
/// without it, so something is deliberately putting code into it. Set once at start-up.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
static INJECTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Linux: other programs running as the user can read the web process (Yama `ptrace_scope` 0), see
/// harden.rs `linux_start::web_process_readable`.
fn web_process_readable() -> bool {
    #[cfg(target_os = "linux")]
    {
        harden::linux_start::web_process_readable()
    }
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(any(target_os = "linux", test))]
fn x11_from(wayland_display: Option<&str>, gdk_backend: Option<&str>) -> bool {
    let first_backend = gdk_backend.and_then(|b| b.split(',').map(str::trim).find(|s| !s.is_empty()));
    match first_backend {
        Some(b) if b.starts_with("x11") => true,
        Some(b) if b.starts_with("wayland") => false,
        _ => wayland_display.is_none_or(|d| d.trim().is_empty()),
    }
}

#[tauri::command]
fn status(s: State<AppState>) -> Status {
    let version = read_vault(&s.path).ok().and_then(|b| file_version(&b).ok()).unwrap_or(0);
    let test_key_dir = if cfg!(debug_assertions) { std::env::var("LOCKDOWN_TEST_KEYDIR").ok() } else { None };
    Status {
        exists: s.path.exists(),
        version,
        unlocked: s.vault.lock().map(|g| g.is_some()).unwrap_or(false),
        mobile: cfg!(any(target_os = "android", target_os = "ios")),
        capture_guard: harden::can_exclude_from_capture(),
        x11: on_x11(),
        injected: INJECTED.get().copied().unwrap_or(false),
        ptrace_open: web_process_readable(),
        key_file: if version < 2 {
            None
        } else if cfg!(target_os = "android") {
            s.dir.join(PHONE_KEY_FILE).exists().then(|| PHONE_COPY.to_string())
        } else {
            find_key_file(&s.dir).map(|p| p.to_string_lossy().into_owned())
        },
        test_key_dir,
    }
}

/// A new vault: makes the key file, saves it where the user chose, then creates and saves the vault.
#[tauri::command]
async fn create_vault(app: AppHandle, password_slot: String, key_file_path: String) -> Res<()> {
    blocking(app, move |s, app| {
        let password = s.inputs.take(&password_slot)?;
        if s.path.exists() {
            return Err("a vault already exists".into());
        }
        let kf = new_key_file();
        store_new_key_file(app, s, &key_file_path, &kf)?;
        let mut v = Vault::create(password.as_bytes(), &kf, kdf()).map_err(err)?;
        *s.key_path.lock().map_err(err)? = key_record_path(&key_file_path);
        save(s, &mut v)?;
        keep_key_file(app, s, &key_file_path, &kf)?;
        *s.vault.lock().map_err(err)? = Some(v);
        set_lock_at(s, IDLE_SECS);
        apply_capture_guard(app, s);
        // The password was typed seconds ago: the key file copy and recovery words offered next don't ask again.
        grant_confirmed(s, 120)?;
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------------------------- wrong tries

/// Wrong master passwords (or key files) in a row before each further try has to wait [`WAIT_SECS`].
const FREE_TRIES: u32 = 3;
const WAIT_SECS: u64 = 10;

/// Wrong tries in a row, kept on disk (`attempts.json`) so closing and reopening the app doesn't reset them. This
/// only slows guessing in the app itself: a copied vault is guessed outside it, where each guess still costs the
/// full Argon2id + scrypt work.
#[derive(Serialize, Deserialize, Default)]
struct Attempts {
    fails: u32,
    /// Unix seconds before which no new try is taken.
    wait_until: u64,
}

fn attempts_path(dir: &Path) -> PathBuf {
    dir.join("attempts.json")
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn read_attempts(dir: &Path) -> Attempts {
    read_capped(&attempts_path(dir), MAX_SMALL_FILE).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// How many seconds are left to wait (at most [`WAIT_SECS`], so a clock set back can't stretch it).
fn seconds_to_wait(dir: &Path) -> u64 {
    read_attempts(dir).wait_until.saturating_sub(unix_now()).min(WAIT_SECS)
}

fn wait_message(secs: u64) -> String {
    format!("too many wrong tries: wait {secs} seconds before trying again")
}

/// Refuses a try while the wait from earlier wrong ones is running.
fn check_wait(dir: &Path) -> Res<()> {
    match seconds_to_wait(dir) {
        0 => Ok(()),
        n => Err(wait_message(n)),
    }
}

/// Counts a wrong try; from the [`FREE_TRIES`]th on, the next has to wait. Returns the message to show.
fn note_wrong_try(dir: &Path, why: String) -> String {
    let mut a = read_attempts(dir);
    a.fails = a.fails.saturating_add(1);
    if a.fails >= FREE_TRIES {
        a.wait_until = unix_now() + WAIT_SECS;
    }
    let _ = serde_json::to_vec(&a).map(|b| write_private(&attempts_path(dir), &b));
    if a.fails >= FREE_TRIES { format!("{why}. {}", capitalize(&wait_message(WAIT_SECS))) } else { why }
}

fn capitalize(t: &str) -> String {
    let mut c = t.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

fn note_right_try(dir: &Path) {
    let _ = std::fs::remove_file(attempts_path(dir));
}

#[tauri::command]
/// Unlocks. Returns a notice for the user, if there is one (see [`check_rollback`]).
async fn unlock(app: AppHandle, password_slot: String, key_file_path: String) -> Res<Option<String>> {
    blocking(app, move |s, app| {
        let password = s.inputs.take(&password_slot)?;
        check_wait(&s.dir)?;
        let bytes = read_vault(&s.path)?;
        // Versions 2 and 3 open here too; they are re-saved as version 4 straight away.
        if file_version(&bytes).map_err(err)? < 2 {
            return Err("this vault needs upgrading first".into());
        }
        let kf = load_key_file(app, s, &key_file_path)?;
        let mut v = Vault::open(&bytes, password.as_bytes(), &kf, kdf()).map_err(|e| note_wrong_try(&s.dir, err(e)))?;
        note_right_try(&s.dir);
        let record = key_record_path(&key_file_path);
        let notice = check_rollback(&seen_files(s, record.as_deref()), &v)?;
        *s.key_path.lock().map_err(err)? = record.clone();
        // Saved on every unlock, not only when it needs it: then the space that changed last (as the backup next to
        // it shows) is always the vault just opened, so it can't point past a decoy to the space in use (PARANOID.md
        // 7.6). Saving also upgrades older files.
        save(s, &mut v)?;
        keep_key_file(app, s, &key_file_path, &kf)?;
        *s.vault.lock().map_err(err)? = Some(v);
        set_lock_at(s, IDLE_SECS);
        apply_capture_guard(app, s);
        Ok(notice)
    })
    .await
}

/// Upgrades a lockDown v0.1 vault (PARANOID.md 7.4): checks the password, makes and saves the key file,
/// re-encrypts as Paranoid, re-opens the result to check it, and replaces the backup so no copy that opens
/// without the key file is left.
#[tauri::command]
async fn upgrade_vault(app: AppHandle, password_slot: String, key_file_path: String) -> Res<Option<String>> {
    blocking(app, move |s, app| {
        let password = s.inputs.take(&password_slot)?;
        check_wait(&s.dir)?;
        let bytes = read_vault(&s.path)?;
        if file_version(&bytes).map_err(err)? != 1 {
            return Err("this vault doesn't need upgrading".into());
        }
        let kf = new_key_file();
        // Opening checks the password before anything is written. A wrong one counts like a wrong unlock.
        let mut v = Vault::open(&bytes, password.as_bytes(), &kf, kdf()).map_err(|e| note_wrong_try(&s.dir, err(e)))?;
        note_right_try(&s.dir);
        // A v0.1 vault has no key file yet, so only the records on this PC can be checked.
        let notice = check_rollback(&seen_files(s, None), &v)?;
        store_new_key_file(app, s, &key_file_path, &kf)?;
        *s.key_path.lock().map_err(err)? = key_record_path(&key_file_path);
        save_replacing_backup(s, &mut v)?;
        let check = Vault::open(&read_vault(&s.path)?, password.as_bytes(), &kf, kdf()).map_err(err)?;
        if check.items().len() != v.items().len() || file_version(&read_vault(&s.path)?) != Ok(CURRENT_VERSION) {
            return Err("the upgraded vault didn't check out; nothing was lost, the backup is untouched".into());
        }
        keep_key_file(app, s, &key_file_path, &kf)?;
        *s.vault.lock().map_err(err)? = Some(v);
        set_lock_at(s, IDLE_SECS);
        apply_capture_guard(app, s);
        grant_confirmed(s, 120)?;
        Ok(notice)
    })
    .await
}

/// The word the user types to confirm [`reset_vault`].
const RESET_WORD: &str = "DELETE";

/// Starting over when the password is forgotten or every key file is lost: nothing can open the vault then, so
/// the only way on is a new one. Locked vaults only, and only with the confirm word typed. The old vault and its
/// backup aren't destroyed but moved into `old vaults/` (still encrypted, still needing the same password and key
/// file), in case the password comes back to mind or a key file turns up. The memory of the old key file goes.
/// Returns the folder they were moved to.
#[tauri::command]
fn reset_vault(s: State<AppState>, confirm: String) -> Res<String> {
    if confirm.trim() != RESET_WORD {
        return Err(format!("type {RESET_WORD} to confirm"));
    }
    if s.vault.lock().map_err(err)?.is_some() {
        return Err("lock the vault first".into());
    }
    let dest = set_aside(&s.dir, &s.path)?;
    note_right_try(&s.dir); // the new vault starts with no wrong tries
    let _ = std::fs::remove_file(memo_path(&s.dir));
    s.inputs.clear_all();
    Ok(dest.to_string_lossy().into_owned())
}

/// Moves the vault and its backup into `old vaults/`, named by the time, never over another file.
fn set_aside(dir: &Path, path: &Path) -> Res<PathBuf> {
    let folder = dir.join("old vaults");
    std::fs::create_dir_all(&folder).map_err(err)?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(err)?.as_secs();
    let mut n = 0;
    let base = loop {
        let b = if n == 0 { format!("vault-{stamp}") } else { format!("vault-{stamp}-{n}") };
        if !folder.join(format!("{b}.lockdown")).exists() {
            break b;
        }
        n += 1;
    };
    if path.exists() {
        std::fs::rename(path, folder.join(format!("{base}.lockdown"))).map_err(err)?;
    }
    let bak = bak_path(path);
    if bak.exists() {
        std::fs::rename(&bak, folder.join(format!("{base}.lockdown.bak"))).map_err(err)?;
    }
    // A phone's copy of the key file goes with its vault (it may be what opens it, if the password comes back).
    let phone_copy = dir.join(PHONE_KEY_FILE);
    if phone_copy.exists() {
        std::fs::rename(&phone_copy, folder.join(format!("{base}.{PHONE_KEY_FILE}"))).map_err(err)?;
    }
    Ok(folder)
}

/// Saves a second copy of the key file somewhere else (never over an existing file). On a phone this is how the
/// key file gets off the phone: to Drive, a USB stick or another app, through the save sheet.
#[tauri::command]
fn save_key_file_copy(app: AppHandle, s: State<AppState>, path: String) -> Res<()> {
    require_confirmed(&s)?;
    with_vault(&s, |v| store_new_key_file(&app, &s, &path, &v.key_file()))
}

// ---------------------------------------------------------------------------------------------- recovery words

/// Recovery words drawn one picture a word, numbered, so they never reach the page as text: the words typed into
/// password box `slot`, or with no slot the vault's own key file as its 24 words (lockdown_core::words; unlocked
/// only, and only just after the master password was typed again, like saving a key file copy).
#[tauri::command]
fn draw_words(s: State<AppState>, slot: Option<String>, px: i32) -> Res<Vec<Bitmap>> {
    let text = match slot {
        Some(slot) => s.inputs.peek(&slot)?,
        None => {
            require_confirmed(&s)?;
            with_vault(&s, |v| Ok(key_file_to_words(&v.key_file())))?
        }
    };
    split_words(&text)
        .enumerate()
        .map(|(i, w)| {
            let w = Zeroizing::new(w.to_ascii_lowercase());
            secure::render(&Zeroizing::new(format!("{:>2}. {}", i + 1, w.as_str())), px)
        })
        .collect()
}

/// How far along recovery words typed into a password box are: their count, the first word that isn't one, and
/// whether all 24 check out. Nothing of the words themselves.
#[tauri::command]
fn check_recovery_words(s: State<AppState>, slot: String) -> Res<WordsCheck> {
    Ok(check_words(&s.inputs.peek(&slot)?))
}

/// The fingerprint of the key file this computer last opened the vault with, if it remembers one.
fn remembered_fingerprint(dir: &Path) -> Option<String> {
    let memo: KeyFileMemo = serde_json::from_slice(&read_capped(&memo_path(dir), MAX_SMALL_FILE).ok()?).ok()?;
    Some(memo.fingerprint)
}

/// Rebuilds a lost key file from its recovery words and saves it where the user chose (never over a file). When
/// this computer remembers the vault's key file, words for a different one are refused before anything is written;
/// otherwise the next unlock is the check. The words are wiped from their box once the file is saved.
#[tauri::command]
fn restore_key_file(app: AppHandle, s: State<AppState>, words_slot: String, key_file_path: String) -> Res<()> {
    let kf = words_to_key_file(&s.inputs.peek(&words_slot)?).map_err(err)?;
    if remembered_fingerprint(&s.dir).is_some_and(|f| f != hex(&key_file_fingerprint(&kf))) {
        return Err("these words make a different key file from this vault's: check they're the ones written down for this vault".into());
    }
    store_new_key_file(&app, &s, &key_file_path, &kf)?;
    s.inputs.clear(&words_slot)?;
    Ok(())
}

/// Drops the unlocked vault; its keys, key file and items are wiped from memory as it goes, and a password copied
/// in the last 30 seconds is cleared from the clipboard now rather than when its timer runs out.
#[tauri::command]
fn lock(app: AppHandle, s: State<AppState>) {
    lock_now(&app, &s);
}

fn lock_now(app: &AppHandle, s: &AppState) {
    secure::clear_copied_now(app);
    if let Ok(mut l) = s.lock_at.lock() {
        *l = None;
    }
    if let Ok(mut g) = s.vault.lock() {
        *g = None;
    }
    if let Ok(mut k) = s.key_path.lock() {
        *k = None;
    }
    if let Ok(mut c) = s.confirmed_until.lock() {
        *c = None;
    }
    s.inputs.clear_all();
    apply_capture_guard(app, s);
}

/// Checks the master password again (the full Argon2id + scrypt work, against the saved vault and the key file
/// it's unlocked with), so the key file can be shown or copied for the next [`CONFIRM_SECS`]. Each wrong guess
/// costs as much as an unlock attempt.
#[tauri::command]
async fn confirm_master_password(app: AppHandle, password_slot: String) -> Res<()> {
    blocking(app, move |s, _app| {
        let password = s.inputs.take(&password_slot)?;
        check_wait(&s.dir)?;
        let bytes = read_vault(&s.path)?;
        if !with_vault(s, |v| Ok(is_own_password(&bytes, password.as_bytes(), v)))? {
            return Err(note_wrong_try(&s.dir, "that isn't the master password".to_string()));
        }
        note_right_try(&s.dir);
        grant_confirmed(s, CONFIRM_SECS)
    })
    .await
}

/// Whether `password` is the unlocked vault's own: it must open the saved file *and* open this vault there, not the
/// file's other space (a decoy, or the vault a decoy is in front of).
fn is_own_password(bytes: &[u8], password: &[u8], v: &Vault) -> bool {
    Vault::open(bytes, password, &v.key_file(), kdf()).is_ok_and(|o| o.seen().vault_id == v.seen().vault_id)
}

#[tauri::command]
async fn change_password(app: AppHandle, current_slot: String, new_slot: String) -> Res<()> {
    blocking(app, move |s, _app| {
        let (current, new) = (s.inputs.take(&current_slot)?, s.inputs.take(&new_slot)?);
        // Guessing the master password here, at an unlocked vault, is slowed like guessing it at the lock screen.
        check_wait(&s.dir)?;
        let bytes = read_vault(&s.path)?;
        with_vault(s, |v| {
            if !is_own_password(&bytes, current.as_bytes(), v) {
                return Err(note_wrong_try(&s.dir, "the current password is wrong".to_string()));
            }
            note_right_try(&s.dir);
            v.change_password(new.as_bytes()).map_err(err)?;
            save_replacing_backup(s, v)
        })
    })
    .await
}

/// Sets a decoy password (PARANOID.md 7.6): a new, empty vault in the file's other space, opened by that password
/// and the same key file. Whatever the other space held is replaced. The current password is asked first, as for a
/// password change. The decoy is filled by unlocking with its password.
#[tauri::command]
async fn set_decoy_password(app: AppHandle, current_slot: String, decoy_slot: String) -> Res<()> {
    blocking(app, move |s, _app| {
        let (current, decoy) = (s.inputs.take(&current_slot)?, s.inputs.take(&decoy_slot)?);
        check_wait(&s.dir)?;
        let bytes = read_vault(&s.path)?;
        with_vault(s, |v| {
            if !is_own_password(&bytes, current.as_bytes(), v) {
                return Err(note_wrong_try(&s.dir, "the current password is wrong".to_string()));
            }
            note_right_try(&s.dir);
            v.create_decoy(decoy.as_bytes()).map_err(err)?;
            save(s, v)
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------- items

/// An item as the list shows it: secret values are left out until the user reveals or edits them.
#[derive(Serialize)]
struct ItemView {
    id: String,
    kind: String,
    title: String,
    favorite: bool,
    modified: i64,
    fields: Vec<FieldView>,
}

/// A field as the item list shows it: a password's value never comes along, only whether it has one, so an empty
/// password field isn't drawn as dots (its length is never sent; the dots are random).
#[derive(Serialize)]
struct FieldView {
    name: String,
    value: String,
    secret: bool,
    filled: bool,
}

#[tauri::command]
fn list_items(s: State<AppState>) -> Res<Vec<ItemView>> {
    with_vault(&s, |v| {
        Ok(v.items()
            .into_iter()
            .map(|i| ItemView {
                id: i.id.clone(),
                kind: i.kind.clone(),
                title: i.title.clone(),
                favorite: i.favorite,
                modified: i.modified,
                fields: i
                    .fields
                    .iter()
                    .map(|f| {
                        // Passwords are sealed in the vault, so their value is already empty here.
                        let secret = is_secret_name(&f.name);
                        FieldView {
                            name: f.name.clone(),
                            value: if secret { String::new() } else { f.value.clone() },
                            secret,
                            filled: f.has_value(),
                        }
                    })
                    .collect(),
            })
            .collect())
    })
}

/// The whole item for the edit form, passwords left empty: saving a password field empty keeps its password
/// (Vault::upsert), so the form never needs to see one.
#[tauri::command]
fn get_item(s: State<AppState>, id: String) -> Res<Item> {
    with_vault(&s, |v| v.get(&id).cloned().ok_or_else(|| "no such item".into()))
}

/// Which secret to draw: a saved item's field, or what's typed in a password box.
#[derive(Deserialize)]
struct SecretSource {
    slot: Option<String>,
    id: Option<String>,
    field: Option<usize>,
}

/// Draws a secret for the page to show: pixels, never text (secure.rs). `px` is the text height in device pixels.
#[tauri::command]
fn render_secret(s: State<AppState>, source: SecretSource, px: i32) -> Res<Bitmap> {
    let text = match source {
        SecretSource { slot: Some(slot), .. } => s.inputs.peek(&slot)?,
        SecretSource { id: Some(id), field: Some(field), .. } => {
            with_vault(&s, |v| v.secret(&id, field).ok_or_else(|| "no such field".into()))?
        }
        _ => return Err("nothing to show".into()),
    };
    secure::render(&text, px)
}

/// Copies a field to the clipboard (out of clipboard history) and clears it after 30 seconds if it's still there.
#[tauri::command]
fn copy_field(app: AppHandle, s: State<AppState>, id: String, field: usize) -> Res<()> {
    let value = with_vault(&s, |v| v.secret(&id, field).ok_or_else(|| "no such field".into()))?;
    secure::copy_secret(&app, &value, CLIPBOARD_CLEAR_SECS)
}

/// Saves an item. Its password fields come empty from the page; `secret_slots` maps a field's index to the
/// password box holding its new value. A password field with no new value keeps its password (Vault::upsert).
#[tauri::command]
fn save_item(
    s: State<AppState>,
    mut item: Item,
    secret_slots: Option<HashMap<usize, String>>,
    kept_secrets: Option<HashMap<usize, usize>>,
) -> Res<String> {
    for (i, slot) in secret_slots.unwrap_or_default() {
        let value = s.inputs.take(&slot)?;
        if let Some(f) = item.fields.get_mut(i) {
            if !value.is_empty() {
                f.value = value.to_string(); // sealed (and this copy wiped) by upsert
            }
        }
    }
    for f in &mut item.fields {
        f.secret = is_secret_name(&f.name);
    }
    with_vault(&s, |v| {
        keep_moved_secrets(v, &mut item, &kept_secrets.unwrap_or_default());
        let id = v.upsert(item).map_err(err)?;
        save(&s, v)?;
        Ok(id)
    })
}

/// Fields can be dragged into a new order. An unchanged password arrives empty, with `kept` saying which field of
/// the saved item it was (new index -> saved index), so it keeps its own password even when two fields share a
/// name and swap places (upsert alone would keep passwords by name and position). Only password fields of the same
/// name are filled this way; the value is sealed again by upsert.
fn keep_moved_secrets(v: &Vault, item: &mut Item, kept: &HashMap<usize, usize>) {
    let Some(old) = v.get(&item.id) else { return };
    for (&new_i, &old_i) in kept {
        let (Some(f), Some(prev)) = (item.fields.get_mut(new_i), old.fields.get(old_i)) else { continue };
        if f.value.is_empty() && is_secret_name(&f.name) && f.name == prev.name {
            if let Some(secret) = v.secret(&item.id, old_i) {
                f.value = secret.to_string(); // sealed (and this copy wiped) by upsert
            }
        }
    }
}

#[tauri::command]
fn delete_item(s: State<AppState>, id: String) -> Res<()> {
    with_vault(&s, |v| {
        v.delete(&id).map_err(err)?;
        save(&s, v)
    })
}

/// After unlocking: whether the key file is on the same drive as the vault, so the page can suggest moving it.
#[tauri::command]
fn key_file_same_drive(s: State<AppState>) -> bool {
    let key = s.key_path.lock().ok().and_then(|g| g.clone());
    key.is_some_and(|k| same_drive(&s.dir, &k))
}

// ---------------------------------------------------------------------------------------------- email aliases

/// The domain email aliases are made on (empty until set). Kept inside the vault, so only while unlocked.
#[tauri::command]
fn get_alias_domain(s: State<AppState>) -> Res<String> {
    with_vault(&s, |v| Ok(v.alias_domain().to_string()))
}

/// Sets the alias domain (an empty string clears it) and saves. Returns it tidied, as stored.
#[tauri::command]
fn set_alias_domain(s: State<AppState>, domain: String) -> Res<String> {
    with_vault(&s, |v| {
        let d = v.set_alias_domain(&domain).map_err(err)?;
        save(&s, v)?;
        Ok(d)
    })
}

/// A new alias on the vault's alias domain, named after `hint` (the site's address or the item's title). Made
/// here, offline: the alias service creates it when the first email arrives.
#[tauri::command]
fn make_alias(s: State<AppState>) -> Res<String> {
    with_vault(&s, |v| generate_alias(v.alias_domain()).map_err(err))
}

/// "Turn off lockDown": drops the vault (wiping its keys) and quits.
#[tauri::command]
fn quit(app: AppHandle, s: State<AppState>) {
    lock(app.clone(), s);
    app.exit(0);
}

// ---------------------------------------------------------------------------------------------- password boxes

/// One edit to a password box: `insert` typed text, `back` (backspace), `clear`, or `paste` (Rust reads the
/// clipboard itself). Returns only the length and a strength estimate.
#[tauri::command]
fn secure_input(app: AppHandle, s: State<AppState>, slot: String, op: String, text: Option<String>) -> Res<InputState> {
    match op.as_str() {
        "insert" => s.inputs.insert(&slot, text.as_deref().unwrap_or("")),
        "back" => s.inputs.back(&slot),
        "clear" => s.inputs.clear(&slot),
        "paste" => {
            let t = secure::paste_text(&app)?;
            s.inputs.insert(&slot, t.trim_end_matches(['\r', '\n']))
        }
        _ => Err("unknown edit".into()),
    }
}

/// Whether two password boxes hold the same text (the "type it again" check).
#[tauri::command]
fn secure_equal(s: State<AppState>, a: String, b: String) -> Res<bool> {
    s.inputs.equal(&a, &b)
}

/// Fills a password box with a new random password. The page sees only its length (and a drawing, if asked).
#[tauri::command]
fn secure_generate(s: State<AppState>, slot: String, length: usize, symbols: bool) -> Res<InputState> {
    s.inputs.set(&slot, &generate_password(length, symbols))
}

/// Moves a password box's contents into another (the generator's preview into the box it was opened from).
#[tauri::command]
fn secure_move(s: State<AppState>, from: String, to: String) -> Res<InputState> {
    s.inputs.move_to(&from, &to)
}

// ---------------------------------------------------------------------------------------------- moving between devices

/// Exports the vault to the file the user chose. Sealed with the same key file as the vault, so importing needs it
/// too.
#[tauri::command]
async fn export_vault(app: AppHandle, password_slot: String, path: String) -> Res<()> {
    blocking(app, move |s, app| {
        let password = s.inputs.take(&password_slot)?;
        let bytes = with_vault(s, |v| v.export(password.as_bytes()).map_err(err))?;
        write_export(app, &path, &bytes)
    })
    .await
}

/// Writes an export where the user chose. Rust does the file work, so the page never holds the file or can write
/// anywhere itself. On a computer: never over an existing file, and always as a `.lockdown` file, so nothing else
/// can be overwritten with it.
fn write_export(app: &AppHandle, at: &str, bytes: &[u8]) -> Res<()> {
    #[cfg(target_os = "android")]
    if is_link(at) {
        return phone::write_bytes(app, at, bytes);
    }
    let _ = app;
    write_export_file(Path::new(at), bytes)
}

fn write_export_file(at: &Path, bytes: &[u8]) -> Res<()> {
    let mut path = at.to_path_buf();
    if !path.extension().is_some_and(|x| x.eq_ignore_ascii_case("lockdown")) {
        path.as_mut_os_string().push(".lockdown");
    }
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&path).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists {
        "a file with that name is already there; pick another name so nothing gets overwritten".to_string()
    } else {
        format!("can't write there: {e}")
    })?;
    #[cfg(windows)]
    make_private(&path); // before anything is written (the Unix mode above applies at creation)
    f.write_all(bytes).map_err(err)?;
    f.sync_all().map_err(err)
}

/// Reads an export the user picked, capped like a vault.
fn read_export(app: &AppHandle, at: &str) -> Res<Vec<u8>> {
    #[cfg(target_os = "android")]
    if is_link(at) {
        return phone::read_bytes(app, at, MAX_VAULT_FILE);
    }
    let _ = app;
    read_capped(Path::new(at), MAX_VAULT_FILE).map_err(|e| format!("can't read that file: {e}"))
}

#[tauri::command]
async fn import_vault(app: AppHandle, path: String, password_slot: String) -> Res<MergeReport> {
    blocking(app, move |s, app| {
        let password = s.inputs.take(&password_slot)?;
        let bytes = read_export(app, &path)?;
        with_vault(s, |v| {
            let r = v.import(&bytes, password.as_bytes()).map_err(err)?;
            save(s, v)?;
            Ok(r)
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------- settings

/// Settings. The one there is lives in the encrypted vault, not in a file next to it (core `allow_screenshots`): a
/// settings file can be edited by any program running as the user, which would switch screenshot protection off
/// behind the user's back. (Versions up to 0.4.0 kept it in `settings.json`; that file is now ignored.)
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Settings {
    /// Let screenshots, screen recording and screen sharing see the unlocked window. Off: it shows as black to them.
    allow_screenshots: bool,
}

/// Hides the window from capture while locked, and follows the vault's setting while it's open.
fn apply_capture_guard(app: &AppHandle, s: &AppState) {
    let allow = s.vault.lock().ok().and_then(|g| g.as_ref().map(|v| v.allow_screenshots())).unwrap_or(false);
    // On the window's own thread: this is called from worker threads too (unlock, the idle and sleep watchers).
    let h = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(w) = h.get_webview_window("main") {
            if let Err(e) = harden::exclude_from_capture(&w, !allow) {
                eprintln!("lockDown: screenshot protection: {e}");
            }
        }
    });
}

#[tauri::command]
fn get_settings(s: State<AppState>) -> Settings {
    let allow = s.vault.lock().ok().and_then(|g| g.as_ref().map(|v| v.allow_screenshots())).unwrap_or(false);
    Settings { allow_screenshots: allow }
}

#[tauri::command]
fn set_allow_screenshots(app: AppHandle, s: State<AppState>, allow: bool) -> Res<()> {
    with_vault(&s, |v| {
        v.set_allow_screenshots(allow);
        save(&s, v)
    })?;
    apply_capture_guard(&app, &s);
    Ok(())
}

// ---------------------------------------------------------------------------------------------- bait files

/// Where the bait files go: the user's Documents and Downloads (bait.rs). Debug builds under test use folders in
/// the throwaway test folder instead, never the real ones.
fn bait_places(app: &AppHandle) -> Vec<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(d) = std::env::var_os("LOCKDOWN_TEST_DIR") {
        let d = PathBuf::from(d);
        return bait::FILES
            .iter()
            .map(|(name, folder)| {
                let sub = d.join(match folder { bait::Folder::Documents => "Documents", bait::Folder::Downloads => "Downloads" });
                let _ = std::fs::create_dir_all(&sub);
                sub.join(name)
            })
            .collect();
    }
    bait::FILES
        .iter()
        .filter_map(|(name, folder)| {
            let dir = match folder {
                bait::Folder::Documents => app.path().document_dir(),
                bait::Folder::Downloads => app.path().download_dir(),
            };
            Some(dir.ok()?.join(name))
        })
        .collect()
}

/// When a bait file is opened by something that isn't known or trusted: lock the vault (a password stealer may be
/// running) and tell the page, which shows the warning on the lock screen.
fn on_bait_danger(app: &AppHandle) -> bait::OnDanger {
    let h = app.clone();
    Arc::new(move |alert: &bait::Alert| {
        let s = h.state::<AppState>();
        if s.vault.lock().map(|g| g.is_some()).unwrap_or(false) {
            lock_now(&h, &s);
            let _ = h.emit("vault-locked", ());
        }
        let _ = h.emit("bait-alert", alert.clone());
    })
}

#[tauri::command]
fn bait_status(app: AppHandle, b: State<Arc<Bait>>) -> bait::View {
    b.view(bait_places(&app))
}

/// For the lock screen: what's worth a warning and hasn't been dismissed.
#[tauri::command]
fn bait_warnings(b: State<Arc<Bait>>) -> Vec<bait::Alert> {
    b.warnings()
}

/// Makes the bait files and starts watching them. Only with the vault open (the fake logins use its alias domain).
#[tauri::command]
async fn bait_create(app: AppHandle) -> Res<usize> {
    blocking(app, |s, app| {
        let domain = with_vault(s, |v| Ok(v.alias_domain().to_string()))?;
        let b = app.state::<Arc<Bait>>().inner().clone();
        let n = b.create(bait_places(app), &domain)?;
        b.start(on_bait_danger(app));
        Ok(n)
    })
    .await
}

#[tauri::command]
fn bait_remove(s: State<AppState>, b: State<Arc<Bait>>) -> Res<()> {
    with_vault(&s, |_| Ok(()))?;
    b.remove();
    Ok(())
}

/// Windows: the one-time administrator setup that has Windows log which program opens a bait file.
#[tauri::command]
async fn bait_audit(app: AppHandle) -> Res<()> {
    blocking(app, |s, app| {
        with_vault(s, |_| Ok(()))?;
        let b = app.state::<Arc<Bait>>().inner().clone();
        #[cfg(windows)]
        {
            bait::sys::audit_setup(&b.audit_files())?;
            b.set_audit(true);
            b.start(on_bait_danger(app));
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = b;
            Err("only on Windows".into())
        }
    })
    .await
}

/// Dismisses one warning (or all, without an id); `trust` also stops warnings about that program from now on.
#[tauri::command]
fn bait_dismiss(b: State<Arc<Bait>>, id: Option<u64>, trust: bool) {
    b.dismiss(id, trust);
}

#[tauri::command]
fn bait_untrust(b: State<Arc<Bait>>, path: String) {
    b.untrust(&path);
}

// ---------------------------------------------------------------------------------------------- start

/// The window may only ever show lockDown's own page. Any attempt to load something else (a link, a redirect, an
/// injected `location = ...`) is refused, so a web page can never run with access to the vault's commands.
fn navigation_guard<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("navigation-guard").on_navigation(|_, url| own_page(url)).build()
}

/// lockDown's own page: `tauri://localhost` (Linux, macOS), `http(s)://tauri.localhost` (Windows, Android), and in
/// debug builds the local dev server. Each platform accepts only its own form: on Linux `http://tauri.localhost`
/// isn't lockDown's page but a real web address on this computer (`*.localhost` is the computer itself), which any
/// program listening on port 80 could answer.
fn own_page(url: &tauri::Url) -> bool {
    own_page_on(url, cfg!(any(windows, target_os = "android")))
}

fn own_page_on(url: &tauri::Url, http_host: bool) -> bool {
    let host = url.host_str().unwrap_or("");
    // No port, no user name: `http://tauri.localhost:8080` and `http://x@tauri.localhost` aren't the page either.
    let plain = url.port().is_none() && url.username().is_empty() && url.password().is_none();
    match url.scheme() {
        "tauri" => !http_host && host == "localhost" && plain,
        "http" | "https" => {
            (http_host && host == "tauri.localhost" && plain) || (cfg!(debug_assertions) && matches!(host, "localhost" | "127.0.0.1"))
        }
        _ => false,
    }
}

/// Windows: the page runs in WebView2's private mode (`incognito` in tauri.windows.conf.json), which keeps nothing
/// on disk between runs. That matters because WebView2 otherwise saves the compiled form of lockDown's own script
/// (`Code Cache`) in a folder any program running as the user can write to, and loads it back next start without
/// checking it against the script: a changed one would run in the page, with the page's access to the vault's
/// commands. Versions up to 0.4.0 left such a profile behind; this removes it (best effort) so nothing stale stays.
#[cfg(windows)]
fn drop_stale_web_profile() {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let profile = PathBuf::from(local).join("com.sam.lockdown").join("EBWebView").join("Default");
        let _ = std::fs::remove_dir_all(profile);
    }
}

/// `$XDG_STATE_HOME/<id>`, or `~/.local/state/<id>` (the XDG default).
#[cfg(target_os = "linux")]
fn linux_state_dir(identifier: &str) -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join(identifier))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Release builds: no other program gets to change WebView2's browser through environment variables (harden.rs).
    // Debug builds keep them: the end-to-end test and the screenshot script drive the page through a DevTools port.
    #[cfg(all(windows, not(debug_assertions)))]
    harden::scrub_environment();
    // Linux, release builds: the same for WebKitGTK, GTK, GStreamer and the system loader; starts again without
    // LD_PRELOAD and friends if they were set (harden.rs `linux_start`).
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    if harden::linux_start::scrub_and_restart() {
        let _ = INJECTED.set(true);
    }
    harden::safe_dll_search();
    #[cfg(windows)]
    drop_stale_web_profile();
    #[cfg(windows)]
    for failed in harden::mitigations() {
        eprintln!("lockDown: process mitigation not available: {failed}");
    }
    // Other programs running as the user can't read lockDown's memory or inject into it (harden.rs). Debug
    // builds under test can leave it off, so the end-to-end test can scan the memory for leaked passwords.
    #[cfg(debug_assertions)]
    let readable = std::env::var_os("LOCKDOWN_TEST_READABLE").is_some();
    #[cfg(not(debug_assertions))]
    let readable = false;
    if !readable {
        if let Err(e) = harden::protect_process() {
            eprintln!("lockDown: process hardening failed: {e}");
        }
        // The page lives in WebView2's own processes: they get the same access list as they appear.
        #[cfg(windows)]
        harden::protect_children();
    }
    let builder = tauri::Builder::default()
        .plugin(navigation_guard())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_clipboard_manager::init());
    // The app's own Kotlin plugin: the key file's Keystore copy and sensitive copying (phone.rs).
    #[cfg(target_os = "android")]
    let builder = builder.plugin(phone::plugin());
    builder
        .setup(|app| {
            #[allow(unused_mut)]
            let mut dir = app.path().app_data_dir()?;
            // Debug builds only: tests point the app at a throwaway folder instead of the real vault.
            #[cfg(debug_assertions)]
            if let Some(d) = std::env::var_os("LOCKDOWN_TEST_DIR") {
                dir = d.into();
            }
            #[allow(unused_mut)]
            let mut local_dir = app.path().app_local_data_dir()?;
            // Debug builds under test: never touch the real local folder either.
            #[cfg(debug_assertions)]
            if let Some(d) = std::env::var_os("LOCKDOWN_TEST_LOCAL_DIR") {
                local_dir = d.into();
            } else if std::env::var_os("LOCKDOWN_TEST_DIR").is_some() {
                local_dir = dir.with_extension("local");
            }
            // Linux: both resolve to ~/.local/share/<id>, so restoring that one folder would roll back both records.
            // Keep the second record in the XDG state folder instead (~/.local/state/<id>), a separate tree.
            #[cfg(target_os = "linux")]
            if local_dir == dir {
                if let Some(state) = linux_state_dir(&app.config().identifier) {
                    local_dir = state;
                }
            }
            // If both resolve to one folder (some platforms), keep the second record in its own subfolder anyway.
            if local_dir == dir {
                local_dir = dir.join("local");
            }
            std::fs::create_dir_all(&dir)?;
            std::fs::create_dir_all(&local_dir)?;
            make_folder_private(&dir);
            make_folder_private(&local_dir);
            // Locked at start: hidden from capture until a vault that allows it is open.
            if let Some(w) = app.get_webview_window("main") {
                if let Err(e) = harden::exclude_from_capture(&w, true) {
                    eprintln!("lockDown: screenshot protection: {e}");
                }
            }
            // Bait files (bait.rs): their record lives in the local folder, which doesn't roam with the account.
            let bait = Arc::new(Bait::load(&local_dir));
            app.manage(bait.clone());
            app.manage(AppState {
                path: dir.join("vault.lockdown"),
                dir,
                local_dir,
                vault: Mutex::new(None),
                key_path: Mutex::new(None),
                inputs: Inputs::default(),
                confirmed_until: Mutex::new(None),
                lock_at: Mutex::new(None),
            });
            watch_idle(app.handle().clone());
            bait.start(on_bait_danger(app.handle()));
            // Lock before sleep or hibernation and when the session or screen is locked (sleep.rs, sleep_windows.rs).
            #[cfg(any(target_os = "linux", windows))]
            {
                let h = app.handle().clone();
                sleep::watch(move |_why| {
                    let s = h.state::<AppState>();
                    if s.vault.lock().map(|g| g.is_some()).unwrap_or(false) {
                        lock_now(&h, &s);
                        let _ = h.emit("vault-locked", ());
                    }
                });
            }
            // Android: lock as soon as the screen goes off or the phone locks, not a minute later.
            #[cfg(target_os = "android")]
            watch_phone(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            still_here,
            status,
            create_vault,
            unlock,
            upgrade_vault,
            reset_vault,
            save_key_file_copy,
            draw_words,
            confirm_master_password,
            check_recovery_words,
            restore_key_file,
            lock,
            change_password,
            set_decoy_password,
            list_items,
            get_item,
            render_secret,
            copy_field,
            save_item,
            delete_item,
            secure_input,
            secure_equal,
            secure_generate,
            secure_move,
            export_vault,
            import_vault,
            get_settings,
            set_allow_screenshots,
            get_alias_domain,
            set_alias_domain,
            key_file_same_drive,
            make_alias,
            screen_readers,
            bait_status,
            bait_warnings,
            bait_create,
            bait_remove,
            bait_audit,
            bait_dismiss,
            bait_untrust,
            quit
        ])
        .build(tauri::generate_context!())
        .expect("error while starting lockDown")
        // However the app ends (Turn off, the window's close button, the system logging out), a password still on
        // the clipboard from the last 30 seconds goes with it.
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                secure::clear_copied_now(app);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use lockdown_core::Field;

    const KF: [u8; 32] = [0x4b; 32];

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lockdown-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn open(bytes: &[u8], pw: &[u8]) -> Result<Vault, lockdown_core::Error> {
        Vault::open(bytes, pw, &KF, Kdf::TEST)
    }

    /// An app state in throwaway folders: the vault folder, the second (local) folder and a "USB stick".
    fn state(name: &str) -> (AppState, PathBuf) {
        let dir = temp_dir(name);
        let local_dir = temp_dir(&format!("{name}-local"));
        let usb = temp_dir(&format!("{name}-usb"));
        let key = usb.join("k.ldkey");
        let s = AppState {
            path: dir.join("vault.lockdown"),
            dir,
            local_dir,
            vault: Mutex::new(None),
            key_path: Mutex::new(Some(key.clone())),
            inputs: Inputs::default(),
            confirmed_until: Mutex::new(None),
            lock_at: Mutex::new(None),
        };
        (s, key)
    }

    #[test]
    fn idle_deadline_passes_on_either_clock() {
        let d = Deadline::after(60);
        assert!(!d.passed());
        // The wall clock moved past it (the computer slept), the monotonic one didn't.
        let slept = Deadline { mono: d.mono, wall: std::time::SystemTime::now() - std::time::Duration::from_secs(1) };
        assert!(slept.passed());
        // The monotonic one passed, the wall clock was set back.
        let set_back = Deadline { mono: std::time::Instant::now(), wall: d.wall };
        assert!(set_back.passed());
    }

    #[test]
    fn untrusted_files_are_read_only_if_ordinary_and_small() {
        let dir = std::env::temp_dir().join(format!("lockdown-capped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.ldkey");
        std::fs::write(&ok, encode_key_file(&[7u8; KEY_FILE_LEN])).unwrap();
        assert_eq!(*read_key_file(&ok).unwrap(), [7u8; KEY_FILE_LEN]);
        // Bigger than the cap: refused without reading it all.
        let big = dir.join("big.ldkey");
        std::fs::File::create(&big).unwrap().set_len(MAX_KEY_FILE + 1).unwrap();
        assert!(read_key_file(&big).is_err());
        assert!(read_capped(&big, MAX_KEY_FILE).is_err());
        // A folder named like a key file.
        let folder = dir.join("folder.ldkey");
        std::fs::create_dir(&folder).unwrap();
        assert!(read_key_file(&folder).is_err());
        // A pipe named like a key file: a plain read would block forever. This must come back at once.
        #[cfg(unix)]
        {
            let fifo = dir.join("pipe.ldkey");
            let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            // SAFETY: mkfifo with a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            let (tx, rx) = std::sync::mpsc::channel();
            let f = fifo.clone();
            std::thread::spawn(move || tx.send(read_key_file(&f).is_err()).unwrap());
            assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)), Ok(true), "reading a pipe blocked or worked");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exports_never_overwrite_and_are_always_lockdown_files() {
        let dir = std::env::temp_dir().join(format!("lockdown-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // No extension: one is added, so the export can't land on some other kind of file.
        let bashrc = dir.join(".bashrc");
        std::fs::write(&bashrc, b"keep me").unwrap();
        write_export_file(&bashrc, b"sealed").unwrap();
        assert_eq!(std::fs::read(&bashrc).unwrap(), b"keep me");
        assert_eq!(std::fs::read(dir.join(".bashrc.lockdown")).unwrap(), b"sealed");
        // An existing export isn't overwritten.
        let e = write_export_file(&dir.join(".bashrc.lockdown"), b"other").unwrap_err();
        assert!(e.contains("already there"), "{e}");
        assert_eq!(read_capped(&dir.join(".bashrc.lockdown"), MAX_VAULT_FILE).unwrap(), b"sealed");
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join(".bashrc.lockdown")).unwrap().permissions()) & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_tries_make_the_next_one_wait() {
        let dir = std::env::temp_dir().join(format!("lockdown-tries-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        note_right_try(&dir);
        assert!(check_wait(&dir).is_ok());
        for i in 1..FREE_TRIES {
            assert_eq!(note_wrong_try(&dir, "wrong".into()), "wrong", "try {i}");
            assert!(check_wait(&dir).is_ok(), "try {i} shouldn't wait yet");
        }
        let m = note_wrong_try(&dir, "wrong".into());
        assert!(m.starts_with("wrong. Too many wrong tries: wait 10 seconds"), "{m}");
        let e = check_wait(&dir).unwrap_err();
        assert!(e.contains("wait 10 seconds") || e.contains("wait 9 seconds"), "{e}");
        // Kept on disk (owner-only), so reopening the app doesn't reset it.
        assert!(attempts_path(&dir).exists());
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(attempts_path(&dir)).unwrap().permissions()) & 0o777, 0o600);
        // A clock set far back can't stretch the wait past 10 seconds.
        write_private(&attempts_path(&dir), br#"{"fails":3,"wait_until":99999999999}"#).unwrap();
        assert_eq!(seconds_to_wait(&dir), WAIT_SECS);
        // A right try clears it.
        note_right_try(&dir);
        assert!(check_wait(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cleanup(s: &AppState, key: &Path) {
        for d in [&s.dir, &s.local_dir, &key.parent().unwrap().to_path_buf()] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn only_our_own_page_can_load() {
        let page = |u: &str, http_host: bool| own_page_on(&tauri::Url::parse(u).unwrap(), http_host);
        // Windows and Android: http(s)://tauri.localhost. Linux: tauri://localhost. Neither accepts the other's.
        for ok in ["http://tauri.localhost/", "https://tauri.localhost/x"] {
            assert!(page(ok, true), "{ok}");
            assert!(!page(ok, false), "{ok} isn't the page on Linux");
        }
        for ok in ["tauri://localhost/", "tauri://localhost/index.html"] {
            assert!(page(ok, false), "{ok}");
            assert!(!page(ok, true), "{ok} isn't the page on Windows");
        }
        for bad in ["https://evil.example/", "http://tauri.localhost.evil.example/", "tauri://evil/", "file:///etc/passwd",
            "data:text/html,<script>", "javascript:alert(1)", "https://localhost.evil.example/", "http://tauri.localhost:8080/",
            "http://user@tauri.localhost/", "http://user:pw@tauri.localhost/", "tauri://localhost:1/"] {
            assert!(!page(bad, true) && !page(bad, false), "{bad}");
        }
    }

    /// A password file is read only if what was opened is an ordinary file of the right size.
    #[test]
    fn capped_reads_refuse_folders_and_big_files() {
        let d = temp_dir("capped");
        let f = d.join("a.ldkey");
        std::fs::write(&f, [7u8; 100]).unwrap();
        assert_eq!(read_capped(&f, 100).unwrap().len(), 100);
        assert!(read_capped(&f, 99).is_err(), "over the cap");
        assert!(read_capped(&d, 100).is_err(), "a folder");
        assert!(read_capped(&d.join("missing"), 100).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Wrong guesses at "change master password" count like wrong unlocks: after three, each waits.
    #[test]
    fn wrong_tries_are_counted_and_then_wait() {
        let d = temp_dir("tries");
        assert!(check_wait(&d).is_ok());
        for _ in 0..FREE_TRIES - 1 {
            note_wrong_try(&d, "wrong".into());
            assert!(check_wait(&d).is_ok());
        }
        assert!(note_wrong_try(&d, "wrong".into()).contains("wait"));
        assert!(check_wait(&d).is_err(), "the next try has to wait");
        note_right_try(&d);
        assert!(check_wait(&d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn files_and_folders_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = temp_dir("private");
        let old = dir.join("from-an-old-version");
        std::fs::write(&old, b"x").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        make_folder_private(&dir);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&old), 0o600);
        let new = dir.join("new");
        write_private(&new, b"secret").unwrap();
        assert_eq!(mode(&new), 0o600);
        // Rewriting a file someone loosened tightens it again.
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o666)).unwrap();
        write_private(&new, b"again").unwrap();
        assert_eq!(mode(&new), 0o600);
        assert_eq!(std::fs::read(&new).unwrap(), b"again");
        assert!(same_drive(&dir, &new));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows: (protected, entries) of a path's access list, each entry as (is the user, access mask).
    #[cfg(windows)]
    fn access_list(p: &Path) -> (bool, Vec<(bool, u32)>) {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACL,
            ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
        };
        let tu = harden::token_user().unwrap();
        let me = harden::user_sid(&tu);
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let r = GetNamedSecurityInfoW(wide.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(),
                std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            assert_eq!(r, 0, "reading the access list of {}", p.display());
            let (mut control, mut rev) = (0u16, 0u32);
            GetSecurityDescriptorControl(sd, &mut control, &mut rev);
            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            GetAclInformation(dacl, (&mut info as *mut ACL_SIZE_INFORMATION).cast(), std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32, AclSizeInformation);
            let mut entries = vec![];
            for i in 0..info.AceCount {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                GetAce(dacl, i, &mut ace);
                let a = ace as *const ACCESS_ALLOWED_ACE;
                let sid = std::ptr::addr_of!((*a).SidStart) as *mut core::ffi::c_void;
                entries.push((EqualSid(sid, me) != 0, (*a).Mask));
            }
            LocalFree(sd as _);
            (control & SE_DACL_PROTECTED != 0, entries)
        }
    }

    #[cfg(windows)]
    #[test]
    fn files_and_folders_are_owner_only_on_windows() {
        use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
        let only_me = |p: &Path| {
            let (protected, entries) = access_list(p);
            assert!(protected, "{} still inherits other entries", p.display());
            assert_eq!(entries, vec![(true, FILE_ALL_ACCESS)], "{}", p.display());
        };
        let dir = temp_dir("private");
        let old = dir.join("from-an-old-version");
        std::fs::write(&old, b"x").unwrap();
        assert!(access_list(&old).1.len() > 1, "a new temp file inherits several entries (SYSTEM, Administrators, you)");
        make_folder_private(&dir);
        only_me(&dir);
        only_me(&old);
        let new = dir.join("new");
        write_private(&new, b"secret").unwrap();
        only_me(&new);
        assert_eq!(std::fs::read(&new).unwrap(), b"secret");
        // Key files and exports, written outside the data folder.
        let elsewhere = temp_dir("private-elsewhere");
        let kf_path = elsewhere.join("k.ldkey");
        write_key_file(&dir, &kf_path, &KF).unwrap();
        only_me(&kf_path);
        write_export_file(&elsewhere.join("export"), b"sealed").unwrap();
        only_me(&elsewhere.join("export.lockdown"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    #[test]
    fn x11_is_recognised_including_xwayland() {
        assert!(x11_from(None, None), "no Wayland display: an X11 session");
        assert!(x11_from(Some(""), None));
        assert!(!x11_from(Some("wayland-0"), None), "a Wayland session");
        assert!(x11_from(Some("wayland-0"), Some("x11")), "forced onto XWayland: still X11");
        assert!(x11_from(Some("wayland-0"), Some(" x11,wayland")));
        assert!(!x11_from(Some("wayland-0"), Some("wayland,x11")));
        assert!(!x11_from(None, Some("wayland")), "GTK told to use Wayland");
        assert!(!x11_from(Some("wayland-0"), Some("")), "an empty GDK_BACKEND changes nothing");
    }

    #[test]
    fn moved_password_fields_keep_their_own_passwords() {
        let mut v = Vault::create(b"pw", &KF, Kdf::TEST).unwrap();
        let item = Item {
            kind: "login".into(),
            title: "Two passwords".into(),
            fields: vec![Field::new("Password", "first-pw", true), Field::new("Username", "me", false), Field::new("Password", "second-pw", true)],
            id: String::new(),
            favorite: false,
            created: 0,
            modified: 0,
            deleted: false,
        };
        let id = v.upsert(item).unwrap();
        // The form sends the fields dragged into a new order, the passwords unchanged (empty), and where each came from.
        let mut moved = v.get(&id).unwrap().clone();
        moved.fields = vec![Field::new("Password", "", true), Field::new("Password", "", true), Field::new("Username", "me", false)];
        let kept = HashMap::from([(0, 2), (1, 0)]);
        keep_moved_secrets(&v, &mut moved, &kept);
        v.upsert(moved).unwrap();
        assert_eq!(&*v.secret(&id, 0).unwrap(), "second-pw");
        assert_eq!(&*v.secret(&id, 1).unwrap(), "first-pw");
        assert_eq!(&*v.secret(&id, 2).unwrap(), "me");

        // A field that isn't a password, or names that don't match, are left alone.
        let mut odd = v.get(&id).unwrap().clone();
        odd.fields = vec![Field::new("Username", "", false), Field::new("Password", "", true)];
        keep_moved_secrets(&v, &mut odd, &HashMap::from([(0, 0), (1, 2)]));
        assert_eq!(odd.fields[0].value, "");
        assert_eq!(odd.fields[1].value, "");
    }

    #[test]
    fn no_file_opens_with_the_old_password_after_a_change() {
        let (s, key) = state("bak");
        let path = s.path.clone();
        let mut v = Vault::create(b"old password", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v).unwrap();
        save(&s, &mut v).unwrap(); // now a .bak exists, under the old password
        assert!(open(&std::fs::read(bak_path(&path)).unwrap(), b"old password").is_ok());

        v.change_password(b"new password").unwrap();
        save_replacing_backup(&s, &mut v).unwrap();
        for f in [path.clone(), bak_path(&path)] {
            let bytes = std::fs::read(&f).unwrap();
            assert!(open(&bytes, b"old password").is_err(), "{f:?} still opens with the old password");
            assert!(open(&bytes, b"new password").is_ok());
        }
        cleanup(&s, &key);
    }

    #[test]
    fn starting_over_sets_the_old_vault_aside_and_a_new_one_can_be_made() {
        let (s, key) = state("reset");
        let mut v = Vault::create(b"forgotten password", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v).unwrap();
        save(&s, &mut v).unwrap(); // a .bak too
        let old = std::fs::read(&s.path).unwrap();

        let folder = set_aside(&s.dir, &s.path).unwrap();
        assert!(!s.path.exists() && !bak_path(&s.path).exists());
        let moved: Vec<_> = std::fs::read_dir(&folder).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(moved.len(), 2);
        let kept = moved.iter().find(|p| p.extension().unwrap() == "lockdown").unwrap();
        assert_eq!(std::fs::read(kept).unwrap(), old, "the old vault is kept byte for byte");

        // A second reset in the same second doesn't overwrite the first.
        let mut v2 = Vault::create(b"another", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v2).unwrap();
        set_aside(&s.dir, &s.path).unwrap();
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 3);

        // A new vault (new id) is saved and isn't mistaken for a rollback of the old one.
        let mut fresh = Vault::create(b"new password", &KF, Kdf::TEST).unwrap();
        save(&s, &mut fresh).unwrap();
        let reopened = open(&std::fs::read(&s.path).unwrap(), b"new password").unwrap();
        assert!(check_rollback(&seen_files(&s, Some(&key)), &reopened).is_ok());
        cleanup(&s, &key);
    }

    #[test]
    fn starting_over_on_a_phone_takes_the_phone_copy_of_the_key_file_along() {
        let (s, key) = state("reset-phone");
        let mut v = Vault::create(b"pw", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v).unwrap();
        std::fs::write(s.dir.join(PHONE_KEY_FILE), b"wrapped").unwrap();
        let folder = set_aside(&s.dir, &s.path).unwrap();
        assert!(!s.dir.join(PHONE_KEY_FILE).exists(), "the new vault gets its own key file");
        let names: Vec<String> = std::fs::read_dir(&folder).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        let vault = names.iter().find(|n| n.ends_with(".lockdown")).unwrap();
        assert!(names.contains(&vault.replace(".lockdown", &format!(".{PHONE_KEY_FILE}"))), "kept next to its vault: {names:?}");
        cleanup(&s, &key);
    }

    #[test]
    fn the_third_rollback_record_only_goes_next_to_a_real_key_file() {
        assert_eq!(key_record_path(r"E:\lockDown.ldkey"), Some(PathBuf::from(r"E:\lockDown.ldkey")));
        assert_eq!(key_record_path("content://com.android.providers.downloads.documents/document/42"), None);
        assert_eq!(key_record_path(PHONE_COPY), None);
    }

    #[test]
    fn putting_back_an_old_vault_file_is_refused() {
        let (s, key) = state("rollback");
        let mut v = Vault::create(b"pw", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v).unwrap();
        let old = std::fs::read(&s.path).unwrap();
        save(&s, &mut v).unwrap();
        std::fs::write(&s.path, &old).unwrap(); // the attacker's swap

        let back = open(&std::fs::read(&s.path).unwrap(), b"pw").unwrap();
        let e = check_rollback(&seen_files(&s, Some(&key)), &back).unwrap_err();
        assert!(e.contains("older than the one last opened"), "{e}");
        cleanup(&s, &key);
    }

    #[test]
    fn every_save_is_recorded_in_three_places() {
        let (s, key) = state("three");
        let mut v = Vault::create(b"pw", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v).unwrap();
        save(&s, &mut v).unwrap();
        let files = seen_files(&s, Some(&key));
        assert_eq!(files.len(), 3);
        for f in &files {
            assert_eq!(newest_seen(&[f.clone()], &v.seen().vault_id), Some(v.seen()), "{f:?}");
        }
        assert!(files[1].starts_with(&s.local_dir) && files[2] == key_seen_path(&key));
        cleanup(&s, &key);
    }

    #[test]
    fn rolling_back_the_whole_vault_folder_is_caught_by_the_other_records() {
        // The attacker restores the vault folder from an old backup: old vault *and* old vault.seen. The record
        // in the local folder (or next to the key file) still knows better. Only if all three go back does it pass.
        let (s, key) = state("folder");
        let mut v = Vault::create(b"pw", &KF, Kdf::TEST).unwrap();
        save(&s, &mut v).unwrap();
        let (old_vault, old_seen) = (std::fs::read(&s.path).unwrap(), std::fs::read(seen_path(&s.path)).unwrap());
        save(&s, &mut v).unwrap();
        save(&s, &mut v).unwrap();
        std::fs::write(&s.path, &old_vault).unwrap();
        std::fs::write(seen_path(&s.path), &old_seen).unwrap();
        let back = open(&old_vault, b"pw").unwrap();
        for (label, files) in [
            ("local folder", vec![seen_path(&s.path), s.local_dir.join("vaults.seen")]),
            ("key file's drive", vec![seen_path(&s.path), key_seen_path(&key)]),
        ] {
            let e = check_rollback(&files, &back).unwrap_err();
            assert!(e.contains("save 1, expected 3"), "{label}: {e}");
        }
        // With every record deleted the old copy opens, but the user is told there was no record.
        for f in seen_files(&s, Some(&key)) {
            std::fs::remove_file(f).unwrap();
        }
        let mut v2 = open(&old_vault, b"pw").unwrap();
        v2.next_bytes(); // a vault saved more than once
        assert!(check_rollback(&seen_files(&s, Some(&key)), &v2).unwrap().is_some_and(|n| n.contains("no record")));
        cleanup(&s, &key);
    }

    #[test]
    fn records_only_go_up_and_keep_other_vaults() {
        let (s, key) = state("up");
        let f = s.local_dir.join("vaults.seen");
        let a = Seen { vault_id: "a".into(), generation: 5 };
        write_seen_file(&f, &a).unwrap();
        write_seen_file(&f, &Seen { vault_id: "b".into(), generation: 1 }).unwrap();
        write_seen_file(&f, &Seen { vault_id: "a".into(), generation: 2 }).unwrap(); // lower: ignored
        assert_eq!(newest_seen(&[f.clone()], "a"), Some(a));
        assert_eq!(newest_seen(&[f.clone()], "b").unwrap().generation, 1);
        // A single record, as older versions wrote vault.seen, still reads; so does a list of plain ones.
        std::fs::write(&f, br#"{"vault_id":"c","generation":9}"#).unwrap();
        assert_eq!(newest_seen(&[f.clone()], "c").unwrap().generation, 9);
        std::fs::write(&f, br#"[{"vault_id":"c","generation":9},{"vault_id":"d","generation":3}]"#).unwrap();
        write_seen_file(&f, &Seen { vault_id: "c".into(), generation: 10 }).unwrap();
        assert_eq!(newest_seen(&[f.clone()], "c").unwrap().generation, 10);
        assert_eq!(newest_seen(&[f.clone()], "d").unwrap().generation, 3, "plain records of other vaults are kept, sealed");
        assert!(!std::fs::read_to_string(&f).unwrap().contains("vault_id"), "no plain record left");
        cleanup(&s, &key);
    }

    #[test]
    fn record_files_dont_say_how_many_vaults_there_are() {
        // One vault or two (a real one and a decoy) leave record files of the same size and shape, with no id in them.
        let (s, key) = state("count");
        let (one, two) = (s.local_dir.join("one.seen"), s.local_dir.join("two.seen"));
        let (real, decoy) = (Seen { vault_id: "1".repeat(32), generation: 40 }, Seen { vault_id: "2".repeat(32), generation: 3 });
        write_seen_file(&one, &real).unwrap();
        write_seen_file(&two, &real).unwrap();
        write_seen_file(&two, &decoy).unwrap();
        let (a, b) = (std::fs::read_to_string(&one).unwrap(), std::fs::read_to_string(&two).unwrap());
        assert_eq!(a.len(), b.len(), "{a}\n{b}");
        let list: Vec<String> = serde_json::from_str(&b).unwrap();
        assert_eq!(list.len(), SEEN_MIN);
        assert!(!b.contains(&real.vault_id) && !b.contains(&decoy.vault_id));
        // The decoy's record is in; the real one survived unless the decoy's took its place (1 in 8: it has two more
        // files, and the next save writes it back).
        assert_eq!(newest_seen(&[two.clone()], &decoy.vault_id).unwrap().generation, 3);
        write_seen_file(&two, &real).unwrap();
        assert_eq!(newest_seen(&[two], &real.vault_id).unwrap().generation, 40);
        cleanup(&s, &key);
    }

    #[test]
    fn a_decoy_password_doesnt_pass_for_the_master_password() {
        // Confirming the master password, or changing it, takes only the open vault's own password: the decoy's
        // opens the file too, but another vault in it.
        let (s, key) = state("decoy");
        let mut v = Vault::create(b"real password", &KF, Kdf::TEST).unwrap();
        v.create_decoy(b"decoy password").unwrap();
        save(&s, &mut v).unwrap();
        let bytes = std::fs::read(&s.path).unwrap();
        assert!(is_own_password(&bytes, b"real password", &v));
        assert!(!is_own_password(&bytes, b"decoy password", &v));
        assert!(!is_own_password(&bytes, b"neither", &v));
        let d = open(&bytes, b"decoy password").unwrap();
        assert!(is_own_password(&bytes, b"decoy password", &d));
        assert!(!is_own_password(&bytes, b"real password", &d));
        cleanup(&s, &key);
    }

    #[test]
    fn key_file_is_written_read_back_and_never_overwritten() {
        let dir = temp_dir("kf-data");
        let usb = temp_dir("kf-usb");
        let p = usb.join("my.ldkey");
        write_key_file(&dir, &p, &KF).unwrap();
        assert_eq!(*read_key_file(&p).unwrap(), KF);
        let e = write_key_file(&dir, &p, &[1; 32]).unwrap_err();
        assert!(e.contains("already there"), "{e}");
        assert_eq!(*read_key_file(&p).unwrap(), KF, "the existing key file must be untouched");
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(usb);
    }

    #[test]
    fn key_file_next_to_the_vault_is_refused() {
        let dir = temp_dir("kf-near");
        for p in [dir.join("k.ldkey"), dir.join("sub").join("k.ldkey")] {
            let _ = std::fs::create_dir_all(p.parent().unwrap());
            let e = write_key_file(&dir, &p, &KF).unwrap_err();
            assert!(e.contains("next to the vault"), "{p:?}: {e}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_remembered_key_file_is_found_and_a_different_one_isnt() {
        let dir = temp_dir("kf-find");
        let usb = temp_dir("kf-find-usb");
        let p = usb.join("k.ldkey");
        write_key_file(&dir, &p, &KF).unwrap();
        assert_eq!(find_key_file(&dir), None, "nothing remembered yet");
        remember_key_file(&dir, &p, &KF).unwrap();
        assert_eq!(find_key_file(&dir), Some(p.clone()));
        // The memory holds the path and a fingerprint, never the key.
        let memo = std::fs::read(memo_path(&dir)).unwrap();
        assert!(!memo.windows(4).any(|w| w == &KF[..4]) && !String::from_utf8_lossy(&memo).contains(&hex(&KF)));
        // Swap a different key file in at the same path: not recognised.
        std::fs::remove_file(&p).unwrap();
        write_key_file(&dir, &p, &[2; 32]).unwrap();
        assert_eq!(find_key_file(&dir), None);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(usb);
    }

    #[test]
    fn not_a_key_file_is_said_plainly() {
        let usb = temp_dir("kf-junk");
        let p = usb.join("photo.ldkey");
        std::fs::write(&p, b"not a key").unwrap();
        assert!(read_key_file(&p).unwrap_err().contains("isn't a lockDown key file"));
        let _ = std::fs::remove_dir_all(usb);
    }
}
