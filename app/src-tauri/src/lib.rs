//! The commands the lockDown window calls. All crypto happens in `lockdown-core`; this layer keeps the one
//! unlocked vault in memory, saves it to disk after every change, and never hands a secret to the page unless
//! the user asks to see or edit it. Copying a secret goes straight from Rust to the clipboard and is cleared
//! again after 30 seconds.
//!
//! Every vault is Paranoid (PARANOID.md) and needs its key file. The key file's bytes never pass through the page:
//! the page only handles its *path*, and Rust reads and writes the file itself.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use lockdown_core::{
    decode_key_file, encode_key_file, file_version, generate_password, key_file_fingerprint, new_key_file, Field, Item,
    Kdf, KeyFile, MergeReport, Seen, Vault, CURRENT_VERSION, KEY_FILE_LEN,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use zeroize::Zeroizing;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const CLIPBOARD_CLEAR_SECS: u64 = 30;
const KEY_FILE_EXT: &str = "ldkey";

/// Only password fields are secret: hidden until revealed and never sent with the item list. Decided here, from
/// the field's name, so the rule holds whatever the page sends and for items made by older versions.
fn is_secret(name: &str) -> bool {
    name.to_lowercase().contains("password")
}

struct AppState {
    /// The app's data folder: the vault, its backup, `vault.seen` and `keyfile.json` live here.
    dir: PathBuf,
    path: PathBuf,
    vault: Mutex<Option<Vault>>,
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
async fn blocking<T: Send + 'static>(app: AppHandle, f: impl FnOnce(&AppState) -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(move || f(&app.state::<AppState>())).await.map_err(err)?
}

fn bak_path(path: &Path) -> PathBuf {
    path.with_extension("lockdown.bak")
}

/// Where this device remembers the newest save of its vault it has seen, for the rollback check.
fn seen_path(path: &Path) -> PathBuf {
    path.with_extension("seen")
}

fn read_seen(path: &Path) -> Option<Seen> {
    serde_json::from_slice(&std::fs::read(seen_path(path)).ok()?).ok()
}

fn write_seen(path: &Path, v: &Vault) -> Res<()> {
    std::fs::write(seen_path(path), serde_json::to_vec(&v.seen()).map_err(err)?).map_err(err)
}

/// Writes the next version of the vault safely: to a temporary file first, keeping the previous version as
/// `.bak`, so a crash or full disk mid-write can never leave you with a broken vault. Then records the new save
/// number for the rollback check.
fn save(path: &Path, v: &mut Vault) -> Res<()> {
    let tmp = path.with_extension("lockdown.tmp");
    std::fs::write(&tmp, v.next_bytes()).map_err(err)?;
    if path.exists() {
        std::fs::copy(path, bak_path(path)).map_err(err)?;
    }
    std::fs::rename(&tmp, path).map_err(err)?;
    write_seen(path, v)
}

/// Saves, then makes the backup a copy of the new file too. Used whenever the old file must not survive: after a
/// password change (it would open with the old password) and after the upgrade from v0.1 (it would open without
/// the key file). Honest limit: SSDs and file systems can keep old blocks around; overwriting doesn't erase them.
fn save_replacing_backup(path: &Path, v: &mut Vault) -> Res<()> {
    save(path, v)?;
    std::fs::copy(path, bak_path(path)).map_err(err)?;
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
    std::fs::write(memo_path(dir), serde_json::to_vec(&memo).map_err(err)?).map_err(err)
}

fn read_key_file(path: &Path) -> Res<KeyFile> {
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| format!("can't read the key file at {}", path.display()))?);
    decode_key_file(&bytes).map_err(err)
}

/// Finds the key file: the remembered path if the file there still matches, otherwise any `*.ldkey` in the top
/// folder of another drive (USB sticks and the like) whose fingerprint matches. Updates the memory when it finds
/// it somewhere new.
fn find_key_file(dir: &Path) -> Option<PathBuf> {
    let memo: KeyFileMemo = serde_json::from_slice(&std::fs::read(memo_path(dir)).ok()?).ok()?;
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

/// Top folders of drives other than the system drive (on Windows D: to Z:; elsewhere, none yet).
fn other_drive_roots() -> Vec<PathBuf> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_uppercase();
    ('D'..='Z')
        .map(|c| format!("{c}:"))
        .filter(|d| *d != system)
        .map(|d| PathBuf::from(format!("{d}\\")))
        .filter(|p| p.exists())
        .collect()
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
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists {
            "a file with that name is already there; pick another name so no key file gets overwritten".to_string()
        } else {
            format!("can't write the key file there: {e}")
        })?;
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
    /// Where the key file was found, if it was.
    key_file: Option<String>,
    /// Debug builds only: a folder where tests have the key file made without the save dialog.
    test_key_dir: Option<String>,
}

#[tauri::command]
fn status(s: State<AppState>) -> Status {
    let version = std::fs::read(&s.path).ok().and_then(|b| file_version(&b).ok()).unwrap_or(0);
    let test_key_dir = if cfg!(debug_assertions) { std::env::var("LOCKDOWN_TEST_KEYDIR").ok() } else { None };
    Status {
        exists: s.path.exists(),
        version,
        unlocked: s.vault.lock().map(|g| g.is_some()).unwrap_or(false),
        mobile: cfg!(any(target_os = "android", target_os = "ios")),
        key_file: if version >= 2 { find_key_file(&s.dir).map(|p| p.to_string_lossy().into_owned()) } else { None },
        test_key_dir,
    }
}

/// A new vault: makes the key file, saves it where the user chose, then creates and saves the vault.
#[tauri::command]
async fn create_vault(app: AppHandle, password: String, key_file_path: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| {
        if s.path.exists() {
            return Err("a vault already exists".into());
        }
        let kf = new_key_file();
        let kf_path = PathBuf::from(key_file_path);
        write_key_file(&s.dir, &kf_path, &kf)?;
        let mut v = Vault::create(password.as_bytes(), &kf, kdf()).map_err(err)?;
        save(&s.path, &mut v)?;
        remember_key_file(&s.dir, &kf_path, &kf)?;
        *s.vault.lock().map_err(err)? = Some(v);
        Ok(())
    })
    .await
}

#[tauri::command]
async fn unlock(app: AppHandle, password: String, key_file_path: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| {
        let bytes = std::fs::read(&s.path).map_err(err)?;
        // Version 2 (v0.2.0) opens here too; it is re-saved as version 3 straight away (needs_save).
        if file_version(&bytes).map_err(err)? < 2 {
            return Err("this vault needs upgrading first".into());
        }
        let kf_path = PathBuf::from(key_file_path);
        let kf = read_key_file(&kf_path)?;
        let mut v = Vault::open(&bytes, password.as_bytes(), &kf, kdf()).map_err(err)?;
        v.check_rollback(read_seen(&s.path).as_ref()).map_err(err)?;
        if v.needs_save() {
            save(&s.path, &mut v)?;
        } else {
            write_seen(&s.path, &v)?;
        }
        remember_key_file(&s.dir, &kf_path, &kf)?;
        *s.vault.lock().map_err(err)? = Some(v);
        Ok(())
    })
    .await
}

/// Upgrades a lockDown v0.1 vault (PARANOID.md 7.4): checks the password, makes and saves the key file,
/// re-encrypts as Paranoid, re-opens the result to check it, and replaces the backup so no copy that opens
/// without the key file is left.
#[tauri::command]
async fn upgrade_vault(app: AppHandle, password: String, key_file_path: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| {
        let bytes = std::fs::read(&s.path).map_err(err)?;
        if file_version(&bytes).map_err(err)? != 1 {
            return Err("this vault doesn't need upgrading".into());
        }
        let kf = new_key_file();
        // Opening checks the password before anything is written.
        let mut v = Vault::open(&bytes, password.as_bytes(), &kf, kdf()).map_err(err)?;
        v.check_rollback(read_seen(&s.path).as_ref()).map_err(err)?;
        let kf_path = PathBuf::from(key_file_path);
        write_key_file(&s.dir, &kf_path, &kf)?;
        save_replacing_backup(&s.path, &mut v)?;
        let check = Vault::open(&std::fs::read(&s.path).map_err(err)?, password.as_bytes(), &kf, kdf()).map_err(err)?;
        if check.items().len() != v.items().len() || file_version(&std::fs::read(&s.path).map_err(err)?) != Ok(CURRENT_VERSION) {
            return Err("the upgraded vault didn't check out; nothing was lost, the backup is untouched".into());
        }
        remember_key_file(&s.dir, &kf_path, &kf)?;
        *s.vault.lock().map_err(err)? = Some(v);
        Ok(())
    })
    .await
}

/// Saves a second copy of the key file somewhere else (never over an existing file).
#[tauri::command]
fn save_key_file_copy(s: State<AppState>, path: String) -> Res<()> {
    with_vault(&s, |v| write_key_file(&s.dir, Path::new(&path), v.key_file()))
}

/// Drops the unlocked vault; its keys, key file and items are wiped from memory as it goes.
#[tauri::command]
fn lock(s: State<AppState>) {
    if let Ok(mut g) = s.vault.lock() {
        *g = None;
    }
}

#[tauri::command]
async fn change_password(app: AppHandle, current: String, new: String) -> Res<()> {
    let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
    blocking(app, move |s| {
        let bytes = std::fs::read(&s.path).map_err(err)?;
        with_vault(s, |v| {
            Vault::open(&bytes, current.as_bytes(), v.key_file(), kdf()).map_err(|_| "the current password is wrong".to_string())?;
            v.change_password(new.as_bytes(), kdf()).map_err(err)?;
            save_replacing_backup(&s.path, v)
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
    fields: Vec<Field>,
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
                        let secret = is_secret(&f.name);
                        Field { name: f.name.clone(), value: if secret { String::new() } else { f.value.clone() }, secret }
                    })
                    .collect(),
            })
            .collect())
    })
}

/// The whole item, secrets included, for the edit form.
#[tauri::command]
fn get_item(s: State<AppState>, id: String) -> Res<Item> {
    with_vault(&s, |v| v.get(&id).cloned().ok_or_else(|| "no such item".into()))
}

#[tauri::command]
fn reveal(s: State<AppState>, id: String, field: usize) -> Res<String> {
    with_vault(&s, |v| {
        v.get(&id).and_then(|i| i.fields.get(field)).map(|f| f.value.clone()).ok_or_else(|| "no such field".into())
    })
}

/// Copies a field to the clipboard and clears it after 30 seconds, if it still holds that value.
#[tauri::command]
fn copy_field(app: AppHandle, s: State<AppState>, id: String, field: usize) -> Res<()> {
    let value = Zeroizing::new(reveal(s, id, field)?);
    app.clipboard().write_text(value.to_string()).map_err(err)?;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(CLIPBOARD_CLEAR_SECS));
        if app.clipboard().read_text().map(|t| t == *value).unwrap_or(false) {
            let _ = app.clipboard().write_text(String::new());
        }
    });
    Ok(())
}

#[tauri::command]
fn save_item(s: State<AppState>, mut item: Item) -> Res<String> {
    for f in &mut item.fields {
        f.secret = is_secret(&f.name);
    }
    with_vault(&s, |v| {
        let id = v.upsert(item).map_err(err)?;
        save(&s.path, v)?;
        Ok(id)
    })
}

#[tauri::command]
fn delete_item(s: State<AppState>, id: String) -> Res<()> {
    with_vault(&s, |v| {
        v.delete(&id).map_err(err)?;
        save(&s.path, v)
    })
}

/// "Turn off lockDown": drops the vault (wiping its keys) and quits.
#[tauri::command]
fn quit(app: AppHandle, s: State<AppState>) {
    lock(s);
    app.exit(0);
}

#[tauri::command]
fn generate(length: usize, symbols: bool) -> String {
    generate_password(length, symbols).to_string()
}

// ---------------------------------------------------------------------------------------------- moving between devices

/// The export file, base64-encoded for the trip to the page, which writes it where the user chose. Sealed with
/// the same key file as the vault, so importing needs it too.
#[tauri::command]
async fn export_vault(app: AppHandle, password: String) -> Res<String> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| with_vault(s, |v| Ok(B64.encode(v.export(password.as_bytes()).map_err(err)?)))).await
}

#[tauri::command]
async fn import_vault(app: AppHandle, data: String, password: String) -> Res<MergeReport> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| {
        let bytes = B64.decode(data).map_err(|_| "not a lockDown file".to_string())?;
        with_vault(s, |v| {
            let r = v.import(&bytes, password.as_bytes()).map_err(err)?;
            save(&s.path, v)?;
            Ok(r)
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------- start

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(|app| {
            #[allow(unused_mut)]
            let mut dir = app.path().app_data_dir()?;
            // Debug builds only: tests point the app at a throwaway folder instead of the real vault.
            #[cfg(debug_assertions)]
            if let Some(d) = std::env::var_os("LOCKDOWN_TEST_DIR") {
                dir = d.into();
            }
            std::fs::create_dir_all(&dir)?;
            app.manage(AppState { path: dir.join("vault.lockdown"), dir, vault: Mutex::new(None) });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            create_vault,
            unlock,
            upgrade_vault,
            save_key_file_copy,
            lock,
            change_password,
            list_items,
            get_item,
            reveal,
            copy_field,
            save_item,
            delete_item,
            generate,
            export_vault,
            import_vault,
            quit
        ])
        .run(tauri::generate_context!())
        .expect("error while running lockDown");
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn no_file_opens_with_the_old_password_after_a_change() {
        let dir = temp_dir("bak");
        let path = dir.join("vault.lockdown");
        let mut v = Vault::create(b"old password", &KF, Kdf::TEST).unwrap();
        save(&path, &mut v).unwrap();
        save(&path, &mut v).unwrap(); // now a .bak exists, under the old password
        assert!(open(&std::fs::read(bak_path(&path)).unwrap(), b"old password").is_ok());

        v.change_password(b"new password", Kdf::TEST).unwrap();
        save_replacing_backup(&path, &mut v).unwrap();
        for f in [path.clone(), bak_path(&path)] {
            let bytes = std::fs::read(&f).unwrap();
            assert!(open(&bytes, b"old password").is_err(), "{f:?} still opens with the old password");
            assert!(open(&bytes, b"new password").is_ok());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn putting_back_an_old_vault_file_is_refused() {
        let dir = temp_dir("rollback");
        let path = dir.join("vault.lockdown");
        let mut v = Vault::create(b"pw", &KF, Kdf::TEST).unwrap();
        save(&path, &mut v).unwrap();
        let old = std::fs::read(&path).unwrap();
        save(&path, &mut v).unwrap();
        std::fs::write(&path, &old).unwrap(); // the attacker's swap

        let back = open(&std::fs::read(&path).unwrap(), b"pw").unwrap();
        let e = back.check_rollback(read_seen(&path).as_ref()).unwrap_err();
        assert!(e.to_string().contains("older than the one last opened"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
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
