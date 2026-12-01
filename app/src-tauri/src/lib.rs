//! The commands the lockDown window calls. All crypto happens in `lockdown-core`; this layer keeps the one
//! unlocked vault in memory, saves it to disk after every change, and never hands a secret to the page unless
//! the user asks to see or edit it. Copying a secret goes straight from Rust to the clipboard and is cleared
//! again after 30 seconds.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use lockdown_core::{generate_password, Field, Item, KdfParams, MergeReport, Seen, Vault};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use zeroize::Zeroizing;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const CLIPBOARD_CLEAR_SECS: u64 = 30;

/// Only password fields are secret: hidden until revealed and never sent with the item list. Decided here, from
/// the field's name, so the rule holds whatever the page sends and for items made by older versions.
fn is_secret(name: &str) -> bool {
    name.to_lowercase().contains("password")
}

struct AppState {
    path: PathBuf,
    vault: Mutex<Option<Vault>>,
}

type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Argon2id strength for new vaults and exports made on this device.
fn kdf() -> KdfParams {
    if cfg!(any(target_os = "android", target_os = "ios")) { KdfParams::MOBILE } else { KdfParams::DESKTOP }
}

/// Runs slow work (Argon2id takes about a second by design) off the UI thread.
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

/// After a password change the backup would still be the old file, which opens with the OLD password. This
/// replaces it with a copy of the new file, so no file on disk opens with the old password any more.
/// (Honest limit: SSDs and file systems can keep old blocks around; overwriting a file doesn't erase them.)
fn save_after_password_change(path: &Path, v: &mut Vault) -> Res<()> {
    save(path, v)?;
    std::fs::copy(path, bak_path(path)).map_err(err)?;
    Ok(())
}

fn with_vault<T>(s: &AppState, f: impl FnOnce(&mut Vault) -> Res<T>) -> Res<T> {
    let mut g = s.vault.lock().map_err(err)?;
    let v = g.as_mut().ok_or("locked")?;
    f(v)
}

// ---------------------------------------------------------------------------------------------- lock & unlock

#[derive(Serialize)]
struct Status {
    exists: bool,
    unlocked: bool,
    mobile: bool,
}

#[tauri::command]
fn status(s: State<AppState>) -> Status {
    Status {
        exists: s.path.exists(),
        unlocked: s.vault.lock().map(|g| g.is_some()).unwrap_or(false),
        mobile: cfg!(any(target_os = "android", target_os = "ios")),
    }
}

#[tauri::command]
async fn create_vault(app: AppHandle, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| {
        if s.path.exists() {
            return Err("a vault already exists".into());
        }
        let mut v = Vault::create(password.as_bytes(), kdf()).map_err(err)?;
        save(&s.path, &mut v)?;
        *s.vault.lock().map_err(err)? = Some(v);
        Ok(())
    })
    .await
}

#[tauri::command]
async fn unlock(app: AppHandle, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| {
        let bytes = std::fs::read(&s.path).map_err(err)?;
        let mut v = Vault::open(&bytes, password.as_bytes()).map_err(err)?;
        v.check_rollback(read_seen(&s.path).as_ref()).map_err(err)?;
        if v.needs_save() {
            save(&s.path, &mut v)?; // a vault from v0.1.1 or older: record its new id
        } else {
            write_seen(&s.path, &v)?;
        }
        *s.vault.lock().map_err(err)? = Some(v);
        Ok(())
    })
    .await
}

/// Drops the unlocked vault; its keys and items are wiped from memory as it goes.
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
        Vault::open(&bytes, current.as_bytes()).map_err(|_| "the current password is wrong".to_string())?;
        with_vault(s, |v| {
            v.change_password(new.as_bytes(), kdf()).map_err(err)?;
            save_after_password_change(&s.path, v)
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

/// The export file, base64-encoded for the trip to the page, which writes it where the user chose.
#[tauri::command]
async fn export_vault(app: AppHandle, password: String) -> Res<String> {
    let password = Zeroizing::new(password);
    blocking(app, move |s| with_vault(s, |v| Ok(B64.encode(v.export(password.as_bytes(), kdf()).map_err(err)?)))).await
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
            app.manage(AppState { path: dir.join("vault.lockdown"), vault: Mutex::new(None) });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            create_vault,
            unlock,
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

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lockdown-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn no_file_opens_with_the_old_password_after_a_change() {
        let dir = temp_dir("bak");
        let path = dir.join("vault.lockdown");
        let mut v = Vault::create(b"old password", KdfParams::TEST).unwrap();
        save(&path, &mut v).unwrap();
        save(&path, &mut v).unwrap(); // now a .bak exists, under the old password
        assert!(Vault::open(&std::fs::read(bak_path(&path)).unwrap(), b"old password").is_ok());

        v.change_password(b"new password", KdfParams::TEST).unwrap();
        save_after_password_change(&path, &mut v).unwrap();
        for f in [path.clone(), bak_path(&path)] {
            let bytes = std::fs::read(&f).unwrap();
            assert!(Vault::open(&bytes, b"old password").is_err(), "{f:?} still opens with the old password");
            assert!(Vault::open(&bytes, b"new password").is_ok());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn putting_back_an_old_vault_file_is_refused() {
        let dir = temp_dir("rollback");
        let path = dir.join("vault.lockdown");
        let mut v = Vault::create(b"pw", KdfParams::TEST).unwrap();
        save(&path, &mut v).unwrap();
        let old = std::fs::read(&path).unwrap();
        save(&path, &mut v).unwrap();
        std::fs::write(&path, &old).unwrap(); // the attacker's swap

        let back = Vault::open(&std::fs::read(&path).unwrap(), b"pw").unwrap();
        let e = back.check_rollback(read_seen(&path).as_ref()).unwrap_err();
        assert!(e.to_string().contains("older than the one last opened"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
