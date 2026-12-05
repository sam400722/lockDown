//! Android only: the key file and the clipboard, through the app's own Kotlin plugin
//! (`gen/android/app/src/main/java/com/sam/lockdown/KeyStorePlugin.kt`) and the fs plugin.
//!
//! **The key file on a phone (PARANOID.md 2):** it's imported once, from a `content://` link the system file picker
//! gives (or written once through the save sheet when the vault is made here), and from then on kept in app storage
//! as `keyfile.phone`, encrypted under a non-exportable Android Keystore key (StrongBox if the phone has one). So
//! on the phone the second factor is the phone itself, hardware-protected at rest; the same key file still opens
//! the vault on the desktop, and exports still need it.

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use lockdown_core::{decode_key_file, encode_key_file, KeyFile, KEY_FILE_LEN};
use serde::{Deserialize, Serialize};
use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
use tauri::{AppHandle, Manager, Wry};
use tauri_plugin_fs::{FilePath, FsExt, OpenOptions};
use zeroize::Zeroizing;

use crate::{Res, PHONE_KEY_FILE};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

struct KeyStore(PluginHandle<Wry>);

/// The plugin that connects to the Kotlin side. Registered in `run()` on Android.
pub fn plugin() -> TauriPlugin<Wry> {
    Builder::new("lockdown-keystore")
        .setup(|app, api| {
            let handle = api.register_android_plugin("com.sam.lockdown", "KeyStorePlugin")?;
            app.manage(KeyStore(handle));
            Ok(())
        })
        .build()
}

#[derive(Serialize)]
struct Data<'a> {
    data: &'a str,
}

#[derive(Deserialize)]
struct Wrapped {
    data: String,
    level: String,
}

#[derive(Deserialize)]
struct Plain {
    data: String,
}

fn call<T: serde::de::DeserializeOwned>(app: &AppHandle, cmd: &str, data: &str) -> Res<T> {
    let ks = app.try_state::<KeyStore>().ok_or("the phone's keystore isn't available")?;
    ks.0.run_mobile_plugin::<T>(cmd, Data { data }).map_err(|e| e.to_string())
}

/// Keeps the key file on this phone, encrypted under the Keystore key. Returns where that key lives
/// ("strongbox", "tee", "software").
pub fn store_key_file(app: &AppHandle, dir: &Path, kf: &[u8; KEY_FILE_LEN]) -> Res<String> {
    let b64 = Zeroizing::new(B64.encode(&*encode_key_file(kf)));
    let w: Wrapped = call(app, "wrap", &b64)?;
    let blob = B64.decode(w.data).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{PHONE_KEY_FILE}.tmp"));
    std::fs::write(&tmp, blob).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(PHONE_KEY_FILE)).map_err(|e| e.to_string())?;
    // Check it comes back before relying on it.
    if *load_key_file(app, dir)? != *kf {
        return Err("the phone's copy of the key file didn't read back correctly".into());
    }
    Ok(w.level)
}

/// The phone's copy of the key file.
pub fn load_key_file(app: &AppHandle, dir: &Path) -> Res<KeyFile> {
    let blob = std::fs::read(dir.join(PHONE_KEY_FILE)).map_err(|_| "this phone has no copy of the key file".to_string())?;
    let p: Plain = call(app, "unwrap", &B64.encode(blob))?;
    let p = Zeroizing::new(p.data);
    let bytes = Zeroizing::new(B64.decode(p.as_bytes()).map_err(|e| e.to_string())?);
    decode_key_file(&bytes).map_err(|e| e.to_string())
}

/// Reads a key file from a link the file picker gave (Rust gets a file descriptor; the bytes never reach the page).
/// At most 4 KiB is read: a real key file is 50 bytes.
pub fn read_link(app: &AppHandle, link: &str) -> Res<KeyFile> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let f = app.fs().open(FilePath::from_str(link).expect("infallible"), opts).map_err(|_| "can't read that key file".to_string())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    f.take(4096).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    decode_key_file(&bytes).map_err(|e| e.to_string())
}

/// Reads a whole file (an export) from a link the file picker gave, refusing one over `max` bytes.
pub fn read_bytes(app: &AppHandle, link: &str, max: u64) -> Res<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let f = app.fs().open(FilePath::from_str(link).expect("infallible"), opts).map_err(|_| "can't read that file".to_string())?;
    let mut bytes = Vec::new();
    f.take(max + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err("that file is too big to be a lockDown export".into());
    }
    Ok(bytes)
}

/// Writes a whole file (an export) to a link the save sheet gave.
pub fn write_bytes(app: &AppHandle, link: &str, bytes: &[u8]) -> Res<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).truncate(true);
    let mut f = app.fs().open(FilePath::from_str(link).expect("infallible"), opts).map_err(|e| format!("can't write there: {e}"))?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

/// Writes a key file to a link the save sheet gave (the sheet has already made the empty file), then reads it back.
pub fn write_link(app: &AppHandle, link: &str, kf: &[u8; KEY_FILE_LEN]) -> Res<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).truncate(true);
    let mut f = app.fs().open(FilePath::from_str(link).expect("infallible"), opts).map_err(|e| format!("can't write the key file there: {e}"))?;
    f.write_all(&encode_key_file(kf)).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    if *read_link(app, link)? != *kf {
        return Err("the key file didn't read back correctly; try another place".into());
    }
    Ok(())
}

/// Each copy's number: a clear only happens if nothing was copied by lockDown since.
static COPIES: AtomicU64 = AtomicU64::new(0);

/// Clears lockDown's copied password now (on lock and exit), if the clipboard still holds it.
pub fn clear_copied_now(app: &AppHandle) {
    if COPIES.load(Ordering::SeqCst) > 0 {
        let _: Res<serde_json::Value> = call(app, "clearIfOurs", "");
    }
}

/// Copies a password marked sensitive, and clears it after `secs` if it's still lockDown's latest copy.
pub fn copy_secret(app: &AppHandle, text: &str, secs: u64) -> Res<()> {
    let _: serde_json::Value = call(app, "copySensitive", text)?;
    let n = COPIES.fetch_add(1, Ordering::SeqCst) + 1;
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(secs));
        if COPIES.load(Ordering::SeqCst) == n {
            let _: Res<serde_json::Value> = call(&app, "clearIfOurs", "");
        }
    });
    Ok(())
}

#[derive(Deserialize)]
struct ShouldLock {
    lock: bool,
}

/// Whether the screen went off (or the phone was locked) since the last call. False if the plugin can't be reached.
pub fn should_lock(app: &AppHandle) -> bool {
    call::<ShouldLock>(app, "shouldLock", "").map(|r| r.lock).unwrap_or(false)
}

/// Apps whose accessibility service is on and can read the screen and what's typed (not real accessibility tools
/// such as screen readers), and whether this phone shuts them out of lockDown's window (Android 14+).
#[derive(Serialize, Deserialize)]
pub struct ScreenReaders {
    pub apps: Vec<String>,
    pub shielded: bool,
}

pub fn screen_readers(app: &AppHandle) -> Res<ScreenReaders> {
    call(app, "screenReaders", "")
}
