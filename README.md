# lockDown

A password, notes and identity vault for Windows and Android, and a test bed for research into stronger
vault security. **Experimental: not audited, don't trust it with anything you can't afford to lose yet.**

## What works today (v0.2, desktop)

- **Paranoid, always on** ([PARANOID.md](PARANOID.md)): master password **and a key file**. The password goes
  through **Argon2id** (1 GiB) and **scrypt** (512 MiB), both mixed with the key file; every key is derived twice,
  from SHA-2 and from SHA-3. Everything is sealed in four layers of unrelated design, each under its own key:
  **AES-256-GCM-SIV** (from AWS-LC, a separate C library), **XChaCha20-Poly1305**, **Serpent-256** and
  **Threefish-1024**, plus a key commitment and an **HMAC-SHA3-512** over the whole file. Unlocking takes about
  2.3 s on purpose.
- **The key file** is made when the vault is created and must be saved away from the vault (a USB stick is ideal).
  The desktop remembers where it is (path and a one-way fingerprint, never the key) and looks for it on other
  drives if it moved. A second copy can be saved any time. Lose every copy and the vault can't be opened.
- Logins, notes and identities; titles, usernames, URLs and sizes are encrypted too (body padded to size buckets).
- **Encrypted export/import** between devices: an export is sealed like the vault, with its own password and the
  same key file; importing merges (newest edit wins, deletions carry over). Old v0.1 exports still import.
- **Upgrading from v0.1:** an old vault opens with its password once, gets a key file, and is re-encrypted; its
  backup is replaced so no copy that opens without the key file is left.
- Secrets aren't sent to the page until revealed, and the key file's contents never reach the page at all.
  Copying goes straight from Rust to the clipboard, which is cleared after 30 s. Auto-lock after 5 min idle or
  1 min in the background.
- No network code. Everything stays on the device.
- Refuses an older copy of the vault file put back in place of the current one: a save counter sealed in the vault
  is checked against records in three places (next to the vault, in a second folder on the PC, and next to the key
  file, usually on the USB stick), so putting back the whole vault folder is caught too.

Tests: `run.bat test`, or separately `cargo test --release -p lockdown-core` (official test vectors for every layer,
layer-ablation tests, wrong keys and key files, every flipped byte, rewritten headers, the v0.1 upgrade),
`cargo test --release -p lockdown` (key file handling) and `python tests/e2e_desktop.py` (drives the real window).

**The Android app is still v0.1** (password only): it can't open v0.2 vaults or exports until it gets Paranoid too.

## Look

Themed after a 2001 desktop: a start-up screen, a welcome screen to unlock, and an Explorer-style window with a task
pane, notification balloons and an auto-lock countdown in the status bar. The window draws its own title bar.
Controls come from [XP.css](https://github.com/botoxparty/XP.css) (MIT, vendored in `app/ui/vendor/` with its
license); the icons are drawn for lockDown. The redesign followed the checks in
[unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (CC BY 4.0): no emoji, one spacing grid, plain copy.

## Known weaknesses (being worked on, see [RESEARCH.md](RESEARCH.md))

- **Secrets pass through the webview's JavaScript** when typed, revealed or edited. JS strings can't be wiped,
  so they can stay in memory until garbage collection, or longer. Wiping (zeroize) only covers the Rust side.
- **Passwords and keys are encrypted in memory while unlocked** (Windows `CryptProtectMemory`, key held by the OS)
  and decrypted one at a time when used, but titles, usernames and notes stay readable in memory, and the JSON
  parser's scratch buffers aren't wiped when the vault is opened or saved.
- **No keylogger defense**: the master password is typed on a normal keyboard.
- **Rollback protection is files, not hardware**: someone who can put back or delete all three save records
  (including the one on the USB stick) gets an old copy past it; with no record at all, the app only warns.
- **Old data can survive on the disk**: after a password change no *file* opens with the old password, but SSDs
  can keep old blocks.
- The Android APK hasn't been tested on a real phone yet, and doesn't have Paranoid yet.
- The encryption is built from reviewed primitives, but this combination and its code have had no outside review.
  The security argument (PARANOID.md 8) is a sketch by the author, not a reviewed proof.

## Layout

| Path | What |
|---|---|
| `core/` | `lockdown-core`: all cryptography, the vault format, export/import. Shared by both apps. |
| `app/src-tauri/` | Tauri 2 shell: the commands the window calls, Android project in `gen/android`. |
| `app/ui/` | The interface (plain HTML/JS/CSS). |
| `tests/` | End-to-end test of the desktop app. |

## Run

Double-click `run.bat`, or from a terminal: `run.bat` opens the desktop app (reloads when the interface
changes), `run.bat build` makes the Windows installer, `run.bat test` runs every test.

## Build

Needs Rust (stable, MSVC), the Tauri CLI 2, and for Android: JDK 21, Android SDK 36+ and NDK 30
(`ANDROID_HOME`, `NDK_HOME`, `JAVA_HOME` set).

```
cargo tauri build                                   # Windows installer (from app/src-tauri)
cargo tauri android build --apk --target aarch64    # signed APK; needs gen/android/keystore.properties (git-ignored)
```
