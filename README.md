# lockDown

A password, notes and identity vault for Windows and Android, and a test bed for research into stronger
vault security. **Experimental: not audited, don't trust it with anything you can't afford to lose yet.**

## What works today (v0.1)

- Master password → **Argon2id** (1 GiB on desktop, 256 MiB on phones) → HKDF-SHA512 → two layers of encryption
  with separate keys: **XChaCha20-Poly1305** inside **AES-256-GCM-SIV**, plus a key-commitment tag.
- Logins, notes and identities; titles, usernames, URLs and sizes are encrypted too (body padded to size buckets).
- **Encrypted export/import** between devices: an export is a vault file under its own password; importing merges
  (newest edit wins, deletions carry over).
- Secrets aren't sent to the page until revealed. Copying goes straight from Rust to the clipboard, which is
  cleared after 30 s. Auto-lock after 5 min idle or 1 min in the background. Android blocks screenshots.
- No network code. Everything stays on the device. The Android app doesn't even ask for internet access, and is
  excluded from cloud backup and device-to-device transfer.
- Refuses an older copy of the vault file put back in place of the current one (save counter sealed in the vault).

Tests: `cargo test --release -p lockdown-core` (17 attack tests: wrong keys, every flipped byte, truncation,
downgraded settings, export/import merging) and `python tests/e2e_desktop.py` (drives the real desktop window).

## Look

Themed after a 2001 desktop: a start-up screen, a welcome screen to unlock, and an Explorer-style window with a task
pane, notification balloons and an auto-lock countdown in the status bar. The window draws its own title bar.
Controls come from [XP.css](https://github.com/botoxparty/XP.css) (MIT, vendored in `app/ui/vendor/` with its
license); the icons are drawn for lockDown. The redesign followed the checks in
[unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (CC BY 4.0): no emoji, one spacing grid, plain copy.

**Next: Paranoid**, always on for every vault and export: a four-layer cascade (AES-256, XChaCha20, Serpent,
Threefish-1024) with Argon2id plus scrypt and a required key file. Designed, not built yet: see
[PARANOID.md](PARANOID.md).

## Known weaknesses (being worked on, see [RESEARCH.md](RESEARCH.md))

- **Secrets pass through the webview's JavaScript** when typed, revealed or edited. JS strings can't be wiped,
  so they can stay in memory until garbage collection, or longer. Wiping (zeroize) only covers the Rust side.
- **The whole vault is decrypted in memory while unlocked**, not one field at a time.
- **No keylogger defense**: the master password is typed on a normal keyboard.
- **Rollback protection is local only**: an old copy of the vault file is refused, but the save counter it's
  checked against (`vault.seen`) lives in the same folder, so someone who can replace both gets past it.
- **Old data can survive on the disk**: after a password change no *file* opens with the old password, but SSDs
  can keep old blocks.
- The Android APK hasn't been tested on a real phone yet; the export/import file picker is the least certain part.
- The encryption is built from reviewed primitives, but this combination and its code have had no outside review.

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
