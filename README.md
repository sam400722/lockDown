# lockDown

A password, notes and identity vault for Windows, Linux and Android, and a test bed for research into stronger
vault security. **Experimental: not audited, don't trust it with anything you can't afford to lose yet.**

## What works today (v0.4, desktop)

- **Paranoid, always on** ([PARANOID.md](PARANOID.md)): master password **and a key file**. The password goes
  through **Argon2id** (1 GiB) and **scrypt** (512 MiB), both mixed with the key file; every key is derived twice,
  from SHA-2 and from SHA-3. Everything is sealed in four layers of unrelated design, each under its own key:
  **AES-256-GCM-SIV** (from AWS-LC, a separate C library), **XChaCha20-Poly1305**, **Serpent-256** and
  **Threefish-1024**, plus a key commitment and an **HMAC-SHA3-512** over the whole file. Integrity holds if the MAC
  or either AEAD holds (PARANOID.md 8.2). Unlocking takes about 2.3 s on purpose.
- **The key file** is made when the vault is created and must be saved away from the vault (a USB stick is ideal).
  The desktop remembers where it is (path and a one-way fingerprint, never the key) and looks for it on other
  drives if it moved. A second copy can be saved any time. Lose every copy and the vault can't be opened.
- Logins, notes and identities; titles, usernames, URLs and sizes are encrypted too (body padded to size buckets).
- **Encrypted export/import** between devices: an export is sealed like the vault, with its own password and the
  same key file; importing merges (newest edit wins, deletions carry over). Old v0.1 exports still import.
- **Upgrading:** a v0.1 vault opens with its password once, gets a key file, and is re-encrypted; its backup is
  replaced so no copy that opens without the key file is left. A v0.2 vault is re-saved in the v0.3 format on unlock.
- **No password ever reaches the page as text.** Password boxes send each keystroke to Rust and only know how many
  characters they hold; paste is read by Rust; a password you ask to see is drawn by Windows (GDI) and shown as a
  picture. The edit form never receives a saved password (left empty, it keeps it). The key file's contents never
  reach the page either. A memory scan in the end-to-end test checks every process of the app for the test
  passwords after a whole session.
- **Passwords and keys are encrypted in memory while unlocked** (Windows `CryptProtectMemory`, key held by the OS)
  and decrypted one at a time, only while used.
- **Copying** goes straight from Rust to the clipboard, marked so Windows keeps it out of clipboard history and
  cloud sync, and is cleared after 30 s. Auto-lock after 5 min idle or 1 min in the background.
- **Other programs can't read lockDown's memory or inject code into it** (they can only see it running and end it),
  DLLs aren't loaded from the current folder, and the window is **hidden from screenshots and screen sharing**
  (Tools > "Allow screenshots" to turn that off). An administrator can still get past the first.
- **Forgot the password or lost the key file?** "Start over" on the lock screen moves the old vault into
  `old vaults/` (still encrypted) and lets you create a new one.
- No network code. Everything stays on the device.
- Refuses an older copy of the vault file put back in place of the current one: a save counter sealed in the vault
  is checked against records in three places (next to the vault, in a second folder on the PC, and next to the key
  file, usually on the USB stick), so putting back the whole vault folder is caught too.

Tests: `run.bat test`, or separately `cargo test --release -p lockdown-core` (official test vectors for every layer,
layer-ablation tests, the forgery format 3 closes, wrong keys and key files, every flipped byte, rewritten headers,
the v0.1 and v0.2 upgrades, sealed secrets in memory), `cargo test --release -p lockdown` (key file handling,
rollback records, password boxes, drawing a password) and `python tests/e2e_desktop.py` (drives the real window
and ends with the memory scan).

**Linux (new in v0.4):** the same app and vault format, built on WebKitGTK; `./run.sh` to start it, `./run.sh build`
for .deb/.rpm/AppImage packages, `./run.sh test` for the tests (the end-to-end test is Windows-only). What differs
from Windows:

- *Process hardening* is `prctl(PR_SET_DUMPABLE, 0)`: other programs running as you can't ptrace lockDown or read
  `/proc/<pid>/mem`, and no core dump is written. Root can still get in.
- *Secrets in memory* are sealed under a per-process key (not an OS-held one, as on Windows); that key's page is
  locked in RAM, left out of core dumps and wiped on fork.
- *Copying* is marked with KDE's password-manager hint, so Klipper, CopyQ and other managers that honour it keep it
  out of their history; cleared after 30 s as on Windows.
- *Shown passwords* are drawn in Rust with the system's monospace font (DejaVu, Liberation, Noto, or fontconfig's).
- *The key file* is looked for on drives mounted under `/run/media/<you>`, `/media` and `/mnt`.
- *The second rollback record* goes in `~/.local/state/com.sam.lockdown` (the vault is in `~/.local/share/`).
- *No screenshot blocking:* X11 lets any program read the screen, so the switch is hidden.

 the same app and vault format as the desktop. The key file is
picked once with the system file picker (or saved through the save sheet when the vault is made on the phone),
then kept in app storage encrypted under a non-exportable Android Keystore key (StrongBox if the phone has one),
so unlocking on the phone needs only the password. Passwords are copied marked sensitive (hidden in Android 13+'s
clipboard preview) and cleared after 30 s; a shown password is drawn in Rust with the phone's own font;
screenshots are always blocked (`FLAG_SECURE`). Kotlin side: `gen/android/app/src/main/java/com/sam/lockdown/KeyStorePlugin.kt`.

## Look

Themed after a 2001 desktop: a start-up screen, a welcome screen to unlock, and an Explorer-style window with a task
pane, notification balloons and an auto-lock countdown in the status bar. The window draws its own title bar.
Controls come from [XP.css](https://github.com/botoxparty/XP.css) (MIT, vendored in `app/ui/vendor/` with its
license); the icons are drawn for lockDown. The redesign followed the checks in
[unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (CC BY 4.0): no emoji, one spacing grid, plain copy.

## Known weaknesses (being worked on, see [RESEARCH.md](RESEARCH.md))

- **Single keystrokes still pass through the page** one at a time (the browser engine delivers them), and a shown
  password is in the page as pixels while it's shown. Pasting leaves a copy of what was pasted in Windows'
  clipboard buffer in the app's memory until the clipboard changes.
- **Titles, usernames, notes and other non-password fields** are plain in memory (and in the page) while unlocked;
  only passwords and keys are sealed.
- **Copying relies on undocumented behaviour** to wipe the app's own clipboard buffer (Windows keeps its own copy;
  `clipboard_keeps_its_own_copy`, an opt-in test, re-checks it). The clipboard itself is readable by any app for
  the 30 s it holds the password.
- **No keylogger defense**: the master password is typed on a normal keyboard.
- **Rollback protection is files, not hardware**: someone who can put back or delete all three save records
  (including the one on the USB stick) gets an old copy past it; with no record at all, the app only warns.
- **Old data can survive on the disk**: after a password change no *file* opens with the old password, but SSDs
  can keep old blocks.
- The Android APK hasn't been run on a phone or emulator yet. On the phone, the key file passes through the
  Kotlin side (Java strings can't be wiped), and some keyboards may slip a character or word through the page
  before Rust takes it.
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

## Email aliases

Give each site its own address so your real email stays private, like Proton Pass's aliases, but **free, with no
API key, and without lockDown going online**. The **@** switch next to an Email field (a login gets one with
**Add: Email** under its fields) fills in a new address such as `github.k7x2m9@yourname.anonaddy.com`: the site's
name, so you can see who used or sold it, and six random characters, so it can't be guessed. While the switch is on,
only the part before the @ can be edited (any name works there); the domain is fixed so the alias can't break.
Switch it off to edit the whole address. The alias service creates the alias when
the site's first email arrives (the confirmation email included) and forwards it to your real inbox.

One-time setup (Tools pane > **Email aliases**):

1. Make a free account at [addy.io](https://addy.io) (open source) and pick a username.
2. Set your real inbox as the forwarding address; a free [Tuta](https://tuta.com) address works.
3. Check that aliases can be created on the fly (catch-all) for your username domain.
4. Enter that domain, such as `yourname.anonaddy.com`, in lockDown.

Any domain where every address reaches you also works (your own domain with catch-all at SimpleLogin, Tuta or
addy.io, usually a paid plan). The domain is kept inside the encrypted vault and travels with exports. To switch an
alias off, use addy.io's website. addy.io's free plan forwards about 10 MB of mail a month (roughly 140 emails)
and can't reply from an alias; replying, more mail and your own domain start at its $1/month plan.



[`.github/workflows/audit.yml`](.github/workflows/audit.yml) checks every dependency in `Cargo.lock` against the
[RustSec advisory database](https://rustsec.org) on every push and once a day, and opens an issue when the daily run
finds something. It fails on vulnerabilities and yanked versions. Locally: `cargo install cargo-audit --locked`, then
`cargo audit`. Warnings known and accepted for now (none is a vulnerability):

- `glib` 0.18 (unsound iterator lockDown doesn't use) and `proc-macro-error` (unmaintained, compile time only):
  Tauri's GTK bindings on Linux; fixed when Tauri moves to newer gtk-rs.
- `ttf-parser` (unmaintained): through `fontdue`, which draws shown passwords from the system's own font files.
- `chrono` (unmaintained): listed in `Cargo.lock` by `serde_with`, but not compiled into lockDown.



[MIT](LICENSE): use, change and share it freely, including in other projects, as long as the copyright notice comes
along. It comes with no warranty. XP.css, in `app/ui/vendor/`, keeps its own MIT license.
