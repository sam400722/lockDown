# lockDown

A password, notes and identity vault for Windows, Linux and Android, and a test bed for research into stronger
vault security. **Experimental: not audited, don't trust it with anything you can't afford to lose yet.**

**Made with AI**

![The lockDown vault on Windows: a task pane on the left, the item list in the middle and a login on the right](docs/screenshots/vault.png)

More in [Look](#look).

## Install

Download from [Releases](https://github.com/sam400722/lockDown/releases). From v0.5.0, check the download first
(see [Verifying a download](#verifying-a-download)).

| System | Latest | File | How |
|---|---|---|---|
| Debian, Ubuntu, Mint | 0.5.0 | `lockDown_0.5.0_amd64.deb` | `sudo apt install ./lockDown_0.5.0_amd64.deb` |
| Fedora, openSUSE | 0.5.0 | `lockDown-0.5.0-1.x86_64.rpm` | `sudo dnf install ./lockDown-0.5.0-1.x86_64.rpm` |
| Any Linux (Arch too) | 0.5.0 | `lockDown_0.5.0_amd64.AppImage` | `chmod +x lockDown_0.5.0_amd64.AppImage`, then run it |
| Windows 10/11 | 0.5.0 | `lockDown_0.5.0_x64-setup.exe` | Run it. It isn't code-signed, so SmartScreen warns: *More info > Run anyway* |
| Android 7+ | 0.5.0 | `lockdown-0.5.0.apk` | Open it on the phone and allow installing from that app. Not yet tested on a real phone |

There's no macOS build. Vaults move between systems with **Export** / **Import**, or by copying the vault and the key file.

### From source

You need [Rust](https://rustup.rs) (stable) on every system.

**Linux:** WebKitGTK 4.1 and build tools:

```
sudo pacman -S --needed webkit2gtk-4.1 base-devel libappindicator-gtk3 librsvg                      # Arch
sudo apt install libwebkit2gtk-4.1-dev build-essential libssl-dev libayatana-appindicator3-dev librsvg2-dev  # Debian/Ubuntu
sudo dnf install webkit2gtk4.1-devel openssl-devel libappindicator-gtk3-devel librsvg2-devel          # Fedora
```

Then from the repo folder:

```
./run.sh            # open the app
./run.sh install    # add it to your applications menu (~/.local/bin); run again after pulling updates
./run.sh install-system   # the same, but in /usr/local and owned by root (asks for sudo): safer, see below
./run.sh build      # .deb, .rpm and AppImage (needs: cargo install tauri-cli --version "^2" --locked)
./run.sh test       # the tests
```

Builds use `--locked`: exactly the dependency versions in `Cargo.lock`, the ones the daily audit checks.

`install` puts the app where any program running as you can replace it, with a copy that looks the same and records
your password. `install-system` (and the .deb and .rpm) put it where only root can change it. It doesn't stop
everything a program running as you could do (it could still add its own launcher to your menu), but it closes the
quiet swap of the app itself.

**Windows:** Rust with the MSVC toolchain (Visual Studio Build Tools, "Desktop development with C++"). WebView2
comes with Windows 10/11. Double-click `run.bat`, or from a terminal `run.bat` (open), `run.bat build` (installer),
`run.bat test`.

The installer asks whether to install for you only or for all users. **For all users** (needs administrator) puts
lockDown in Program Files, where a program running as you can't swap it for a copy that records your password.
That's the same reason as `install-system` on Linux. For you only, it goes in your own AppData, where it can be swapped.

**Android:** see [Build](#build) (JDK 21, Android SDK 36+, NDK 30, Tauri CLI 2).

## What works today (v0.5, desktop)

- **Paranoid, always on** ([PARANOID.md](PARANOID.md)): master password **and a key file**. The password goes
  through **Argon2id** (1 GiB) and **scrypt** (512 MiB), both mixed with the key file; every key is derived twice,
  from SHA-2 and from SHA-3. Everything is sealed in four layers of unrelated design, each under its own key:
  **AES-256-GCM-SIV** (from AWS-LC, a separate C library), **XChaCha20-Poly1305**, **Serpent-256** and
  **Threefish-1024**, plus a key commitment and an **HMAC-SHA3-512** over everything. Integrity holds if the MAC
  or either AEAD holds (PARANOID.md 8.2). Unlocking takes about 2.3 s on purpose.
- **The key file** is made when the vault is created and must be saved away from the vault (a USB stick is ideal).
  The desktop remembers where it is (path and a one-way fingerprint, never the key) and looks for it on other
  drives if it moved. A second copy can be saved any time (after typing the master password again), and it can be
  written on paper as 24 [recovery words](#recovery-words). Lose every copy and the words, and the vault can't be
  opened.
- **Wrong tries slow down**: after 3 wrong master passwords in a row, each further try waits 10 seconds (kept on
  disk, so restarting the app doesn't reset it; enforced in Rust, not the page). This only slows guessing in the
  app; a copied vault is guessed outside it, where the 1 GiB Argon2id + scrypt cost per guess is what protects it.
- **A decoy password** (Security > Decoy password), for when someone forces you to unlock lockDown. It opens a
  second, separate vault in the same file, which you fill with a few believable logins. Give it under pressure and
  only the decoy is seen. A file with a decoy looks exactly like one without: same size, same layout, nothing
  readable. The honest limits are in [PARANOID.md](PARANOID.md) 7.6; the main one is that someone with several
  copies of the file from different times can see which part of it changes.
- **Bait files** (Security > Bait files, Windows and Linux, off until you turn them on): fake password files left in
  Documents and Downloads, where password stealers look. lockDown never opens them. If another program does,
  lockDown locks and its lock screen warns that the computer might be compromised. When it can tell, it names the
  program, says whether it's in a folder only an administrator can write to, and lists the internet addresses it's
  connected to (read from the system's own table; lockDown never goes online). On Windows, an optional one-time
  administrator setup has Windows log the program every time, even with lockDown closed. Limits are in
  [PARANOID.md](PARANOID.md) 7.7.
- Logins, notes and identities; titles, usernames, URLs and sizes are encrypted too (body padded to size buckets).
- **Encrypted export/import** between devices: an export is sealed like the vault, with its own password and the
  same key file; importing merges (newest edit wins, deletions carry over). Old v0.1 exports still import.
- **Upgrading:** a v0.1 vault opens with its password once, gets a key file, and is re-encrypted; its backup is
  replaced so no copy that opens without the key file is left. A v0.2 to v0.4 vault is re-saved in the v0.5 format
  (with room for a decoy) on unlock.
- **No password ever reaches the page as text.** Password boxes send each keystroke to Rust and only know how many
  characters they hold; paste is read by Rust; a password you ask to see is drawn by Windows (GDI) and shown as a
  picture. The edit form never receives a saved password (left empty, it keeps it). The key file's contents never
  reach the page either. A memory scan in the end-to-end test checks every process of the app for the test
  passwords after a whole session.
- **Passwords and keys are encrypted in memory while unlocked** (Windows `CryptProtectMemory`, key held by the OS)
  and decrypted one at a time, only while used.
- **Copying** goes straight from Rust to the clipboard, marked so Windows keeps it out of clipboard history and
  cloud sync, and is cleared after 30 s, or at once when the vault locks or the app closes. Auto-lock after 5 min
  idle or 1 min in the background, kept by Rust too, so it still happens if the page's timers stop (a phone app in
  the background, a hung page). It also **locks before sleep or hibernation and when you lock the screen**
  (Win+L): a hibernation file is all of RAM on disk.
- **Everything lockDown writes is yours alone:** the vault, its records and settings, and exports and key files
  wherever you save them, get an access list with only your account on it (Windows), or mode 0600 (Linux). Other
  accounts on the PC can't read them. A FAT-formatted USB stick has no permissions to set.
- **Other programs can't read lockDown's memory or inject code into it** (they can only see it running and end it).
  That covers WebView2's processes too, where the page with your titles, usernames and notes lives. Windows' exploit
  mitigations are on: only Microsoft-signed DLLs load, with no global hooks or AppInit DLLs and nothing from PATH
  folders, the current folder or lockDown's own folder. Crash reports leave the memory out. Environment variables
  can't open a DevTools port into the page. Their threads can't be opened either, so a program can't take one over
  to run code inside lockDown. The page runs in WebView2's private mode, which keeps nothing on disk for another
  program to change before the next start. An administrator can still get past all this.
- The window is **hidden from screenshots and screen sharing** while locked, and while unlocked unless you allow it
  (Security > "Allow screenshots"). That choice is kept inside the encrypted vault, so another program can't switch
  it off by editing a settings file.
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
- *Locks before sleep and hibernation,* and when the session locks, through logind (systemd or elogind): a
  hibernation image is all of RAM on disk, so the vault is locked before it's written. Without logind the
  other auto-locks still apply.
- *X11 warning:* on X11, including apps forced onto XWayland, any program can read every keystroke, your master
  password included. The lock screen says so whenever lockDown runs there. Use a Wayland session if your desktop
  offers one: Wayland keeps apps from reading each other's keys.
- *Start-up environment:* release builds drop the variables that would open WebKitGTK's remote inspector into the
  page, switch off its web sandbox, or load other code through GTK, GIO, GStreamer, gdk-pixbuf, the C library's
  converters or a graphics driver path (an AppImage keeps its own library paths, and driver paths in folders only
  root can write to stay). If `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` is set, lockDown starts itself again
  without them. If a preloaded library is still there afterwards, the lock screen warns not to unlock.
- *The web process* can't be protected by the app on Linux: `PR_SET_DUMPABLE` doesn't carry over to it. Where the
  kernel's Yama `ptrace_scope` is 0 (Fedora, Debian and others), any program running as you can read it, so the lock
  screen says how to set it to 1. Ubuntu and Arch already use 1. Core files are switched off for it, so a crash
  doesn't write the page to disk.
- *No screenshot blocking:* X11 lets any program read the screen, so the switch is hidden. On Wayland, screen capture
  already asks you first (a portal), so there's nothing for lockDown to add.

**Android (new in v0.3):** the same app and vault format as the desktop.
- *The key file* is picked once with the system file picker (or saved through the save sheet when the vault is made
  on the phone), then kept in app storage encrypted under a non-exportable Android Keystore key (StrongBox if the
  phone has one) that refuses to work while the phone is locked, so unlocking on the phone needs only the password.
- *Copying* is marked sensitive (hidden in Android 13+'s clipboard preview) and cleared after 30 s.
- *Shown passwords* are drawn in Rust with the phone's own font.
- *Screenshots* are always blocked (`FLAG_SECURE`), which also blanks the recent-apps preview.
- *Locks when the screen goes off* or the phone locks, within a second, as well as after 5 min idle or 1 min in
  the background.
- *Accessibility malware,* Android's usual keylogger: on Android 14+ the window is marked data-sensitive, so
  accessibility services that aren't real accessibility tools (screen readers, switch access) can't read it or
  what's typed. Older versions can't keep them out, so the lock screen names any that are on.
- *Overlays:* on Android 12+ other apps' floating windows are hidden while lockDown is in front; on every version
  taps that arrive while another app covers it are ignored (tapjacking).
- *No backups and no network:* cloud backup and device-to-device transfer are off, and the `INTERNET` permission is
  removed.

Kotlin side: `gen/android/app/src/main/java/com/sam/lockdown/` (`KeyStorePlugin.kt`, `MainActivity.kt`).

## Look

Themed after a 2001 desktop: a start-up screen, a welcome screen to unlock, and an Explorer-style window with a task
pane, notification balloons and an auto-lock countdown in the status bar. The window draws its own title bar.
Controls come from [XP.css](https://github.com/botoxparty/XP.css) (MIT, vendored in `app/ui/vendor/` with its
license); the icons are drawn for lockDown. The redesign followed the checks in
[unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (CC BY 4.0): no emoji, one spacing grid, plain copy.

These screenshots are from Windows. Everything in them comes from a throwaway demo vault: names, passwords and
recovery words are made up and open nothing.

| | |
|---|---|
| ![Lock screen: master password, with the key file found](docs/screenshots/unlock.png) **Unlocking.** The master password, plus the key file, found by itself. | ![Creating a vault: choose a master password and type it twice](docs/screenshots/create.png) **A new vault.** The master password, typed twice. |
| ![The key file step: save it somewhere that isn't this computer's lockDown folder](docs/screenshots/key-file.png) **The key file.** It's saved off the PC, ideally on a USB stick. | ![24 numbered recovery words](docs/screenshots/recovery-words.png) **Recovery words.** The key file as 24 words on paper. |
| ![A login with its password shown](docs/screenshots/password-shown.png) **A password shown.** Rust draws it as a picture, so the page never holds the text. | ![Editing a login: fields with drag grips, remove buttons and Add buttons](docs/screenshots/edit.png) **Editing.** Drag fields to reorder them. |
| ![The password generator: a 24-character password, a length slider and a symbols checkbox](docs/screenshots/generator.png) **Generator.** Length and symbols. | |

To make them again after a change to the look: `cargo build -p lockdown`, then `python tests/screenshots.py`. It uses a demo vault in a temporary folder, and DevTools captures the page itself, not your screen.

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

See [From source](#from-source): `run.bat` on Windows, `./run.sh` on Linux. With the Tauri CLI installed, both open
the app in dev mode, which reloads when the interface files change.

## Build

Needs Rust (stable, MSVC), the Tauri CLI 2, and for Android: JDK 21, Android SDK 36+ and NDK 30
(`ANDROID_HOME`, `NDK_HOME`, `JAVA_HOME` set).

```
cargo tauri build                                   # from app/src-tauri: Windows installer, or on Linux .deb/.rpm/AppImage
cargo tauri android build --apk --target aarch64    # signed APK; needs gen/android/keystore.properties (git-ignored)
```

## Fuzzing

`core/fuzz` throws random and mutated bytes at every reader of untrusted input: a vault file (`open_vault`), an
export (`import`), a key file (`key_file`) and typed recovery words (`recovery_words`). Needs nightly Rust and
`cargo install cargo-fuzz`:

```
cd core/fuzz
cargo +nightly run --release --bin seeds   # once: writes a real vault, export and key file into corpus/
cargo +nightly fuzz run open_vault -- -max_total_time=1500 -timeout=20
```

A crash, a panic, or one input taking over 20 s is a failure. The 20 s check found that a crafted header could ask
for minutes of key derivation, which is why the KDF settings now have ceilings (PARANOID.md).

## Recovery words

The key file can also be written on paper: **Recovery words** (sidebar or Tools; also offered right after
creating a vault) shows it as 24 words, after you type the master password again. **Save a copy of the key file**
asks for it too, so someone at your unlocked computer can't take the key file either way. If every copy of the key file is lost, **Use recovery words** on the lock screen (or
the *Forgot your password or lost the key file?* link) rebuilds an identical key file from them; the master
password is still needed to unlock. So the sheet of words alone opens nothing, and a forgotten password still can't
be recovered: that's deliberate.

- The encoding is standard [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki): the 2048-word
  English list (`core/src/bip39_english.txt`, unchanged) and an 8-bit checksum, so a mistyped or swapped word is
  caught. The first four letters of each word are enough, and capitals, commas and numbering don't matter.
- The words never reach the page as text: they're shown as pictures drawn by Rust and typed into a password box
  whose characters stay in Rust, like passwords.
- On a computer that has opened the vault before, words for a different key file are refused before anything is
  written.

## Checking for updates

lockDown never goes online, so it can't tell you about a new version itself. A small script does, only when you run
it: it asks GitHub for the list of releases and compares the newest version number with yours. It downloads and
installs nothing. From v0.5.0 the installers include it, and each release has it as a download too.

- **Windows:** `powershell -ExecutionPolicy Bypass -File check-update.ps1` (in the folder lockDown is installed in)
- **Linux:** `sh /usr/lib/lockDown/check-update.sh`, or `sh check-update.sh ~/path/to/lockDown.AppImage`
- **Android:** compare *Settings > Apps > lockDown* with the [Releases](https://github.com/sam400722/lockDown/releases) page.

## Verifying a download

Releases from v0.5.0 on are signed with [minisign](https://jedisct1.github.io/minisign/). Each package has a
`.minisig` file next to it. The signing key never touches GitHub, so a release swapped by someone who got into the
GitHub account won't pass this check. The public key (also in [`minisign.pub`](minisign.pub)):

```
RWS2MZMMrRBPYlJ+jpM23W2Loiwi1Vwia2CaHzCmglsLX4AmWAv2GbaT
```

**The easy way:** download the package, its `.minisig`, and the verify script from the same release into one folder:

- **Windows:** double-click `verify-download.cmd`. It checks the newest lockDown download in its folder or in
  Downloads, or drag a file onto it. Nothing to install: the signature check is built into the script.
- **Linux:** `sh verify-download.sh` (or `sh verify-download.sh <file>`). Uses minisign if you have it, otherwise
  OpenSSL 3.

It says **OK** or **NOT OK**. A script downloaded next to a swapped release could be swapped too, so from v0.5.0 the
installers also put a copy beside lockDown (the install folder on Windows, `/usr/lib/lockDown/` on Linux): once you
have a genuine lockDown, check later downloads with that copy.

**By hand,** with minisign installed:

```
minisign -Vm lockDown_0.5.0_amd64.AppImage -P RWS2MZMMrRBPYlJ+jpM23W2Loiwi1Vwia2CaHzCmglsLX4AmWAv2GbaT
```

`Signature and comment signature verified` means it's genuine; anything else means don't run it. This key will
not change: a release signed with a different one is not from this project. (Install minisign with
`pacman -S minisign`, `apt install minisign` or `dnf install minisign`.)

## Email aliases

Give each site its own address so your real email stays private, like Proton Pass's aliases, but **free, with no
API key, and without lockDown going online**. The **@** switch next to an Email field (a login gets one with
**Add: Email** under its fields) fills in a new address such as `k7x2m9qp4t@yourname.anonaddy.com`: ten random
characters, so it can't be guessed and says nothing about the site. While the switch is on, only the part before the
@ can be edited (rename it to anything, such as `shop.k7x2`); the domain is fixed so the alias can't break.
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
