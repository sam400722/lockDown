# Hardening pass, night of 3–4 December 2026

Branch: `hardening`. Nothing went to `main`. Each fix is its own commit, so you can take any of them on their own
(`git cherry-pick <hash>`), or the whole branch. Everything below was checked in the real app: Linux in a headless
X server (never your screen), Android on the emulator. It wasn't only checked in unit tests.

`7618332` (the 0.4.1 work: recovery words, password re-check, wrong-try wait, signing) is also on this branch and not
on `main` yet. Every commit after it builds on it.

## What changed, by attack surface

| # | Surface | What was done | Commit | How it was checked | Take it? |
|---|---|---|---|---|---|
| 1 | **Files from outside** (vault, export, key file) | Read only if it's an ordinary file, with a size cap (key file 4 KiB, vault 256 MiB, others 1 MiB), so a FIFO or `/dev/zero` can't hang or fill memory. Export and import moved into Rust. The page lost its file read/write permission. Exports never overwrite and always end in `.lockdown`. | `7d2a114` | Unit tests (FIFO, oversize, overwrite). Export and import round-trip in the Linux app and on Android. | Yes |
| 2 | **The page** (script injection) | Content Security Policy tightened (no plugins, base, forms or framing) and Trusted Types: only the icon code may write HTML. | `b09db1e` | On Android (Chromium web view) through DevTools: raw `innerHTML` blocked, other policies blocked, icons still draw. WebKitGTK ignores Trusted Types; the CSP still applies there. | Yes |
| 3 | **Crafted vault header** | The KDF settings in a file now have ceilings: Argon2 ≤ 2 GiB and ≤ 8 passes, memory × passes bounded; scrypt ≤ 1 GiB. Found by the fuzzer: one 50-byte header asked for over 20 s of work, and bigger ones for minutes and all memory. | `c19d0c2` | Unit tests refuse the old maximums. The fuzzer reran 5.3 M inputs on the fixed code with no timeouts. | Yes |
| 4 | **Clipboard** | A copied password is now cleared the moment the vault locks or the app closes, as well as after 30 s. On Linux it's overwritten with empty text instead of "cleared", because the old way crashed the app (see below). | `0364f64` | Linux app: copy, lock, paste gave nothing. The crash sequence no longer crashes. | Yes |
| 5 | **Parsers** (fuzzing) | `core/fuzz`: four targets (vault, export, key file, recovery words) and a seed writer. README "Fuzzing" says how to run it. | `ed6b7db` | 25 min each: key file 554 M runs, recovery words 6.9 M, vault 5.3 M, import 61 k (slow by design: real key derivation). No crashes or panics. One timeout, fixed by #3. | Yes |
| 6 | **Supply chain and install** | Every build uses `--locked` (exactly the audited `Cargo.lock`). New `./run.sh install-system`: a root-owned copy in `/usr/local`, so a program running as you can't quietly swap the app for one that records your password. | `4afde45` | `./run.sh install` tested against a throwaway home folder. `install-system` needs sudo, so I couldn't run it; review that block before using it. | Yes (try `install-system` yourself once) |
| 7 | **Android key file at rest** | The Keystore key that protects the phone's copy of the key file now refuses to work while the phone is locked (`setUnlockedDeviceRequired`). If that blocks an unlock, the app says "Unlock your phone first". | `a10f9a7`, `a163ba0` | Emulator with a PIN: phone locked → Keystore said `DEVICE_LOCKED` and the app showed the message. Phone unlocked → vault opened. The PIN was removed afterwards. | Yes |
| 8 | **Auto-lock** | Rust now keeps its own idle deadline (15 s after the page's) and locks by itself. Android pauses a background app's page, and a hung page runs nothing, so before this the vault could stay open in memory. | `35510fa` | Emulator: with every page timer stopped, Rust locked at about 80 s and refused `list_items` afterwards. Tapping every 50 s for 6.5 min never locked early. | Yes |
| 9 | **Sleep and hibernation (Linux)** | Locks before suspend or hibernate (a hibernation image is all of RAM on disk) and when the session locks, through logind. Holds a short "delay" so the lock finishes first. | `8334661` | Signals sent to a private D-Bus in the test app: both locked it. On the real system bus, `systemd-inhibit --list` showed lockDown's delay. | Yes |
| 10 | **Leaking your user name in packages** | Release binaries contained your home folder path 301 times (`/home/<you>/...` in panic messages). Release builds now map those paths to `~` and `.`. | `a29c5c6` | Release build with the new settings: 301 → 1. The one left is the app folder, which Tauri's own code generation writes in, out of reach of the compiler's path mapping. Windows: only applied if your user folder name has no space. | Yes |

## Added the next day: Wycheproof

`core/tests/wycheproof.rs` runs [Project Wycheproof](https://github.com/C2SP/wycheproof)'s test cases against the
exact library types lockDown's encryption uses. All 1,150 pass:

| Building block | Where lockDown uses it | Passed |
|---|---|---|
| AES-GCM-SIV, aws-lc-rs | layer 1 of the seal | 202/202 |
| AES-GCM-SIV, RustCrypto | the standard vault's outer layer | 202/202 |
| XChaCha20-Poly1305 | layer 2; the standard vault's inner layer; memory sealing | 315/315 |
| HMAC-SHA3-512 | the seal's outer MAC | 174/174 |
| HMAC-SHA-512 | the seal's key commitment | 174/174 |
| HKDF-SHA-512 | key derivation | 83/83 |

To check the test isn't empty, I corrupted one expected answer in two of the files, and the run failed on exactly
those. Not in Wycheproof: Serpent and Threefish (already checked against published vectors), Argon2id and scrypt.

## A bug found along the way

**Linux: pasting into lockDown after its clipboard was cleared crashed the app (segfault).** `arboard`'s `clear()`
left an X11 selection with no data behind it, and WebKitGTK crashed reading it. I reproduced it with the new
clear-on-lock, then built `main` on its own and confirmed it there too: copy a field, wait for the 30-second
clear, paste into lockDown's search box, and the app dies (exit 139). So **0.4.0 and `main` have this bug today**.
#4 fixes it.

## Looked at, deliberately not changed

- **Tauri's isolation pattern** (a sandboxed iframe that checks every command). It guards against a hostile
  dependency in the page's JavaScript. lockDown's page has no dependencies (plain JS, nothing from npm), and the
  commands already check what they're given in Rust, so it would add complexity without closing a real gap.
- **Sealing item titles and notes in memory**, as passwords are. Every list, search and redraw would have to unseal
  them, and the page needs them as plain text to show them anyway. That's a high cost for partial protection.
  Passwords and the key stay sealed.
- **The key file passing through Kotlin on Android.** The plaintext has to leave the Keystore into app memory in
  any design. The byte arrays are already zeroed. Locking the key to an unlocked phone (#7) was the useful step here.
- **The wrong-try wait can be reset by deleting `attempts.json`.** That's true, but someone who can delete your
  files can also copy the vault and guess offline, where the key derivation cost is what slows them down. The wait
  is for someone at the keyboard.
- **Screen capture on Linux.** X11 can't block it. Wayland already asks you first. Windows already blocks it.
- **Windows: lock before sleep.** Done later on Windows (`sleep_windows.rs`): it locks on sleep, hibernation and screen lock. Owner-only files and the all-users installer were added there too. Original note: not done. It needs a window-message hook I can't test without Windows. The
  page's wall-clock check still locks on wake if the time ran out.
- **Code-signing Windows and Android installers, and in-app updates.** Signing needs a certificate you'd buy or
  choose. In-app updates would need network code, which the app deliberately doesn't have. The minisign signatures
  cover the Linux packages.

## Supply-chain audit today

`cargo audit`: no vulnerabilities. Four warnings, all through Tauri or the font crate: chrono, proc-macro-error,
ttf-parser (unmaintained), and glib 0.18 (unsound, in an iterator lockDown never uses). The daily CI audit already
reports these.

## Still yours to do

- Pick which commits go to `main`.
- `./run.sh sign` on rebuilt 0.4.1 packages, then tell me before a release goes up.

## The Windows-written Linux code, tested on Linux (5 December 2026)

The Linux parts of the 4 December follow-up and of the 5 December audit ([AUDIT-2026-12-05.md](AUDIT-2026-12-05.md))
were written on Windows and had never been compiled or run on Linux. They now have been, on Arch (Wayland session,
WebKitGTK 4.1), with the release build and the built AppImage, in a headless X server and a private headless
Wayland session. This was done by Claude Fable 5.2.

| What | Result | How it was checked |
|---|---|---|
| It builds | **Passes** | `./run.sh build` makes the .deb, .rpm and AppImage. All 97 unit tests and the 1,150 Wycheproof cases pass |
| The page still loads (stricter address check) | **Passes** | Release build and AppImage both show the lock screen. A real unlock with a key file works |
| Start-up variables are dropped | **Passes** | Started with the WebKit inspector variables, `GTK_MODULES`, `GTK_DEBUG=interactive`, a `JSC_` option, `GTK_PATH`, `GIO_EXTRA_MODULES`, `GCONV_PATH=/tmp/..` and `LIBGL_DRIVERS_PATH=/tmp/..`: none reached the web processes, nothing listened on the inspector ports, no GTK inspector opened |
| Root-owned driver paths are kept | **Passes** | `LIBVA_DRIVERS_PATH=/usr/lib/dri` stayed. The window drew either way |
| `LD_PRELOAD` means a fresh start | **Passes** | A harmless preloaded library: gone from every process after the restart, no warning. A hostile one that hooks `exec` to put itself back: the red lock-screen warning shows, and there's no restart loop |
| No core file from the web process | **Passes** | Core-file limit is 0 in lockDown, the web process and the network process |
| X11 warning | **Passes** on X11 | Shows with `GDK_BACKEND=x11`. "Don't show this again" hides it and it stays hidden after a restart. On Wayland the release build runs as a pure Wayland client (no `DISPLAY`); the decision itself is covered by the unit test, but the page couldn't be photographed there (no Wayland screenshot tool installed) |
| The AppImage still starts | **Passes, after a fix** | See below |
| `check-update.sh` | **Passes** | Older, newer and missing versions; reads `--version` from the real binary; asks GitHub |
| `verify-download.sh` | **Passes** | 11 cases with a throwaway key, through minisign and through the OpenSSL fallback: genuine (both signature kinds), renamed, changed file, changed comment, wrong key. Both scripts are inside the .deb (`/usr/lib/lockDown/`) |

### Two bugs this found, both fixed

1. **After the `LD_PRELOAD` restart the process was called `exe`**, not `lockdown` (in `ps`, system monitors and
   `pkill`), because it restarts through `/proc/self/exe`. It now puts its own name back.
2. **An AppImage started with any `LD_LIBRARY_PATH` already set lost its own libraries.** The AppImage launcher puts
   its folders in front of whatever was set before, and the filter dropped the whole variable for one foreign entry.
   On the test machine it then loaded 175 system libraries and 5 of its own, and only started because WebKitGTK
   happened to be installed. Lists are now filtered entry by entry: the AppImage's own folders stay, foreign and
   empty entries go. After the fix: 139 of its own libraries, with or without a foreign `LD_LIBRARY_PATH`.

   The launcher's list also ends in `:`, an empty entry, which the system loader reads as "the current folder". That
   isn't a hole today (the launcher changes into its own read-only mount first, checked with a planted library),
   but it's stripped now too.

### Still needs you

- **The `ptrace_scope` note.** This machine has it at 1, where the note correctly doesn't show. Seeing it show needs
  `sudo sysctl kernel.yama.ptrace_scope=0`, then start lockDown, then set it back to 1.
- **A key file on a USB stick.** Unlocking with a key file on the disk works; a real stick wasn't plugged in.
- **The X11 warning on your Wayland desktop.** Open lockDown normally: there should be no yellow X11 note.
