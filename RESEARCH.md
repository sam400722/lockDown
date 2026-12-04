# lockDown research plan

lockDown is also a test bed. These are the areas we're going to explore, with an honest note on what's achievable
for each. Every experiment gets the same treatment: measure before and after, write down what worked and what
didn't, and keep the attack tests passing.

---

## 1. The Paranoid protocol

**Idea:** a layered encryption protocol where every step is unrelated to the others: different math families,
designers, keys and implementations. No single tool or breakthrough gets an attacker through all of it.

**Planned stages**

| Stage | Choice | Hedges against |
|---|---|---|
| Password → key | Argon2id **and** scrypt, run one after the other | A weakness in one memory-hard design |
| Key splitting | HKDF-SHA512 combined with HKDF-SHA3-512 (outputs combined) | A break of SHA-2 or of SHA-3 (Keccak) |
| Layer 1 | XChaCha20 (ARX, Bernstein) | |
| Layer 2 | AES-256 (SPN, Daemen–Rijmen / NIST) | |
| Layer 3 | Serpent-256 (32 rounds, Anderson–Biham–Knudsen) | A cryptanalytic break of any one or three of these |
| Layer 4 | Threefish-1024 (large-block ARX, Schneier et al.) | ...and Grover's algorithm: a 1024-bit key keeps 512-bit strength |
| Tamper check | Per-layer tags + KMAC/HMAC-SHA3-512 over the whole message | Forgery |
| Second factor | Key file, required, exports included; Android keeps it encrypted under Keystore (StrongBox) | Password guessing |
| Experimental | **LD-1**, our own mixing layer, outermost | Research only: provably adds no weakness, provably adds no strength |

**What we have to deliver**
- [x] [`PARANOID.md`](PARANOID.md) (draft 4, 2026-11-30; always on): an exact spec, with the rules for independent keys and nonces and the reasoning for the layer order.
  Maurer–Massey (1993) showed that in some models a cascade is only as strong as its *first* cipher, so order matters.
- A written security argument: a reduction showing confidentiality holds if **any one** layer and either hash
  family holds (IND-CPA, independent keys). Chosen-ciphertext security doesn't automatically carry through
  composition (Dodis–Katz 2005), so that needs its own argument.
- Implementation using different crates/authors where possible, plus the existing attack tests run against every layer.
- LD-1 evaluated honestly: SAT/MILP differential and linear trail search, and Gohr-style (CRYPTO 2019) neural
  distinguishers on reduced rounds. We publish the results either way.

**Single points of failure diversity can't remove:** the key derivation step, the password, the OS random number
generator, the device itself (malware, memory), and mistakes in the protocol's own composition. Paranoid's claim is
limited to: *breaking the encryption needs independent breakthroughs against unrelated designs.*

---

## 2. Defenses against memory inspection

**Threat:** malware, a debugger, a memory dump, the swap file or hibernation file reading secrets while the vault is
unlocked.

**Honest limit:** an attacker with administrator/root or kernel access can read any process's memory while it runs.
The goal is to shrink **what** is in memory, **for how long**, and **where**, not to make it impossible.

**To explore**
- [x] Move all secret entry and display out of the webview's JavaScript. **Done (v0.3)**, `app/src-tauri/src/secure.rs`:
      password boxes forward each keystroke to a Rust buffer (reserved up front, so it never moves) and know only
      the length; paste is read by Rust; commands take a slot name; a shown password is drawn with GDI and sent as
      a coverage bitmap for a canvas; the generator fills a slot and previews it the same way; copying writes the
      clipboard with Win32, excluded from history and cloud clipboard, cleared by sequence number. Left: single
      keystrokes pass through the renderer, and pixels while shown.
- [x] Keep the vault **encrypted in RAM** and decrypt one field only when it's used, then wipe it. **Done (v0.3)**
      for passwords and keys (`core/src/memory.rs`): on Windows `CryptProtectMemory` (same-process; the key is held
      by the OS, so dumps, pagefile and hibernation see ciphertext); elsewhere a per-process XChaCha20 key, which is
      weaker. Not covered: non-secret fields (titles, usernames, notes), and serde's scratch buffers while opening
      or saving.
- [ ] Lock key pages in RAM so they never reach swap or hibernation (`VirtualLock` / `mlock`), with guard pages
      around them (`memsec`, `secrecy` crates).
- [ ] Hardware-held keys: TPM on Windows; Android Keystore / StrongBox, so the key-wrapping key never sits in app memory.
- [ ] Process hardening: Windows process mitigation policies, denying debugger attach where the OS allows it.
      Anti-debug tricks can be bypassed easily, so they're defense in depth, not a defense.
- [x] Measure it: dump our own process memory during a test session and search it for known test secrets.
      **Done (v0.3)**: the end-to-end test reads every committed page of the app and of each WebView2 process after
      a whole session and searches for the master and item passwords (UTF-8 and UTF-16). It found three real leaks
      on the way, all fixed: the vault JSON written into a growing buffer, layer 1 appending its tag to a full
      buffer (both left the whole plaintext body in freed memory on every save), and Windows freeing our clipboard
      buffer unwiped.

---

## 3. Defenses against keyloggers

**Threat:** software recording the master password as it's typed. Anti-keylogger tools (keystroke-encryption tools
like KeyScrambler, and others) show partial defenses are possible.

**Honest limit:** user-mode defenses stop user-mode keyloggers (keyboard hooks, `GetAsyncKeyState` polling, raw
input). A kernel-level keylogger or a compromised keyboard driver sees keys before any app does. The strongest
defense is **not typing the secret at all**.

**To explore**
- [ ] Unlock without typing: Windows Hello / TPM, a FIDO2 security key (hmac-secret extension), fingerprint on
      Android. The password remains as a fallback.
- [ ] A randomized on-screen keypad for the master password (defeats keystroke loggers). Pair it with screen-capture
      blocking (**done on Windows, v0.3**, see 4; `FLAG_SECURE` on Android, already on).
- [x] Keystroke noise: researched, **not doing it**. The open-source anti-keylogger KeyloggerBlocker (GPL-3.0) blocks
      nothing: after each key it moves focus to a decoy window and types 3-6 random keys there, so a logger records
      junk mixed in; raw-input, polling and driver loggers aren't affected and focus-switching misfires. Ghostpress
      and KeyScrambler are closed. The key file already makes a logged password useless alone.
- [ ] Secure desktop for the master password (KeePass and 1Password do it: `CreateDesktop`/`SwitchDesktop`, as UAC).
      Most keyloggers only watch the normal desktop, but a logger can attach to every new desktop (Trustwave
      TWSL2014-012; 1Password now scans it for unexpected processes), KeePass keeps it off by default for IME and
      compatibility problems, and it needs a native password box instead of the page. Later, if at all.
- [ ] Android keyboards are the main keylogger risk on phones: an in-app keypad, plus `IME_FLAG_NO_PERSONALIZED_LEARNING`
      and no-suggestion flags so the system keyboard doesn't learn or store the password.
- [ ] Split entry: part typed, part clicked or picked, so no single channel has the whole password.
- [ ] Test it: run known open-source keylogger techniques against our own app in a VM and record which ones it beats.

---

## 4. No plaintext where it can be grabbed

**Goal:** plaintext secrets never on disk, never in swap, never on the network, never in long-lived memory.

**Honest limit:** "absolutely no plaintext in memory" can't be fully achieved. The CPU has to handle plaintext in
registers and RAM to show a password or type it into another app, and a displayed password is in the screen buffer.
What's achievable is that plaintext exists **only briefly, only in protected memory, and only when the user
asks for it**.

**To explore**
- [x] Disk: only encrypted vault files and exports are written (done; `nothing_readable_in_the_file` test).
- [x] Network: lockDown has no network code; the page's CSP only allows the app's own IPC.
- [ ] Remove the `INTERNET` permission from the Android app (Tauri's template adds it), so the OS itself forbids
      network access. Confirm the app still works without it.
- [ ] Swap/hibernation: locked pages (see 2).
- [x] Screen capture: **done on Windows (v0.3)**, `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`: screenshots,
      recording and screen sharing see a black window. On by default; Tools > "Allow screenshots" turns it off.
- [ ] Clipboard: shorter clear time, Android's `EXTRA_IS_SENSITIVE` flag so the clipboard preview hides it,
      Windows clipboard-history exclusion (`ExcludeClipboardContentFromMonitorProcessing`).
- [ ] IPC: no secret crosses Rust → JS in plain form (see 2). Measure it by logging every IPC payload in a test build
      and checking for test secrets.
- [ ] Future sync/sharing: only post-quantum hybrid encryption (X25519 + ML-KEM + Classic McEliece), so nothing
      readable ever travels.

---

## 5. Timing attacks and the other usual suspects

What attackers commonly try against a vault, and where lockDown stands. Each one needs a test or a measurement.

| Attack | Where we stand / what to do |
|---|---|
| **Timing and other side channels** (measuring how long operations take, cache behaviour, power) | Key-commitment check uses a constant-time compare (`subtle`); AES uses AES-NI or RustCrypto's constant-time software path. To do: confirm every Paranoid layer's crate is constant-time (Serpent and Threefish in particular), check that wrong-password and tampered-file paths don't take measurably different time, run `dudect`-style statistical timing tests on seal/open. |
| **Offline password cracking** (stealing the file and guessing) | Argon2id 1 GiB per guess. To do: key file / hardware key (sections 1 and 3), and publish a cost-per-guess benchmark on GPUs. |
| **Malicious or corrupted files** (crafted input to crash or exploit the parser) | Parser bounds every length, and Argon2 settings are capped. To do: `cargo-fuzz` the parser and import path. |
| **Rollback** (swapping in an older copy of the vault file) | **Mostly defended (v0.3):** a save counter sealed inside the vault, checked on unlock against the highest of three records of the newest save seen: `vault.seen` next to the vault (v0.1.2), `vaults.seen` in the local (non-roaming) app data, and `<key file>.ldseen` next to the key file, usually on the USB stick. Restoring or syncing the vault folder alone is caught (unit + end-to-end tests). With no record at all of a vault saved before, the app warns but opens it (it may just have moved to this PC). **Limit:** someone who can put back or delete all three, the USB stick's included, gets past it. To do: keep the counter in hardware (TPM NV counter on Windows, rollback-resistant Android Keystore key). |
| **Old password still works on the backup** | **Fixed (v0.1.2):** after a password change the backup is replaced with a copy of the new file, so no file opens with the old password (tested). **Limit:** SSDs and file systems can keep the old blocks; overwriting a file doesn't erase them, and nothing an app does can promise that. |
| **Cloud and OS backups** | Android auto-backup could copy the vault file off the phone (encrypted, but an offline-cracking target). To do: `allowBackup="false"` and exclusion rules. |
| **Crash dumps / hibernation** | Windows crash reports leave lockDown's heap out (`WerSetFlags(NOHEAP)`), and other programs, crash handlers included, can't open WebView2's processes to dump them. The desktop locks before sleep or hibernation. To do: locked pages (section 2). |
| **Clipboard sniffing, screen capture, shoulder surfing** | Clipboard clears after 30 s; Android blocks capture. To do: section 4 clipboard flags, Windows capture exclusion, hide-by-default everywhere. |
| **Fake or tampered app** (repackaged APK, swapped .exe) | APK is signed with our own key. To do: sign the Windows installer, publish checksums, have the app check its own signature on Android. |
| **Supply chain** (a malicious dependency update) | `Cargo.lock` pins versions. To do: `cargo audit` and `cargo vet` in CI, keep the dependency list short. |
| **Brute force on the unlock screen** | Every attempt costs a full Argon2 run. To do: increasing delay after failures (honestly cosmetic against someone who has the file itself). |
| **Cold boot / physical access while unlocked** | Auto-lock limits the window, and the desktop locks before sleep or hibernation and on screen lock (Windows: power and session messages; Linux: logind). To do: USB/device events. |

---

## 6. Anti-debugging

**Threat:** someone attaching a debugger or instrumentation tool (x64dbg, WinDbg, Frida, gdb) to the running app to
read keys and items, or to skip checks.

**Honest limit:** every anti-debug check runs on a machine the attacker controls, so an administrator/root attacker
can patch it out. These techniques raise the effort and stop casual and automated tools; they don't stop a
determined expert. Some of them are real OS protections, though, not just tricks:

**To explore**
- [ ] **Real protections:**
  - Windows: tighten our own process's security descriptor so other non-admin processes can't open it with
    `PROCESS_VM_READ` / `PROCESS_VM_WRITE`. **Done (v0.3)**, `app/src-tauri/src/harden.rs`, as KeePassXC's
    `createWindowsDACL`: the user keeps only SYNCHRONIZE, QUERY_LIMITED_INFORMATION and TERMINATE; an OWNER RIGHTS
    ACE stops the owner rewriting it. WebView2 works with it. Also done: no DLLs from the current folder
    (`SetDllDirectoryW("")`, safe search mode). Still to do: process mitigation policies (signed-images-only, no
    dynamic code; check what WebView2 tolerates).
  - Android/Linux: `prctl(PR_SET_DUMPABLE, 0)`, which blocks non-root `ptrace` attach and core dumps.
  - Android: release builds are already `debuggable=false`; keep it that way.
- [ ] **Detection** (bypassable, defense in depth): `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`,
      `NtQueryInformationProcess` debug port/flags, timing checks around sensitive code, Frida/root detection on Android.
- [ ] **Response policy:** if a debugger is detected while unlocked, lock and wipe immediately. Never "punish" by
      deleting the vault: false positives would destroy user data.
- [ ] **Test it:** attach each common tool in a VM and record which checks catch it and how quickly each is bypassed.

---

## 7. Signed, timestamped files

**What we already have:** every vault and export file is authenticated (AEAD tags + key commitment), so any change
by someone without the key is detected. Signatures add things a MAC can't:

- **Proof of origin to someone else:** an export signed by "Sam's PC" can be checked on the phone without sharing a secret.
- **Freshness / anti-rollback:** a signed timestamp and counter let the app refuse an older copy (closes the
  rollback gap in section 5).

**To explore**
- [ ] Each device gets a signing keypair, stored inside the vault: **hybrid Ed25519 + ML-DSA-65**, optionally
      **SLH-DSA** (hash-based, the most conservative post-quantum signature). A file is valid only if every
      signature checks.
- [ ] Signed header fields: format version, **monotonic save counter**, timestamp, device ID, and a hash of the
      encrypted body. Import shows who made the file and when, and warns if it's older than what you have.
- [ ] Anchor the counter outside the file so an attacker can't just restore an old file *and* its old signature:
      TPM NV counter on Windows, Android Keystore/StrongBox on phones.
- [ ] **Honest limits on timestamps:** a timestamp made on the user's own device proves nothing to someone who holds
      that device's key, because clocks can be set. Trusted timestamps (RFC 3161 timestamp authorities) need the
      network, which conflicts with section 4's no-network goal. They could be optional, for exports only. The
      hardware counter, not the clock, is what stops rollback.

---

## 8. Integrity of every record

**Idea:** keep a hash of each record so no individual login, note or identity can be changed, removed, reordered or
rolled back from outside without detection.

**What we already have:** the whole body is one authenticated blob, so changing *any* record is already detected.
Per-record integrity becomes essential once records are stored or decrypted individually (section 2's
encrypted-in-RAM idea, future per-item sync), and it gives a change history.

**To explore**
- [ ] **Keyed hashes only** (HMAC-SHA3 / BLAKE3 keyed with a vault subkey), never plain hashes. A plain hash of a
      record holding a short password lets an attacker test guesses offline against the hash. Hashes must be
      secret too.
- [ ] A **Merkle tree** over all records, with the root bound into the signed header (section 7): proves the exact set
      of records, catches removal or reordering of single records, and allows checking or syncing one record
      without decrypting all.
- [ ] A **hash-chained change log**: each edit records (record ID, keyed hash of the new version, previous log
      hash). Tamper-evident history, so an edit made outside the app breaks the chain. Useful for "what changed
      since my last export".
- [ ] In-memory checks: re-verify a record's keyed hash before showing or copying it, to catch memory tampering
      by other processes (defense in depth; an attacker with full memory access can also fix up the hash).
- [ ] Test it: edit, delete, swap and duplicate single records in a decrypted test copy and check each is caught.

---

## Ground rules

- Only reviewed primitives in anything that protects real data; experimental parts (like LD-1) can only be added in
  ways that provably can't weaken the rest.
- Every claim gets a test or a measurement. A defense that isn't tested doesn't count.
- Write down failures as carefully as successes.
