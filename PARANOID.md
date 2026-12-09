# Paranoid: specification (draft 10)

**Status: built on desktop (format version 4, with decoy vaults, since v0.5.0).** Key derivation (sections 3 and 4,
`core/src/paranoid.rs`), the seal (section 6, `core/src/cascade.rs`), the file format and the upgrades from v0.1 and
v0.2 (sections 5 and 7, `core/src/lib.rs`, `core/src/legacy.rs`), and the desktop's key-file handling (7.2,
`app/src-tauri/src/lib.rs`), and Android's (section 2: Keystore-held copy, `app/src-tauri/src/phone.rs`; built,
not yet run on a phone). Not yet: LD-1, an outside review. This is step 1 of the plan in
[RESEARCH.md](RESEARCH.md#1-the-paranoid-protocol): fix the exact construction, and the argument for it, before
writing code. It will change as it gets reviewed; every change is recorded at the bottom.

## 1. What Paranoid claims, and what it doesn't

**Claim.** To read or undetectably change a Paranoid vault file, an attacker who has the file must do one of:

1. get the master password **and** the key file, or
2. break **every** encryption layer (four designs from different families and design teams), or
3. break **both** hash families used for key derivation (SHA-2 and SHA-3) in a way that defeats them as
   pseudorandom functions, not merely by finding collisions.

A large quantum computer doesn't change this: nothing in Paranoid is public-key cryptography, so Shor's algorithm
has nothing to attack, and Grover's algorithm at most halves key strength (the smallest key is 256 bits, so at
least 128-bit security remains).

**Not claimed.** Paranoid only protects the file. It does nothing about:

- someone reading the device's memory while the vault is unlocked (keys and items are in RAM then);
- a keylogger or screen recorder catching the master password or what's shown;
- a weak master password together with a stolen second factor;
- bugs in our code or in the libraries (the tests below are there to find them, not to rule them out);
- a broken operating-system random number generator. Layer 1 limits the damage (see 6.2), but every key comes
  from that generator.

## 2. Design rules

1. **Independent keys.** Every layer, MAC and commitment gets its own key. No key can be computed from another,
   except by going down one-way derivations from a common parent (section 4).
2. **Unrelated designs.** The layers come from different structural families (SPN, ARX, a large-block tweakable
   cipher) and different designers, so a single new attack technique is unlikely to break more than one.
3. **Holds if any one holds.** The security argument (section 8) must show confidentiality holds if *any single
   layer* holds, and integrity holds if the outer MAC *or* either inner AEAD holds.
4. **Only reviewed primitives protect data.** LD-1, our own experimental layer, is optional, outermost, and keyed
   independently, which makes it provably unable to weaken the layers under it (8.4).
5. **Fail closed, say little.** Any failure stops decryption with one of exactly two errors: "wrong password or key
   file" or "the file was changed or damaged". Comparisons are constant-time.
6. **Everything is authenticated.** The header, including every parameter, is bound into every seal, so the file
   can't be downgraded (to fewer layers or weaker settings) without detection.
7. **One mode, always on** (decided 2026-11-30). Paranoid and the key file are not options: every vault and every
   export the app writes is Paranoid. There is no switch to turn it off, no setting for fewer layers, and no code
   that writes the old format. Less code means fewer bugs, and with nothing weaker to fall back to, there's nothing
   for an attacker to downgrade a user to, or to talk them into.

## 3. Inputs

| Input | Where it comes from | Size |
|---|---|---|
| `pw` | Master password, typed | any (at least 10 characters) |
| `F` | The **key file**: 32 random bytes made when Paranoid is turned on, the same file on every device. **Desktop:** kept wherever the user chooses (USB stick, etc.) and read at each unlock. **Android:** imported once with the file picker, then stored in app storage encrypted under a non-exportable Android Keystore key (StrongBox if present), so on the phone it is hardware-protected at rest. | 32 bytes |
| `salt_a`, `salt_b` | Random, stored in the header | 32 bytes each |

Paranoid mode **requires** `F`, by decision (2026-11-30): nobody unlocks a Paranoid vault, or a Paranoid export,
without the key file. Without a second factor, the KDF changes below would only make guessing slower; with it,
guessing the password alone gets an attacker nothing.

**Why one portable key file rather than a key born in the phone's hardware:** a hardware-generated key can never
leave the phone; that is the point of it. Since exports also require the key (7.3), the factor has to be a file
that can exist on every device. Android still gets hardware protection, by keeping the file encrypted under a
Keystore key. That key is made unusable while the phone is locked (`setUnlockedDeviceRequired`, Android 9+), so
something running in the background on a locked phone can't unwrap the file. A key made before 0.5.0 keeps
working as it was until the app is reinstalled or its data cleared (export first).

**Honest cost of `F`:** lose every copy of the key file and the vault and its exports are gone for good, the same
as forgetting the password. The app tells the user to keep a second copy somewhere safe and separate from the
vault (it can't make that copy for them without defeating the point).

## 4. Key derivation

### 4.1 From the password to two independent roots

Two memory-hard functions run **side by side** on the password, with separate salts:

```
A = Argon2id(pw, salt_a, m = 1 GiB, t = 3, p = 4)  → 64 bytes    (phones: m = 256 MiB, t = 4, p = 2)
B = scrypt(pw, salt_b, N = 2^19, r = 8, p = 1)       → 64 bytes    (512 MiB; phones: N = 2^17, 128 MiB)
```

Side by side rather than chained, so each result is its own secret: `B` doesn't depend on `A`. An attacker must
pay for both on every guess, so a weakness that makes one cheap still leaves the other's cost.

The second factor is mixed into each root with a hash from a different family:

```
R_a = HKDF-SHA512-Extract(salt = F, ikm = A)          (64 bytes)
R_b = HKDF-SHA3-512-Extract(salt = F, ikm = B)        (64 bytes)
```

### 4.2 The dual-hash expander

Every key Paranoid uses comes from this one function:

```
K(label) = HKDF-SHA512-Expand(R_a, label, 32)  XOR  HKDF-SHA3-512-Expand(R_b, label, 32)
```

**Why XOR of two expansions:** XOR of two pseudorandom functions under **independent keys** is a pseudorandom
function if *either* one is (the standard robust-combiner result). Here the two keys are `R_a` and `R_b`, which come
from different memory-hard functions with different salts.

**Where independence is only approximate:** `R_a` and `R_b` both depend on the same `pw` and `F`. If an attacker
learns `pw` and `F`, both fall together. That is unavoidable, since those *are* the secret. The combiner protects
against a broken hash family, not a leaked password.

**Labels** are ASCII strings, unique per use, prefixed `"lockDown paranoid v2 "`. For example:
`"... kek layer 1"`, `"... body layer 3"`, `"... body mac"`, `"... commit"`. A unit test checks that no label is
used twice.

### 4.3 The key hierarchy

```
pw, F ──(4.1)──► R_a, R_b ──K()──► KEK keys: kek-layer-1..4, kek-mac, kek-commit
                                         │ seal (section 6)
                                         ▼
                             VK = 64 random bytes, the vault key, stored sealed in the file
                                         │ VK[0..32] → R'_a,  VK[32..64] → R'_b   (same expander, 4.2)
                                         ▼
                        body keys: body-layer-1..4, body-mac, body-commit (and ld1 if enabled)
```

The vault key `VK` is random. Its two halves become the two roots for the body keys,
`R'_a = HKDF-SHA512-Extract(salt = "lockDown paranoid v2 vault key salt", VK[0..32])` and
`R'_b = HKDF-SHA3-512-Extract(same salt, VK[32..64])`, so here the combiner's keys are truly independent. As in v1, changing the password (or the key file) makes
a **new `VK`** and re-encrypts everything (the rule added in commit `962da0b`).

## 5. The file (format version 4)

```
"LOCKDOWN" | version u8 = 4 | header length u32 LE | header JSON
           | slot 0 | slot 1 | region 0 | region 1
```

Every file has two **spaces**, each a slot and a region. A vault lives in one of them, picked at random when it is
made; the other holds random bytes, or a decoy vault (7.5).

- **Slot i** (fixed size, 72 + 196 bytes) = seal (section 6, with the KEK keys) of the 64-byte VK followed by the
  length of the sealed body (u64 LE), authenticating everything before the slots, then `"slot"` and the byte i.
- **Region i** = the sealed body (section 6, with the body keys), authenticating everything before the slots, then
  `"body"`, the byte i and slot i; then random bytes to the region's size.
- Both regions are the same size: the larger of the two sealed bodies, and at least 256 KiB plus the seal's
  overhead (the 256 KiB size bucket holds about 800 logins). Regions only grow.

Unlocking derives the KEK once and opens both slots, every time, whichever one succeeds. A slot that doesn't open
gives "wrong password or key file". Each space authenticates only the header and itself, so saving one vault
copies the other space unchanged without being able to read it, and swapping the spaces is caught (the index is
authenticated). The header (settings and salts) is shared, so it never changes after the file is made: changing the
master password keeps the salts and settings and replaces only the KEK and the VK.

The key file on disk is the line `lockDown key file` and a newline, then the 32 secret bytes (50 bytes in all);
the marker isn't secret and only lets the app say "that isn't a key file".

Header JSON (every field authenticated, see 6.3):

```json
{ "mode": "paranoid", "layers": ["aes-256-gcm-siv", "xchacha20-poly1305", "serpent-256-ctr", "threefish-1024-ctr"],
  "ld1": false, "argon2": {"m_kib": 1048576, "t": 3, "p": 4}, "scrypt": {"log_n": 17, "r": 8, "p": 1},
  "salt_a": "<b64>", "salt_b": "<b64>", "factor": "keyfile" }
```

The reader accepts only the exact layer list above (plus LD-1 if `ld1` is true), and enforces minimums on every
KDF parameter as v1 does, so an attacker can't rewrite the header to ask for fewer layers or cheap settings. The
seals would fail anyway, but the check refuses the file before any expensive work. It also enforces ceilings, so a
crafted vault or export can't make an unlock attempt run for minutes or exhaust a phone's memory: Argon2id at most
2 GiB and 8 GiB of memory-passes in all, scrypt at most 1 GiB of memory-passes (twice the desktop settings; found
by fuzzing, see `core/fuzz`).

**Older versions are read-only.** Version 3 (v0.3.0 to v0.4.x) had one space: `wrapped length u32 LE | sealed VK |
sealed body`, each sealed over everything before it. Version 2 (v0.2.0) is version 3 except that layers 1 and 2 of
each seal authenticated only the bytes before the seal, not the seal's own head (6.3). Version 2 and 3 vaults open
and are saved again as version 4 straight away, keeping their header; their exports still import. The v1 reader stays only to upgrade existing
vaults and to import old exports (7.4). Neither older format has a writer. A vault changes version by being
re-encrypted, never by editing it in place.

## 6. The seal

The same construction seals the vault key (with the KEK keys) and the body (with the body keys).

### 6.1 Layers, innermost first

| # | Layer | Family / designers | Nonce | Adds |
|---|---|---|---|---|
| 1 | AES-256-GCM-SIV, from **AWS-LC** (C) | SPN; Daemen–Rijmen; mode by Gueron–Langley–Lindell | 12 B random | 16 B tag |
| 2 | XChaCha20-Poly1305 | ARX; Bernstein | 24 B random | 16 B tag |
| 3 | Serpent-256 in CTR mode | SPN, 32 rounds; Anderson–Biham–Knudsen | 16 B random IV | none |
| 4 | Threefish-1024 in CTR mode | large-block tweakable ARX; Schneier, Ferguson et al. | 16 B random, used as the tweak | none |
| 5 | *(optional)* LD-1 | ours, experimental (section 10) | its own | its own |

Then over the whole thing:

```
commit = HMAC-SHA512(K_commit, header || "commit")                    (32 bytes, truncated)
mac    = HMAC-SHA3-512(K_mac, header || everything before mac)        (64 bytes)
sealed = commit || nonces || layer-4 ciphertext || mac
```

Layers 3 and 4 are bare stream encryptions with no tag of their own. Tampering with them is caught by the outer
`mac`, and if that is somehow broken, by the tags of layers 1 and 2 underneath.

### 6.2 Why this order

For confidentiality with independent keys, order doesn't matter: any one layer is enough, whatever its position
(8.1). It matters in two weaker senses, so we choose deliberately:

- **Maurer–Massey (1993)** showed that, in models where the attacker exploits what the plaintext looks like, a
  cascade is guaranteed to be at least as strong as its *first* cipher (the one touching the plaintext), but not
  necessarily as strong as the later ones. So the layer we trust most goes first: **AES-256**, the most
  cryptanalysed block cipher in existence.
- **Nonce misuse.** If the random number generator ever repeats nonces, AES-GCM-SIV leaks only whether two
  plaintexts were identical, where most modes leak far more. Putting it next to the plaintext limits damage from
  the one failure Paranoid can't otherwise hedge.

XChaCha20 sits second because it's an ARX design: the most different from AES of the reviewed AEADs. Serpent
(a conservative SPN with large security margins) and Threefish (1024-bit key and block, so even Grover leaves
512-bit key strength) are outermost, where their lack of a built-in tag is covered by the MAC.

### 6.3 Opening, and what gets authenticated

1. Parse the header and enforce its rules (5); derive keys (Argon2id and scrypt run here, the slow part).
2. Recompute `commit`; a mismatch is **"wrong password or key file"**, the only point where that error can occur.
3. Recompute `mac` over header and ciphertext; a mismatch is **"the file was changed or damaged"**. Nothing is
   decrypted before this succeeds.
4. Peel layers 4, 3, 2, 1. A tag failure at layer 2 or 1 also reports "changed or damaged".

Every layer's associated data (and every MAC input) begins with the full header, plus for the body, everything in
the file before the body, as v1 does. A file can't be spliced from parts of two files. **Layers 1 and 2 also
authenticate the seal's own head**: their associated data is `aad || commit || n1 || n2 || iv3 || tweak4`. That is
what makes integrity hold if either of them holds on its own (8.2); format 2 lacked it.

**Timing:** what runs before the `commit` and `mac` checks doesn't depend on any secret except through the KDFs,
which take the same time for right and wrong passwords. Both comparisons use `subtle` (constant time). The two
error messages are deliberate: telling "wrong password" from "tampered" is useful, and reveals nothing an attacker
holding the file couldn't learn by trying a password themselves.

## 7. Behaviour in the app

1. **Creating a vault** (first start): the master password twice, then the key file. The app makes 32 random bytes
   and **won't finish until the key file is saved** somewhere the user picks: desktop through a save dialog
   (refusing a folder inside the app's own data, where it would sit next to the vault), Android through the share
   or save sheet, after which the phone keeps its Keystore-encrypted copy. It then offers to save a second copy and
   explains plainly that losing every copy loses the vault.
2. **Unlocking** asks for the password; the key file is found like this (decided 2026-11-30):
   - **Desktop, remembered path.** The key file is saved as `*.ldkey`. The app stores, in `keyfile.json` next to its
     settings (not in the vault), the file's path and a fingerprint `SHA3-256("lockDown key file id" || F)`, never
     the contents. At unlock it reads the remembered path.
   - **Desktop, scan.** If the file isn't there (USB stick not plugged in, a new drive letter), it checks `*.ldkey`
     files in the top folder of every removable drive and uses the one whose fingerprint matches, then updates the
     remembered path. The fingerprint can't be reversed or matched by guessing: `F` is 256 random bits.
   - **Otherwise** the welcome screen asks to insert the drive or browse to the file, and accepts it dropped on the
     window.
   - **Android:** the imported, Keystore-encrypted copy in app storage; nothing to find.
   - A wrong or missing key file gives the same message as a wrong password ("wrong password or key file").
   - **Privacy trade-off, accepted:** someone with access to the PC can read *where* the key file lives, not its
     contents. Keeping the key on a removable drive that isn't left plugged in makes that worth little.
3. **Exports** are sealed exactly like the vault: same layers, same KDFs, and the **same key file** (decided
   2026-11-30). Importing on another device needs the export password and the key file, so the key file must be
   copied to that device too (for example on the same USB stick). Each export still has its own random vault key
   and salts.
4. **Upgrading a v1 vault** (anyone who used v0.1): on the first unlock with the new version, the app asks for the
   master password as usual, then runs the same key-file step as creation, which can't be skipped. It re-encrypts
   the vault as version 2, re-opens it to check, and only then deletes the v1 file and replaces the `.bak`, so no
   copy that opens without the key file is left behind. Old v1 exports can still be imported; everything written
   afterwards is version 2.
5. The `.bak` handling and the auto-lock work as in v1. Rollback protection checks the sealed save counter against
   three records (next to the vault, in the local app data, next to the key file); see RESEARCH.md 5. Each record
   is sealed under a key derived from the vault's id (which is only inside the vault), each record file holds at
   least eight entries (the rest random filler of the same length), and the entries are shuffled on every write.
6. **Decoy vaults** (added in draft 9). For when someone forces you to unlock lockDown. Tools > Decoy password asks
   for the current master password, then a second password. That password, with the same key file, opens a new,
   empty vault in the file's other space; the user then unlocks with it and adds a few believable logins. Under
   pressure, the user gives the decoy password, and the person sees only the decoy vault. Every vault, the decoy
   included, shows the same menu and the same screens.

   **What makes it hold up:**
   - A file with a decoy is the same size and layout as one without, and a seal is indistinguishable from random
     bytes without its key (8.1), so nothing in the file says whether the other space is a vault.
   - The vault goes into a random space, so the space's position says nothing.
   - Unlocking opens both slots every time, so it takes as long whichever space opens.
   - The regions' 256 KiB minimum gives most vaults files of the same size, so a small decoy in a big file doesn't
     stand out.
   - Every unlock saves the vault it opened, so the space that changed last (what comparing the vault with its
     `.bak` shows) is always the one just opened, not one hiding behind it.
   - The rollback records don't name vaults, and the number of entries doesn't change when a decoy is first opened:
     its record takes a random entry's place. That entry is usually filler; if it was another vault's record, that
     vault still has its other two record files, and the next save writes it back.
   - The master-password checks (to show the key file, to change the password) take only the open vault's own
     password: the decoy's opens the file but another vault in it, and is refused.

   **Honest limits:**
   - **More than one copy of the file gives it away.** Someone with copies from different times (backups, a
     synced folder's history, a copy taken earlier) can see which space changes: the one in daily use changes
     often, an unused one never. Using the decoy now and then helps, but doesn't remove this. VeraCrypt's hidden
     volumes have the same limit.
   - **It hides that a second vault exists, not that the feature does.** lockDown is open source, and anyone who
     knows it can still demand "the other password". It gives deniability, not protection from that demand.
   - **Setting a decoy replaces whatever is in the other space.** From inside a decoy, that is the real vault: the
     app can't tell, by design. The warning says so.
   - **A vault bigger than the minimum size makes the file bigger.** A decoy with three logins in a file sized for
     two thousand would look odd. Regions never shrink.
   - **The decoy has to be believable**: a few real-looking logins, used now and then.
   - Outside the file, the operating system may keep traces of what was done in either vault (recent-files lists
     of export dialogs, clipboard history).
7. **Bait files** (desktop, off until the user turns them on; draft 10). Fake password files placed where
   password stealers look, to notice one running. Analyses of the common stealers (Lumma, Ailurophile, Vidar,
   ViperSoftX, 2024-2026) agree on where they search: the user's folders, Documents, Downloads and Desktop first,
   for `.txt`, `.csv` and `.doc` files named like `*pass*`, `*seed*`, `*wallet*` or `*login*`, and for password
   manager files (`.kdbx`). lockDown makes four: `Documents\Passwords backup.txt`, `Documents\wallet seed.txt`
   (24 words from the recovery-word list), `Documents\Passwords.kdbx` (a KeePass 4 signature, then random bytes)
   and `Downloads\Chrome Passwords.csv` (a browser export's layout). It never overwrites a file that's already
   there, and it never touches real browser or app files. The logins are made up: usernames only, unless the user
   has an alias domain, in which case some are addresses there (so no real person's address is in them).
   Removing them deletes only files that are still the size lockDown made them.

   **How a read is noticed:**
   - **The last-access time.** Each file's is set three days before it was written. Windows (NTFS, where
     last-access updates are on) and Linux (relatime, the default) then record the next read, while lockDown is
     closed too. lockDown compares at start and every ten minutes, reports a change, and puts the time back. It
     reads only metadata, never the file. This says when, not who.
   - **A live watch while lockDown runs.** On Windows, an oplock on each file, held through a handle that can only
     read attributes (so holding it reads nothing and logs nothing). Any other program's open breaks it, for a
     read or a copy alike. Metadata reads, folder listings and Defender scans don't break it; all of this was
     tested. The opener then waits until lockDown lets go. Meanwhile lockDown notes the programs that started in
     the 90 seconds before, and their connections, while the opener is certainly still running. After letting go
     it asks Restart Manager for a further 1.5 seconds which programs have the file open, to name one that keeps
     it open. On Linux the watch is inotify (open and read events), followed at once by a look through `/proc`
     for the same two things.
   - **Windows' file-access audit log** (optional, one-time administrator setup). It turns on the "File System"
     audit subcategory (by GUID, since its name depends on the system's language), adds a "read data" audit entry
     for Everyone to each bait file, and adds the user to Event Log Readers. The script is passed on the command
     line (`-EncodedCommand`), not in a file another program could swap before it runs elevated. Windows then logs
     the full path and process number of every program that opens a bait file. lockDown reads those entries
     (event 4663) every ten seconds without administrator rights, and checks whether that process is still
     running and what it's connected to.
   - Connections come from the system's own table (`GetExtendedTcpTable`, `/proc/net/tcp`). An address counts as
     "on the internet" unless it's loopback, private, link-local or carrier-grade NAT (VPNs such as Tailscale use
     100.64.0.0/10). Nothing is looked up, and lockDown makes no network connection of its own.
   - Events about one file within two minutes of each other are one alert. Defender, Windows Search, Notepad,
     File Explorer and the Linux search indexers are named and don't set off the warning, but only when the
     program sits in a folder only an administrator can write to. The user can also mark a program as trusted.
     Anything else locks the vault and puts the warning on the lock screen. New files settle for two minutes
     first, because indexers and scanners look at a new file once, and Windows Search is told not to index them.

   **Honest limits:**
   - **Without the audit setup it often can't name the program.** A stealer opens, copies and closes a file in
     milliseconds. The suspects are programs that started just before; a stealer that's been running for a while,
     or one inside another program, isn't among them.
   - **With lockDown closed and no audit setup, a copy can go unnoticed.** Windows' CopyFile (.NET's
     `File.Copy`) leaves the last-access time alone; reads update it. Last-access updates can also be turned off
     (Windows `fsutil behavior set disablelastaccess 1`, Linux `noatime`); the window says so.
   - **A stealer that skips these files, or looks only at browser data, isn't seen.** This catches the common
     file grabbers, not every theft.
   - **It notices after the fact.** By the time the warning shows, the stealer has whatever it already took. The
     warning's advice is to stop typing the master password on that computer and to change passwords from another
     device.
   - **lockDown's record of the files (`bait.json`) is not sealed** (it has to be read while locked). Malware
     running as the user can delete the files, the record, or lockDown itself. With the audit setup, Windows' log
     survives that, but malware with administrator rights can clear it (Windows logs the clearing).
   - **Opening a bait file yourself sets off the warning**, and so do backup and sync programs that read
     Documents (OneDrive, Dropbox), which would also upload the fake files. Mark such a program as trusted.
   - The connection list shows TCP only, and only connections open at the moment lockDown looked.

## 8. Security argument (sketch; the full write-up is a deliverable)

### 8.1 Confidentiality: any one layer is enough

Model: IND-CPA, independent layer keys. Suppose layer *i* is IND-CPA secure. Build an adversary B against layer
*i* from any adversary A against the whole cascade: B picks fresh keys for every other layer itself (it can,
because they're independent of layer *i*'s key), computes layers 1..i-1 on A's messages, sends the results to its
own challenger, and applies layers i+1..4 to what comes back. B's advantage equals A's. Hence the cascade is
IND-CPA if any one layer is. Key independence (4.2) is what makes the reduction work, and is why section 4 matters
as much as the ciphers.

### 8.2 Integrity

**Claim.** The seal has ciphertext integrity (INT-CTXT) if **any one** of these holds: HMAC-SHA3-512 is a PRF
(the outer `mac`), layer 1 (AES-256-GCM-SIV) is INT-CTXT, or layer 2 (XChaCha20-Poly1305) is INT-CTXT. With 8.1
(IND-CPA if any one layer holds), Bellare–Namprempre (2000) then gives IND-CCA. In words: forging, or a
chosen-ciphertext attack, needs a break of the MAC **and** of both AEADs; reading anything needs a break of all
four ciphers.

**Why it needs care.** Dodis and Katz (2005) showed chosen-ciphertext security doesn't simply compose in
multiple encryption: if the outer layers can be changed without changing what's inside, an attacker can make a new
ciphertext that decrypts to the same plaintext, and that is enough to break IND-CCA. Format 2 had exactly this
gap when only an inner AEAD held: with layers 3 and 4 and the MAC broken, an attacker could re-encrypt the outer
layers under new nonces. A test (`format_3_binds_the_head_...`) builds this forgery and shows format 2 accepts it.

**The fix (format 3)**, and the property it gives: layers 1 and 2 authenticate the whole seal head (6.3). Then,
with all keys fixed, opening is **deterministic and one-to-one on what it accepts** at every step:

- the `commit` and `mac` checks compare against a value computed from the input, so for a given body exactly one
  tag is accepted;
- layers 4 and 3 (CTR) are permutations of the body once their nonce is fixed, and the nonce is part of the head;
- for each AEAD (both deterministic given key and nonce), two different accepted ciphertexts decrypt to two
  different plaintexts: for XChaCha20-Poly1305 the plaintext is the ciphertext XOR a keystream fixed by the nonce;
  for AES-GCM-SIV the tag is a function of the plaintext, and the ciphertext is the plaintext XOR a keystream fixed
  by the tag. These are structural facts about the algorithms, true whether or not they are secure.

**Reduction (layer *i* in {1, 2} holds).** Given a forger F against the seal, build B against layer *i*. B picks
every other key itself (they are independent, 4.2). It answers F's seal queries by computing all other layers
itself and asking its own oracle for layer *i* with associated data `aad || head`; it picks all nonces at random
first, layer *i*'s included, so it knows the head before asking (nonce-based AEAD games allow this as long as
nonces don't repeat). It answers F's open queries by peeling the outer layers itself and using its verification
oracle for layer *i*; for a layer-*i* ciphertext that came from its own seal oracle it already knows the answer.
When F outputs a new accepted seal S, B peels it to (head, c_i). If (nonce_i, `aad || head`, c_i) was never output
by B's oracle, it is a forgery and B wins. Otherwise it equals the output for some earlier query *j* with the same
`aad` and the same head, so every nonce matches query *j*; by the one-to-one property every later layer and the MAC
must then equal query *j*'s, so S is query *j*'s seal, contradicting "new". Hence Adv(F) ≤ Adv(B), plus the chance
that random nonces collide (at most q²/2⁹⁶, from layer 1's 96-bit nonce).

**Reduction (the MAC holds).** Standard encrypt-then-MAC: the `mac` covers `aad` and the entire seal before it,
so a new accepted seal is a new accepted (message, tag) pair for HMAC-SHA3-512 under an independent key.

**What it rests on.** Key independence (4.2, which holds if SHA-2 or SHA-3 holds), random nonces that don't
repeat, and the one-to-one property above, which the tests exercise directly (every flipped byte with the MAC
switched off, also with one AEAD off; the re-nonced forgery). It doesn't rest on layers 3 and 4 at all. The
`commit` check (WrongKey) runs before the MAC; it is a deterministic function of `aad` and the keys, so it reveals
only whether the password and key file are right, which anyone holding the file can test anyway.

This is a proof sketch by the author of the code, not a reviewed proof; an outside review is still to come.

### 8.3 Key derivation

Holds if Argon2id **or** scrypt makes guessing expensive, **and** the second factor isn't stolen, **and**
HKDF-SHA512 **or** HKDF-SHA3-512 is a PRF (4.2).

### 8.4 LD-1 can't hurt

LD-1 is applied outermost with its own independent key. By the 8.1 reduction applied to layers 1..4, an adversary
against the cascade with LD-1 can be turned into one against the cascade without it, since the reduction can
compute LD-1 itself. So LD-1 can't reduce security, *provided its implementation never touches the other keys or
the plaintext*. That proviso is enforced by code structure and tests, not by math.

### 8.5 Quantum attackers

No public-key operation exists anywhere in Paranoid. Grover's search gives at most a square-root speed-up against
symmetric keys: AES-256, XChaCha20 and Serpent-256 keep about 128-bit security, Threefish-1024 about 512-bit,
HMAC and HKDF outputs are 256 bits or more. Password guessing on a quantum computer would need each Argon2id and
scrypt evaluation (over a gigabyte of memory) inside a quantum circuit, which is far beyond any foreseeable
machine. The password and the key file remain the practical targets.

## 9. Costs (to be measured, per the "measure before and after" rule)

| | v1 today | Paranoid target |
|---|---|---|
| Unlock time, desktop (every unlock, since Paranoid is always on) | 1.24 s (Argon2id) | **2.25 s measured** (Argon2id 1 GiB + scrypt 512 MiB) |
| Unlock time, phone | 0.35 s (phone preset, on this PC) | 0.60 s on this PC with the phone preset; a real phone still to measure |
| Size added per seal | 100 bytes | 196 bytes (commit 32, four nonces 68, two tags 32, mac 64) |
| Peak memory while unlocking | 1 GiB | 1 GiB (the two KDFs run one after another, so memory doesn't add up) |

Sealing and opening through all four layers, measured: 0.13 ms for a 4 KiB body, 1.7 ms for 64 KiB, 26 ms for
1 MiB. Unlocking is dominated by the KDFs.

**Memory hygiene of the seal (v0.3):** layer 1 works in a buffer with room for both tags reserved up front. Before,
appending the first tag moved the buffer and left the whole plaintext (the vault key when wrapping, the padded
body when saving) in freed, unwiped memory; the end-to-end memory scan found it.

## 10. LD-1

Research only. Outermost, optional, off by default, independently keyed (8.4). Design work happens in its own
document. Evaluation before it can even be offered as an option: SAT/MILP search for differential and linear
trails, Gohr-style (CRYPTO 2019) neural distinguishers on reduced rounds, and publishing the results whatever they
are. Until then, `"ld1": true` is rejected by release builds.

## 11. Implementation plan

**Libraries (decided 2026-11-30): as few as possible, but not all from one team.**

- **Layer 1 (AES-256-GCM-SIV): `aws-lc-rs`**, Amazon's Rust bindings to AWS-LC, a C library built from Google's
  BoringSSL. Independent code from a different team, in a different language; among the most fuzzed cryptography
  code in use, with a FIPS 140-3 validated module. It is the layer touching the plaintext, so it's the one most
  worth making independent.
- **Everything else from RustCrypto:** `chacha20poly1305`, `serpent`, `threefish`, `ctr`, `scrypt`, `argon2`,
  `sha2`, `sha3`, `hmac`, `hkdf` (current releases checked 2026-11-30), plus `subtle`.

So a bug or compromise in either team's code can reach at most part of the cascade, and every layer is still
checked against official test vectors. **Cost:** AWS-LC is C, not memory-safe Rust; it is one of the most tested C
codebases there is, which limits that risk without removing it. Building it needs CMake and NASM on Windows (both
already installed here) and the Android NDK (also installed). v1's layer 1 (RustCrypto AES-GCM-SIV) stays as is.

Botan (C++) was considered for Serpent: its Rust bindings are little used, it is harder to build for Android, and
it only has Threefish-512, so it wasn't chosen.

**Code shape.** A new `core/src/paranoid.rs`, with one function per layer and no shared state between them. The
v1 code stays untouched, and v1 files open exactly as before.

**Tests, in addition to the 17 v1 attack tests run against v2 files:**

- known-answer tests for every primitive against the published test vectors;
- **layer ablation:** for each layer *i*, a test build where layer *i* is replaced by "do nothing" still hides the
  plaintext and still detects every flipped byte, which demonstrates the "any one holds" property in the code;
- downgrade attempts: header rewritten to fewer layers, older version, cheaper KDF parameters, missing factor;
- wrong or missing key file is reported as "wrong password or key file", never as a crash or a hint;
- cross-format confusion: a v2 file fed to the v1 reader and the reverse; an export opened as a vault and the
  reverse;
- label uniqueness (4.2); fuzzing the parser;
- timing: the share of wrong-password unlocks that differ in duration from right-password ones beyond noise,
  measured over many runs.

## 12. Open questions

1. scrypt parameters: desktop N = 2^19 measured (2026-11-30, 2.25 s total with Argon2id); the phone value
   (N = 2^17) still needs a real phone.
2. ~~The full 8.2 argument~~ **Done (draft 8):** a design change (layers 1 and 2 authenticate the seal head;
   format 3; no extra bytes) makes it straightforward. See 8.2.
3. ~~Threefish-1024 in CTR mode with the nonce as the tweak~~ **Confirmed (draft 8).** The `threefish` crate
   implements the specification's tweak schedule (t2 = t0 XOR t1) and passes Skein's golden KAT with a non-zero
   tweak. Keystream block *i* is Threefish(key, tweak = the seal's random 16 bytes) of (*i* as a little-endian
   u64, then zeros); a test checks exactly that. The Threefish paper defines the tweak as public and claims
   security for any tweak, attacker-chosen ones included; here it is random, so (tweak, counter) pairs don't repeat
   under a key (chance of a repeated tweak among q seals: about q²/2¹²⁹). The published Threefish attacks are
   related-key attacks on reduced rounds; Paranoid's keys come from the expander and are never related by an
   attacker.
4. Android: StrongBox availability varies by phone; the fallback is TEE-backed Keystore, and the app should say
   which one protects the stored key file.
5. Confirm `aws-lc-rs`'s AES-256-GCM-SIV builds for Android (aarch64) with our NDK, and measure the APK size it adds.

## Changes

- **Draft 10** (2026-12-09): bait files (7.7), outside the vault format: fake password files, a last-access mark,
  a live watch (oplock or inotify), and an optional Windows audit log, with the program and its connections when
  they can be seen.
- **Draft 9** (2026-12-09): format version 4, with two spaces and decoy vaults (5, 7.6). Each space authenticates
  only the header and itself; both slots are tried at every unlock; regions are at least 256 KiB. Password changes
  keep the header's salts and settings. Rollback records are sealed, padded and shuffled. Every unlock saves.
- **Draft 1** (2026-11-30): first complete draft.
- **Draft 8** (2026-12-01): format version 3. Layers 1 and 2 authenticate the seal's head too, closing the
  Dodis–Katz-style gap that format 2 had when only an inner AEAD holds; 8.2 now has the argument. Threefish's tweak
  use confirmed (12.3). Version 2 files open and are re-saved as version 3.
- **Draft 7** (2026-11-30): built on desktop (v0.2.0). `salt_f` dropped (it only served the hardware-born key
  of draft 1); key file format written down (5). The header parser also refuses unknown fields.
- **Draft 6** (2026-11-30): the seal is implemented. All four layers pass official vectors (RFC 8452 through
  AWS-LC; draft-irtf-cfrg-xchacha A.3.1; Serpent-256 and Threefish-1024 from Crypto++'s test data, the latter
  from Skein's golden KAT). Found while building: the `serpent` crate's nominal key size is 128 bits, so the
  256-bit key goes in through `new_from_slice`, and a test checks that every key byte counts. Seal timings (9).
- **Draft 5** (2026-11-30): measured scrypt settings (4.1, 9); how the vault key's halves become roots (4.3).
  Key derivation implemented in `core/src/paranoid.rs`.
- **Draft 4** (2026-11-30): how the desktop finds the key file: remembered path, then a fingerprint scan of
  removable drives, then browse or drop (7.2).
- **Draft 3** (2026-11-30): Paranoid and the key file are always on: no switch, no v1 writer; creation requires
  saving the key file; v1 vaults are upgraded on first unlock (7.4).
- **Draft 2** (2026-11-30): decisions. The key file is required everywhere, exports included, so the factor is one
  portable file (Android keeps it encrypted under Keystore) instead of a hardware-born key. Layer 1 comes from
  AWS-LC (C) for implementation diversity; everything else stays RustCrypto.
