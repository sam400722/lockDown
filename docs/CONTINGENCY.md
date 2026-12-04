# Contingency plans

This file says what to do when something lockDown depends on turns out to be broken or malicious. It's written so it
can be followed under pressure, by the owner or by an agent working for them. Fill in the log at the bottom every
time it's used.

lockDown pulls in about 330 crates (Tauri and WebView glue for the most part). It also depends on code that ships
with the operating system: WebView2 on Windows, WebKitGTK on Linux, Android System WebView, and the OS itself.

## The worst case: how far a compromised library gets

Every crate is compiled into lockDown's own program, so malicious code in any one of them runs *as lockDown*.
lockDown's protections (the access lists, signed-DLLs-only, screenshot blocking) keep *other* programs out. They do
nothing against code that's already inside.

**On a user's machine**, while the app runs, it can:
- read the master password as it's typed;
- read the key file when it's loaded;
- unseal every stored password, since the in-memory sealing is tied to lockDown's own process;
- send it all out (the desktop app has no network code, but nothing at the OS level stops added code from using
  the network);
- with the password and key file, open every backup, export and old copy, not just the running vault.

**One unlock with a trojaned version means the whole vault is compromised.** That's why Case D tells users to change
their stored passwords and start over.

**On the build machine** (your PC, the Linux machine), build scripts and macros run as you while you compile. They
can reach:
- the Android signing keystore and the minisign key, and so sign trojaned releases that look genuine;
- the GitHub login and SSH keys;
- any vault on that machine.

They can also slip code into the build itself. This is arguably worse than the runtime case.

**What limits it today:**
- `Cargo.lock` plus `--locked` means a crate can only turn bad when we update it. Published versions can't be
  changed.
- Only people who install *and unlock* a bad version are exposed. A stolen vault file alone stays protected.
- Android has no internet permission.
- The page has no JavaScript dependencies.
- The four cipher layers protect against weak math, not malicious code, so they don't help here.

## How we hear about it

| Signal | Where | State |
|---|---|---|
| RustSec advisories against `Cargo.lock` | `.github/workflows/audit.yml`: on every push and once a day. A daily failure opens a GitHub issue | **On** |
| GitHub Dependabot alerts | Repo settings > Code security. Security updates are on too: GitHub opens a pull request with the fix | **On** (since 4 Dec 2026) |
| Private vulnerability reports from outsiders | Repo settings > Code security > Private vulnerability reporting, and [SECURITY.md](../SECURITY.md) | **On** (since 4 Dec 2026) |
| News for the big pieces: Tauri, wry, AWS-LC, RustCrypto, WebView2 and WebKitGTK | Their GitHub security advisories (Watch > Custom > Security alerts) | Owner's choice |

## First hour: triage

1. **Is it in our build?** Run `cargo tree -i <crate> --locked` on the current `Cargo.lock`. For a released version,
   use `git show v0.4.0:Cargo.lock | grep -A2 'name = "<crate>"'`.
2. **Which releases shipped it?** Run `git log -p -- Cargo.lock` to find when the bad version came in, then list
   the tags from that point on.
3. **Can it be reached?** Does lockDown call the affected function or feature, and on which platforms?
4. **What kind of problem is it?** Pick the case below.

## Case A: a bug in a dependency, and a fixed version exists

1. Update just that crate: `cargo update -p <crate> --precise <fixed>`. Then `cargo audit` should be clean.
2. Run all the tests (`run.bat test` on Windows, `./run.sh test` on Linux).
3. Release a patch version. Its notes say which advisory it fixes and whether users had any exposure.

## Case B: a bug in a dependency, and no fix yet

Choose the first option that works, top to bottom:

1. **Avoid it.** Turn off the feature, or stop calling the affected function, or check its input in lockDown first.
2. **Pin.** Go back to an earlier version that doesn't have the bug, if one is compatible.
3. **Patch it ourselves.** Fork the crate, fix it, and point Cargo at the fork in the workspace `Cargo.toml`
   (`[patch.crates-io] <crate> = { git = "https://github.com/sam400722/<crate>", rev = "<commit>" }`). Send the
   fix upstream. Take the patch out once a real release has it.
4. **Replace it** with another crate, if it's small enough to swap.
5. **If none of those work,** mark the affected releases on GitHub with a warning and tell users what to avoid,
   until 1 to 4 is possible.

`cargo audit` will keep failing until it's fixed. Don't silence the advisory (`--ignore`) unless the owner agrees
and the reason is written in the workflow file next to it.

## Case C: a weakness in one of the ciphers or key derivation functions

This is the case the vault design was built for (PARANOID.md). There are four seal layers, from unrelated designs
and libraries:
- AES-256-GCM-SIV, from AWS-LC;
- XChaCha20-Poly1305;
- Serpent;
- Threefish.

The key comes from Argon2id **and** scrypt **and** the key file, combined through SHA-2 and SHA-3. **A single broken
layer or function doesn't open a vault.** So:

1. There's no emergency for stored vaults. Say so in the advisory, so users don't panic.
2. Plan a new vault format that drops or replaces the weak piece. Bump the format version, and have the app
   re-seal every vault on its next unlock (the v2 to v3 upgrade already works this way).
3. If **two** layers fall at once, or the key derivation side has a problem that applies to every vault (not to
   one implementation), treat it as Case D for exports and backups: tell users to make a fresh export and delete
   the old ones.

## Case D: an infected dependency (supply-chain attack)

Malicious code that runs inside lockDown can see what lockDown sees while it's unlocked. lockDown's own protections
are aimed at *other* programs, not at code running inside it. Two things limit the damage:
- the Android build has no internet permission;
- every build uses `--locked`, so new versions never sneak in.

Even so, the desktop has nothing stopping network access at the OS level.

1. **Stop.** No releases and no merges until it's understood. Don't run builds that include the bad version.
2. **Find out whether any release shipped it** (triage steps 1 and 2). Check the checksums and minisign signatures
   of what was published against a clean rebuild.
3. **If no release has it:** pin away from the bad version (Case B), build on a clean machine, and check the
   dependency tree for anything else from the same author or account.
4. **If a release has it:**
   - Take the affected files off the GitHub releases page. Mark the release as **withdrawn** in its title and notes.
   - Publish a GitHub security advisory and put a warning at the top of the README.
   - **Tell users that anything they unlocked with that version may be exposed.**
     - Change the passwords stored in the vault, starting with the most important accounts.
     - Make a new vault with a **new master password and a new key file**: "Start over" on the lock screen, or a fresh install.
       Then import the items from an export, or type them in.
     - Delete old exports and old key files.
   - Release a clean version built from a clean machine with the bad crate removed, and say so in its notes.
5. Report the crate to crates.io (help@crates.io) and to RustSec.

## Case E: a hole in lockDown's own code

Same as Case A, with the fix in our own code, plus:
- Add a test that fails without the fix.
- If it could expose secrets, follow Case D's user advice for the versions affected.

## Case F: a hole in the operating system's web view or the OS itself

WebView2, WebKitGTK and Android System WebView are updated by the system, not by us.

1. Tell users in the release notes or README which update fixes it: Windows Update or the WebView2 runtime,
   `apt`/`dnf`/`pacman` for WebKitGTK, the Play Store for Android System WebView.
2. If it's serious and there's no fix yet, look for a workaround in lockDown. On Windows, for example, a WebView2
   flag can turn a feature off, or the CSP can be tightened.
3. If needed, add a version check that warns at startup when the runtime is older than the fix.

## Case G: our signing key is stolen

This covers the Android release key (the keystore outside the repo) and the minisign key (`minisign.pub`).

1. **minisign:** make a new key pair. Publish the new public key in `minisign.pub` and the README, with the date,
   and re-sign current releases. Say the old key is revoked.
2. **Android:** rotate with APK signature scheme v3 key rotation (`apksigner rotate`), so installed copies accept
   the new key. Without rotation, users would have to uninstall, which deletes their phone vault, so keep an export
   first.
3. Look for releases signed with the stolen key after it leaked, and withdraw them (Case D, step 4).

## Getting ready (do these now, so the plans above work)

- [x] Turn on Dependabot alerts and private vulnerability reporting in the repo settings (4 Dec 2026).
- [ ] Keep an offline copy of both signing keys (an encrypted USB stick, not this PC). Without it, a lost key means
      users can't update the Android app.
- [ ] Add `cargo deny` (or `cargo vet`) to CI. It would check licences, ban known-bad crates, and flag duplicate or
      unexpected sources, which makes a swapped crate stand out.
- [ ] Make release builds reproducible, so anyone can check that a download matches the source.
- [ ] Remind users in the README to keep a current export and their recovery words, so starting over (Case D) never
      loses data.

## Log

Write down every time this file is used: the date, what happened, the case, what was done, and what to change here.

| Date | What happened | Case | What we did | Change to this plan |
|---|---|---|---|---|
| | | | | |
