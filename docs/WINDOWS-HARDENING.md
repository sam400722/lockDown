# Windows hardening pass, 4 December 2026

This is the Windows follow-up to [HARDENING-NIGHT.md](HARDENING-NIGHT.md), the Linux pass. It covers the attacks
seen against password managers on Windows, checked against lockDown and patched where they were open. Everything
below was checked in the real app (a debug build driven over DevTools, with a throwaway vault), as well as in unit
tests.

## Patched

| # | Attack | Real-world example | What was done | How it was checked |
|---|---|---|---|---|
| 1 | **WebView2 hijack through environment variables.** A program running as you sets `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` in your user environment. On the next start, lockDown opens a DevTools port, and through it the program drives the page and calls every vault command. `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` would even swap in its own browser. | The usual way into WebView2 and Electron apps | Release builds drop all seven `WEBVIEW2_*` override variables before the window is made. The registry versions are under `HKCU\Software\Policies`, which only an administrator can write. | Unit test. The debug-only screenshot and e2e scripts use exactly this route, which shows it was real. |
| 2 | **Page memory.** WebView2's processes weren't covered by lockDown's access list, and the renderer holds the page: titles, usernames and notes as text. Any program running as you could read them. | Memory scrapers and info-stealers | A thread gives every WebView2 process (browser, renderer, GPU, utility) the same access list as soon as it appears. PID reuse is checked through start times. | Real app: all 6 WebView2 processes refuse `PROCESS_VM_READ` and `CREATE_THREAD`, and the app keeps working. Unit test with a child process. |
| 3 | **DLL injection that gets past the access list:** global window hooks (`SetWindowsHookEx`), AppInit DLLs, Winsock LSPs, a DLL planted in a PATH folder | Keyloggers, injectors | Process mitigation policies: extension points off, **Microsoft-signed DLLs only**, no remote or low-label images, System32 first. `SetDefaultDllDirectories` takes PATH folders out of the DLL search. | Unit test: an unsigned DLL is refused, and Windows DLLs still load. Real app: every policy applied, and WebView2 works. |
| 4 | **Settings tampering:** editing `settings.json` to switch screenshot blocking off | KeePass CVE-2023-24055 (a config file edited to export the vault) | The setting moved into the encrypted, authenticated vault. While locked the window is always hidden. `settings.json` is ignored. | Real app: hidden while locked, visible once unlocked when the vault allows it, hidden again on lock. A planted `settings.json` that says "allow" changes nothing. Core test: a tampered file is refused. |
| 5 | **Crash dumps** of the unlocked app | Dumps of KeePass's memory: CVE-2023-32784 used dumps to recover the master password | Windows crash reports leave lockDown's heap out (`WerSetFlags(NOHEAP)`). Crash handlers can no longer open WebView2's processes (2). | Applied at start. A crash wasn't forced. |

From earlier passes, still in place: lockDown's own access list, no DLLs from the current folder, capture exclusion, clipboard formats kept out of history and cloud clipboard, sealed secrets in memory (`CryptProtectMemory`), owner-only files, lock before sleep and on Win+L, the all-users install option, the navigation guard, the CSP and Trusted Types.

## Open, on purpose or for now

- **A program running as you can still:**
  - read the clipboard while a password is on it (at most 30 seconds, or until you lock);
  - send fake clicks to the window (`SendInput`) while it's unlocked;
  - log keys with a low-level keyboard hook, which needs no injection.

  The fix for typing is a separate secure desktop, as KeePass offers. It was left out earlier as too heavy for now.
- **An administrator** (or anything with SeDebugPrivilege) gets past every user-level protection. Nothing in user mode can stop that.
- **Per-user installs** (the installer's "just me" choice) can be swapped by a program running as you. "All users" can't.
- **Old copies of the vault** in Volume Shadow Copies, File History or backups still open with the password and key file that were current when they were made. Changing the password doesn't reach them.
- **No dynamic code policy** (`ProcessDynamicCodePolicy`): not tried with WebView2's loader yet.
- **File dialogs:** with signed-DLLs-only on, third-party shell extensions (some cloud-drive or archive add-ons) won't appear in lockDown's Open and Save dialogs. Microsoft's own, OneDrive included, still load. This hasn't been tried with a real third-party extension.

**Later:** the audit of 5 December 2026 ([AUDIT-2026-12-05.md](AUDIT-2026-12-05.md)) added thread access lists, System32-only DLL loading for the exe, and WebView2 private mode.
