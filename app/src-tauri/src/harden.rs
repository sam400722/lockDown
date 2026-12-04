//! Process hardening against other programs on the same PC (RESEARCH.md 4, "other programs"):
//!
//! 1. **No reading our memory, no injecting code** ([`protect_process`]). The process gets an access list that
//!    lets other programs running as the same user only see that lockDown is running, wait for it and end it:
//!    not read or write its memory, start threads in it, duplicate its handles or change the access list back.
//!    The same as KeePassXC's `createWindowsDACL`. Info-stealers and memory scrapers that run as the user are
//!    shut out; an administrator (SeDebugPrivilege) still gets in, and nothing in user mode can stop that.
//! 2. **No DLLs from the current folder** ([`safe_dll_search`]), so a DLL planted where lockDown was started from
//!    isn't loaded into it.
//! 3. **No screenshots** ([`exclude_from_capture`]): the window shows as black to screenshots, screen recording
//!    and screen sharing (Windows 10 2004 and later), which matters because a shown password is pixels.
//!
//! **Linux:** 1 is `prctl(PR_SET_DUMPABLE, 0)`. Other programs running as the same user can then no longer attach a
//! debugger (ptrace), read or write `/proc/<pid>/mem`, use `process_vm_readv`, or read `/proc/<pid>/environ`, `maps`
//! and the like, and no core dump is written if lockDown crashes. Root (CAP_SYS_PTRACE) still gets in. It covers
//! lockDown's own process; the WebKitGTK helper processes that draw the page are separate, but passwords never
//! reach the page (secure.rs). 2 has nothing to do: Linux doesn't load libraries from the current folder. 3 has no
//! equivalent: X11 lets any program read the screen, and on Wayland screen capture already goes through a portal
//! that asks the user, so the toggle is hidden on Linux ([`can_exclude_from_capture`]).
//!
//! Elsewhere: none of these (Android has its own sandbox and FLAG_SECURE).

/// Turns on 1. Called once at start-up.
pub fn protect_process() -> Result<(), String> {
    imp::protect_process()
}

/// Turns on 2. Called first thing at start-up, before anything loads a DLL by name.
pub fn safe_dll_search() {
    imp::safe_dll_search()
}

/// Whether this platform can do 3 (the page hides the switch where it can't).
pub fn can_exclude_from_capture() -> bool {
    cfg!(windows)
}

/// Windows: drops the environment variables that would let another program change WebView2's browser (a DevTools
/// port into the page, a different browser build). Call first thing, before any thread is started.
#[cfg(all(windows, not(debug_assertions)))]
pub use imp::scrub_environment;

/// Windows: the process mitigations (no global hooks or AppInit DLLs, Microsoft-signed DLLs only, no DLLs from
/// shares or sandboxed files, crash reports without the heap). Returns the names of any that failed.
#[cfg(windows)]
pub use imp::mitigations;

/// Windows: gives WebView2's processes (the page lives in them) the same access list as lockDown's own process.
#[cfg(windows)]
pub use imp::protect_children;

/// Windows: makes a file or folder readable and writable only by the user (see `imp::private_path`). Unix uses
/// file modes instead (lib.rs `make_private`).
#[cfg(windows)]
pub use imp::private_path;
#[cfg(all(windows, test))]
pub use imp::{token_user, user_sid};

/// Turns 3 on or off for a window.
pub fn exclude_from_capture(window: &tauri::WebviewWindow, on: bool) -> Result<(), String> {
    imp::exclude_from_capture(window, on)
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HWND};
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, AddAccessAllowedAceEx, CreateWellKnownSid, GetLengthSid, GetTokenInformation, InitializeAcl,
        TokenUser, WinCreatorOwnerRightsSid, ACL, ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
        OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Foundation::{FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{SetSearchPathMode, FILE_ALL_ACCESS, READ_CONTROL, WRITE_DAC};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
    use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess, OpenProcessToken, ProcessExtensionPointDisablePolicy,
        ProcessImageLoadPolicy, ProcessSignaturePolicy, SetProcessMitigationPolicy, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::System::WindowsProgramming::BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};

    /// What the user (and so every program running as the user) may still do to lockDown's process: the rights
    /// Windows gives to "protected" processes. Everything not granted is denied, PROCESS_VM_READ, PROCESS_VM_WRITE,
    /// PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE and WRITE_DAC among them.
    pub const USER_RIGHTS: u32 = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;

    /// Our token's TOKEN_USER (u64 storage keeps it aligned); the user's SID is `user_sid(&buf)`.
    pub fn token_user() -> Result<Vec<u64>, String> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err("can't open the process token".into());
            }
            let mut need = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut need);
            let mut buf = vec![0u64; (need as usize).div_ceil(8).max(1)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need);
            CloseHandle(token);
            if ok == 0 {
                return Err("can't read the process token".into());
            }
            Ok(buf)
        }
    }

    pub fn user_sid(token_user: &[u64]) -> PSID {
        unsafe { (*(token_user.as_ptr() as *const TOKEN_USER)).User.Sid }
    }

    /// Gives a file or folder an access list with one entry, the user, and no inherited ones: the Windows form of
    /// Unix's 0600/0700. A folder's entry is inherited by what's inside it.
    pub fn private_path(path: &std::path::Path) -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt as _;
        let tu = token_user()?;
        let sid = user_sid(&tu);
        let inherit = if path.is_dir() { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        unsafe {
            let size = (std::mem::size_of::<ACL>() as u32 + 12 + GetLengthSid(sid) + 3) & !3;
            let mut acl = vec![0u32; size as usize / 4];
            let pacl = acl.as_mut_ptr() as *mut ACL;
            if InitializeAcl(pacl, size, ACL_REVISION) == 0 || AddAccessAllowedAceEx(pacl, ACL_REVISION, inherit, FILE_ALL_ACCESS, sid) == 0 {
                return Err("can't build the access list".into());
            }
            let r = SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                pacl,
                std::ptr::null(),
            );
            if r != ERROR_SUCCESS {
                return Err(format!("can't set the access list (error {r})"));
            }
        }
        Ok(())
    }

    pub fn protect_process() -> Result<(), String> {
        protect(unsafe { GetCurrentProcess() })
    }

    /// Gives a process (ours, or one of the WebView2 processes we started) the access list described at the top.
    fn protect(process: HANDLE) -> Result<(), String> {
        unsafe {
            // The user's SID, from our own token.
            let tu = token_user()?;
            let user_sid = user_sid(&tu);

            // OWNER RIGHTS: without this ACE the owner (the user) could always read and rewrite the access list,
            // so a program could simply put the old one back. With it, the owner gets only READ_CONTROL.
            let mut owner_sid = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
            let mut owner_len = SECURITY_MAX_SID_SIZE;
            if CreateWellKnownSid(WinCreatorOwnerRightsSid, std::ptr::null_mut(), owner_sid.as_mut_ptr().cast(), &mut owner_len) == 0 {
                return Err("can't make the owner-rights SID".into());
            }
            let owner_sid = owner_sid.as_mut_ptr().cast();

            // ACL header plus two ACCESS_ALLOWED_ACEs (8-byte header + 4-byte mask, the SID replacing the SidStart
            // field), rounded to 4 bytes.
            let size = std::mem::size_of::<ACL>() as u32 + 2 * 12 + GetLengthSid(user_sid) + GetLengthSid(owner_sid);
            let size = (size + 3) & !3;
            let mut acl = vec![0u32; size as usize / 4];
            let pacl = acl.as_mut_ptr() as *mut ACL;
            if InitializeAcl(pacl, size, ACL_REVISION) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, USER_RIGHTS, user_sid) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, READ_CONTROL, owner_sid) == 0
            {
                return Err("can't build the access list".into());
            }
            let r = SetSecurityInfo(
                process,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                pacl,
                std::ptr::null(),
            );
            if r != ERROR_SUCCESS {
                return Err(format!("can't set the access list (error {r})"));
            }
        }
        Ok(())
    }

    pub fn safe_dll_search() {
        unsafe {
            // An empty string takes the current folder out of the DLL search order.
            SetDllDirectoryW([0u16].as_ptr());
            SetSearchPathMode(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE);
            // DLLs loaded by name come only from the app's folder and System32: not from the folders in PATH, which
            // programs running as the user can often write to (a planted DLL named like one Windows looks for).
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        }
    }

    /// The environment variables through which WebView2 lets whoever starts the app change its browser: open a
    /// DevTools port into the page (`ADDITIONAL_BROWSER_ARGUMENTS`), run a different browser build
    /// (`BROWSER_EXECUTABLE_FOLDER`), or keep its data elsewhere. Any program running as the user can set these for
    /// every later start (HKCU\Environment), so release builds drop them before the window is made. The same settings
    /// in the registry live under HKCU\Software\Policies, which only an administrator can write.
    #[cfg_attr(all(debug_assertions, not(test)), allow(dead_code))]
    pub const WEBVIEW2_OVERRIDES: &[&str] = &[
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
        "WEBVIEW2_USER_DATA_FOLDER",
        "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
        "WEBVIEW2_CHANNEL_SEARCH_KIND",
        "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
        "WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
    ];

    #[cfg_attr(debug_assertions, allow(dead_code))]
    pub fn scrub_environment() {
        for name in WEBVIEW2_OVERRIDES {
            // Safety: called first thing in main, before any other thread exists.
            unsafe { std::env::remove_var(name) };
        }
    }

    /// Windows' own exploit mitigations for this process, set once at start-up. Each blocks a way code gets into a
    /// process without needing to open it (which the access list already stops):
    /// - extension points off: no global window hooks (`SetWindowsHookEx`, the classic keylogger and injection
    ///   route), AppInit DLLs, Winsock LSPs or legacy IMEs load into lockDown;
    /// - only Microsoft-signed DLLs load from now on, so a planted or injected DLL is refused even if something
    ///   tries to load it (lockDown is one exe; WebView2's own DLL is Microsoft's);
    /// - no DLLs from network shares or from low-integrity (sandboxed, downloaded) files, and System32 first;
    /// - crash reports leave the heap out, so a crash dump doesn't carry the vault's memory.
    ///
    /// Returns the ones that failed (an older Windows without one, say); the others still apply.
    pub fn mitigations() -> Vec<&'static str> {
        let mut failed = vec![];
        let set = |policy, flags: u32| unsafe { SetProcessMitigationPolicy(policy, (&flags as *const u32).cast(), 4) != 0 };
        // Bit 0 of each: DisableExtensionPoints, MicrosoftSignedOnly.
        if !set(ProcessExtensionPointDisablePolicy, 1) {
            failed.push("extension points");
        }
        // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
        if !set(ProcessImageLoadPolicy, 0b111) {
            failed.push("image load");
        }
        if !set(ProcessSignaturePolicy, 1) {
            failed.push("signed DLLs only");
        }
        if unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) } < 0 {
            failed.push("crash reports without heap");
        }
        failed
    }

    /// WebView2's processes (the browser, the page's renderer, GPU and utility processes) are started by lockDown
    /// but don't get its access list, and the renderer holds the page: item titles, usernames and notes as text.
    /// A thread gives each new one the same access list as soon as it appears (Chromium starts more as it goes).
    /// They keep the handles they got when they were made, so WebView2 itself still works; other programs
    /// running as the user, crash handlers included, can no longer read them.
    pub fn protect_children() {
        std::thread::spawn(|| {
            let me = unsafe { GetCurrentProcessId() };
            let mut done: std::collections::HashSet<(u32, u64)> = Default::default();
            loop {
                for (pid, created) in descendants(me) {
                    if done.contains(&(pid, created)) {
                        continue;
                    }
                    unsafe {
                        let h = OpenProcess(WRITE_DAC | READ_CONTROL | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                        if h.is_null() {
                            continue; // gone already, or not ours to change
                        }
                        // Same process as listed (a PID can be reused): check its start time.
                        if start_time(h) == Some(created) && protect(h).is_ok() {
                            done.insert((pid, created));
                        }
                        CloseHandle(h);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        });
    }

    fn start_time(h: HANDLE) -> Option<u64> {
        let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (z(), z(), z(), z());
        if unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } == 0 {
            return None;
        }
        Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
    }

    /// Every process started by `root`, directly or further down, with its start time. A process only counts if it
    /// started after its parent, so one left over from an earlier process with a reused PID isn't taken in.
    pub fn descendants(root: u32) -> Vec<(u32, u64)> {
        let mut all = vec![];
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return vec![];
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    all.push((e.th32ProcessID, e.th32ParentProcessID));
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        let started = |pid: u32| unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let t = start_time(h);
            CloseHandle(h);
            t
        };
        let mut out = vec![];
        let mut frontier = vec![(root, started(root).unwrap_or(0))];
        while let Some((parent, parent_start)) = frontier.pop() {
            for &(pid, ppid) in &all {
                if ppid == parent && pid != parent && pid != 0 {
                    if let Some(t) = started(pid) {
                        if t >= parent_start && !out.iter().any(|&(p, _)| p == pid) {
                            out.push((pid, t));
                            frontier.push((pid, t));
                        }
                    }
                }
            }
        }
        out
    }

    pub fn exclude_from_capture(window: &tauri::WebviewWindow, on: bool) -> Result<(), String> {
        let hwnd = window.hwnd().map_err(|e| e.to_string())?.0 as HWND;
        let ok = unsafe { SetWindowDisplayAffinity(hwnd, if on { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE }) };
        if ok == 0 {
            return Err("Windows refused to change screenshot protection".into());
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    pub fn protect_process() -> Result<(), String> {
        // SAFETY: prctl with PR_SET_DUMPABLE takes one integer argument and touches no memory of ours.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) } != 0 {
            return Err(format!("prctl(PR_SET_DUMPABLE): {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }
    pub fn safe_dll_search() {}
    pub fn exclude_from_capture(_: &tauri::WebviewWindow, _: bool) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
mod imp {
    pub fn protect_process() -> Result<(), String> {
        Ok(())
    }
    pub fn safe_dll_search() {}
    pub fn exclude_from_capture(_: &tauri::WebviewWindow, _: bool) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
        PROCESS_VM_READ, PROCESS_VM_WRITE,
    };
    use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;

    /// Can a fresh handle to this process be opened with `rights`? (A real access check, unlike the pseudo-handle
    /// from GetCurrentProcess, which always has every right.)
    fn can_open(rights: u32) -> bool {
        unsafe {
            let h = OpenProcess(rights, 0, GetCurrentProcessId());
            if h.is_null() {
                return false;
            }
            CloseHandle(h);
            true
        }
    }

    /// Hardens the test process itself, then checks what another program running as this user could still do.
    /// Run elevated with SeDebugPrivilege *enabled* (a debugger), the open would succeed: that's the admin limit.
    #[test]
    fn other_programs_cant_read_or_inject_into_the_process() {
        assert!(can_open(PROCESS_VM_READ), "before hardening, reading memory is allowed (else this test proves nothing)");
        super::protect_process().unwrap();
        for (name, r) in [
            ("read memory", PROCESS_VM_READ | PROCESS_QUERY_INFORMATION),
            ("write memory", PROCESS_VM_WRITE),
            ("start a thread", PROCESS_CREATE_THREAD),
            ("duplicate handles", PROCESS_DUP_HANDLE),
            ("rewrite the access list", WRITE_DAC),
        ] {
            assert!(!can_open(r), "another program could still {name}");
        }
        assert!(can_open(super::imp::USER_RIGHTS), "seeing it run, waiting for it and ending it still work");
    }

    fn can_open_pid(pid: u32, rights: u32) -> bool {
        unsafe {
            let h = OpenProcess(rights, 0, pid);
            if h.is_null() {
                return false;
            }
            CloseHandle(h);
            true
        }
    }

    /// Processes this one starts (WebView2's, in the app) get the same access list soon after they appear.
    #[test]
    fn child_processes_are_shut_out_too() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(can_open_pid(pid, PROCESS_VM_READ), "a fresh child is readable (else this test proves nothing)");
        let me = unsafe { GetCurrentProcessId() };
        assert!(super::imp::descendants(me).iter().any(|&(p, _)| p == pid), "found as a child");
        super::protect_children();
        let mut shut = false;
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if !can_open_pid(pid, PROCESS_VM_READ) {
                shut = true;
                break;
            }
        }
        assert!(shut, "the child's memory is still readable by other programs");
        assert!(!can_open_pid(pid, PROCESS_CREATE_THREAD | PROCESS_VM_WRITE));
        assert!(can_open_pid(pid, super::imp::USER_RIGHTS));
        // Our own handle from starting it still has every right, so ending it works.
        child.kill().unwrap();
        let _ = child.wait();
    }

    /// The variables that would let another program open a DevTools port into the page, or swap WebView2's browser.
    #[test]
    fn webview2_overrides_are_dropped() {
        for name in super::imp::WEBVIEW2_OVERRIDES {
            unsafe { std::env::set_var(name, "--remote-debugging-port=9999") };
        }
        super::imp::scrub_environment();
        for name in super::imp::WEBVIEW2_OVERRIDES {
            assert!(std::env::var_os(name).is_none(), "{name} survived");
        }
    }

    /// After the mitigations, an unsigned DLL is refused even when loaded on purpose (as an injected one would be).
    #[test]
    fn only_microsoft_signed_dlls_load_after_the_mitigations() {
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        // An unsigned DLL: this crate's own build output, when it's there.
        let exe = std::env::current_exe().unwrap();
        let Some(dll) = exe.ancestors().map(|d| d.join("lockdown_lib.dll")).find(|p| p.exists()) else {
            eprintln!("no unsigned DLL to try; skipped");
            return;
        };
        let failed = super::mitigations();
        assert!(failed.is_empty(), "mitigations not applied: {failed:?}");
        let w: Vec<u16> = dll.as_os_str().to_string_lossy().encode_utf16().chain([0]).collect();
        assert!(unsafe { LoadLibraryW(w.as_ptr()) }.is_null(), "an unsigned DLL loaded: {}", dll.display());
        // Windows' own still load.
        let k: Vec<u16> = "dbghelp.dll".encode_utf16().chain([0]).collect();
        assert!(!unsafe { LoadLibraryW(k.as_ptr()) }.is_null(), "a Windows DLL was refused");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    /// Can another program running as this user read something ptrace-protected about this process? `environ` is
    /// checked with PTRACE_MODE_READ, which Yama (ptrace_scope) leaves alone, so before hardening it is readable.
    fn other_program_can_read_environ() -> bool {
        let path = format!("/proc/{}/environ", std::process::id());
        std::process::Command::new("cat")
            .arg(path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Hardens the test process itself (it stays hardened for the rest of the run, which harms nothing), then checks
    /// that another program running as this user is shut out. Run as root, the read would succeed: that's the limit.
    #[test]
    fn other_programs_cant_read_the_process() {
        assert!(other_program_can_read_environ(), "before hardening, reading is allowed (else this test proves nothing)");
        super::protect_process().unwrap();
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
        assert!(!other_program_can_read_environ(), "another program could still read the process");
    }
}
