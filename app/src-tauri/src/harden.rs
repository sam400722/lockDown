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
/// Windows: the user's SID, for the bait files' audit setup (bait_windows.rs).
#[cfg(windows)]
pub use imp::{token_user, user_sid};

/// Linux: what lockDown does with its environment at start-up (see [`linux_start`]).
#[cfg(any(target_os = "linux", test))]
pub mod linux_start {
    //! Linux's versions of the WebView2 override variables (Windows: `imp::WEBVIEW2_OVERRIDES`). Any program
    //! running as the user can set environment variables for every later start (`~/.profile`, `~/.config/environment.d`,
    //! a `.desktop` file), and each of these either opens the page to outside control or loads someone else's code into
    //! lockDown or its web process:
    //! - `WEBKIT_INSPECTOR_SERVER` / `_HTTP_SERVER`: WebKitGTK's remote inspector, a DevTools port into the page;
    //! - `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS`, `WEBKIT_FORCE_SANDBOX`: turn the web process sandbox off;
    //! - `WEBKIT_INJECTED_BUNDLE_PATH`, `WEBKIT_EXEC_PATH`: run a different web process or load a bundle into it;
    //! - `GTK_MODULES`, `GTK3_MODULES`, `GTK_PATH`, `GIO_EXTRA_MODULES`, `GIO_MODULE_DIR`, the GStreamer plugin
    //!   paths and the gdk-pixbuf loader paths: libraries GTK, GIO, GStreamer and gdk-pixbuf load at start;
    //! - `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`: libraries the system loader puts into the process;
    //! - `GTK_IM_MODULE_FILE`, `GTK_EXE_PREFIX`: where GTK finds its input-method and other modules;
    //! - `GCONV_PATH`: where the C library finds character-set converters, which are libraries too;
    //! - the graphics and video driver paths (Mesa, GLVND, Vulkan, VA-API, VDPAU) and PipeWire's module paths:
    //!   drivers are libraries loaded into lockDown and its web process;
    //! - `GTK_DEBUG`: `interactive` opens GTK's inspector on the window;
    //! - anything starting `JSC_`: JavaScriptCore's own options, which can switch on its testing hooks.
    //!
    //! Driver and module paths are needed on some systems (NixOS, some NVIDIA set-ups), so those are kept when
    //! every entry is in a folder only root can write to ([`SYSTEM_FOLDERS`]) and dropped when one points anywhere a
    //! program running as the user could have put a file.
    //!
    //! The loader variables act before `main` runs, so dropping them isn't enough: lockDown starts itself again
    //! without them (`exec`), and if a preloaded library is still mapped after that (one that hooked `exec` to stay),
    //! the lock screen says so.
    //!
    //! **AppImage:** its launcher points some of these at libraries inside the AppImage itself. A path variable is kept
    //! when every folder in it is inside the AppImage's own mount (`APPDIR`), and only when lockDown's own program is
    //! in there too, so a made-up `APPDIR` doesn't count.
    //!
    //! **Lists are filtered entry by entry.** The AppImage launcher puts its own folders in front of whatever
    //! `LD_LIBRARY_PATH` was already set, and ends the list with `:`. Dropping the whole variable because of a foreign
    //! entry would take the AppImage's own libraries away with it (it then only starts where the system happens to
    //! have WebKitGTK). An empty entry, such as that trailing `:`, means "the current folder" to the system loader;
    //! today the launcher changes into its own read-only mount first, so nothing can be planted there, but that's
    //! the launcher's detail to change. So the good entries are kept, foreign and empty ones go, and a changed
    //! `LD_LIBRARY_PATH` means a fresh start with the trimmed one (an AppImage start always has one, for the `:`).
    //!
    //! Release builds only: debug builds keep them for development tools.

    use std::path::Path;

    /// Dropped whatever their value.
    pub const ALWAYS: &[&str] = &[
        "WEBKIT_INSPECTOR_SERVER",
        "WEBKIT_INSPECTOR_HTTP_SERVER",
        "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS",
        "WEBKIT_FORCE_SANDBOX",
        "WEBKIT_INJECTED_BUNDLE_PATH",
        "WEBKIT_EXEC_PATH",
        "GTK_MODULES",
        "GTK3_MODULES",
        "GIO_EXTRA_MODULES",
        "LD_PRELOAD",
        "LD_AUDIT",
        "GTK_DEBUG",
    ];

    /// Dropped whatever their value, by the start of their name.
    pub const ALWAYS_PREFIXES: &[&str] = &["JSC_"];

    /// Dropped unless every entry is inside the AppImage or in a folder only root can write to.
    pub const SYSTEM_PATHS: &[&str] = &[
        "GTK_IM_MODULE_FILE",
        "GTK_EXE_PREFIX",
        "GCONV_PATH",
        "LIBGL_DRIVERS_PATH",
        "LIBGL_DRIVERS_DIR",
        "GBM_BACKENDS_PATH",
        "__EGL_VENDOR_LIBRARY_DIRS",
        "__EGL_VENDOR_LIBRARY_FILENAMES",
        "VK_ICD_FILENAMES",
        "VK_DRIVER_FILES",
        "VK_ADD_DRIVER_FILES",
        "VK_LAYER_PATH",
        "VK_ADD_LAYER_PATH",
        "VK_IMPLICIT_LAYER_PATH",
        "VK_ADD_IMPLICIT_LAYER_PATH",
        "LIBVA_DRIVERS_PATH",
        "VDPAU_DRIVER_PATH",
        "GST_REGISTRY",
        "GST_REGISTRY_1_0",
        "PIPEWIRE_MODULE_DIR",
        "SPA_PLUGIN_DIR",
    ];

    /// Folders only root can write to on an ordinary system (the last ones are NixOS's and Guix's).
    pub const SYSTEM_FOLDERS: &[&str] =
        &["/usr", "/lib", "/lib64", "/lib32", "/etc", "/opt", "/nix/store", "/run/opengl-driver", "/run/current-system", "/gnu/store"];

    /// Dropped unless every folder in them is inside the AppImage lockDown runs from.
    pub const PATHS: &[&str] = &[
        "GTK_PATH",
        "GIO_MODULE_DIR",
        "GST_PLUGIN_PATH",
        "GST_PLUGIN_PATH_1_0",
        "GST_PLUGIN_SYSTEM_PATH",
        "GST_PLUGIN_SYSTEM_PATH_1_0",
        "GST_PLUGIN_SCANNER",
        "GST_PLUGIN_SCANNER_1_0",
        "GDK_PIXBUF_MODULE_FILE",
        "GDK_PIXBUF_MODULEDIR",
        "LD_LIBRARY_PATH",
    ];

    /// The ones the system loader reads before `main`: dropping them needs a fresh start.
    pub const LOADER: &[&str] = &["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"];

    /// Set on the fresh start, carrying the libraries `LD_PRELOAD` named, to check they're gone.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub const RESTARTED: &str = "LOCKDOWN_RESTARTED_WITHOUT";

    #[derive(Debug, Default, PartialEq, Eq)]
    pub struct Plan {
        /// Variables to remove.
        pub drop: Vec<String>,
        /// Path lists to replace with only their allowed entries.
        pub set: Vec<(String, String)>,
        /// A loader variable was set: start again without it.
        pub restart: bool,
        /// The libraries `LD_PRELOAD` and `LD_AUDIT` named, to look for after the fresh start.
        pub preloaded: Vec<String>,
    }

    /// Whether every entry of a `:`-separated path list is inside `appdir`.
    fn inside(value: &str, appdir: &Path) -> bool {
        let entries: Vec<&str> = value.split(':').filter(|e| !e.is_empty()).collect();
        !entries.is_empty()
            && entries.iter().all(|e| {
                let p = Path::new(e);
                e.starts_with('/') && !p.components().any(|c| matches!(c, std::path::Component::ParentDir)) && p.starts_with(appdir)
            })
    }

    /// Whether every entry of a `:`-separated path list is in one of [`SYSTEM_FOLDERS`].
    fn in_system_folders(value: &str) -> bool {
        let mut entries = value.split(':').filter(|e| !e.is_empty()).peekable();
        entries.peek().is_some() && entries.all(|e| SYSTEM_FOLDERS.iter().any(|f| inside(e, Path::new(f))))
    }

    /// What to do with the environment `vars`, for a program at `exe` (`APPDIR` taken from `vars`).
    pub fn plan(vars: &[(String, String)], exe: &Path) -> Plan {
        let get = |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        // The AppImage's own folder, only if lockDown really runs from it.
        let appdir = get("APPDIR").filter(|d| d.starts_with('/')).map(Path::new).filter(|d| d.components().count() > 2 && exe.starts_with(d));
        let mut out = Plan::default();
        for (name, value) in vars {
            let n = name.as_str();
            let system = SYSTEM_PATHS.contains(&n);
            if ALWAYS.contains(&n) || ALWAYS_PREFIXES.iter().any(|p| n.starts_with(p)) {
                out.drop.push(name.clone());
            } else if PATHS.contains(&n) || system {
                let allowed = |e: &&str| appdir.is_some_and(|d| inside(e, d)) || (system && in_system_folders(e));
                let kept: Vec<&str> = value.split(':').filter(allowed).collect();
                if !kept.is_empty() && kept.len() == value.split(':').count() {
                    continue; // every entry is fine: left as it is
                }
                if kept.is_empty() {
                    out.drop.push(name.clone());
                } else {
                    out.set.push((name.clone(), kept.join(":")));
                }
            } else {
                continue;
            }
            if LOADER.contains(&n) {
                out.restart = true;
            }
            if n == "LD_PRELOAD" || n == "LD_AUDIT" {
                out.preloaded.extend(value.split([':', ' ']).filter(|s| !s.is_empty()).map(str::to_string));
            }
        }
        out
    }

    /// Whether any of `libraries` is mapped in a process whose `/proc/<pid>/maps` is `maps`. A bare name (`libx.so`)
    /// matches by file name, a path by the whole path.
    pub fn still_loaded(maps: &str, libraries: &[String]) -> bool {
        maps.lines().filter_map(|l| l.split_whitespace().nth(5)).any(|mapped| {
            libraries.iter().any(|lib| {
                if lib.contains('/') {
                    mapped == lib
                } else {
                    Path::new(mapped).file_name().is_some_and(|f| f == lib.as_str())
                }
            })
        })
    }

    /// Release builds, first thing in `run()`: drops the variables, and if a loader variable was set, starts lockDown
    /// again without it (this call then doesn't return). Returns whether a preloaded library survived the fresh start
    /// and is in the process anyway, for the lock screen to warn about.
    #[cfg(target_os = "linux")]
    pub fn scrub_and_restart() -> bool {
        use std::os::unix::process::CommandExt as _;
        let vars: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().unwrap_or_default())))
            .collect();
        let exe = std::fs::read_link("/proc/self/exe").unwrap_or_default();
        let p = plan(&vars, &exe);
        for name in &p.drop {
            // Safety: called first thing in main, before any other thread exists.
            unsafe { std::env::remove_var(name) };
        }
        for (name, value) in &p.set {
            unsafe { std::env::set_var(name, value) };
        }
        let earlier: Option<Vec<String>> =
            std::env::var(RESTARTED).ok().map(|v| v.split('\n').filter(|s| !s.is_empty()).map(str::to_string).collect());
        if let Some(earlier) = earlier {
            unsafe { std::env::remove_var(RESTARTED) };
            // Starting from /proc/self/exe names the process "exe" (in ps, system monitors, `pkill`): put the
            // program's own name back (the kernel keeps 15 bytes).
            if let Some(name) = exe.file_name().and_then(|n| n.to_str()) {
                let name = name.strip_suffix(" (deleted)").unwrap_or(name);
                if let Ok(c) = std::ffi::CString::new(&name.as_bytes()[..name.len().min(15)]) {
                    // Safety: a valid NUL-terminated string; only this thread exists yet.
                    unsafe { libc::prctl(libc::PR_SET_NAME, c.as_ptr()) };
                }
            }
            // The fresh start: anything that was preloaded should be gone now.
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
            return p.restart || still_loaded(&maps, &earlier);
        }
        if p.restart {
            unsafe { std::env::set_var(RESTARTED, p.preloaded.join("\n") + "\n") };
            let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
            // exec only returns if it failed.
            let mut cmd = std::process::Command::new("/proc/self/exe");
            if let Some(argv0) = std::env::args_os().next() {
                cmd.arg0(argv0); // keep the name GTK and the desktop see
            }
            let e = cmd.args(args).exec();
            eprintln!("lockDown: couldn't start again without LD_PRELOAD and friends: {e}");
            unsafe { std::env::remove_var(RESTARTED) };
            return !p.preloaded.is_empty();
        }
        false
    }

    /// Linux: whether other programs running as the user can attach to lockDown's web process, which, unlike
    /// lockDown's own process, Linux doesn't let an app protect (`PR_SET_DUMPABLE` is reset when WebKitGTK starts
    /// it). With Yama's `ptrace_scope` at 1 or more (Ubuntu, Arch and others) only a parent can; at 0 (Fedora, Debian
    /// and others), any program running as the user can read the page: titles, usernames, notes.
    #[cfg(target_os = "linux")]
    pub fn web_process_readable() -> bool {
        std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").map(|s| s.trim() == "0").unwrap_or(true)
    }
}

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
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
    use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessIdOfThread, GetProcessTimes, OpenProcess, OpenProcessToken, OpenThread,
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSignaturePolicy, SetProcessMitigationPolicy,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, THREAD_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::System::WindowsProgramming::BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};

    /// What the user (and so every program running as the user) may still do to lockDown's process: the rights
    /// Windows gives to "protected" processes. Everything not granted is denied, PROCESS_VM_READ, PROCESS_VM_WRITE,
    /// PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE and WRITE_DAC among them.
    pub const USER_RIGHTS: u32 = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;

    /// The same for each of its threads: see that it exists and wait for it. A thread has an access list of its
    /// own, which the process's doesn't cover: left as Windows makes it, any program running as the user can open a
    /// thread of a process it can't open, stop it, and point it at other code by rewriting its registers
    /// (THREAD_SET_CONTEXT, or queueing an APC), which gets code running inside lockDown without ever touching its
    /// memory from outside. So THREAD_SET_CONTEXT, THREAD_GET_CONTEXT, THREAD_SUSPEND_RESUME, THREAD_TERMINATE and
    /// the rest are denied.
    pub const USER_THREAD_RIGHTS: u32 = PROCESS_SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION;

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
        protect(unsafe { GetCurrentProcess() }, USER_RIGHTS)
    }

    /// Gives a process or thread (ours, or one of the WebView2 processes we started) the access list described at
    /// the top: the user gets `rights` and nothing else.
    fn protect(process: HANDLE, rights: u32) -> Result<(), String> {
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
                || AddAccessAllowedAce(pacl, ACL_REVISION, rights, user_sid) == 0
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
            // DLLs loaded by name come only from System32: not from the folders in PATH, which programs running as
            // the user can often write to, and not from lockDown's own folder either (a planted DLL named like one
            // Windows looks for). lockDown is one exe and ships no DLLs. The DLLs the exe itself names are held to
            // System32 by the linker flag in build.rs, since they load before this line runs.
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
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
    ///
    /// The same thread gives every thread of lockDown and of those processes its own access list
    /// ([`USER_THREAD_RIGHTS`]), again as they appear.
    pub fn protect_children() {
        protect_threads(&[unsafe { GetCurrentProcessId() }]); // the threads there are now, before anything else runs
        std::thread::spawn(|| {
            let me = unsafe { GetCurrentProcessId() };
            let mut done: std::collections::HashSet<(u32, u64)> = Default::default();
            loop {
                let family = descendants(me);
                let mut pids: Vec<u32> = family.iter().map(|&(pid, _)| pid).collect();
                pids.push(me);
                done.retain(|(pid, _)| pids.contains(pid));
                for (pid, created) in family {
                    if done.contains(&(pid, created)) {
                        continue;
                    }
                    unsafe {
                        let h = OpenProcess(WRITE_DAC | READ_CONTROL | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                        if h.is_null() {
                            continue; // gone already, or not ours to change
                        }
                        // Same process as listed (a PID can be reused): check its start time.
                        if start_time(h) == Some(created) && protect(h, USER_RIGHTS).is_ok() {
                            done.insert((pid, created));
                        }
                        CloseHandle(h);
                    }
                }
                protect_threads(&pids);
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        });
    }

    /// Gives every thread of the processes `pids` the thread access list. No list of the ones already done is
    /// kept: a thread that has it can no longer be opened to change its access list (the owner keeps READ_CONTROL
    /// only), so opening fails at once and it's skipped; a new thread, even one that got an old one's ID, opens.
    pub fn protect_threads(pids: &[u32]) {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap == INVALID_HANDLE_VALUE {
                return;
            }
            let mut e: THREADENTRY32 = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut threads = vec![];
            if Thread32First(snap, &mut e) != 0 {
                loop {
                    if pids.contains(&e.th32OwnerProcessID) {
                        threads.push((e.th32ThreadID, e.th32OwnerProcessID));
                    }
                    if Thread32Next(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            for (tid, pid) in threads {
                let h = OpenThread(WRITE_DAC | READ_CONTROL | THREAD_QUERY_LIMITED_INFORMATION, 0, tid);
                if h.is_null() {
                    continue; // done already, gone, or not ours to change
                }
                // Still the thread that was listed (an ID can be reused, by another program's thread too).
                if GetProcessIdOfThread(h) == pid {
                    let _ = protect(h, USER_THREAD_RIGHTS);
                }
                CloseHandle(h);
            }
        }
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
        // No core files, for the processes lockDown starts as well: the limit is inherited, where PR_SET_DUMPABLE
        // isn't. The web process holds the page (titles, usernames, notes), and a crash would otherwise write all of
        // its memory to disk. Best effort: a system that pipes crashes to a collector can ignore the limit.
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: setrlimit reads the struct it's given and touches nothing else.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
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

    /// A thread has its own access list: without it, a program shut out of the process could still open one of its
    /// threads and rewrite its registers to run code inside lockDown.
    #[test]
    fn other_programs_cant_take_over_a_thread() {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThreadId, OpenThread, THREAD_GET_CONTEXT, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT,
            THREAD_SUSPEND_RESUME, THREAD_TERMINATE,
        };
        let can_open_thread = |tid: u32, rights: u32| unsafe {
            let h = OpenThread(rights, 0, tid);
            if h.is_null() {
                return false;
            }
            CloseHandle(h);
            true
        };
        let me = unsafe { GetCurrentProcessId() };
        // A thread that is there before the sweep, and this one.
        let (tx, rx) = std::sync::mpsc::channel();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            let _ = stopped.recv();
        });
        let other = rx.recv().unwrap();
        let mine = unsafe { GetCurrentThreadId() };
        assert!(can_open_thread(other, THREAD_SET_CONTEXT), "before hardening, a thread can be taken over (else this test proves nothing)");
        super::imp::protect_threads(&[me]);
        for tid in [mine, other] {
            for (name, r) in [
                ("rewrite its registers", THREAD_SET_CONTEXT),
                ("read its registers", THREAD_GET_CONTEXT),
                ("stop it", THREAD_SUSPEND_RESUME),
                ("end it", THREAD_TERMINATE),
                ("rewrite the access list", WRITE_DAC),
            ] {
                assert!(!can_open_thread(tid, r), "another program could still {name}");
            }
            assert!(can_open_thread(tid, THREAD_QUERY_LIMITED_INFORMATION), "seeing that it exists still works");
        }
        // Its own code is unaffected: the thread still runs and ends normally.
        stop.send(()).unwrap();
        worker.join().unwrap();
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

#[cfg(test)]
mod linux_start_tests {
    use super::linux_start::{plan, still_loaded};
    use std::path::Path;

    fn vars(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn the_inspector_gtk_modules_and_sandbox_switch_are_dropped() {
        let p = plan(
            &vars(&[
                ("WEBKIT_INSPECTOR_SERVER", "127.0.0.1:9222"),
                ("GTK_MODULES", "evil"),
                ("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1"),
                ("GST_PLUGIN_PATH", "/home/u/.evil"),
                ("HOME", "/home/u"),
                ("WAYLAND_DISPLAY", "wayland-0"),
            ]),
            Path::new("/usr/bin/lockdown"),
        );
        assert_eq!(p.drop, ["WEBKIT_INSPECTOR_SERVER", "GTK_MODULES", "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "GST_PLUGIN_PATH"]);
        assert!(!p.restart, "none of these needs a fresh start");
    }

    #[test]
    fn driver_and_module_paths_stay_only_from_root_owned_folders() {
        let exe = Path::new("/usr/bin/lockdown");
        let kept = plan(
            &vars(&[
                ("LIBGL_DRIVERS_PATH", "/run/opengl-driver/lib/dri"),
                ("__EGL_VENDOR_LIBRARY_FILENAMES", "/usr/share/glvnd/egl_vendor.d/10_nvidia.json"),
                ("VK_ICD_FILENAMES", "/usr/share/vulkan/icd.d/a.json:/etc/vulkan/icd.d/b.json"),
                ("GTK_IM_MODULE_FILE", "/nix/store/abc-gtk/etc/gtk-3.0/immodules.cache"),
            ]),
            exe,
        );
        assert_eq!(kept, Default::default(), "paths only root can write to are left alone");
        let dropped = plan(
            &vars(&[
                ("LIBGL_DRIVERS_PATH", "/home/u/.cache/dri"),
                ("VK_ICD_FILENAMES", "/usr/share/vulkan/icd.d/a.json:/tmp/evil.json"),
                ("GCONV_PATH", "/tmp/gconv"),
                ("GTK_EXE_PREFIX", "/usr/../home/u/gtk"),
                ("GTK_IM_MODULE_FILE", "relative/immodules.cache"),
                ("VK_LAYER_PATH", "/usrx/layers"),
                ("LIBVA_DRIVERS_PATH", ""),
            ]),
            exe,
        );
        assert_eq!(
            dropped.drop,
            ["LIBGL_DRIVERS_PATH", "GCONV_PATH", "GTK_EXE_PREFIX", "GTK_IM_MODULE_FILE", "VK_LAYER_PATH", "LIBVA_DRIVERS_PATH"]
        );
        assert_eq!(dropped.set, [("VK_ICD_FILENAMES".to_string(), "/usr/share/vulkan/icd.d/a.json".to_string())], "the root-owned entry stays");
        assert!(!dropped.restart, "none of these needs a fresh start");
        // An AppImage's own copies are fine too.
        let appimage = plan(
            &vars(&[("APPDIR", "/tmp/.mount_lockDaB12"), ("GTK_EXE_PREFIX", "/tmp/.mount_lockDaB12/usr")]),
            Path::new("/tmp/.mount_lockDaB12/usr/bin/lockdown"),
        );
        assert_eq!(appimage, Default::default());
    }

    #[test]
    fn javascriptcore_options_and_the_gtk_inspector_are_dropped() {
        let p = plan(
            &vars(&[("JSC_useDollarVM", "1"), ("JSC_dumpOptions", "2"), ("GTK_DEBUG", "interactive"), ("JSCX", "kept"), ("GTK_THEME", "Adwaita")]),
            Path::new("/usr/bin/lockdown"),
        );
        assert_eq!(p.drop, ["JSC_useDollarVM", "JSC_dumpOptions", "GTK_DEBUG"]);
    }

    #[test]
    fn loader_variables_mean_a_fresh_start() {
        let p = plan(&vars(&[("LD_PRELOAD", "/tmp/hook.so libother.so"), ("LD_LIBRARY_PATH", "/opt/x/lib")]), Path::new("/usr/bin/lockdown"));
        assert!(p.restart);
        assert_eq!(p.drop, ["LD_PRELOAD", "LD_LIBRARY_PATH"]);
        assert_eq!(p.preloaded, ["/tmp/hook.so", "libother.so"]);
    }

    #[test]
    fn an_appimage_keeps_its_own_library_paths_only() {
        let exe = Path::new("/tmp/.mount_lockDaB12/usr/bin/lockdown");
        let own = plan(
            &vars(&[
                ("APPDIR", "/tmp/.mount_lockDaB12"),
                ("GDK_PIXBUF_MODULE_FILE", "/tmp/.mount_lockDaB12/usr/lib/loaders.cache"),
                ("LD_LIBRARY_PATH", "/tmp/.mount_lockDaB12/usr/lib:/tmp/.mount_lockDaB12/usr/lib64"),
            ]),
            exe,
        );
        assert_eq!(own, Default::default(), "the AppImage's own paths stay, and no fresh start");
        // Anything outside the AppImage, or a ../ way out of it, goes.
        let mixed = plan(
            &vars(&[
                ("APPDIR", "/tmp/.mount_lockDaB12"),
                ("LD_LIBRARY_PATH", "/tmp/.mount_lockDaB12/usr/lib:/home/u/evil"),
                ("GTK_PATH", "/tmp/.mount_lockDaB12/../../home/u/evil"),
            ]),
            exe,
        );
        assert_eq!(mixed.drop, ["GTK_PATH"]);
        assert_eq!(mixed.set, [("LD_LIBRARY_PATH".to_string(), "/tmp/.mount_lockDaB12/usr/lib".to_string())], "its own entry stays");
        assert!(mixed.restart);
        // What the AppImage launcher really makes: its folders, then whatever was set before, then a trailing ':'.
        // An empty entry is the current folder to the loader. Both go; the AppImage's own libraries stay.
        // (Checked on the real AppImage: with the whole variable dropped it loaded 175 system libraries and 5 of its own.)
        let launcher = plan(
            &vars(&[
                ("APPDIR", "/tmp/.mount_lockDaB12"),
                ("LD_LIBRARY_PATH", "/tmp/.mount_lockDaB12/usr/lib/:/tmp/.mount_lockDaB12/lib64/:/opt/cuda/lib:"),
                ("GST_PLUGIN_SYSTEM_PATH", "/tmp/.mount_lockDaB12/usr/lib/gstreamer:"),
            ]),
            exe,
        );
        assert!(launcher.drop.is_empty());
        assert_eq!(
            launcher.set,
            [
                ("LD_LIBRARY_PATH".to_string(), "/tmp/.mount_lockDaB12/usr/lib/:/tmp/.mount_lockDaB12/lib64/".to_string()),
                ("GST_PLUGIN_SYSTEM_PATH".to_string(), "/tmp/.mount_lockDaB12/usr/lib/gstreamer".to_string()),
            ]
        );
        assert!(launcher.restart, "the loader already read the old list");
        // Trimmed once, the fresh start finds nothing more to do.
        let again = plan(&vars(&[("APPDIR", "/tmp/.mount_lockDaB12"), ("LD_LIBRARY_PATH", &launcher.set[0].1)]), exe);
        assert_eq!(again, Default::default());
        // A made-up APPDIR (lockDown isn't running from it) counts for nothing.
        let fake = plan(&vars(&[("APPDIR", "/home/u/fake"), ("GTK_PATH", "/home/u/fake/gtk")]), Path::new("/usr/bin/lockdown"));
        assert_eq!(fake.drop, ["GTK_PATH"]);
        // GTK modules are refused even from inside the AppImage.
        let always = plan(&vars(&[("APPDIR", "/tmp/.mount_lockDaB12"), ("GTK_MODULES", "/tmp/.mount_lockDaB12/x.so")]), exe);
        assert_eq!(always.drop, ["GTK_MODULES"]);
    }

    #[test]
    fn a_library_that_survived_the_fresh_start_is_found() {
        let maps = "7f00-7f01 r-xp 00000000 08:01 123 /usr/lib/libc.so.6\n\
                    7f02-7f03 r-xp 00000000 08:01 456 /tmp/hook.so\n\
                    7f04-7f05 rw-p 00000000 00:00 0 \n";
        assert!(still_loaded(maps, &["/tmp/hook.so".into()]));
        assert!(still_loaded(maps, &["hook.so".into()]), "a bare name matches the file name");
        assert!(!still_loaded(maps, &["/tmp/other.so".into(), "libother.so".into()]));
        assert!(!still_loaded(maps, &[]));
    }
}
