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
//! Other platforms: none of these yet (Android has its own sandbox and FLAG_SECURE, for when that app comes).

/// Turns on 1. Called once at start-up.
pub fn protect_process() -> Result<(), String> {
    imp::protect_process()
}

/// Turns on 2. Called first thing at start-up, before anything loads a DLL by name.
pub fn safe_dll_search() {
    imp::safe_dll_search()
}

/// Turns 3 on or off for a window.
pub fn exclude_from_capture(window: &tauri::WebviewWindow, on: bool) -> Result<(), String> {
    imp::exclude_from_capture(window, on)
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HWND};
    use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, CreateWellKnownSid, GetLengthSid, GetTokenInformation, InitializeAcl, TokenUser,
        WinCreatorOwnerRightsSid, ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW;
    use windows_sys::Win32::Storage::FileSystem::{SetSearchPathMode, READ_CONTROL};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    use windows_sys::Win32::System::WindowsProgramming::BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};

    /// What the user (and so every program running as the user) may still do to lockDown's process: the rights
    /// Windows gives to "protected" processes. Everything not granted is denied, PROCESS_VM_READ, PROCESS_VM_WRITE,
    /// PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE and WRITE_DAC among them.
    pub const USER_RIGHTS: u32 = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;

    pub fn protect_process() -> Result<(), String> {
        unsafe {
            // The user's SID, from our own token.
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err("can't open the process token".into());
            }
            let mut need = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut need);
            // u64 storage keeps TOKEN_USER aligned.
            let mut buf = vec![0u64; (need as usize).div_ceil(8).max(1)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need);
            CloseHandle(token);
            if ok == 0 {
                return Err("can't read the process token".into());
            }
            let user_sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;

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
                GetCurrentProcess(),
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
        }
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

#[cfg(not(windows))]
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
}
