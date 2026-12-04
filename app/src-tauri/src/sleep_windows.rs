//! Windows only: lock the vault before the computer sleeps or hibernates, and when the screen is locked
//! (Win+L, or locking from Ctrl+Alt+Del). The Linux version is sleep.rs; the reasons are the same: a hibernation
//! file is all of RAM on disk, keys included, and a sleeping laptop keeps them in RAM for whoever opens the lid. The
//! page's own auto-lock only notices sleep on waking.
//!
//! **How:** a hidden window on its own thread (never shown, not in the taskbar) gets
//! - `WM_POWERBROADCAST` / `PBT_APMSUSPEND` before sleep or hibernation. Registered with
//!   `RegisterSuspendResumeNotification` too, so it also arrives on Modern Standby laptops. Windows waits for the
//!   window to answer (about 2 seconds at most), and the lock is done before it does.
//! - `WM_WTSSESSION_CHANGE` / `WTS_SESSION_LOCK` when this session is locked (`WTSRegisterSessionNotification`).
//!
//! Best effort, like Linux: if any step fails, the other auto-locks still apply.

use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
use windows_sys::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW, TranslateMessage,
    DEVICE_NOTIFY_WINDOW_HANDLE, MSG, PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
    WS_EX_TOOLWINDOW, WS_OVERLAPPED, WTS_SESSION_LOCK,
};

/// The hidden window's class name (tests find the window by it).
pub const CLASS: &str = "lockDownPowerWatch";

type LockFn = Box<dyn Fn(&'static str) + Send + Sync>;
static LOCK: OnceLock<LockFn> = OnceLock::new();

/// Starts the listener thread. `lock` locks the vault (if it's open) and tells the page. Only the first call counts.
pub fn watch(lock: impl Fn(&'static str) + Send + Sync + 'static) {
    if LOCK.set(Box::new(lock)).is_err() {
        return;
    }
    std::thread::spawn(|| {
        if let Err(e) = run() {
            eprintln!("lockDown: lock-before-sleep isn't available: {e}");
        }
    });
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let why = match msg {
        WM_POWERBROADCAST if wp == PBT_APMSUSPEND as WPARAM => Some("sleep"),
        WM_WTSSESSION_CHANGE if wp == WTS_SESSION_LOCK as WPARAM => Some("session lock"),
        _ => None,
    };
    if let (Some(why), Some(lock)) = (why, LOCK.get()) {
        lock(why);
        if msg == WM_POWERBROADCAST {
            return 1; // TRUE: handled; sleep goes ahead
        }
    }
    DefWindowProcW(hwnd, msg, wp, lp)
}

fn run() -> Result<(), String> {
    unsafe {
        let inst = GetModuleHandleW(std::ptr::null());
        let class = wide(CLASS);
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(proc);
        wc.hInstance = inst;
        wc.lpszClassName = class.as_ptr();
        if RegisterClassW(&wc) == 0 {
            return Err("can't register the window class".into());
        }
        // A real top-level window, not a message-only one: only top-level windows get power broadcasts.
        let title = wide("lockDown power watch");
        let hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, class.as_ptr(), title.as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0,
            std::ptr::null_mut(), std::ptr::null_mut(), inst, std::ptr::null());
        if hwnd.is_null() {
            return Err("can't make the hidden window".into());
        }
        if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
            eprintln!("lockDown: lock-on-screen-lock isn't available");
        }
        // Modern Standby: without this, a window may not be told before the laptop goes to sleep.
        if RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) == 0 {
            eprintln!("lockDown: suspend notifications aren't available; sleep is still caught by the broadcast");
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SendMessageW, IsWindowVisible, PBT_APMRESUMEAUTOMATIC, WTS_SESSION_UNLOCK};

    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static WHY: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    #[test]
    fn sleep_and_screen_lock_lock_the_vault() {
        watch(|why| {
            CALLS.fetch_add(1, Ordering::SeqCst);
            WHY.lock().unwrap().push(why);
        });
        let class = wide(CLASS);
        let mut hwnd = std::ptr::null_mut();
        for _ in 0..100 {
            hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
            if !hwnd.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!hwnd.is_null(), "the hidden window was made");
        assert_eq!(unsafe { IsWindowVisible(hwnd) }, 0, "and stays hidden");
        unsafe {
            // Messages that aren't a lock or a suspend do nothing.
            SendMessageW(hwnd, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK as WPARAM, 0);
            SendMessageW(hwnd, WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC as WPARAM, 0);
            assert_eq!(CALLS.load(Ordering::SeqCst), 0);
            assert_eq!(SendMessageW(hwnd, WM_POWERBROADCAST, PBT_APMSUSPEND as WPARAM, 0), 1, "sleep is let through after the lock");
            SendMessageW(hwnd, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as WPARAM, 0);
        }
        assert_eq!(*WHY.lock().unwrap(), ["sleep", "session lock"]);
    }
}
