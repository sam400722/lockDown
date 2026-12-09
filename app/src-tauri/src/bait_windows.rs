//! Windows side of the bait files (bait.rs): last-access times, the oplock watch, which programs started or hold a
//! file, their connections, and the file-access audit log.

use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_IO_PENDING, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, SetFileAttributesW, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ, OPLOCK_LEVEL_CACHE_WRITE,
    REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::RestartManager::{RmEndSession, RmGetList, RmRegisterResources, RmStartSession, RM_PROCESS_INFO};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NO_CONSOLE, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use super::{connection, now_secs, Connection, Program, Wait};

/// How far back a program counts as "started just before".
const SUSPECT_SECS: u64 = 90;
/// How long lockDown keeps looking for a program holding the file after letting the opener go.
const HOLDER_LOOK: Duration = Duration::from_millis(1500);
/// Suspects listed at most.
const MAX_SUSPECTS: usize = 8;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn from_wide(b: &[u16]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}

pub fn supported() -> bool {
    true
}

/// NTFS keeps last-access times unless `NtfsDisableLastAccessUpdate`'s lowest bit is set (the top bit only says
/// whether Windows chose the setting or a person did).
pub fn access_updates(_: &Path) -> Option<bool> {
    let key = wide("SYSTEM\\CurrentControlSet\\Control\\FileSystem".as_ref());
    let name = wide("NtfsDisableLastAccessUpdate".as_ref());
    let mut v = 0u32;
    let mut size = 4u32;
    let r = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut v as *mut u32).cast(), &mut size)
    };
    (r == 0).then_some(v & 1 == 0)
}

/// Keeps Windows Search from reading the file's contents (it would count as a read).
pub fn hide_from_indexing(path: &Path) {
    use std::os::windows::fs::MetadataExt as _;
    if let Ok(m) = std::fs::metadata(path) {
        let p = wide(path.as_os_str());
        unsafe { SetFileAttributesW(p.as_ptr(), m.file_attributes() | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) };
    }
}

/// Sets the last-access time through a handle that can only change attributes (opening it reads nothing).
pub fn set_access(path: &Path, t: SystemTime) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt as _;
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)?;
    f.set_times(std::fs::FileTimes::new().set_accessed(t))
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Holds an oplock on the file until another program opens it. The handle only reads attributes, so holding it
/// reads nothing (and adds nothing to the audit log). An open by another program, for reading or copying, breaks
/// the oplock; that program then waits until lockDown lets go, so it's still running while lockDown looks at which
/// programs started just before. Metadata reads and folder listings don't break it.
pub fn wait_for_open(path: &Path, stop: &AtomicBool, timeout: Duration) -> Wait {
    let p = wide(path.as_os_str());
    unsafe {
        let h = Handle(CreateFileW(
            p.as_ptr(),
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        ));
        if h.0 == INVALID_HANDLE_VALUE {
            let e = GetLastError();
            return if e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND { Wait::Missing } else { Wait::CantArm };
        }
        let ev = Handle(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()));
        if ev.0.is_null() {
            return Wait::CantArm;
        }
        let mut ov: OVERLAPPED = std::mem::zeroed();
        ov.hEvent = ev.0;
        let input = REQUEST_OPLOCK_INPUT_BUFFER {
            StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
            StructureLength: std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
            RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE | OPLOCK_LEVEL_CACHE_WRITE,
            Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
        };
        // Boxed: the system writes into it when the oplock breaks, after this frame could have moved it.
        let mut output: Box<REQUEST_OPLOCK_OUTPUT_BUFFER> = Box::new(std::mem::zeroed());
        output.StructureVersion = REQUEST_OPLOCK_CURRENT_VERSION as u16;
        output.StructureLength = std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u16;
        let mut got = 0u32;
        let ok = DeviceIoControl(
            h.0,
            FSCTL_REQUEST_OPLOCK,
            (&input as *const REQUEST_OPLOCK_INPUT_BUFFER).cast(),
            input.StructureLength as u32,
            (&mut *output as *mut REQUEST_OPLOCK_OUTPUT_BUFFER).cast(),
            output.StructureLength as u32,
            &mut got,
            &mut ov,
        );
        if ok != 0 || GetLastError() != ERROR_IO_PENDING {
            // Granted and broken at once, or refused (another handle is open): try again later.
            return Wait::CantArm;
        }
        let started = Instant::now();
        loop {
            if WaitForSingleObject(ev.0, 500) == WAIT_OBJECT_0 {
                break;
            }
            let give_up = if stop.load(Ordering::SeqCst) {
                Some(Wait::Stopped)
            } else if started.elapsed() >= timeout {
                Some(Wait::Timeout)
            } else {
                None
            };
            if let Some(w) = give_up {
                CancelIoEx(h.0, &ov);
                let mut n = 0u32;
                GetOverlappedResult(h.0, &ov, &mut n, 1);
                return w;
            }
        }
        let at = now_secs();
        // The opener is waiting on us: note who started just before, and their connections, while it's alive.
        let suspects = programs(&recent_processes(SUSPECT_SECS));
        // Letting go (closing the handle acknowledges the break) lets the opener carry on.
        drop(h);
        let mut holders: Vec<Program> = vec![];
        let look = Instant::now();
        while look.elapsed() < HOLDER_LOOK {
            let new: Vec<u32> = holders_of(path).into_iter().filter(|pid| !holders.iter().any(|h| h.pid == *pid)).collect();
            if !new.is_empty() {
                holders.extend(programs(&new));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let suspects = suspects.into_iter().filter(|s| !holders.iter().any(|h| h.pid == s.pid)).collect();
        Wait::Opened { at, holders, suspects }
    }
}

/// Programs that have the file open now (Restart Manager asks the system).
fn holders_of(path: &Path) -> Vec<u32> {
    let p = wide(path.as_os_str());
    let mut out = vec![];
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; 64];
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
            return out;
        }
        let files = [p.as_ptr()];
        if RmRegisterResources(session, 1, files.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) == 0 {
            let mut need = 0u32;
            let mut n = 16u32;
            let mut reasons = 0u32;
            let mut info = vec![RM_PROCESS_INFO::default(); 16];
            if RmGetList(session, &mut need, &mut n, info.as_mut_ptr(), &mut reasons) == 0 {
                let me = GetCurrentProcessId();
                out.extend(info[..n as usize].iter().map(|i| i.Process.dwProcessId).filter(|&pid| pid != me));
            }
        }
        RmEndSession(session);
    }
    out
}

fn filetime_secs(t: FILETIME) -> u64 {
    let v = ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
    (v / 10_000_000).saturating_sub(11_644_473_600)
}

struct Proc {
    path: String,
    started: u64,
    running: bool,
}

fn process(pid: u32) -> Option<Proc> {
    unsafe {
        let h = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
        if h.0.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut n = buf.len() as u32;
        let path = if QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut n) != 0 { from_wide(&buf[..n as usize]) } else { String::new() };
        let (mut c, mut e, mut k, mut u) = (std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed(), std::mem::zeroed());
        let started = if GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) != 0 { filetime_secs(c) } else { 0 };
        let mut code = 0u32;
        let running = GetExitCodeProcess(h.0, &mut code) != 0 && code == 259; // STILL_ACTIVE
        Some(Proc { path, started, running })
    }
}

/// Processes started in the last `secs` seconds, other than lockDown and the processes it started (its page).
fn recent_processes(secs: u64) -> Vec<u32> {
    let mut all: Vec<(u32, u32)> = vec![];
    unsafe {
        let snap = Handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if snap.0 == INVALID_HANDLE_VALUE {
            return vec![];
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.0, &mut e);
        while ok != 0 {
            all.push((e.th32ProcessID, e.th32ParentProcessID));
            ok = Process32NextW(snap.0, &mut e);
        }
    }
    let mut ours = vec![unsafe { GetCurrentProcessId() }];
    loop {
        let more: Vec<u32> = all.iter().filter(|(p, parent)| ours.contains(parent) && !ours.contains(p)).map(|(p, _)| *p).collect();
        if more.is_empty() {
            break;
        }
        ours.extend(more);
    }
    let now = now_secs();
    let mut recent: Vec<(u64, u32)> = all
        .iter()
        .filter(|(p, _)| *p != 0 && !ours.contains(p))
        .filter_map(|(p, _)| process(*p).filter(|i| i.started != 0 && now.saturating_sub(i.started) <= secs).map(|i| (i.started, *p)))
        .collect();
    recent.sort_by_key(|r| std::cmp::Reverse(r.0));
    recent.into_iter().map(|(_, p)| p).collect()
}

/// Programs by process number, with their connections. Programs outside protected folders come first.
fn programs(pids: &[u32]) -> Vec<Program> {
    if pids.is_empty() {
        return vec![];
    }
    let table = tcp_connections();
    let mut out: Vec<Program> = pids
        .iter()
        .filter_map(|&pid| {
            let p = process(pid)?;
            Some(Program {
                pid,
                protected: is_protected(&p.path),
                running: p.running,
                connections: table.iter().filter(|(owner, _)| *owner == pid).map(|(_, c)| c.clone()).collect(),
                path: p.path,
            })
        })
        .filter(|p| !p.path.is_empty())
        .collect();
    out.sort_by_key(|p| (p.protected, p.connections.iter().all(|c| !c.outside)));
    out.truncate(MAX_SUSPECTS);
    out
}

/// A program named by the audit log: if that process number is still the same program, started before the
/// event, it's still running and its connections can be seen.
pub fn program_at(pid: u32, path: &str, at: u64) -> Program {
    let same = process(pid).filter(|p| p.path.eq_ignore_ascii_case(path) && p.started <= at + 1);
    match same {
        Some(_) => programs(&[pid]).pop().unwrap_or_default(),
        None => Program { pid, path: path.to_string(), running: false, protected: is_protected(path), connections: vec![] },
    }
}

/// Established (or being made) TCP connections by owning process, from the system's own table.
fn tcp_connections() -> Vec<(u32, Connection)> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut out = vec![];
    for family in [AF_INET, AF_INET6] {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if size == 0 {
            continue;
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 64];
        size = (buf.len() * 8) as u32;
        if unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_ALL, 0) } != 0 {
            continue;
        }
        let base = buf.as_ptr() as *const u8;
        let n = unsafe { *(base as *const u32) } as usize;
        let port = |p: u32| u16::from_be(p as u16);
        let live = |s: u32| s as i32 == MIB_TCP_STATE_ESTAB || s as i32 == MIB_TCP_STATE_SYN_SENT;
        if family == AF_INET {
            let rows = unsafe { base.add(4) as *const MIB_TCPROW_OWNER_PID };
            for i in 0..n {
                let r = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                if live(r.dwState) {
                    let ip = IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)));
                    out.push((r.dwOwningPid, connection(ip, port(r.dwRemotePort))));
                }
            }
        } else {
            let rows = unsafe { base.add(4) as *const MIB_TCP6ROW_OWNER_PID };
            for i in 0..n {
                let r = unsafe { std::ptr::read_unaligned(rows.add(i)) };
                if live(r.dwState) {
                    let ip = IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr));
                    out.push((r.dwOwningPid, connection(ip, port(r.dwRemotePort))));
                }
            }
        }
    }
    out
}

fn system_folder(f: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Option<String> {
    let mut b = [0u16; 512];
    let n = unsafe { f(b.as_mut_ptr(), b.len() as u32) } as usize;
    (n > 0 && n < b.len()).then(|| from_wide(&b[..n]))
}

/// In a folder only administrators can write to: Windows, Program Files (with the Store apps under it), and
/// Defender's platform folder.
pub fn is_protected(path: &str) -> bool {
    let p = path.to_lowercase();
    let mut roots: Vec<String> = vec![];
    if let Some(w) = system_folder(GetWindowsDirectoryW) {
        roots.push(w);
    }
    for v in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(d) = std::env::var_os(v) {
            roots.push(d.to_string_lossy().into_owned());
        }
    }
    if let Some(d) = std::env::var_os("ProgramData") {
        roots.push(format!("{}\\Microsoft\\Windows Defender", d.to_string_lossy()));
    }
    if roots.is_empty() {
        roots.extend(["C:\\Windows".into(), "C:\\Program Files".into(), "C:\\Program Files (x86)".into()]);
    }
    roots.iter().any(|r| {
        let r = r.trim_end_matches('\\').to_lowercase();
        p.starts_with(&r) && p[r.len()..].starts_with('\\')
    })
}

/// Programs that read files for a harmless reason (only believed when they're in a protected folder).
pub fn known(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase();
    let name = p.rsplit('\\').next().unwrap_or("");
    match name {
        "msmpeng.exe" | "mpdefendercoreservice.exe" | "mpcmdrun.exe" | "nissrv.exe" => Some("Microsoft Defender"),
        "searchprotocolhost.exe" | "searchindexer.exe" | "searchfilterhost.exe" => Some("Windows Search"),
        "notepad.exe" => Some("Notepad (did you open the file?)"),
        "explorer.exe" => Some("File Explorer (a preview, or you opened the file)"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------- the audit log

pub struct AuditEvent {
    pub record: u64,
    pub at: u64,
    pub file: String,
    pub pid: u32,
    pub program: String,
}

#[derive(Debug)]
pub enum AuditError {
    /// lockDown can't read the Security log (yet: the user joins Event Log Readers at the next sign-in).
    AccessDenied,
    Other,
}

struct Evt(isize);
impl Drop for Evt {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { EvtClose(self.0) };
        }
    }
}

fn render(ev: isize) -> Option<String> {
    let mut buf: Vec<u16> = vec![0; 4096];
    loop {
        let (mut used, mut props) = (0u32, 0u32);
        let ok = unsafe { EvtRender(0, ev, EvtRenderEventXml, (buf.len() * 2) as u32, buf.as_mut_ptr().cast(), &mut used, &mut props) };
        if ok != 0 {
            return Some(from_wide(&buf));
        }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || buf.len() > 1 << 20 {
            return None;
        }
        buf = vec![0; (used as usize).div_ceil(2) + 16];
    }
}

fn query(xpath: &str, flags: u32, mut each: impl FnMut(String) -> bool) -> Result<(), AuditError> {
    let path = wide("Security".as_ref());
    let q = wide(xpath.as_ref());
    let h = Evt(unsafe { EvtQuery(0, path.as_ptr(), q.as_ptr(), EvtQueryChannelPath | flags) });
    if h.0 == 0 {
        let e = unsafe { GetLastError() };
        return Err(if e == ERROR_ACCESS_DENIED { AuditError::AccessDenied } else { AuditError::Other });
    }
    loop {
        let mut events = [0isize; 16];
        let mut n = 0u32;
        if unsafe { EvtNext(h.0, events.len() as u32, events.as_mut_ptr(), 1000, 0, &mut n) } == 0 {
            let e = unsafe { GetLastError() };
            return if e == ERROR_NO_MORE_ITEMS { Ok(()) } else { Err(AuditError::Other) };
        }
        let held: Vec<Evt> = events[..n as usize].iter().map(|&e| Evt(e)).collect();
        for e in &held {
            if let Some(xml) = render(e.0) {
                if !each(xml) {
                    return Ok(());
                }
            }
        }
    }
}

/// File-access entries (4663) newer than record `after`.
pub fn audit_events(after: u64) -> Result<Vec<AuditEvent>, AuditError> {
    let mut out = vec![];
    query(&format!("*[System[(EventID=4663) and (EventRecordID>{after})]]"), EvtQueryForwardDirection, |xml| {
        if let Some(e) = parse_event(&xml) {
            out.push(e);
        }
        true
    })?;
    Ok(out)
}

/// The newest record in the Security log, so only what happens after the setup is looked at.
pub fn latest_audit_record() -> Option<u64> {
    let mut newest = None;
    query("*", EvtQueryReverseDirection, |xml| {
        newest = tag(&xml, "EventRecordID").and_then(|v| v.parse().ok());
        false
    })
    .ok()?;
    newest
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find('<')?;
    Some(&xml[start..start + end])
}

fn data<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    for q in ['\'', '"'] {
        let open = format!("<Data Name={q}{name}{q}>");
        if let Some(s) = xml.find(&open) {
            let start = s + open.len();
            let end = xml[start..].find("</Data>")?;
            return Some(&xml[start..start + end]);
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn parse_event(xml: &str) -> Option<AuditEvent> {
    let record = tag(xml, "EventRecordID")?.parse().ok()?;
    let time = {
        let s = xml.find("SystemTime=")? + "SystemTime=".len() + 1;
        &xml[s..s + 19]
    };
    let pid = data(xml, "ProcessId").and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
    Some(AuditEvent {
        record,
        at: parse_time(time)?,
        file: unescape(data(xml, "ObjectName")?),
        pid,
        program: unescape(data(xml, "ProcessName").unwrap_or("")),
    })
}

/// "2026-12-09T14:00:46" (UTC) to Unix seconds.
fn parse_time(t: &str) -> Option<u64> {
    let n = |r: std::ops::Range<usize>| t.get(r).and_then(|s| s.parse::<i64>().ok());
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    u64::try_from(days * 86400 + hh * 3600 + mm * 60 + ss).ok()
}

/// The user's SID as text ("S-1-5-21-...").
fn user_sid_string() -> Result<String, String> {
    let tu = crate::harden::token_user()?;
    let sid = crate::harden::user_sid(&tu);
    unsafe {
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return Err("can't read your account's ID".into());
        }
        let len = (0..).take_while(|&i| *s.add(i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
        LocalFree(s.cast());
        Ok(out)
    }
}

/// A PowerShell string literal.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The one-time setup, run elevated (Windows asks first): turns on auditing of file access, asks for an entry
/// whenever anything opens one of the bait files to read it, and lets the user's account read the Security log
/// (Event Log Readers) so lockDown never needs administrator rights again. The script goes on the command line
/// (-EncodedCommand), not in a file another program could swap before it runs elevated.
pub fn audit_setup(files: &[std::path::PathBuf]) -> Result<(), String> {
    if files.is_empty() {
        return Err("make the bait files first".into());
    }
    let script = setup_script(files, &user_sid_string()?);
    run_elevated_powershell(&script)
}

fn setup_script(files: &[std::path::PathBuf], sid: &str) -> String {
    let list = files.iter().map(|f| ps_quote(&f.display().to_string())).collect::<Vec<_>>().join(",");
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         # File System auditing (by GUID: the name depends on the system's language)\n\
         auditpol.exe /set /subcategory:'{{0CCE921D-69AE-11D9-BED3-505054503030}}' /success:enable | Out-Null\n\
         if ($LASTEXITCODE -ne 0) {{ exit 10 }}\n\
         $everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')\n\
         foreach ($f in @({list})) {{\n\
           $acl = Get-Acl -LiteralPath $f -Audit\n\
           $rule = New-Object System.Security.AccessControl.FileSystemAuditRule($everyone, 'ReadData', 'None', 'None', 'Success')\n\
           $acl.AddAuditRule($rule)\n\
           (Get-Item -LiteralPath $f).SetAccessControl($acl)\n\
         }}\n\
         $readers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-573')\n\
         $me = New-Object System.Security.Principal.SecurityIdentifier({sid})\n\
         try {{ Add-LocalGroupMember -SID $readers -Member $me -ErrorAction Stop }}\n\
         catch [Microsoft.PowerShell.Commands.MemberExistsException] {{ }}\n\
         exit 0\n",
        sid = ps_quote(sid),
    )
}

fn run_elevated_powershell(script: &str) -> Result<(), String> {
    use base64::Engine as _;
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let system = system_folder(GetSystemDirectoryW).unwrap_or_else(|| "C:\\Windows\\System32".into());
    let exe = wide(format!("{system}\\WindowsPowerShell\\v1.0\\powershell.exe").as_ref());
    let args = wide(format!("-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}").as_ref());
    let verb = wide("runas".as_ref());
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE;
        info.lpVerb = verb.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = args.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(if GetLastError() == ERROR_CANCELLED {
                "Windows asked for permission and it wasn't given, so nothing changed.".into()
            } else {
                "couldn't start the setup".into()
            });
        }
        let h = Handle(info.hProcess);
        if WaitForSingleObject(h.0, 120_000) != WAIT_OBJECT_0 {
            return Err("the setup didn't finish in time".into());
        }
        let mut code = 1u32;
        GetExitCodeProcess(h.0, &mut code);
        match code {
            0 => Ok(()),
            10 => Err("Windows refused to turn on file auditing".into()),
            c => Err(format!("the setup failed (code {c})")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_entries_are_read() {
        let xml = "<Event><System><EventID>4663</EventID><EventRecordID>48211</EventRecordID>\
                   <TimeCreated SystemTime='2026-12-09T14:00:46.1234567Z'/></System><EventData>\
                   <Data Name='ObjectName'>C:\\Users\\u\\Documents\\Passwords backup.txt</Data>\
                   <Data Name='ProcessId'>0x1a2b</Data>\
                   <Data Name='ProcessName'>C:\\Users\\u\\AppData\\Local\\Temp\\svc.exe</Data></EventData></Event>";
        let e = parse_event(xml).unwrap();
        assert_eq!(e.record, 48211);
        assert_eq!(e.pid, 0x1a2b);
        assert_eq!(e.at, 1_796_824_846);
        assert!(e.file.ends_with("Passwords backup.txt"));
        assert!(e.program.ends_with("svc.exe"));
        assert_eq!(parse_time("1970-01-01T00:00:00"), Some(0));
        assert_eq!(parse_time("2000-03-01T00:00:00"), Some(951_868_800));
    }

    #[test]
    fn protected_folders() {
        assert!(is_protected("C:\\Windows\\System32\\notepad.exe"));
        assert!(is_protected("C:\\Program Files\\Mozilla Firefox\\firefox.exe"));
        assert!(!is_protected("C:\\Users\\u\\AppData\\Local\\Temp\\svc.exe"));
        assert!(!is_protected("C:\\Windows2\\evil.exe"));
        assert!(!is_protected("C:\\ProgramData\\evil.exe"));
        assert_eq!(known("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe"), Some("Microsoft Defender"));
    }

    /// The elevated setup script is valid PowerShell (parsed, not run: running it needs an administrator).
    #[test]
    fn the_setup_script_parses() {
        let files = vec![std::path::PathBuf::from(r"C:\Users\o'brien\Documents\Passwords backup.txt")];
        let script = setup_script(&files, "S-1-5-21-1-2-3-1001");
        assert!(script.contains(r"'C:\Users\o''brien\Documents\Passwords backup.txt'"));
        let dir = std::env::temp_dir().join(format!("lockdown-ps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("setup.ps1");
        std::fs::write(&f, &script).unwrap();
        let check = format!(
            "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$null, [ref]$e); if ($e.Count) {{ $e | % {{ $_.Message }}; exit 1 }}",
            f.display()
        );
        let out = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &check]).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    }

    /// Prints whether this account can read the Security log (it can't until the setup and a new sign-in).
    #[test]
    #[ignore]
    fn can_this_account_read_the_audit_log() {
        match audit_events(u64::MAX - 1) {
            Ok(v) => println!("readable ({} entries)", v.len()),
            Err(e) => println!("not readable: {e:?}"),
        }
    }

    #[test]
    fn powershell_quoting() {
        assert_eq!(ps_quote("C:\\it's here"), "'C:\\it''s here'");
    }

    /// The live watch, end to end: an oplock on a file, a copy (Windows' CopyFile, which leaves the last-access
    /// time alone) and a read both trip it; metadata and folder listings don't.
    #[test]
    fn the_watch_sees_reads_and_copies_but_not_metadata() {
        let d = std::env::temp_dir().join(format!("lockdown-oplock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("Passwords backup.txt");
        std::fs::write(&f, b"user: x\npass: y\n").unwrap();
        let stop = AtomicBool::new(false);
        let run = |action: &(dyn Fn() + Sync)| -> bool {
            std::thread::scope(|s| {
                let w = s.spawn(|| wait_for_open(&f, &stop, Duration::from_secs(3)));
                std::thread::sleep(Duration::from_millis(500));
                action();
                matches!(w.join().unwrap(), Wait::Opened { .. })
            })
        };
        assert!(!run(&|| {
            let _ = std::fs::metadata(&f);
            let _ = std::fs::read_dir(&d).unwrap().count();
        }));
        assert!(run(&|| {
            std::fs::copy(&f, d.join("copy.txt")).unwrap();
        }));
        assert!(run(&|| {
            std::fs::read(&f).unwrap();
        }));
        let _ = std::fs::remove_dir_all(&d);
    }
}
