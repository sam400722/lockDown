//! Linux side of the bait files (bait.rs): last-access times (relatime), the inotify watch, and which programs
//! hold a file, started just before, and are connected to, from /proc. Without root, /proc only shows the details
//! of the user's own programs, which is where a password stealer running as the user is.

use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::procfs;
use super::{connection, now_secs, Connection, Program, Wait};

const SUSPECT_SECS: u64 = 90;
const MAX_SUSPECTS: usize = 8;

pub fn supported() -> bool {
    true
}

pub fn access_updates(path: &Path) -> Option<bool> {
    let mi = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let dir = path.parent().unwrap_or(path);
    procfs::atime_kept(&mi, &dir.to_string_lossy())
}

/// Linux search indexers have no per-file switch; new files settle instead (bait.rs `SETTLE_SECS`).
pub fn hide_from_indexing(_: &Path) {}

fn cpath(path: &Path) -> std::io::Result<std::ffi::CString> {
    std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

/// Sets the last-access time by path (utimensat), without opening the file: an open would trip the watch.
pub fn set_access(path: &Path, t: SystemTime) -> std::io::Result<()> {
    let c = cpath(path)?;
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let times = [
        libc::timespec { tv_sec: d.as_secs() as libc::time_t, tv_nsec: d.subsec_nanos() as _ },
        libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
    ];
    if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

struct Fd(i32);
impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// Waits for another program to open or read the file (inotify). lockDown's own checks only stat the file and set
/// its times by path, which inotify reports as other events, not watched here.
pub fn wait_for_open(path: &Path, stop: &AtomicBool, timeout: Duration) -> Wait {
    let Ok(c) = cpath(path) else { return Wait::CantArm };
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return Wait::CantArm;
    }
    let fd = Fd(fd);
    let mask = libc::IN_OPEN | libc::IN_ACCESS | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;
    if unsafe { libc::inotify_add_watch(fd.0, c.as_ptr(), mask) } < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::NotFound { Wait::Missing } else { Wait::CantArm };
    }
    let started = Instant::now();
    loop {
        let mut p = libc::pollfd { fd: fd.0, events: libc::POLLIN, revents: 0 };
        let r = unsafe { libc::poll(&mut p, 1, 500) };
        if r > 0 {
            let mut buf = [0u8; 4096];
            let n = unsafe { libc::read(fd.0, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                continue;
            }
            let mut opened = false;
            let mut gone = false;
            let mut off = 0usize;
            let head = std::mem::size_of::<libc::inotify_event>();
            while off + head <= n as usize {
                let ev: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
                if ev.mask & (libc::IN_OPEN | libc::IN_ACCESS) != 0 {
                    opened = true;
                }
                if ev.mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_IGNORED) != 0 {
                    gone = true;
                }
                off += head + ev.len as usize;
            }
            if opened {
                let at = now_secs();
                // Quickly, while the program may still have it open.
                let holders = programs(&holders_of(path));
                let suspects =
                    programs(&recent_processes(SUSPECT_SECS)).into_iter().filter(|s| !holders.iter().any(|h| h.pid == s.pid)).collect();
                return Wait::Opened { at, holders, suspects };
            }
            if gone {
                return Wait::Missing;
            }
        }
        if stop.load(Ordering::SeqCst) {
            return Wait::Stopped;
        }
        if started.elapsed() >= timeout {
            return Wait::Timeout;
        }
    }
}

fn pids() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default()
}

/// The user's processes that have the file open.
fn holders_of(path: &Path) -> Vec<u32> {
    let me = std::process::id();
    pids()
        .into_iter()
        .filter(|&pid| pid != me)
        .filter(|pid| {
            std::fs::read_dir(format!("/proc/{pid}/fd"))
                .map(|d| d.flatten().any(|e| std::fs::read_link(e.path()).is_ok_and(|l| l == path)))
                .unwrap_or(false)
        })
        .collect()
}

/// Processes started in the last `secs` seconds, other than lockDown and what it started (its web processes).
fn recent_processes(secs: u64) -> Vec<u32> {
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let boot = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse::<u64>().ok()))
        .unwrap_or(0);
    let all: Vec<(u32, u32, u64)> = pids()
        .into_iter()
        .filter_map(|pid| {
            let (ppid, start) = procfs::stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)?;
            Some((pid, ppid, boot + start / ticks))
        })
        .collect();
    let mut ours = vec![std::process::id()];
    loop {
        let more: Vec<u32> = all.iter().filter(|(p, pp, _)| ours.contains(pp) && !ours.contains(p)).map(|(p, _, _)| *p).collect();
        if more.is_empty() {
            break;
        }
        ours.extend(more);
    }
    let now = now_secs();
    let mut recent: Vec<(u64, u32)> = all
        .into_iter()
        .filter(|(p, _, started)| !ours.contains(p) && boot != 0 && now.saturating_sub(*started) <= secs)
        .map(|(p, _, started)| (started, p))
        .collect();
    recent.sort_by_key(|r| std::cmp::Reverse(r.0));
    recent.into_iter().map(|(_, p)| p).collect()
}

/// Established connections by socket inode.
fn tcp_connections() -> Vec<(u64, Connection)> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|t| t.lines().skip(1).filter_map(procfs::tcp_line).map(|(ino, ip, port)| (ino, connection(ip, port))).collect::<Vec<_>>())
        .collect()
}

fn sockets_of(pid: u32) -> Vec<u64> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| {
            d.flatten()
                .filter_map(|e| {
                    let l = std::fs::read_link(e.path()).ok()?;
                    l.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn programs(pids: &[u32]) -> Vec<Program> {
    if pids.is_empty() {
        return vec![];
    }
    let table = tcp_connections();
    let mut out: Vec<Program> = pids
        .iter()
        .filter_map(|&pid| {
            let path = std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.display().to_string())
                .or_else(|_| std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|c| c.trim().to_string()))
                .ok()?;
            let socks = sockets_of(pid);
            Some(Program {
                pid,
                protected: is_protected(&path),
                running: Path::new(&format!("/proc/{pid}")).exists(),
                connections: table.iter().filter(|(ino, _)| socks.contains(ino)).map(|(_, c)| c.clone()).collect(),
                path,
            })
        })
        .collect();
    out.sort_by_key(|p| (p.protected, p.connections.iter().all(|c| !c.outside)));
    out.truncate(MAX_SUSPECTS);
    out
}

/// Owned by root and writable by nobody else, in a folder that's the same: only an administrator could have put
/// it there.
pub fn is_protected(path: &str) -> bool {
    let p = Path::new(path);
    if !p.is_absolute() {
        return false;
    }
    let safe = |q: &Path| std::fs::metadata(q).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    safe(p) && p.parent().is_some_and(safe)
}

pub fn known(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or("");
    if name.starts_with("tracker-miner") || name.starts_with("tracker-extract") || name.starts_with("localsearch") {
        Some("GNOME file search")
    } else if name.starts_with("baloo") {
        Some("KDE file search")
    } else if matches!(name, "clamd" | "clamscan" | "clamdscan" | "clamonacc") {
        Some("ClamAV virus scanner")
    } else {
        None
    }
}
