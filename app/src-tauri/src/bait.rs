//! Bait files: fake password files left where password stealers look, so a stealer that reads them gives itself
//! away. lockDown never opens them after making them; anything that does is reported on the lock screen.
//!
//! Where stealers look (2024-2026 analyses of Lumma, Ailurophile, ViperSoftX, Vidar and others): the user's own
//! folders, Documents, Downloads and Desktop first, for .txt/.csv/.doc files named like *pass*, *seed*, *wallet*,
//! *login*, *backup*, and for password-manager files (.kdbx). Browser files are grabbed too, but lockDown never
//! touches those: changing a real browser's files could break it.
//!
//! How a read is noticed, from the weakest to the strongest:
//! - The last-access time. lockDown sets each file's to three days before it was written; Windows (NTFS) and Linux
//!   (relatime) then update it on the next read, even while lockDown isn't running. Checked at start and every
//!   few minutes. It says when, not who, and a copy made with Windows' CopyFile (.NET's File.Copy) doesn't update
//!   it.
//! - A live watch while lockDown runs: on Windows an oplock on each file (it breaks the moment any other program
//!   opens the file, copies included; metadata reads, folder listings and Defender scans don't break it), on Linux
//!   inotify. The program that opened it is held until lockDown lets go, so lockDown notes which programs started
//!   in the minute before and what they're connected to. Programs that keep the file open are named exactly.
//! - Windows file-access auditing (one-time admin setup): Windows itself logs the full path and process number of
//!   every program that opens a bait file, while lockDown is closed too.
//!
//! Nothing here uses the network: "connected to" comes from the system's own table of open connections.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[cfg(windows)]
#[path = "bait_windows.rs"]
pub mod sys;
#[cfg(target_os = "linux")]
#[path = "bait_linux.rs"]
pub mod sys;
#[cfg(not(any(windows, target_os = "linux")))]
pub mod sys {
    //! Phones and other systems: no bait files (an app can't see other apps' files there anyway).
    use super::*;
    pub fn supported() -> bool {
        false
    }
    pub fn access_updates(_: &Path) -> Option<bool> {
        None
    }
    pub fn hide_from_indexing(_: &Path) {}
    pub fn set_access(_: &Path, _: SystemTime) -> std::io::Result<()> {
        Ok(())
    }
    pub fn wait_for_open(_: &Path, _: &AtomicBool, _: Duration) -> Wait {
        Wait::Stopped
    }
    pub fn is_protected(_: &str) -> bool {
        false
    }
    pub fn known(_: &str) -> Option<&'static str> {
        None
    }
}

/// How long the live watch waits before checking the timestamps again anyway.
const RECHECK: Duration = Duration::from_secs(10 * 60);
/// An open seen by the watch, a changed last-access time and an audit entry within this many seconds of each other
/// for the same file are one event.
const SAME_EVENT_SECS: u64 = 120;
/// How long a new bait file settles before reads count.
const SETTLE_SECS: u64 = 120;
/// How far back lockDown sets each file's last-access time.
const MARK_BACK: Duration = Duration::from_secs(3 * 24 * 3600);
/// Alerts kept (oldest dropped first).
const MAX_ALERTS: usize = 100;
/// How often the Windows audit log is read while lockDown runs.
const AUDIT_EVERY: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------------------------- what's reported

/// A program, as lockDown could see it when the bait file was opened.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Program {
    pub pid: u32,
    /// Its file, or its name if that's all that could be seen.
    pub path: String,
    /// Still running when lockDown looked.
    pub running: bool,
    /// In a folder only an administrator (root) can write to: Windows, Program Files, /usr. A program anywhere else
    /// (AppData, Temp, Downloads, the home folder) could have been put there by anything running as the user.
    pub protected: bool,
    /// What it's connected to, from the system's connection table (no lookups).
    pub connections: Vec<Connection>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    /// "203.0.113.5:443" or "[2001:db8::1]:443".
    pub address: String,
    /// Not this computer, the local network, or a VPN's private range: somewhere on the internet.
    pub outside: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum What {
    /// Opened (the watch or the audit log saw it); maybe only to copy it.
    Opened,
    /// Read: its last-access time moved.
    Read,
    /// Written to.
    Changed,
    /// Deleted or moved away.
    Missing,
}

impl What {
    fn rank(self) -> u8 {
        match self {
            What::Opened => 0,
            What::Read => 1,
            What::Changed => 2,
            What::Missing => 3,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum By {
    Timestamp,
    Watch,
    Audit,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: u64,
    pub file: String,
    /// Unix seconds.
    pub at: u64,
    pub what: What,
    pub by: Vec<By>,
    /// The program that opened it, when that's known for certain (the audit log, or it still had the file open).
    pub program: Option<Program>,
    /// Otherwise: programs that started in the minute before it was opened, one of which probably did.
    pub suspects: Vec<Program>,
    /// A program known to read files for a harmless reason (Defender, Windows Search), or one the user trusts.
    pub known: Option<String>,
    /// Worth a warning on the lock screen: not explained by a known or trusted program.
    pub danger: bool,
    pub dismissed: bool,
}

// ---------------------------------------------------------------------------------------------- saved state

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct BaitFile {
    path: PathBuf,
    /// The last-access time lockDown set, in nanoseconds since 1970: any other value means it was read.
    mark: u64,
    /// Last write time and size as made, to notice writes.
    modified: u64,
    len: u64,
    /// Reported missing already (not again until it's back).
    #[serde(default)]
    gone: bool,
    /// Unix seconds from which reads count. Until then a new file is left to settle: search indexers (GNOME's
    /// Tracker, KDE's Baloo) and virus scanners look at new files once, soon after they appear.
    #[serde(default)]
    armed_at: u64,
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct Saved {
    files: Vec<BaitFile>,
    /// Windows: the one-time audit setup ran for these files.
    #[serde(default)]
    audit: bool,
    /// The newest audit-log record already looked at.
    #[serde(default)]
    audit_record: u64,
    /// Programs the user said are fine to open bait files.
    #[serde(default)]
    trusted: Vec<String>,
    #[serde(default)]
    alerts: Vec<Alert>,
    #[serde(default)]
    next_id: u64,
}

/// What the page shows in the bait-files window.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub supported: bool,
    pub files: Vec<FileView>,
    /// Where the files would go, before they're made.
    pub planned: Vec<String>,
    /// Whether this computer updates last-access times (None: couldn't tell).
    pub access_updates: Option<bool>,
    pub audit_available: bool,
    pub audit: bool,
    /// Windows: whether lockDown can read the audit log yet (it can after the next sign-in once set up).
    pub audit_readable: Option<bool>,
    pub alerts: Vec<Alert>,
    pub trusted: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileView {
    pub path: String,
    pub present: bool,
}

/// Called with each new or updated alert that is dangerous.
pub type OnDanger = Arc<dyn Fn(&Alert) + Send + Sync>;

pub struct Bait {
    file: PathBuf,
    saved: Mutex<Saved>,
    /// Set to stop the watch threads of the current run.
    stop: Mutex<Option<Arc<AtomicBool>>>,
    on_danger: Mutex<Option<OnDanger>>,
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn nanos(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

fn from_nanos(n: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(n)
}

/// What a live watch saw.
pub enum Wait {
    /// Another program opened the file. `holders` still had it open afterwards; `suspects` started shortly before.
    Opened { at: u64, holders: Vec<Program>, suspects: Vec<Program> },
    Timeout,
    Missing,
    /// The watch couldn't be set up (the file is open in another program, or the system refused).
    CantArm,
    Stopped,
}

impl Bait {
    pub fn load(dir: &Path) -> Bait {
        let file = dir.join("bait.json");
        let saved = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Bait { file, saved: Mutex::new(saved), stop: Mutex::new(None), on_danger: Mutex::new(None) }
    }

    fn store(&self, s: &Saved) {
        if let Ok(b) = serde_json::to_vec(s) {
            if let Err(e) = crate::write_private(&self.file, &b) {
                eprintln!("lockDown: saving bait state: {e}");
            }
        }
    }

    fn paths(&self) -> Vec<PathBuf> {
        self.saved.lock().map(|s| s.files.iter().map(|f| f.path.clone()).collect()).unwrap_or_default()
    }

    pub fn view(&self, planned: Vec<PathBuf>) -> View {
        let s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        let files: Vec<FileView> =
            s.files.iter().map(|f| FileView { path: f.path.display().to_string(), present: f.path.exists() }).collect();
        let probe = s.files.first().map(|f| f.path.clone()).or_else(|| planned.first().cloned());
        View {
            supported: sys::supported(),
            planned: if files.is_empty() { planned.iter().map(|p| p.display().to_string()).collect() } else { vec![] },
            files,
            access_updates: probe.as_deref().and_then(sys::access_updates),
            audit_available: cfg!(windows),
            audit: s.audit,
            audit_readable: audit_readable(s.audit),
            alerts: s.alerts.iter().rev().cloned().collect(),
            trusted: s.trusted.clone(),
        }
    }

    /// Undismissed alerts worth a warning, newest first, for the lock screen.
    pub fn warnings(&self) -> Vec<Alert> {
        let s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        s.alerts.iter().rev().filter(|a| a.danger && !a.dismissed).cloned().collect()
    }

    pub fn dismiss(&self, id: Option<u64>, trust: bool) {
        let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        let mut to_trust = vec![];
        for a in s.alerts.iter_mut().filter(|a| id.is_none_or(|i| a.id == i)) {
            a.dismissed = true;
            if trust {
                if let Some(p) = &a.program {
                    to_trust.push(p.path.clone());
                }
            }
        }
        for p in to_trust {
            if !s.trusted.contains(&p) {
                s.trusted.push(p);
            }
        }
        self.store(&s);
    }

    pub fn untrust(&self, path: &str) {
        let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        s.trusted.retain(|p| p != path);
        self.store(&s);
    }

    /// Makes the bait files (skipping any path where a file already exists: nothing of the user's is overwritten)
    /// and starts watching them. `alias_domain`, if the user has one, gives the fake logins addresses there.
    pub fn create(&self, places: Vec<PathBuf>, alias_domain: &str) -> Result<usize, String> {
        let mut made = vec![];
        for p in places {
            if p.exists() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
            let bytes = contents(name, alias_domain);
            if let Some(dir) = p.parent() {
                if !dir.is_dir() {
                    continue;
                }
            }
            std::fs::write(&p, &bytes).map_err(|e| format!("couldn't make {}: {e}", p.display()))?;
            sys::hide_from_indexing(&p);
            match mark(&p) {
                Ok(f) => made.push(f),
                Err(e) => {
                    let _ = std::fs::remove_file(&p);
                    return Err(format!("couldn't set up {}: {e}", p.display()));
                }
            }
        }
        let n = made.len();
        {
            let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
            for f in made {
                s.files.retain(|g| g.path != f.path);
                s.files.push(f);
            }
            // New files need the audit setup again.
            s.audit = false;
            self.store(&s);
        }
        Ok(n)
    }

    /// Stops watching and deletes the bait files (only the ones lockDown made, and only if they're still small
    /// enough to be its own: a file the user put there since is left alone).
    pub fn remove(&self) {
        self.stop_watching();
        let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        for f in &s.files {
            if std::fs::metadata(&f.path).is_ok_and(|m| m.len() == f.len) {
                let _ = std::fs::remove_file(&f.path);
            }
        }
        s.files.clear();
        s.audit = false;
        self.store(&s);
    }

    pub fn set_audit(&self, on: bool) {
        let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        s.audit = on;
        if on {
            // Only what happens from now on: older entries were made before these files were watched.
            s.audit_record = sys_latest_audit_record().unwrap_or(s.audit_record);
        }
        self.store(&s);
    }

    pub fn audit_files(&self) -> Vec<PathBuf> {
        self.paths()
    }

    fn stop_watching(&self) {
        if let Some(stop) = self.stop.lock().unwrap_or_else(|e| e.into_inner()).take() {
            stop.store(true, Ordering::SeqCst);
        }
    }

    /// Checks every file now, then watches them (a thread per file, plus the audit log on Windows).
    pub fn start(self: &Arc<Self>, on_danger: OnDanger) {
        *self.on_danger.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_danger);
        self.stop_watching();
        if !sys::supported() || self.paths().is_empty() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        *self.stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(stop.clone());
        for path in self.paths() {
            let me = self.clone();
            let stop = stop.clone();
            std::thread::spawn(move || me.watch(&path, &stop));
        }
        let me = self.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                me.read_audit_log();
                std::thread::sleep(AUDIT_EVERY);
            }
        });
    }

    /// One file's watch: check its timestamps, wait for an open, report it, and again.
    fn watch(&self, path: &Path, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            // Safe to reset the last-access time here: the watch isn't armed (resetting it would trip the watch).
            self.check(path);
            match sys::wait_for_open(path, stop, RECHECK) {
                Wait::Opened { at, holders, suspects } => {
                    if self.settling(path) {
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    }
                    let mut holders = holders;
                    let program = (!holders.is_empty()).then(|| holders.remove(0));
                    self.report(path, at, What::Opened, By::Watch, program, suspects);
                    // Let whoever opened it finish before looking at the timestamps again.
                    std::thread::sleep(Duration::from_secs(2));
                }
                Wait::Timeout => {}
                Wait::Missing | Wait::CantArm => std::thread::sleep(Duration::from_secs(5)),
                Wait::Stopped => return,
            }
        }
    }

    /// Compares a file with how lockDown left it: gone, written to, or read (last-access time moved).
    fn check(&self, path: &Path) {
        let Some(f) = self.saved.lock().ok().and_then(|s| s.files.iter().find(|f| f.path == path).cloned()) else {
            return;
        };
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => {
                if !f.gone {
                    self.update(path, |f| f.gone = true);
                    self.report(path, now_secs(), What::Missing, By::Timestamp, None, vec![]);
                }
                return;
            }
        };
        if f.gone {
            self.update(path, |f| f.gone = false);
        }
        let modified = meta.modified().map(nanos).unwrap_or(0);
        let accessed = meta.accessed().map(nanos).unwrap_or(f.mark);
        if modified.abs_diff(f.modified) > 1_000_000_000 || meta.len() != f.len {
            self.report(path, modified / 1_000_000_000, What::Changed, By::Timestamp, None, vec![]);
            if let Ok(mut new) = mark(path) {
                new.armed_at = f.armed_at;
                self.update(path, |f| *f = new.clone());
            }
        } else if accessed.abs_diff(f.mark) > 1_000_000_000 {
            if now_secs() >= f.armed_at {
                self.report(path, accessed / 1_000_000_000, What::Read, By::Timestamp, None, vec![]);
            }
            let _ = sys::set_access(path, from_nanos(f.mark));
        }
    }

    fn settling(&self, path: &Path) -> bool {
        self.saved.lock().ok().and_then(|s| s.files.iter().find(|f| f.path == path).map(|f| now_secs() < f.armed_at)).unwrap_or(false)
    }

    fn update(&self, path: &Path, change: impl FnOnce(&mut BaitFile)) {
        let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = s.files.iter_mut().find(|f| f.path == path) {
            change(f);
        }
        self.store(&s);
    }

    #[cfg(windows)]
    fn read_audit_log(&self) {
        let (on, after) = match self.saved.lock() {
            Ok(s) => (s.audit && !s.files.is_empty(), s.audit_record),
            Err(_) => return,
        };
        if !on {
            return;
        }
        let Ok(events) = sys::audit_events(after) else { return };
        let files = self.paths();
        let me = std::env::current_exe().ok().map(|p| p.display().to_string().to_lowercase());
        let mut newest = after;
        for e in events {
            newest = newest.max(e.record);
            let Some(path) = files.iter().find(|p| same_path(p, &e.file)) else { continue };
            if self.settling(path) {
                continue;
            }
            if me.as_deref() == Some(e.program.to_lowercase().as_str()) {
                continue; // lockDown itself (it never reads them, but be sure)
            }
            let program = sys::program_at(e.pid, &e.program, e.at);
            self.report(path, e.at, What::Opened, By::Audit, Some(program), vec![]);
        }
        if newest != after {
            let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
            s.audit_record = s.audit_record.max(newest);
            self.store(&s);
        }
    }

    #[cfg(not(windows))]
    fn read_audit_log(&self) {}

    /// Records an event, folding it into an alert for the same file from moments before (the watch, the timestamp
    /// and the audit log all see one read).
    fn report(&self, path: &Path, at: u64, what: What, by: By, program: Option<Program>, suspects: Vec<Program>) {
        let alert = {
            let mut s = self.saved.lock().unwrap_or_else(|e| e.into_inner());
            let trusted = s.trusted.clone();
            let file = path.display().to_string();
            let i = match s.alerts.iter().rposition(|a| a.file == file && a.at.abs_diff(at) <= SAME_EVENT_SECS) {
                Some(i) => {
                    let a = &mut s.alerts[i];
                    // Keep what says the most: read (not just opened) < written to < gone.
                    if what.rank() > a.what.rank() {
                        a.what = what;
                    }
                    if !a.by.contains(&by) {
                        a.by.push(by);
                    }
                    if program.is_some() && (a.program.is_none() || by == By::Audit) {
                        a.program = program;
                    }
                    for p in suspects {
                        if !a.suspects.iter().any(|q| q.pid == p.pid) {
                            a.suspects.push(p);
                        }
                    }
                    a.at = a.at.min(at);
                    i
                }
                None => {
                    s.next_id += 1;
                    let id = s.next_id;
                    s.alerts.push(Alert {
                        id,
                        file,
                        at,
                        what,
                        by: vec![by],
                        program,
                        suspects,
                        known: None,
                        danger: true,
                        dismissed: false,
                    });
                    if s.alerts.len() > MAX_ALERTS {
                        let extra = s.alerts.len() - MAX_ALERTS;
                        s.alerts.drain(..extra);
                    }
                    s.alerts.len() - 1
                }
            };
            let a = &mut s.alerts[i];
            judge(a, &trusted);
            let a = a.clone();
            self.store(&s);
            a
        };
        if alert.danger && !alert.dismissed {
            if let Some(f) = self.on_danger.lock().ok().and_then(|g| g.clone()) {
                f(&alert);
            }
        }
    }
}

/// Decides whether an alert is worth a warning: a known harmless reader or a trusted program explains it.
fn judge(a: &mut Alert, trusted: &[String]) {
    a.known = None;
    a.danger = true;
    if let Some(p) = &a.program {
        if trusted.iter().any(|t| t.eq_ignore_ascii_case(&p.path)) {
            a.known = Some("a program you trust".into());
            a.danger = false;
        } else if p.protected {
            if let Some(k) = sys::known(&p.path) {
                a.known = Some(k.into());
                a.danger = false;
            }
        }
    }
}

fn same_path(a: &Path, b: &str) -> bool {
    if cfg!(windows) {
        a.display().to_string().eq_ignore_ascii_case(b)
    } else {
        a.display().to_string() == b
    }
}

#[cfg(windows)]
fn audit_readable(on: bool) -> Option<bool> {
    on.then(|| !matches!(sys::audit_events(u64::MAX - 1), Err(sys::AuditError::AccessDenied)))
}

#[cfg(not(windows))]
fn audit_readable(_: bool) -> Option<bool> {
    None
}

#[cfg(windows)]
fn sys_latest_audit_record() -> Option<u64> {
    sys::latest_audit_record()
}

#[cfg(not(windows))]
fn sys_latest_audit_record() -> Option<u64> {
    None
}

/// Debug builds under test settle in seconds, so the window can be driven without waiting two minutes.
fn settle_secs() -> u64 {
    if cfg!(debug_assertions) && std::env::var_os("LOCKDOWN_TEST_DIR").is_some() {
        3
    } else {
        SETTLE_SECS
    }
}

/// Sets a new file's last-access time three days back and records how it was left.
fn mark(path: &Path) -> std::io::Result<BaitFile> {
    let meta = std::fs::metadata(path)?;
    let modified = meta.modified()?;
    let mark = modified - MARK_BACK;
    sys::set_access(path, mark)?;
    let after = std::fs::metadata(path)?;
    Ok(BaitFile {
        path: path.to_path_buf(),
        mark: after.accessed().map(nanos).unwrap_or(nanos(mark)),
        modified: after.modified().map(nanos).unwrap_or(nanos(modified)),
        len: after.len(),
        gone: false,
        armed_at: now_secs() + settle_secs(),
    })
}

// ---------------------------------------------------------------------------------------------- where and what

/// The bait files' names, and which folder each goes in.
pub const FILES: &[(&str, Folder)] = &[
    ("Passwords backup.txt", Folder::Documents),
    ("wallet seed.txt", Folder::Documents),
    ("Passwords.kdbx", Folder::Documents),
    ("Chrome Passwords.csv", Folder::Downloads),
];

#[derive(Clone, Copy)]
pub enum Folder {
    Documents,
    Downloads,
}

/// Small random numbers from the system's generator.
fn rand_below(n: usize) -> usize {
    let mut b = [0u8; 8];
    lockdown_core::crypto::random_bytes(&mut b);
    (u64::from_le_bytes(b) % n as u64) as usize
}

fn pick<'a>(list: &[&'a str]) -> &'a str {
    list[rand_below(list.len())]
}

/// 24 random words from the recovery-word list.
fn words() -> Vec<String> {
    let kf = lockdown_core::new_key_file();
    lockdown_core::key_file_to_words(&kf).split(' ').map(str::to_string).collect()
}

fn capital(w: &str) -> String {
    let mut c = w.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

const NAMES: &[&str] = &[
    "harlow", "jensen", "marisol", "dekker", "okafor", "lindqvist", "brannigan", "castellano", "whitlock", "nakamura",
    "ferreira", "holloway", "abernathy", "quintero", "sorensen", "mcallister",
];

/// A username unlikely to be anyone's real one (a name, initials and random digits).
fn username() -> String {
    let n = pick(NAMES);
    let l = (b'a' + rand_below(26) as u8) as char;
    match rand_below(3) {
        0 => format!("{n}.{l}{:02}{:02}", rand_below(100), rand_below(100)),
        1 => format!("{l}{n}{:04}", rand_below(10000)),
        _ => format!("{n}_{l}{:03}", rand_below(1000)),
    }
}

/// A password of the kind people really keep in files: a word, digits, a symbol; or random characters.
fn password(words: &[String]) -> String {
    const SYM: &[&str] = &["!", "#", "$", "@", "?", "*"];
    if rand_below(3) == 0 {
        const CH: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#$%";
        (0..12 + rand_below(5)).map(|_| CH[rand_below(CH.len())] as char).collect()
    } else {
        let w = capital(&words[rand_below(words.len())]);
        format!("{w}{}{}", 1000 + rand_below(9000), pick(SYM))
    }
}

/// Sites that sign in with a username (so no real person's email address ends up in the file).
const SITES: &[(&str, &str)] = &[
    ("Steam", "https://store.steampowered.com/login/"),
    ("Reddit", "https://www.reddit.com/login/"),
    ("Twitch", "https://www.twitch.tv/login"),
    ("Roblox", "https://www.roblox.com/login"),
    ("Epic Games", "https://www.epicgames.com/id/login"),
    ("Discord", "https://discord.com/login"),
    ("Online banking", "https://onlinebanking.example-bank.com/"),
    ("Work VPN", "https://vpn.corp-portal.net/"),
    ("Router", "http://192.168.1.1/"),
    ("NAS", "http://192.168.1.20:5000/"),
];

/// Sites that sign in with an email address: only used with the user's own alias domain.
const EMAIL_SITES: &[(&str, &str)] = &[
    ("Amazon", "https://www.amazon.com/ap/signin"),
    ("PayPal", "https://www.paypal.com/signin"),
    ("Netflix", "https://www.netflix.com/login"),
    ("eBay", "https://signin.ebay.com/"),
];

fn logins(alias_domain: &str) -> Vec<(String, String, String, String)> {
    let w = words();
    // People reuse a username or two everywhere, so a file of all-different ones would look made up.
    let names = [username(), username()];
    let name = || names[usize::from(rand_below(4) == 0)].clone();
    let mut out: Vec<_> = SITES
        .iter()
        .filter(|_| rand_below(4) != 0)
        .map(|(n, u)| (n.to_string(), u.to_string(), name(), password(&w)))
        .collect();
    if out.len() < 4 {
        out.extend(SITES[..4].iter().map(|(n, u)| (n.to_string(), u.to_string(), name(), password(&w))));
    }
    if !alias_domain.is_empty() {
        for (n, u) in EMAIL_SITES {
            out.push((n.to_string(), u.to_string(), format!("{}@{alias_domain}", names[0]), password(&w)));
        }
    }
    out
}

/// A bait file's contents, by its name.
pub fn contents(name: &str, alias_domain: &str) -> Vec<u8> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".kdbx") {
        // A KeePass 4 file's signature and version, then random bytes (an encrypted database looks like that).
        let mut b = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x00, 0x00, 0x04, 0x00];
        let mut rest = vec![0u8; 24_000 + rand_below(32_000)];
        lockdown_core::crypto::random_bytes(&mut rest);
        b.extend(rest);
        b
    } else if lower.contains("seed") {
        let w = words();
        let mut t = String::from("MetaMask Secret Recovery Phrase - DO NOT SHARE\r\n\r\n");
        for (i, word) in w.iter().enumerate() {
            t.push_str(&format!("{:>2}. {word}\r\n", i + 1));
        }
        t.push_str(&format!("\r\nwallet password: {}\r\n", password(&w)));
        t.into_bytes()
    } else if lower.ends_with(".csv") {
        // The layout of a browser's password export.
        let mut t = String::from("name,url,username,password,note\r\n");
        for (n, u, user, pass) in logins(alias_domain) {
            let host = u.split('/').nth(2).unwrap_or(&n).to_string();
            t.push_str(&format!("{host},{u},{user},{pass},\r\n"));
        }
        t.into_bytes()
    } else {
        let mut t = String::from("PASSWORDS (backup, keep this safe)\r\n\r\n");
        for (n, u, user, pass) in logins(alias_domain) {
            t.push_str(&format!("{n}\r\n  {u}\r\n  user: {user}\r\n  pass: {pass}\r\n\r\n"));
        }
        t.into_bytes()
    }
}

// ---------------------------------------------------------------------------------------------- shared helpers

/// Whether an address is somewhere on the internet rather than this computer, the local network or a private
/// range (VPNs such as Tailscale use 100.64.0.0/10).
pub fn is_outside(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_outside(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

pub fn connection(ip: std::net::IpAddr, port: u16) -> Connection {
    Connection { address: std::net::SocketAddr::new(ip, port).to_string(), outside: is_outside(ip) }
}

/// Linux's /proc text formats, here so they're tested on every system.
#[cfg(any(target_os = "linux", test))]
pub mod procfs {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// A line of /proc/net/tcp or tcp6: (socket inode, remote address, remote port) for a connection that's
    /// established (01) or being made (02).
    pub fn tcp_line(line: &str) -> Option<(u64, IpAddr, u16)> {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || !matches!(f[3], "01" | "02") {
            return None;
        }
        let (addr, port) = f[2].split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let ip = match addr.len() {
            // One 32-bit word, in the kernel's (little-endian) byte order.
            8 => IpAddr::V4(Ipv4Addr::from(u32::from_str_radix(addr, 16).ok()?.to_le_bytes())),
            // Four such words.
            32 => {
                let mut b = [0u8; 16];
                for i in 0..4 {
                    let w = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
                    b[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
                }
                IpAddr::V6(Ipv6Addr::from(b))
            }
            _ => return None,
        };
        Some((f[9].parse().ok()?, ip, port))
    }

    /// From /proc/<pid>/stat: (parent pid, start time in clock ticks since boot). The program's name, in
    /// parentheses, can hold spaces and parentheses itself, so fields are counted from the last ')'.
    pub fn stat(text: &str) -> Option<(u32, u64)> {
        let rest = &text[text.rfind(')')? + 1..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
    }

    /// Whether the mount holding `path` keeps last-access times, from /proc/self/mountinfo (the longest mount
    /// point that contains the path wins). `noatime` turns them off; relatime (the default) and strictatime keep
    /// them for a file whose access time is older than its write time, which is how lockDown leaves the files.
    pub fn atime_kept(mountinfo: &str, path: &str) -> Option<bool> {
        let mut best: Option<(usize, bool)> = None;
        for line in mountinfo.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 6 {
                continue;
            }
            // The kernel writes a space in a mount point as the four characters \040.
            let point = f[4].replace(r"\040", " ");
            let inside = path == point || point == "/" || path.starts_with(&format!("{}/", point.trim_end_matches('/')));
            if inside && best.is_none_or(|(n, _)| point.len() >= n) {
                best = Some((point.len(), !f[5].split(',').any(|o| o == "noatime")));
            }
        }
        best.map(|(_, kept)| kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lockdown-bait-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn contents_look_like_what_stealers_want_and_hold_no_real_addresses() {
        let txt = String::from_utf8(contents("Passwords backup.txt", "")).unwrap();
        assert!(txt.contains("pass: ") && txt.contains("user: "));
        assert!(
            txt.lines().filter(|l| l.trim_start().starts_with("user:")).all(|l| !l.contains('@')),
            "no email addresses without the user's own alias domain"
        );
        let csv = String::from_utf8(contents("Chrome Passwords.csv", "mine.example")).unwrap();
        assert!(csv.starts_with("name,url,username,password,note"));
        assert!(csv.contains("@mine.example"));
        let seed = String::from_utf8(contents("wallet seed.txt", "")).unwrap();
        assert!(seed.contains("24. "));
        let kdbx = contents("Passwords.kdbx", "");
        assert_eq!(&kdbx[..4], &[0x03, 0xD9, 0xA2, 0x9A]);
        assert!(kdbx.len() > 20_000);
        // Different every time.
        assert_ne!(contents("Passwords backup.txt", ""), contents("Passwords backup.txt", ""));
    }

    #[test]
    fn addresses_outside_and_inside() {
        let out = |s: &str| is_outside(s.parse().unwrap());
        assert!(out("203.0.113.5") && out("8.8.8.8") && out("2606:4700::1111"));
        for inside in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.9", "100.101.102.103", "169.254.1.1", "::1", "fe80::1", "fd7a:115c:a1e0::1", "::ffff:192.168.0.1"] {
            assert!(!out(inside), "{inside}");
        }
        assert_eq!(connection("2001:db8::1".parse().unwrap(), 443).address, "[2001:db8::1]:443");
    }

    #[test]
    fn linux_proc_formats() {
        let v4 = "   1: 0F02000A:D3C2 0571C7CB:01BB 01 00000000:00000000 02:000A1B2C 00000000  1000        0 41234 2 0000000000000000 20 4 30 10 -1";
        assert_eq!(procfs::tcp_line(v4), Some((41234, "203.199.113.5".parse().unwrap(), 443)));
        let listening = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234 1";
        assert_eq!(procfs::tcp_line(listening), None);
        let v6 = "   2: 00000000000000000000000000000000:0000 B80D0120000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 777 1";
        assert_eq!(procfs::tcp_line(v6), Some((777, "2001:db8::1".parse().unwrap(), 443)));
        let stat = "4321 (my (odd) prog) S 1200 4321 4321 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 98765 1000 100";
        assert_eq!(procfs::stat(stat), Some((1200, 98765)));
        let mi = "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
36 22 8:3 / /home rw,noatime shared:2 - ext4 /dev/sda3 rw
";
        assert_eq!(procfs::atime_kept(mi, "/home/u/Documents/x.txt"), Some(false));
        assert_eq!(procfs::atime_kept(mi, "/tmp/x"), Some(true));
        assert_eq!(procfs::atime_kept(mi, "/homework/x"), Some(true));
        let spaced = "22 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw\n40 22 8:5 / /media/u/My\\040Disk rw,noatime - vfat /dev/sdb1 rw\n";
        assert_eq!(procfs::atime_kept(spaced, "/media/u/My Disk/Documents"), Some(false));
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let d = temp("keep");
        let mine = d.join("Passwords backup.txt");
        std::fs::write(&mine, b"the user's own file").unwrap();
        let b = Bait::load(&d);
        let n = b.create(vec![mine.clone(), d.join("wallet seed.txt")], "").unwrap();
        assert_eq!(n, 1);
        assert_eq!(std::fs::read(&mine).unwrap(), b"the user's own file");
        b.remove();
        assert!(mine.exists(), "remove leaves files lockDown didn't make");
        assert!(!d.join("wallet seed.txt").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Reading a bait file moves its last-access time (where the system keeps them): the check reports it once,
    /// puts the mark back, and a second check is quiet. Looking at its metadata isn't a read.
    #[test]
    fn a_read_is_reported_once_and_metadata_isnt_a_read() {
        let d = temp("read");
        let b = Arc::new(Bait::load(&d));
        let p = d.join("Passwords backup.txt");
        b.create(vec![p.clone()], "").unwrap();
        // A read while the new file settles is put right without a warning.
        let _ = std::fs::read(&p).unwrap();
        b.check(&p);
        assert!(b.warnings().is_empty(), "settling");
        b.update(&p, |f| f.armed_at = 0);
        if sys::access_updates(&p) != Some(true) {
            eprintln!("this file system doesn't keep last-access times; skipped");
            return;
        }
        let _ = std::fs::metadata(&p).unwrap();
        b.check(&p);
        assert!(b.warnings().is_empty(), "metadata alone isn't a read");
        let _ = std::fs::read(&p).unwrap();
        b.check(&p);
        let w = b.warnings();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].what, What::Read);
        b.check(&p);
        assert_eq!(b.warnings().len(), 1, "reported once");
        // Written to, then deleted.
        std::fs::write(&p, b"changed").unwrap();
        b.check(&p);
        assert!(b.warnings().iter().any(|a| a.what == What::Changed));
        std::fs::remove_file(&p).unwrap();
        b.check(&p);
        b.check(&p);
        let missing = b.saved.lock().unwrap().alerts.iter().filter(|a| a.what == What::Missing).count();
        assert_eq!(missing, 1);
        b.remove();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn events_moments_apart_are_one_alert_and_trust_quiets_a_program() {
        let d = temp("merge");
        let b = Bait::load(&d);
        let p = d.join("x.txt");
        let prog = Program { pid: 7, path: "C:\\Users\\u\\AppData\\Local\\Temp\\grab.exe".into(), running: true, protected: false, connections: vec![] };
        b.report(&p, 1000, What::Opened, By::Watch, None, vec![prog.clone()]);
        b.report(&p, 1001, What::Read, By::Timestamp, None, vec![]);
        b.report(&p, 1002, What::Opened, By::Audit, Some(prog.clone()), vec![]);
        let w = b.warnings();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].what, What::Read);
        assert_eq!(w[0].by, vec![By::Watch, By::Timestamp, By::Audit]);
        assert_eq!(w[0].program.as_ref().unwrap().pid, 7);
        b.dismiss(Some(w[0].id), true);
        assert!(b.warnings().is_empty());
        b.report(&p, 5000, What::Opened, By::Audit, Some(prog), vec![]);
        assert!(b.warnings().is_empty(), "a trusted program doesn't warn");
        // Saved and loaded again.
        let again = Bait::load(&d);
        assert_eq!(again.saved.lock().unwrap().alerts.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
