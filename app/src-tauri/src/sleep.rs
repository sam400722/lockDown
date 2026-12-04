//! Linux only: lock the vault before the computer sleeps or hibernates, and when the session is locked.
//!
//! **Why:** a hibernation image is the whole of RAM written to disk, the unlocked vault's keys included (`mlock`
//! keeps pages out of swap, not out of hibernation). A sleeping laptop keeps them in RAM for whoever opens the lid.
//! The page's own auto-lock only notices sleep on waking, which is too late for both.
//!
//! **How:** logind (systemd's session manager, also elogind) announces `PrepareForSleep(true)` before suspend or
//! hibernate, and lets a program delay that briefly by holding a "delay" inhibitor. lockDown holds one while it's
//! running, locks on the signal, then lets go so sleep goes ahead; on waking it takes a new one. It also locks on its
//! login session's `Lock` signal (`loginctl lock-session`, and desktops that lock through logind). All of it is best
//! effort: with no logind (some minimal systems) nothing here runs and the other auto-locks still apply.
//!
//! Debug builds only: `LOCKDOWN_TEST_SLEEP_BUS=session` listens on the session bus instead, so a test can send these
//! signals itself (to a private `dbus-daemon`) without touching the real system.

use std::os::fd::{FromRawFd as _, IntoRawFd as _, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dbus::blocking::Connection;
use dbus::message::MatchRule;
use dbus::Path;

const LOGIND: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";

/// Starts the listener thread. `lock` locks the vault (if it's open) and tells the page.
pub fn watch(lock: impl Fn(&'static str) + Send + Sync + 'static) {
    std::thread::spawn(move || {
        if let Err(e) = run(Arc::new(lock)) {
            eprintln!("lockDown: lock-before-sleep isn't available: {e}");
        }
    });
}

fn test_bus() -> bool {
    cfg!(debug_assertions) && std::env::var("LOCKDOWN_TEST_SLEEP_BUS").as_deref() == Ok("session")
}

fn connect() -> Result<Connection, dbus::Error> {
    if test_bus() {
        return Connection::new_session();
    }
    Connection::new_system()
}

/// A "delay" inhibitor: sleep waits (a few seconds at most, logind's InhibitDelayMaxSec) until this is closed.
fn inhibit(conn: &Connection) -> Option<OwnedFd> {
    let proxy = conn.with_proxy(LOGIND, "/org/freedesktop/login1", Duration::from_secs(5));
    let r: Result<(dbus::arg::OwnedFd,), _> =
        proxy.method_call(MANAGER, "Inhibit", ("sleep", "lockDown", "Locking the vault before sleep", "delay"));
    // Safety: into_raw_fd hands over ownership of a valid descriptor that nothing else closes.
    r.ok().map(|(fd,)| unsafe { OwnedFd::from_raw_fd(fd.into_raw_fd()) })
}

fn run(lock: Arc<dyn Fn(&'static str) + Send + Sync>) -> Result<(), dbus::Error> {
    let conn = connect()?;
    let held: Arc<Mutex<Option<OwnedFd>>> = Arc::new(Mutex::new(inhibit(&conn)));

    let (l, h) = (lock.clone(), held.clone());
    conn.add_match(MatchRule::new_signal(MANAGER, "PrepareForSleep"), move |(start,): (bool,), conn, _| {
        if start {
            l("sleep");
            // Locked: let sleep go ahead.
            if let Ok(mut g) = h.lock() {
                *g = None;
            }
        } else if let Ok(mut g) = h.lock() {
            // Awake again: be ready for the next time.
            *g = inhibit(conn);
        }
        true
    })?;

    // This app's own login session, if it runs in one: lock with it.
    let proxy = conn.with_proxy(LOGIND, "/org/freedesktop/login1", Duration::from_secs(5));
    let session: Option<(Path<'static>,)> = proxy.method_call(MANAGER, "GetSessionByPID", (std::process::id(),)).ok();
    // Not in a session: no session lock to follow. (A test bus has no logind: there it follows any path.)
    let rule = match session {
        Some((path,)) => Some(MatchRule::new_signal(SESSION, "Lock").with_path(path)),
        None if test_bus() => Some(MatchRule::new_signal(SESSION, "Lock")),
        None => None,
    };
    if let Some(rule) = rule {
        let l = lock.clone();
        conn.add_match(rule, move |(): (), _, _| {
            l("session lock");
            true
        })?;
    }

    loop {
        conn.process(Duration::from_secs(3600))?;
    }
}
