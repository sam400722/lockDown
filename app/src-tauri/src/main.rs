// No console window behind the app in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // For the update-check script (scripts/check-update.sh): prints the version and exits before anything starts.
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("lockDown {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    lockdown_lib::run()
}
