#!/usr/bin/env bash
# Starts the lockDown desktop app. Run from Git Bash:
#   ./start.sh          open the app (dev mode: reloads when the interface files change)
#   ./start.sh build    build the Windows installer into target/release/bundle/nsis/
#   ./start.sh test     run all the tests (core, app, and the end-to-end test of the real window)
set -euo pipefail

cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"

if ! command -v cargo >/dev/null; then
    echo "Rust isn't installed (no cargo in ~/.cargo/bin). Install it from https://rustup.rs" >&2
    exit 1
fi
if ! cargo tauri --version >/dev/null 2>&1; then
    echo "The Tauri CLI is missing. Install it with: cargo install tauri-cli --version '^2' --locked" >&2
    exit 1
fi

case "${1:-run}" in
    run)
        cd app/src-tauri && cargo tauri dev
        ;;
    build)
        (cd app/src-tauri && cargo tauri build)
        echo "Installer: $(ls target/release/bundle/nsis/*.exe)"
        ;;
    test)
        cargo test --release -p lockdown-core
        cargo test --release -p lockdown
        cargo build -p lockdown
        python tests/e2e_desktop.py
        ;;
    *)
        echo "usage: ./start.sh [run|build|test]" >&2
        exit 2
        ;;
esac
