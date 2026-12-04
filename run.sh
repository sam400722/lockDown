#!/usr/bin/env bash
# Starts the lockDown desktop app on Linux. From a terminal:
#   ./run.sh          open the app (with the Tauri CLI: dev mode, reloads when the interface files change;
#                     without it: a release build, run directly)
#   ./run.sh build    build Linux packages (.deb, .rpm, AppImage) into target/release/bundle/ (needs the Tauri CLI)
#   ./run.sh install  put lockDown in your applications menu (~/.local/bin, ~/.local/share/applications)
#   ./run.sh sign     sign the built packages with your minisign key (see "Verifying a download" in the README)
#   ./run.sh test     run the core and app tests (the end-to-end test drives WebView2 and is Windows-only)
#
# Needs Rust (https://rustup.rs or your distro's package) and WebKitGTK 4.1:
#   Arch:          sudo pacman -S --needed webkit2gtk-4.1 base-devel libappindicator-gtk3 librsvg
#   Debian/Ubuntu: sudo apt install libwebkit2gtk-4.1-dev build-essential libssl-dev libayatana-appindicator3-dev librsvg2-dev
#   Fedora:        sudo dnf install webkit2gtk4.1-devel openssl-devel libappindicator-gtk3-devel librsvg2-devel
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
export PATH="$HOME/.cargo/bin:$PATH"

command -v cargo >/dev/null || { echo "Rust isn't installed (no cargo). Install it from https://rustup.rs"; exit 1; }
if ! pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
    echo "WebKitGTK 4.1 development files are missing; see the top of this script for the packages."
    exit 1
fi
have_tauri() { cargo tauri --version >/dev/null 2>&1; }

case "${1:-run}" in
    run)
        if have_tauri; then
            cd app/src-tauri && exec cargo tauri dev
        fi
        cargo build --release -p lockdown
        exec target/release/lockdown
        ;;
    build)
        have_tauri || { echo 'The Tauri CLI is missing. Install it with: cargo install tauri-cli --version "^2" --locked'; exit 1; }
        (cd app/src-tauri && cargo tauri build)
        find target/release/bundle -maxdepth 2 -type f \( -name '*.deb' -o -name '*.rpm' -o -name '*.AppImage' \)
        ;;
    install)
        # Just for you: the app in ~/.local/bin and a launcher in your applications menu. Re-run after updating.
        cargo build --release -p lockdown
        install -Dm755 target/release/lockdown "$HOME/.local/bin/lockdown"
        install -Dm644 app/src-tauri/icons/128x128.png "$HOME/.local/share/icons/hicolor/128x128/apps/lockdown.png"
        install -Dm644 app/src-tauri/icons/icon.png "$HOME/.local/share/icons/hicolor/512x512/apps/lockdown.png"
        mkdir -p "$HOME/.local/share/applications"
        cat > "$HOME/.local/share/applications/lockdown.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=lockDown
GenericName=Password Vault
Comment=Post-quantum password, notes and identity vault
Exec=$HOME/.local/bin/lockdown
Icon=lockdown
Terminal=false
Categories=Utility;Security;
Keywords=password;vault;passwords;secrets;
StartupWMClass=lockdown
EOF
        command -v update-desktop-database >/dev/null && update-desktop-database -q "$HOME/.local/share/applications" || true
        command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "$HOME/.local/share/icons/hicolor" || true
        echo "Installed: lockDown is in your applications menu."
        ;;
    sign)
        # Signs the built packages with your minisign key, so a download can be checked against minisign.pub.
        # The secret key stays off GitHub: ~/.minisign/minisign.key, or set LOCKDOWN_SIGNING_KEY (e.g. a USB stick).
        command -v minisign >/dev/null || { echo "minisign isn't installed (Arch: sudo pacman -S minisign)"; exit 1; }
        key="${LOCKDOWN_SIGNING_KEY:-$HOME/.minisign/minisign.key}"
        [ -f "$key" ] || { echo "No signing key at $key. Make one with: minisign -G -p minisign.pub -s $key"; exit 1; }
        version="$(sed -n 's/^version = "\(.*\)"/\1/p' app/src-tauri/Cargo.toml | head -1)"
        mapfile -t files < <(find target/release/bundle -maxdepth 2 -type f \( -name "*_${version}_*.deb" -o -name "*-${version}-*.rpm" -o -name "*_${version}_*.AppImage" \))
        [ "${#files[@]}" -gt 0 ] || { echo "No $version packages in target/release/bundle; run ./run.sh build first"; exit 1; }
        for f in "${files[@]}"; do
            minisign -S -s "$key" -m "$f" -t "lockDown $version $(basename "$f")"
            minisign -V -p minisign.pub -m "$f" -q
            echo "signed: $f.minisig"
        done
        ;;
    test)
        cargo test --release -p lockdown-core
        cargo test --release -p lockdown
        ;;
    *)
        echo "usage: ./run.sh [run|build|install|sign|test]"
        exit 2
        ;;
esac
