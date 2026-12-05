#!/bin/sh
# Checks that a lockDown download is genuine: signed with lockDown's minisign key. Says OK or NOT OK.
# It reads files and nothing else: no internet, nothing installed, nothing changed.
#
#   sh verify-download.sh                                  # the newest lockDown download here or in ~/Downloads
#   sh verify-download.sh lockDown_0.4.1_amd64.AppImage    # a file you name
#
# Uses minisign if it's installed, otherwise OpenSSL 3 (on nearly every Linux already).

set -eu

# lockDown's public key (minisign.pub in the repo; README "Verifying a download"). It never changes.
PUBLIC_KEY=RWS2MZMMrRBPYlJ+jpM23W2Loiwi1Vwia2CaHzCmglsLX4AmWAv2GbaT

if [ -t 1 ]; then RED=$(printf '\033[1;31m'); GREEN=$(printf '\033[1;32m'); YELLOW=$(printf '\033[33m'); OFF=$(printf '\033[0m')
else RED=; GREEN=; YELLOW=; OFF=; fi
fail() { printf '\n  %sNOT OK%s\n  %s\n  Do not install or run this file.\n' "$RED" "$OFF" "$1"; exit 1; }

# Which file: the one named, or else the newest lockDown download beside this script or in ~/Downloads.
file=${1:-}
if [ -z "$file" ]; then
    here=$(dirname "$0")
    file=$(ls -t "$here"/lockdown* "$here"/lockDown* "$HOME"/Downloads/lockdown* "$HOME"/Downloads/lockDown* 2>/dev/null \
        | grep -E '\.(exe|apk|deb|rpm|AppImage)$' | head -n 1 || true)
    if [ -z "$file" ]; then
        echo "  No lockDown download found here or in ~/Downloads. Name the file: sh $0 <file>"
        exit 2
    fi
fi
case $file in *.minisig) file=${file%.minisig} ;; esac
echo "  Checking $file"
[ -f "$file" ] || fail "There's no file at $file."
sig="$file.minisig"
[ -f "$sig" ] || fail "Its signature, $(basename "$sig"), isn't next to it. Download that file from the same release too, into the same folder."

comment_line=$(sed -n 3p "$sig")
case $comment_line in "trusted comment: "*) ;; *) fail "The signature file isn't a valid minisign signature." ;; esac
comment=${comment_line#trusted comment: }

if command -v minisign >/dev/null 2>&1; then
    minisign -Vm "$file" -x "$sig" -P "$PUBLIC_KEY" -q >/dev/null 2>&1 \
        || fail "The signature does not match: the file was changed, it is not from lockDown, or its comment was changed."
else
    command -v openssl >/dev/null 2>&1 || fail "Neither minisign nor openssl is installed, so it can't be checked. Install minisign (pacman -S minisign, apt install minisign or dnf install minisign) and run this again."
    tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
    # minisign's formats: key = "Ed" + key id (8) + public key (32); signature line = algorithm (2) + key id (8) +
    # signature (64); then "trusted comment: ..." and a signature over the signature and that comment.
    printf '%s' "$PUBLIC_KEY" | base64 -d > "$tmp/key" 2>/dev/null || fail "lockDown's key in this script is damaged."
    sed -n 2p "$sig" | tr -d '\r' | base64 -d > "$tmp/sig" 2>/dev/null || fail "The signature file isn't a valid minisign signature."
    sed -n 4p "$sig" | tr -d '\r' | base64 -d > "$tmp/global" 2>/dev/null || fail "The signature file isn't a valid minisign signature."
    [ "$(wc -c < "$tmp/sig")" -eq 74 ] && [ "$(wc -c < "$tmp/global")" -eq 64 ] || fail "The signature file isn't a valid minisign signature."
    [ "$(tail -c +3 "$tmp/key" | head -c 8 | od -An -tx1)" = "$(tail -c +3 "$tmp/sig" | head -c 8 | od -An -tx1)" ] \
        || fail "It was signed with a different key, not lockDown's."
    # The public key as an Ed25519 key OpenSSL reads (DER: a fixed 12-byte header, then the 32 key bytes).
    { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; tail -c 32 "$tmp/key"; } > "$tmp/key.der"
    tail -c 64 "$tmp/sig" > "$tmp/s"
    alg=$(head -c 2 "$tmp/sig")
    if [ "$alg" = "ED" ]; then
        openssl dgst -blake2b512 -binary "$file" > "$tmp/msg" 2>/dev/null || fail "This OpenSSL can't check it (it needs version 3). Install minisign and run this again."
        msg="$tmp/msg"
    elif [ "$alg" = "Ed" ]; then
        msg=$file
    else
        fail "The signature uses an algorithm minisign doesn't."
    fi
    verify() { openssl pkeyutl -verify -pubin -inkey "$tmp/key.der" -keyform DER -rawin -in "$1" -sigfile "$2" >/dev/null 2>&1; }
    if ! verify "$msg" "$tmp/s"; then
        openssl pkeyutl -help 2>&1 | grep -q rawin || fail "This OpenSSL can't check it (it needs version 3). Install minisign and run this again."
        fail "The signature does not match: the file was changed after it was signed, or it is not from lockDown."
    fi
    { cat "$tmp/s"; printf '%s' "$comment" | tr -d '\r'; } > "$tmp/c"
    verify "$tmp/c" "$tmp/global" || fail "The signature's comment was changed after it was signed."
fi

# Genuine. The signed comment names the version and file: a renamed older release would still be genuine, so say so.
printf '\n  %sOK%s\n  This is a genuine lockDown release: %s\n' "$GREEN" "$OFF" "$comment"
case $comment in *" $(basename "$file")") ;;
    *) printf "  %sNote: it was signed as a different file name than '%s'. Check it is the version you meant to get.%s\n" "$YELLOW" "$(basename "$file")" "$OFF" ;;
esac
