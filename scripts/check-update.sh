#!/bin/sh
# Checks whether a newer lockDown is out. lockDown itself never goes online; this script is the only part that does,
# and only when you run it. It sends one HTTPS request to GitHub for the list of releases, reads their version numbers and
# compares the newest with your lockDown. It downloads nothing and changes nothing.
#
#   sh check-update.sh                              # the installed lockDown (deb or rpm)
#   sh check-update.sh ~/Apps/lockDown.AppImage     # an AppImage, or any lockDown binary
#   sh check-update.sh 0.4.0                        # compare a version you give it

set -eu
REPO=sam400722/lockDown
RELEASES="https://github.com/$REPO/releases"

# Prints X.Y.Z if $1 is a plain version number (an optional leading v), nothing otherwise.
clean() { printf '%s\n' "$1" | sed -n 's/^[[:space:]]*v\{0,1\}\([0-9]\{1,6\}\.[0-9]\{1,6\}\.[0-9]\{1,6\}\)[[:space:]]*$/\1/p'; }

arg=${1:-}
if [ -n "$arg" ] && [ -n "$(clean "$arg")" ]; then
    mine=$(clean "$arg")
else
    bin=${arg:-$(command -v lockdown 2>/dev/null || true)}
    if [ -z "$bin" ] || [ ! -x "$bin" ]; then
        echo "Can't find lockDown. Give the path to it (or to the AppImage), or the version you have." >&2
        exit 2
    fi
    # lockDown --version prints "lockDown X.Y.Z" and exits before anything else starts.
    mine=$(clean "$("$bin" --version 2>/dev/null | sed -n 's/^lockDown //p' | head -n 1)")
    if [ -z "$mine" ]; then
        echo "$bin didn't say its version (lockDown before 0.4.1 can't). Run this again with the version you have." >&2
        exit 2
    fi
fi

if ! reply=$(curl -fsS --proto '=https' --tlsv1.2 --max-time 15 \
        -H 'User-Agent: lockDown-update-check' -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/$REPO/releases?per_page=20"); then
    echo "Couldn't reach GitHub. You can check by hand: $RELEASES" >&2
    exit 3
fi

# The release list rather than /releases/latest, which skips pre-releases (every lockDown release so far is one).
# Only plain version numbers are taken from the reply, and the highest wins; anything else is treated as no answer.
newest=$(printf '%s\n' "$reply" | grep -o '"tag_name":[[:space:]]*"v\{0,1\}[0-9]\{1,6\}\.[0-9]\{1,6\}\.[0-9]\{1,6\}"' \
    | grep -o '[0-9]\{1,6\}\.[0-9]\{1,6\}\.[0-9]\{1,6\}' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
if [ -z "$newest" ]; then
    echo "GitHub's answer had no release with a version number. Check by hand: $RELEASES" >&2
    exit 3
fi

# Newer if it sorts after ours, part by part.
newer() {
    IFS=. read -r a1 a2 a3 <<EOF
$1
EOF
    IFS=. read -r b1 b2 b3 <<EOF
$2
EOF
    [ "$a1" -gt "$b1" ] && return 0; [ "$a1" -lt "$b1" ] && return 1
    [ "$a2" -gt "$b2" ] && return 0; [ "$a2" -lt "$b2" ] && return 1
    [ "$a3" -gt "$b3" ]
}

if newer "$newest" "$mine"; then
    echo "A newer lockDown is out: $newest (you have $mine)."
    echo "Get it from $RELEASES/tag/v$newest, then check it with verify-download before installing it."
    exit 1
fi
echo "lockDown $mine is the newest version."
