#!/bin/bash
# Tries install.sh the way people run it (piped into sh), in a new empty home:
# from ready-made files, from source, and with a damaged file. Run it after
# building the packages. Works on macOS and Linux.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)"
export HOME="$(mktemp -d)" # from here on, nothing touches the real home
export SSHLINK_APPS="$HOME/Apps"
sum() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
(cd dist && sum sshlink*.* > SHA256SUMS)
files=$(mktemp -d); cp dist/* "$files" # curl takes no spaces in an address
version=$(sed -n 's/^\tversion  *= "\(.*\)"/\1/p' main.go)
works() { [ "$("$HOME/.local/bin/sshlink" version)" = "sshlink $version" ]; }
gone() { [ -z "$(find "$HOME" \( -name 'sshlink' -o -name 'sshlink.*' \) -print)" ]; }

SSHLINK_URL="file://$files" sh < install.sh >/dev/null; works
SSHLINK_URL="file://$files" sh < install.sh >/dev/null; works
echo "PASS  ready-made files, twice"
sh -s uninstall < install.sh >/dev/null; gone
echo "PASS  uninstall leaves nothing"
SSHLINK_SOURCE=main SSHLINK_DIR="$PWD" sh < install.sh >/dev/null; works
echo "PASS  built from source"
mkdir -p "$HOME/.ssh/sshlink"
if sh -s uninstall < install.sh 2>/dev/null; then echo "FAIL  uninstall with pairings"; exit 1; fi; works
echo "PASS  uninstall refuses while there are pairings"
bad=$(mktemp -d); cp dist/SHA256SUMS dist/sshlink*.zip dist/sshlink*.tar.gz "$bad"
for f in "$bad"/sshlink*; do echo x >> "$f"; done
if SSHLINK_URL="file://$bad" sh < install.sh >"$bad/out" 2>&1; then echo "FAIL  damaged file accepted"; exit 1; fi
grep -q "checksum does not match" "$bad/out"
echo "PASS  a damaged file is refused"
