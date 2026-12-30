#!/bin/bash
# Writes licenses.txt: the licence of everything inside the Mac and Linux programs.
# (A Windows release would also need the one of mattn/go-localereader, which has no file.)
# Run it after a change in go.mod. A test fails if something is missing.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp); trap 'rm -f "$T"' EXIT
add() { # name, folder
  local n=0
  for f in "$2"/LICENSE* "$2"/LICENCE* "$2"/COPYING* "$2"/NOTICE*; do
    [ -f "$f" ] || continue
    printf '\n==== %s\n\n' "$1" >> "$T"; tr -d '\r' < "$f" >> "$T"; n=1
  done
  [ $n = 1 ] || { echo "no licence found for $1" >&2; exit 1; }
}
{ echo "sshlink is under the licence below. The parts it is built from follow."; echo; cat LICENSE; } > "$T"
R=$(go env GOROOT); [ -f "$R/LICENSE" ] || R=$R/.. # Homebrew keeps it one folder up
add "Go" "$R"
[ -f licenses.txt ] || : > licenses.txt # the program does not build without it
L=$(for os in darwin linux; do GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' .; done)
while read -r m d; do add "$m" "$d"; done <<< "$(sort -u <<< "$L")"
cp "$T" licenses.txt; chmod 644 licenses.txt
grep -c '^==== ' licenses.txt
