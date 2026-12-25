#!/bin/sh
# For Linux systems without .deb packages. Installs for all users, or with
# "sh install.sh --me" only for you, without sudo. "--remove" takes it out.
set -eu
cd "$(dirname "$0")"
P=/usr/local; remove=
for a in "$@"; do case "$a" in --me) P="$HOME/.local";; --remove) remove=1;; *) echo "use: install.sh [--me] [--remove]"; exit 2;; esac; done
S=; [ "$P" = /usr/local ] && [ "$(id -u)" != 0 ] && S=sudo
if [ -n "$remove" ]; then
  $S rm -f "$P/bin/sshlink" "$P/share/applications/sshlink.desktop" "$P/share/icons/hicolor/scalable/apps/sshlink.svg"
  echo "Removed. Your pairings in ~/.ssh stay; take them out first with: sshlink remove --all"; exit
fi
$S mkdir -p "$P/bin" "$P/share/applications" "$P/share/icons/hicolor/scalable/apps"
$S install -m 755 sshlink "$P/bin/sshlink"
# The app menu may not know this folder, so it gets the full path.
T=$(mktemp); sed "s|^Exec=sshlink |Exec=\"$P/bin/sshlink\" |" sshlink.desktop > "$T"
$S install -m 644 "$T" "$P/share/applications/sshlink.desktop"; rm -f "$T"
$S install -m 644 sshlink.svg "$P/share/icons/hicolor/scalable/apps/sshlink.svg"
"$P/bin/sshlink" version
command -v ssh-keygen >/dev/null || echo "Also needed: the OpenSSH client (package openssh-client, openssh or openssh-clients)."
case ":$PATH:" in *":$P/bin:"*) ;; *) echo "Add $P/bin to your PATH to use sshlink in a terminal.";; esac
