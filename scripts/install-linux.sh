#!/bin/bash
# Installs the Linux packages in throwaway containers and pairs there. No
# download: images that are already here, and no network for the installs.
set -u
cd "$(dirname "$0")/.."
DEB=${DEB:-gcr.io/k8s-minikube/kicbase:v0.0.51}; OTHER=${OTHER:-alpine:3}
V=$(sed -n 's/^\tversion  *= "\(.*\)"/\1/p' main.go)
run() { docker run --rm --pull never --network none -v "$PWD/dist:/dist:ro" --entrypoint sh "$@"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
one() { # name image script
  if run "$2" -euc "$3" > "$T/$1" 2>&1; then echo "PASS  $1"; else echo "FAIL  $1"; tail -8 "$T/$1"; touch "$T/failed"; fi; }
debian='D=/dist/sshlink_'$V'_ARCH.deb; dpkg -I $D; FLAGS dpkg -i $D; [ "$(sshlink version)" = "sshlink '$V'" ]
  dpkg -V sshlink; [ "$(stat -c "%U %a" /usr/bin/sshlink)" = "root 755" ]; dpkg -L sshlink | grep -q applications/sshlink.desktop
  dpkg -i $D; dpkg -r sshlink; ! command -v sshlink; ! ls /usr/share/icons/hicolor/scalable/apps/sshlink.svg'
one "Debian ARM 64: install, check, install again, remove" $DEB "$(sed 's/ARCH/arm64/; s/FLAGS//' <<< "$debian")" &
one "Debian Intel-AMD package on the same system, emulated" $DEB "$(sed 's/ARCH/amd64/; s/FLAGS/dpkg --add-architecture amd64;/' <<< "$debian")" &
# Many ARM computers, Apple's too, cannot run 32-bit programs, so this one is
# installed and looked at, but never started.
one "Debian ARM 32 (older Raspberry Pi): installs; program NOT run" $DEB 'dpkg --add-architecture armhf; dpkg -i /dist/sshlink_'$V'_armhf.deb; dpkg -V sshlink:armhf; [ "$(od -An -tx1 -j18 -N2 /usr/bin/sshlink | tr -d " ")" = 2800 ]; dpkg -r sshlink:armhf' &
one "Other Linux (Alpine): archive, only for me, then remove" $OTHER 'cd /tmp; tar xzf /dist/sshlink-'$V'-linux-arm64.tar.gz; cd sshlink-*; sh install.sh --me; [ "$($HOME/.local/bin/sshlink version)" = "sshlink '$V'" ]; sh install.sh --me --remove; [ ! -e $HOME/.local/bin/sshlink ]' &
one "Other Linux (Alpine): archive, for everybody" $OTHER 'cd /tmp; tar xzf /dist/sshlink-'$V'-linux-arm64.tar.gz; cd sshlink-*; sh install.sh; sshlink version; [ -f /usr/local/share/applications/sshlink.desktop ]' &
wait; [ ! -e "$T/failed" ]
