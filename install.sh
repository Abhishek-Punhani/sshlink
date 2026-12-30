#!/bin/sh
# sshlink installer for macOS and Linux. Installs for your user only and needs
# no administrator password.
#
#   curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/sshlink/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/sshlink/main/install.sh | sh -s uninstall
#
# It takes the latest release and compares its checksum. If there is no release
# yet, it builds the main branch on this computer, which needs Go (and Apple's
# Command Line Tools on a Mac).
#
# Options, as environment variables:
#   SSHLINK_VERSION=v0.2.0   a certain release instead of the latest
#   SSHLINK_SOURCE=main      build this branch or tag, even if there is a release
set -eu

REPO="Abhishek-Punhani/sshlink"
BIN="$HOME/.local/bin"

say()  { printf '%s\n' "$*"; }
fail() { printf 'sshlink: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

if [ -n "${SSHLINK_URL:-}" ]; then BASE="$SSHLINK_URL"
elif [ -n "${SSHLINK_VERSION:-}" ]; then BASE="https://github.com/$REPO/releases/download/$SSHLINK_VERSION"
else BASE="https://github.com/$REPO/releases/latest/download"; fi

# Is there a release? "Not found" means no. Any other problem stops here, so
# that a bad connection never turns into a surprise build.
find_release() {
    [ -z "${SSHLINK_SOURCE:-}" ] || return 1
    code=$(curl -sSL --retry 2 -o "$TMP/SHA256SUMS" -w '%{http_code}' "$BASE/SHA256SUMS") || fail "could not reach $BASE"
    case "$code" in
        200|000) return 0 ;; # 000: a file:// address, used by the tests
        404) [ -z "${SSHLINK_VERSION:-}" ] || fail "there is no release $SSHLINK_VERSION."; return 1 ;;
        *) fail "the download server answered $code. Try again later." ;;
    esac
}

fetch() { # end of the file name; sets FILE
    line=$(awk -v e="$1" 'substr($2, length($2) - length(e) + 1) == e { print; exit }' "$TMP/SHA256SUMS")
    [ -n "$line" ] || fail "the release has no file for this computer ($1)."
    name=${line##* }; FILE="$TMP/$name"
    say "Downloading $name"
    curl -fsSL --retry 2 -o "$FILE" "$BASE/$name" || fail "could not download $BASE/$name"
    if have sha256sum; then got=$(sha256sum "$FILE"); else got=$(shasum -a 256 "$FILE"); fi
    [ "${got%% *}" = "${line%% *}" ] || fail "the download is damaged (checksum does not match). Nothing was installed."
}

get_source() { # sets SRC
    have go || fail "there is no release yet, so sshlink is built on this computer. That needs Go 1.21 or later: https://go.dev/dl"
    if [ -n "${SSHLINK_DIR:-}" ]; then SRC="$TMP/src"; mkdir "$SRC"; (cd "$SSHLINK_DIR" && tar -cf - --exclude ./dist --exclude ./.git .) | tar -xf - -C "$SRC"
    else
        say "Downloading the source"
        curl -fsSL --retry 2 -o "$TMP/src.tar.gz" "https://github.com/$REPO/archive/${SSHLINK_SOURCE:-main}.tar.gz" || fail "could not download the source."
        mkdir "$TMP/src"; tar -xzf "$TMP/src.tar.gz" -C "$TMP/src"; SRC=$(echo "$TMP"/src/*)
    fi
    say "Building it on this computer. The first time takes a minute or two."
}

path_hint() {
    case ":$PATH:" in *":$BIN:"*) ;; *) say ""; say "To use the word sshlink in a terminal, add this line to your shell's settings file:"; say "  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;; esac
}

# ---------------------------------------------------------------- macOS

mac_folder() {
    if [ -n "${SSHLINK_APPS:-}" ]; then APPS="$SSHLINK_APPS"
    elif [ -w /Applications ]; then APPS=/Applications
    else APPS="$HOME/Applications"; fi
    APP="$APPS/sshlink.app"
    [ ! -e "$APP" ] || [ -w "$APP" ] || fail "$APP was installed with the .pkg. Use a newer .pkg, or move the app to the Trash first."
}

mac_quit() { # Ends only the copy that is being replaced.
    pids=$(ps -axo pid=,comm= | awk -v p="$APP/Contents/MacOS/sshlink-window" '{ i = $1; sub(/^ *[0-9]+ /, ""); if ($0 == p) print i }')
    [ -z "$pids" ] || { kill $pids 2>/dev/null || true; sleep 1; }
}

mac_install() {
    [ "$(sw_vers -productVersion | cut -d. -f1)" -ge 13 ] || fail "needs macOS 13 or later."
    mac_folder
    if find_release; then
        fetch -mac.zip
        ditto -x -k "$FILE" "$TMP/new"; NEW="$TMP/new/sshlink.app"
    else
        xcode-select -p >/dev/null 2>&1 || fail "building needs Apple's Command Line Tools. Run: xcode-select --install"
        get_source
        (cd "$SRC" && packaging/mac/build.sh app >"$TMP/log" 2>&1) || { tail -20 "$TMP/log" >&2; fail "the build did not work. Nothing was installed."; }
        NEW="$SRC/dist/sshlink.app"
    fi
    codesign --verify --strict --deep "$NEW" 2>/dev/null || fail "the app is damaged. Nothing was installed."
    mkdir -p "$APPS" "$BIN"
    mac_quit
    rm -rf "$APP"
    ditto "$NEW" "$APP"
    if [ ! -e "$BIN/sshlink" ] || [ -L "$BIN/sshlink" ]; then ln -sf "$APP/Contents/MacOS/sshlink" "$BIN/sshlink"
    else say "Left $BIN/sshlink alone: it is something else."; fi
    say "Installed $APP"
    say ""
    say "Open sshlink, or type sshlink in a terminal. Click Add server, or Pair computer on two of your own."
    path_hint
}

mac_uninstall() {
    mac_folder; mac_quit
    if [ -L "$BIN/sshlink" ] && [ "$(readlink "$BIN/sshlink")" = "$APP/Contents/MacOS/sshlink" ]; then rm -f "$BIN/sshlink"; fi
    rm -rf "$APP"
    say "Removed sshlink."
}

# ---------------------------------------------------------------- Linux

linux_install() {
    have ssh-keygen || fail "needs the OpenSSH client. Install the package openssh-client (Debian, Ubuntu), openssh-clients (Fedora) or openssh (Arch), then try again."
    case "$(uname -m)" in
        aarch64|arm64) arch=arm64 ;; x86_64|amd64) arch=amd64 ;; armv7*) arch=armhf ;; *) arch= ;;
    esac
    # A 64-bit ARM kernel can run a 32-bit system, as on some Raspberry Pis.
    [ "$arch" != arm64 ] || [ "$(getconf LONG_BIT 2>/dev/null || echo 64)" != 32 ] || arch=armhf
    if find_release; then
        [ -n "$arch" ] || fail "there is no ready-made file for $(uname -m). Try again with SSHLINK_SOURCE=main to build it."
        fetch "-linux-$arch.tar.gz"
        mkdir "$TMP/new"; tar -xzf "$FILE" -C "$TMP/new"; NEW=$(echo "$TMP"/new/*)
    else
        get_source
        NEW="$SRC/packaging/linux"
        (cd "$SRC" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o packaging/linux/sshlink . >"$TMP/log" 2>&1) || { tail -20 "$TMP/log" >&2; fail "the build did not work. Nothing was installed."; }
    fi
    sh "$NEW/install.sh" --me
    say ""
    say "Open sshlink from your app menu, or type sshlink in a terminal. Click Add server, or Pair computer on two of your own."
    say "Without a screen: sshlink listen on one, sshlink pair on the other."
}

linux_uninstall() {
    rm -f "$BIN/sshlink" "$HOME/.local/share/applications/sshlink.desktop" "$HOME/.local/share/icons/hicolor/scalable/apps/sshlink.svg"
    say "Removed sshlink."
}

main() {
    [ "$(id -u)" != 0 ] || [ -n "${SSHLINK_ALLOW_ROOT:-}" ] || fail "run this as yourself, not with sudo."
    have curl || fail "needs curl."
    TMP=$(mktemp -d); trap 'chmod -R u+w "$TMP" 2>/dev/null; rm -rf "$TMP"' EXIT
    case "$(uname -s)" in Darwin) os=mac ;; Linux) os=linux ;; *) fail "this installer runs on macOS and Linux only." ;; esac
    case "${1:-install}" in
        install) "${os}_install" ;;
        uninstall)
            if [ -d "$HOME/.ssh/sshlink" ]; then
                fail "this computer still has pairings. Run 'sshlink remove --all' first, so that no login stays behind. Then run this again."
            fi
            "${os}_uninstall" ;;
        *) fail "unknown command: $1" ;;
    esac
}
main "$@" # Last line, so that a download cut short does nothing.
