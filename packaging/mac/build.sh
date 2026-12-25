#!/bin/bash
# Makes dist/sshlink-VERSION-mac.pkg and .zip, for Apple silicon and Intel together.
#   build.sh app   makes only dist/sshlink.app, for this Mac's processor
set -euo pipefail
cd "$(dirname "$0")/../.."
V=$(sed -n 's/^\tversion  *= "\(.*\)"/\1/p' main.go)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
APP="$W/root/Applications/sshlink.app"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$W/i.iconset" "$W/scripts" dist
archs="arm64 amd64"; [ "${1:-}" != app ] || archs=$(go env GOHOSTARCH)
for a in $archs; do
  s=$a; [ $a = amd64 ] && s=x86_64
  CGO_ENABLED=0 GOOS=darwin GOARCH=$a go build -trimpath -ldflags="-s -w" -o "$W/go-$a" . &
  swiftc -O -target $s-apple-macos13.0 packaging/mac/main.swift -o "$W/win-$a" &
done
swift packaging/mac/icon.swift "$W/i.iconset" &
for j in $(jobs -p); do wait "$j"; done
lipo -create "$W"/go-* -output "$APP/Contents/MacOS/sshlink"
lipo -create "$W"/win-* -output "$APP/Contents/MacOS/sshlink-window"
iconutil -c icns "$W/i.iconset" -o "$APP/Contents/Resources/sshlink.icns"
cat > "$APP/Contents/Info.plist" <<X
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.abhishek-punhani.sshlink</string>
<key>CFBundleName</key><string>sshlink</string>
<key>CFBundleExecutable</key><string>sshlink-window</string>
<key>CFBundleIconFile</key><string>sshlink</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$V</string>
<key>CFBundleVersion</key><string>$V</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
<key>NSLocalNetworkUsageDescription</key><string>sshlink looks for your other computers on this network when you pair them.</string>
<key>NSBonjourServices</key><array><string>_sshlink._tcp</string></array>
</dict></plist>
X
# "-" is an unnamed signature. With an Apple Developer ID, set SIGN_APP and SIGN_PKG.
codesign --force --sign "${SIGN_APP:--}" "$APP/Contents/MacOS/sshlink"
codesign --force --sign "${SIGN_APP:--}" "$APP"
codesign --verify --strict --deep "$APP"
if [ "${1:-}" = app ]; then rm -rf dist/sshlink.app; ditto "$APP" dist/sshlink.app; echo dist/sshlink.app; exit; fi
ditto -c -k --keepParent "$APP" "dist/sshlink-$V-mac.zip"
cat > "$W/scripts/postinstall" <<'X'
#!/bin/sh
# Makes the word "sshlink" work in a terminal. Leaves a file of that name alone
# if it is not ours.
L=/usr/local/bin/sshlink
if [ ! -e "$L" ] || [ -L "$L" ]; then
  mkdir -p /usr/local/bin && ln -sf /Applications/sshlink.app/Contents/MacOS/sshlink "$L"
fi
exit 0
X
chmod +x "$W/scripts/postinstall"
pkgbuild --analyze --root "$W/root" "$W/parts.plist" >/dev/null
plutil -replace 0.BundleIsRelocatable -bool NO "$W/parts.plist" # always /Applications
sign=(); [ -n "${SIGN_PKG:-}" ] && sign=(--sign "$SIGN_PKG")
pkgbuild --quiet --root "$W/root" --component-plist "$W/parts.plist" --scripts "$W/scripts" --identifier io.github.abhishek-punhani.sshlink --version "$V" ${sign[@]+"${sign[@]}"} "dist/sshlink-$V-mac.pkg"
echo "dist/sshlink-$V-mac.pkg"
echo "dist/sshlink-$V-mac.zip"
