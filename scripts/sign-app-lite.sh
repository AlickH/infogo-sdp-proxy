#!/bin/bash
# lite（GPL-free）Release：Developer ID 签名 -> 公证(asc) -> staple -> 安装。
# 公证需要 App Store Connect 团队协议已生效；协议未接受时先用 NOTARIZE=0 本地安装。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
TEAM="KLU8GF65GP"
ARCHIVE="$ROOT/build/SDP-lite.xcarchive"
EXPORT="$ROOT/build/SDP-lite-export"
WORK="$(mktemp -d)"
FULL="$ROOT/Vendor/Tsbridge.xcframework"
BACKUP_FWK="$WORK/full.xcframework"
LITE="$WORK/Tsbridge.xcframework"

cleanup() {
    rm -rf "$FULL"
    [ -d "$BACKUP_FWK" ] && mv "$BACKUP_FWK" "$FULL"
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "== 1/4 构建 lite framework 并临时替换"
GOPROXY="${GOPROXY:-https://goproxy.cn,direct}" \
TSBRIDGE_TAGS="no_tailscale,nomihomo" \
TSBRIDGE_XCFWK="$LITE" "$ROOT/scripts/build-tsbridge.sh" >/dev/null
mv "$FULL" "$BACKUP_FWK"
cp -R "$LITE" "$FULL"

echo "== 2/4 archive / export（Developer ID）"
rm -rf "$ARCHIVE" "$EXPORT"
xcodebuild archive -project SDP.xcodeproj -scheme SDP -configuration Release \
    -archivePath "$ARCHIVE" -destination "generic/platform=macOS" \
    -allowProvisioningUpdates >/dev/null
cat > "$WORK/ExportOptions.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>developer-id</string>
    <key>signingStyle</key><string>automatic</string>
    <key>teamID</key><string>$TEAM</string>
</dict>
</plist>
PLIST
xcodebuild -exportArchive -archivePath "$ARCHIVE" -exportPath "$EXPORT" \
    -exportOptionsPlist "$WORK/ExportOptions.plist" \
    -allowProvisioningUpdates >/dev/null
echo "mihomo strings in lite NE: $(strings "$EXPORT/SDP.app/Contents/PlugIns/SDPNE.appex/Contents/MacOS/SDPNE" | grep -c 'metacubex/mihomo' || true)"

if [ "${NOTARIZE:-1}" = "1" ]; then
    echo "== 3/4 公证（asc，需要团队协议已生效）"
    ditto -c -k --keepParent "$EXPORT/SDP.app" "$EXPORT/SDP.zip"
    asc notarization submit --file "$EXPORT/SDP.zip" --wait
    xcrun stapler staple "$EXPORT/SDP.app"
else
    echo "== 3/4 跳过公证（NOTARIZE=0）"
fi

echo "== 4/4 安装（备份旧版）"
codesign --verify --deep --strict "$EXPORT/SDP.app"
if pgrep -x SDP >/dev/null; then
    osascript -e 'quit app "SDP"' || true
    sleep 1
fi
if [ -d /Applications/SDP.app ]; then
    cp -R /Applications/SDP.app "/Applications/SDP.app.bak-$(date +%Y%m%d-%H%M%S)"
fi
rm -rf /Applications/SDP.app
ditto "$EXPORT/SDP.app" /Applications/SDP.app
codesign -dv --verify /Applications/SDP.app 2>&1 | tail -2
echo "已安装：/Applications/SDP.app"
