#!/bin/bash
# 打包无界面后台守护进程 FlameHelper.pkg（适用于搭配 App Store 版或直装版 Flame.app）。
#
# 安装内容：
#   - /Library/Application Support/Flame/FlameHelper
#   - /Library/LaunchDaemons/com.alick.flame.helper.plist (RunAtLoad=false, KeepAlive.SuccessfulExit=false)
#
# 用法：
#   ./scripts/build-helper-pkg.sh                  # 自动编译 Release FlameHelper 并打包 build/FlameHelper.pkg
#   ./scripts/build-helper-pkg.sh --skip-build     # 复用 build/DerivedData 中已编好的 Release FlameHelper
#
# 环境变量（可选）：
#   APP_SIGN_IDENTITY        二进制签名证书（默认自动优先 Developer ID Application，其次 Apple Development）
#   INSTALLER_SIGN_IDENTITY  .pkg 签名证书（如 "Developer ID Installer: ..."；未检测到则生成未签名本地测试包）
set -euo pipefail
cd "$(dirname "$0")/.."

SKIP_BUILD=0
for arg in "$@"; do
    case "$arg" in
        --skip-build) SKIP_BUILD=1 ;;
        *) echo "未知参数: $arg" >&2; exit 1 ;;
    esac
done

LABEL="com.alick.flame.helper"
MACH_SERVICE="KLU8GF65GP.com.alick.flame.helper"
PKG_ID="com.alick.flame.helper.pkg"
VERSION="$(awk -F'= ' '/helperBuildVersion/{gsub(/[^0-9]/, "", $2); print $2; exit}' Packages/FlameShared/Sources/FlameShared/GatewayModels.swift)"
VERSION="${VERSION:-1}"
OUT_PKG="build/FlameHelper.pkg"

if [ "$SKIP_BUILD" -eq 0 ]; then
    echo "==> 生成 Xcode 工程并编译 FlameHelper (Release)"
    xcodegen generate >/dev/null
    xcodebuild build -project Flame.xcodeproj -scheme FlameHelper \
        -configuration Release -derivedDataPath build/DerivedData \
        > /tmp/flame-helper-pkg-build.log 2>&1 \
        || { echo "编译失败，详见 /tmp/flame-helper-pkg-build.log" >&2; tail -25 /tmp/flame-helper-pkg-build.log >&2; exit 1; }
fi

BIN_SRC="build/DerivedData/Build/Products/Release/FlameHelper"
SIGNED_EMBED="build/DerivedData/Build/Products/Release/Flame.app/Contents/Library/Helpers/FlameHelper"
if [ "$SKIP_BUILD" -eq 1 ] && [ -x "$SIGNED_EMBED" ]; then
    BIN_SRC="$SIGNED_EMBED"
fi
[ -x "$BIN_SRC" ] || { echo "未找到可执行文件: $BIN_SRC" >&2; exit 1; }

WORK_DIR="$(mktemp -d /tmp/flame-helper-pkg.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

PAYLOAD_DIR="$WORK_DIR/payload"
SCRIPTS_DIR="$WORK_DIR/scripts"
mkdir -p "$PAYLOAD_DIR/Library/Application Support/Flame" \
         "$PAYLOAD_DIR/Library/LaunchDaemons" \
         "$SCRIPTS_DIR"

cp "$BIN_SRC" "$PAYLOAD_DIR/Library/Application Support/Flame/FlameHelper"
chmod 755 "$PAYLOAD_DIR/Library/Application Support/Flame/FlameHelper"

# 自动选择代码签名身份（优先 Developer ID Application，其次 Apple Development）；
# 若在受限环境无法访问 Keychain 且源二进制已带有效签名，则保留原签名。
if [ -z "${APP_SIGN_IDENTITY:-}" ]; then
    if security find-identity -v -p codesigning 2>/dev/null | grep -q "Developer ID Application"; then
        APP_SIGN_IDENTITY="Developer ID Application"
    elif security find-identity -v -p codesigning 2>/dev/null | grep -q "Apple Development"; then
        APP_SIGN_IDENTITY="Apple Development"
    fi
fi

if [ -n "${APP_SIGN_IDENTITY:-}" ]; then
    echo "==> 签名 FlameHelper 二进制 ($APP_SIGN_IDENTITY)"
    codesign --force --options runtime --timestamp \
        --sign "$APP_SIGN_IDENTITY" \
        --entitlements helper/FlameHelper.entitlements \
        "$PAYLOAD_DIR/Library/Application Support/Flame/FlameHelper" 2>/dev/null \
        || codesign --force --options runtime --timestamp=none \
            --sign "$APP_SIGN_IDENTITY" \
            --entitlements helper/FlameHelper.entitlements \
            "$PAYLOAD_DIR/Library/Application Support/Flame/FlameHelper"
else
    echo "==> 跳过重新签名，复用已有二进制签名"
    codesign -dv "$PAYLOAD_DIR/Library/Application Support/Flame/FlameHelper" 2>&1 | grep -E "Identifier=|TeamIdentifier=|flags=" || true
fi

cat > "$PAYLOAD_DIR/Library/LaunchDaemons/${LABEL}.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>${LABEL}</string>
	<key>ProgramArguments</key><array><string>/Library/Application Support/Flame/FlameHelper</string></array>
	<key>MachServices</key>
	<dict>
		<key>${MACH_SERVICE}</key><true/>
	</dict>
	<key>RunAtLoad</key><false/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ProcessType</key><string>Background</string>
	<key>LowPriorityIO</key><true/>
</dict>
</plist>
EOF
chmod 644 "$PAYLOAD_DIR/Library/LaunchDaemons/${LABEL}.plist"

cat > "$SCRIPTS_DIR/preinstall" <<EOF
#!/bin/bash
set -e
/bin/launchctl bootout "system/${LABEL}" 2>/dev/null || true
i=0
while /usr/bin/pgrep -x FlameHelper >/dev/null 2>&1 && [ \$i -lt 30 ]; do
    sleep 0.1
    i=\$((i + 1))
done
exit 0
EOF
chmod 755 "$SCRIPTS_DIR/preinstall"

cat > "$SCRIPTS_DIR/postinstall" <<EOF
#!/bin/bash
set -e
/usr/sbin/chown root:wheel "/Library/Application Support/Flame/FlameHelper"
/bin/chmod 755 "/Library/Application Support/Flame/FlameHelper"
/usr/sbin/chown root:wheel "/Library/LaunchDaemons/${LABEL}.plist"
/bin/chmod 644 "/Library/LaunchDaemons/${LABEL}.plist"
/bin/launchctl bootstrap system "/Library/LaunchDaemons/${LABEL}.plist"
/bin/launchctl kickstart -k "system/${LABEL}"
exit 0
EOF
chmod 755 "$SCRIPTS_DIR/postinstall"

mkdir -p build
rm -f "$OUT_PKG"

# 自动探测 Developer ID Installer 证书（存在则签名，否则生成本地可安装测试包）
SIGN_ARGS=()
if [ -n "${INSTALLER_SIGN_IDENTITY:-}" ]; then
    SIGN_ARGS=(--sign "$INSTALLER_SIGN_IDENTITY")
elif security find-identity -v 2>/dev/null | grep -q "Developer ID Installer"; then
    DETECTED_INSTALLER="$(security find-identity -v 2>/dev/null | awk -F'"' '/Developer ID Installer/{print $2; exit}')"
    if [ -n "$DETECTED_INSTALLER" ]; then
        SIGN_ARGS=(--sign "$DETECTED_INSTALLER")
    fi
fi

echo "==> 生成安装包 ${OUT_PKG} (v1.0.${VERSION})"
COPYFILE_DISABLE=1 pkgbuild \
    --root "$PAYLOAD_DIR" \
    --scripts "$SCRIPTS_DIR" \
    --identifier "$PKG_ID" \
    --version "1.0.${VERSION}" \
    --install-location "/" \
    ${SIGN_ARGS[@]+"${SIGN_ARGS[@]}"} \
    "$OUT_PKG"

echo "==> 打包完成: ${OUT_PKG}"
ls -lh "$OUT_PKG"
