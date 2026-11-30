#!/bin/bash
# 安装/卸载 FlameHelper（沙箱外辅助进程）。
#
# 沙箱 App 不能自己注册非沙箱 LaunchAgent（smd 会拒绝），所以这一步必须
# 由用户显式执行：把 App 包内的 helper 拷到用户目录，装一个 LaunchAgent。
#
#   ./scripts/install-helper.sh            # 安装并启动
#   ./scripts/install-helper.sh uninstall  # 停止并删除
set -euo pipefail

LABEL="com.alick.flame.helper"
APP="${FLAME_APP:-/Applications/Flame.app}"
SRC="$APP/Contents/Library/Helpers/FlameHelper"
DEST_DIR="$HOME/Library/Application Support/Flame"
DEST="$DEST_DIR/FlameHelper"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
UID_DOMAIN="gui/$(id -u)"

if [[ "${1:-install}" == "uninstall" ]]; then
    launchctl bootout "$UID_DOMAIN/$LABEL" 2>/dev/null || true
    rm -f "$PLIST" "$DEST"
    echo "已卸载 $LABEL"
    exit 0
fi

[[ -x "$SRC" ]] || { echo "找不到 $SRC，请先安装 Flame.app" >&2; exit 1; }

mkdir -p "$DEST_DIR" "$HOME/Library/LaunchAgents"
cp "$SRC" "$DEST"
chmod +x "$DEST"

cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>$LABEL</string>
	<key>ProgramArguments</key><array><string>$DEST</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ProcessType</key><string>Background</string>
</dict>
</plist>
PLISTEOF

launchctl bootout "$UID_DOMAIN/$LABEL" 2>/dev/null || true
launchctl bootstrap "$UID_DOMAIN" "$PLIST"
echo "已安装 $LABEL → $DEST"
