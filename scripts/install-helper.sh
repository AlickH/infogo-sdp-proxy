#!/bin/bash
# 安装/卸载 FlameHelper（root LaunchDaemon，沙箱外辅助进程）。
#
# 以 root 权限运行才能通过 libproc 读取全机用户与系统守护进程的端口归属。
#
#   sudo ./scripts/install-helper.sh            # 安装并启动
#   sudo ./scripts/install-helper.sh uninstall  # 停止并删除
set -euo pipefail

[[ $EUID -eq 0 ]] || {
    echo "请使用 sudo 运行：sudo $0 ${1:-}" >&2
    exit 1
}

LABEL="com.alick.flame.helper"
HELPER_APP="${FLAME_HELPER_APP:-/Applications/FlameHelper.app}"
APP="${FLAME_APP:-/Applications/Flame.app}"
if [[ -x "$HELPER_APP/Contents/Resources/FlameHelper" ]]; then
    SRC="$HELPER_APP/Contents/Resources/FlameHelper"
else
    SRC="$APP/Contents/Library/Helpers/FlameHelper"
fi
DEST_DIR="/Library/Application Support/Flame"
DEST="$DEST_DIR/FlameHelper"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

if [[ "${1:-install}" == "uninstall" ]]; then
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    rm -f "$PLIST" "$DEST"
    echo "已卸载 $LABEL"
    exit 0
fi

[[ -x "$SRC" ]] || { echo "找不到 $SRC，请先安装 Flame.app" >&2; exit 1; }

launchctl bootout "system/$LABEL" 2>/dev/null || true
i=0
while pgrep -x FlameHelper >/dev/null 2>&1 && [[ $i -lt 30 ]]; do
    sleep 0.1
    i=$((i + 1))
done

mkdir -p "$DEST_DIR" /Library/LaunchDaemons
install -o root -g wheel -m 755 "$SRC" "$DEST"

cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>$LABEL</string>
	<key>ProgramArguments</key><array><string>$DEST</string></array>
	<key>MachServices</key>
	<dict>
		<key>KLU8GF65GP.com.alick.flame.helper</key><true/>
	</dict>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ProcessType</key><string>Background</string>
	<key>LowPriorityIO</key><true/>
</dict>
</plist>
PLISTEOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

launchctl bootstrap system "$PLIST"
echo "已安装并启动 root LaunchDaemon: $LABEL → $DEST"
echo "验证：curl -s http://127.0.0.1:19517/mapping | head -c 200"
