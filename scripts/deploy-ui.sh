#!/bin/bash
# 只更新 App 界面，**不启动、不重启 NetworkExtension 通道**。
#
# 用途：远程环境只改 UI 时使用。deploy.sh 会强制拉起隧道（装完就
# stop/start NE），在远程操作时可能直接切断操作者自己的连接。这里
# 只做三件事：构建、替换 .app、以「总开关=关」的状态打开界面。
#
# 想要完整部署（含通道）用 deploy.sh。

set -euo pipefail
cd "$(dirname "$0")/.."

DERIVED="build/DerivedData"
SRC="$DERIVED/Build/Products/Release/Flame.app"
DST="/Applications/Flame.app"
LSREG=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "==> 构建（Release）"
    xcodebuild build -project Flame.xcodeproj -scheme Flame -configuration Release \
        -derivedDataPath "$DERIVED" | tail -3
fi

[ -d "$SRC" ] || { echo "构建产物不存在：$SRC"; exit 1; }

echo "==> 替换 App（只换 UI，不动扩展）"
pkill -f "$DST/Contents/MacOS/Flame" 2>/dev/null || true
sleep 1
rm -rf "$DST"
cp -R "$SRC" "$DST"
xattr -cr "$DST"
# 避开 LaunchServices `_LSBundleNeedsRegistration` 的 regTime - modTime <= 299s 强制重注册窗口
touch -A -000600 "$DST"
[ -d "$DST/Contents/PlugIns/FlameNE.appex" ] && touch -A -000600 "$DST/Contents/PlugIns/FlameNE.appex"
$LSREG -f "$DST" 2>/dev/null || true

# 总开关置 false：App 启动后不会自己拉起隧道
defaults write com.alick.flame "sdp.merged.vpnWanted" -bool false 2>/dev/null || true

echo "==> 打开界面（不启动通道）"
open -a "$DST"
sleep 3

echo "==> 状态"
pgrep -lf "$DST/Contents/MacOS/Flame" | head -1 || echo "(界面未运行)"
echo "--- 通道（应保持原状，不由此脚本改变）---"
scutil --nc list | grep -i "com.alick.flame" || echo "(无配置)"
