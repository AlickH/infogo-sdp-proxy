#!/bin/bash
# 编译并安装可选独立外挂 App（/Applications/FlameHelper.app），双击即可弹窗提权启用进程归属。
set -euo pipefail
cd "$(dirname "$0")/.."

xcodegen generate >/dev/null

echo "==> 编译 FlameHelper.app (Release)"
xcodebuild build -project Flame.xcodeproj -scheme FlameHelperApp \
    -configuration Release -derivedDataPath build/DerivedData \
    > /tmp/flame-helper-build.log 2>&1 \
    || { echo "编译失败，详见 /tmp/flame-helper-build.log" >&2; tail -20 /tmp/flame-helper-build.log >&2; exit 1; }

SRC="build/DerivedData/Build/Products/Release/FlameHelper.app"
DST="/Applications/FlameHelper.app"

[ -d "$SRC" ] || { echo "构建产物不存在: $SRC" >&2; exit 1; }

pkill -f "$DST/Contents/MacOS/FlameHelperApp" 2>/dev/null || true
rm -rf "$DST"
ditto "$SRC" "$DST"

echo "==> 校验签名"
codesign --verify --deep --strict "$DST"

echo "==> 已安装到 ${DST}，正在打开"
open "$DST"
