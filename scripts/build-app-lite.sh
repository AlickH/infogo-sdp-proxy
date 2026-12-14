#!/bin/bash
# 构建 GPL-free（nomihomo）的 Release App + NE；这是唯一发布构建。
# 做法：先构建 lite framework，临时替换 Vendor/Tsbridge.xcframework，
# 构建 App，结束后恢复原 framework（trap 保证异常也恢复）。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
OUT="${OUT:-$ROOT/build/lite}"
WORK="$(mktemp -d)"
FULL="$ROOT/Vendor/Tsbridge.xcframework"
BACKUP="$WORK/full.xcframework"
LITE="$WORK/Tsbridge.xcframework"

cleanup() {
    rm -rf "$FULL"
    if [ -d "$BACKUP" ]; then mv "$BACKUP" "$FULL"; fi
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "== 构建 lite Tsbridge framework"
GOPROXY="${GOPROXY:-https://goproxy.cn,direct}" \
TSBRIDGE_TAGS="nomihomo" \
TSBRIDGE_XCFWK="$LITE" \
    "$ROOT/scripts/build-tsbridge.sh"

echo "== 临时替换 Vendor/Tsbridge.xcframework 为 lite"
mv "$FULL" "$BACKUP"
cp -R "$LITE" "$FULL"

echo "== 生成工程并构建 Release App"
xcodegen generate >/dev/null
mkdir -p "$OUT"
xcodebuild build \
    -project Flame.xcodeproj \
    -target Flame \
    -configuration Release \
    CONFIGURATION_BUILD_DIR="$OUT" \
    CODE_SIGNING_ALLOWED=NO \
    2>&1 | tail -5

echo "== 产物"
ls -lh "$OUT/Flame.app/Contents/MacOS/Flame" \
       "$OUT/Flame.app/Contents/PlugIns/FlameNE.appex/Contents/MacOS/FlameNE" 2>/dev/null || true
echo "lite 构建完成（未签名）：$OUT/Flame.app"
echo "mihomo strings: $(strings "$OUT/Flame.app/Contents/PlugIns/FlameNE.appex/Contents/MacOS/FlameNE" 2>/dev/null | grep -c 'metacubex/mihomo' || true)"
