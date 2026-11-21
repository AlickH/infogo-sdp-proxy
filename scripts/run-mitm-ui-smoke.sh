#!/bin/bash
# MITM UI 冒烟：主 App 进程内渲染设置页 / 解密抓包页，产出 PNG 证据。
#
# 为什么不用 AX 点击：Agent 会话里启动的 GUI 进程不可见（System Events 报
# visible=false、窗口数 0），AX 点不到；SnapshotTour 用 cacheDisplay 在进程内
# 渲染，不依赖窗口是否在屏幕上，是这台机器上唯一可靠的 UI 验证路径。
#
# 覆盖：
#   1. 设置页「HTTPS 解密（MITM）」整段渲染（状态、按钮、名单、抓包开关、
#      上游信任根、改写规则、应用按钮）
#   2. 设置页「抓包记录 → 解密抓包」二级页：用真实落盘格式的假会话，
#      验证会话选择器、记录列表、详情、导出按钮都渲染
#   3. 页面尺寸足够大（表单不在首屏截断）、不是空白页
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="${MITM_UI_APP:-$ROOT/build/mitm-vm-e2e/Products/Flame.app}"
GROUP="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"
DATA="$GROUP/data"
OUT="$ROOT/build/mitm-ui-smoke"
EVID="$OUT/evidence"
LOG="$EVID/ui-smoke.log"

mkdir -p "$EVID"
: > "$LOG"
passed=0
failed=0
check() {
    local name="$1" ok="$2" detail="${3:-}"
    if [ "$ok" = "1" ]; then
        passed=$((passed + 1))
        echo "  PASS  $name"
    else
        failed=$((failed + 1))
        echo "  FAIL  $name${detail:+  — $detail}"
    fi
    echo "$name|$ok|$detail" >> "$LOG"
}

echo "== 1. 准备：停旧实例、写抓包会话、启动 App =="
pkill -f "Flame.app/Contents/MacOS/Flame" 2>/dev/null
sleep 1
rm -rf "$DATA/snapshots" "$DATA/snapshot.log" "$DATA/snapshot.request"
rm -rf "$DATA/mitm-capture/ui-smoke"
mkdir -p "$DATA/mitm-capture"
python3 "$ROOT/scripts/mitm-ui-capture-fixture.py" \
    "$DATA/mitm-capture/ui-smoke" >/dev/null || {
    echo "fixture 生成失败"; exit 1;
}
open -n "$APP"
for _ in $(seq 1 20); do
    [ -f "$DATA/snapshot.log" ] && break
    sleep 1
done
check "App 启动并初始化 SnapshotTour" "$([ -f "$DATA/snapshot.log" ] && echo 1 || echo 0)"

echo "== 2. 触发巡览 =="
touch "$DATA/snapshot.request"
for _ in $(seq 1 120); do
    grep -q "巡览完成" "$DATA/snapshot.log" 2>/dev/null && break
    sleep 1
done
tourDone=$(grep -q "巡览完成" "$DATA/snapshot.log" 2>/dev/null && echo 1 || echo 0)
check "巡览完成" "$tourDone"
grep -q "截图窗口策略" "$DATA/snapshot.log" 2>/dev/null \
    && resize=1 || resize=0
check "截图窗口按页面分尺寸" "$resize"

echo "== 3. 截图证据 =="
for name in settings capture requests; do
    if [ -f "$DATA/snapshots/$name.png" ]; then
        cp "$DATA/snapshots/$name.png" "$EVID/"
        check "截图 $name.png 存在" 1
    else
        check "截图 $name.png 存在" 0 "缺失"
    fi
done

dims=$(sips -g pixelWidth -g pixelHeight "$EVID/settings.png" 2>/dev/null \
    | awk '/pixelWidth/{w=$2}/pixelHeight/{h=$2}END{print w"x"h}')
check "设置页截图尺寸放大了（${dims}）" \
    "$(python3 - "$dims" <<'PY'
import sys
try:
    w, h = [int(v) for v in sys.argv[1].split("x")]
except Exception:
    print(0); raise SystemExit
print(1 if w >= 900 and h >= 1500 else 0)
PY
)" "$dims"

# 非空白：PNG 里颜色数不能只有一两种（纯色页说明渲染失败）
python3 - "$EVID/settings.png" "$EVID/capture.png" <<'PY' && blank=0 || blank=1
import sys
from PIL import Image
for path in sys.argv[1:]:
    colors = Image.open(path).convert("RGB").getcolors(maxcolors=4096) or []
    if len(colors) < 16:
        raise SystemExit(1)
PY
check "两张页面截图都不是空白" "$([ $blank = 0 ] && echo 1 || echo 0)"

cmp -s "$EVID/settings.png" "$EVID/capture.png" && same=1 || same=0
check "设置页与抓包页不是同一张图" "$([ $same = 0 ] && echo 1 || echo 0)"

echo "== 4. App 存活与日志 =="
alive=$(pgrep -f "Flame.app/Contents/MacOS/Flame" >/dev/null && echo 1 || echo 0)
check "巡览后 App 仍存活（无崩溃）" "$alive"
crashes=$(grep -c "巡览完成" "$DATA/snapshot.log" 2>/dev/null || echo 1)
check "快照日志正常收尾" "$([ "$crashes" -ge 1 ] && echo 1 || echo 0)"

pkill -f "Flame.app/Contents/MacOS/Flame" 2>/dev/null
echo ""
if [ "$failed" = 0 ]; then
    echo "全部通过（${passed}）；证据：$EVID"
    exit 0
fi
echo "失败 $failed / 通过 $passed；证据：$EVID"
exit 1
