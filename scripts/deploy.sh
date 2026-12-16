#!/bin/bash
# 部署构建产物到 /Applications 并启动。
#
# 关于签名绑定：NETunnelProviderManager 保存配置时会记录当时 appex 的签名，
# 之后重新签名（CDHash 变化）可能导致校验失败。但**不要**用「禁用再启用」的方式
# 去刷新它——NEProviderStopReason 文档里 reason=1 是 UserInitiated（用户主动停止），
# 而 disableAndRemoveConfig() 会把 isEnabled 置 false，若此时进程被中断，
# 配置就停在「已禁用」状态，后续任何连接请求都会被立刻停掉。
#
# 正确做法：只改 wanted 标记，让 App 自己的 reload() 重新 saveToPreferences
# （它会设 isEnabled = true），并且等它写完再继续。
set -euo pipefail
cd "$(dirname "$0")/.."

SRC="${SRC:-build/DerivedData/Build/Products/Release/Flame.app}"
DST="${DST:-/Applications/Flame.app}"

# 先编译再部署。这个脚本原先只拷贝已有产物，改了代码忘了 xcodebuild
# 就会把旧二进制装上去——表现是「改动没生效」，而日志里完全看不出来，
# 只能靠对比二进制内容才发现。默认总是重新编译，除非显式 SKIP_BUILD=1。
if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "==> 编译（SKIP_BUILD=1 可跳过）"
    xcodebuild build -project Flame.xcodeproj -scheme Flame \
        -configuration Release -derivedDataPath build/DerivedData \
        > /tmp/sdp-build.log 2>&1 \
        || { echo "编译失败，详见 /tmp/sdp-build.log" >&2; tail -20 /tmp/sdp-build.log >&2; exit 1; }
fi

[ -d "$SRC" ] || { echo "构建产物不存在: $SRC" >&2; exit 1; }

echo "==> 停掉正在运行的 Flame（主界面与菜单栏常驻进程）"
pkill -f "$DST/Contents/MacOS/Flame" 2>/dev/null || true
pkill -f "FlameNU --menubar" 2>/dev/null || true
pkill -f "FlameUI --ui" 2>/dev/null || true
pkill -f -- "--menubar" 2>/dev/null || true
sleep 1

# LaunchServices / PlugInKit 一致性（沿用 3c35abd 验证通过的重建流程）：
# 单独用 `-u` 注销记录只会留下更脏的书签，必须先清理 build 副本，再整库重建
# LaunchServices（-r -domain local -domain system -domain user）并重启 pkd，
# 最后只注册 /Applications/Flame.app。
echo "==> 安装到 $DST"
rm -rf "$DST"
cp -R "$SRC" "$DST"
xattr -cr "$DST"
# LaunchServices `_LSBundleNeedsRegistration` 在 regTime - modTime <= 299s 且带
# flags & 0x2（Finder/Dock/Spotlight 点击图标）时会强制重注册，导致 pkd 强杀 FlameNE。
# 在注册前将 bundle mtime 回拨 6 分钟（不破坏 codesign 签名），使 regTime - modTime > 299s。
touch -A -000600 "$DST"
[ -d "$DST/Contents/PlugIns/FlameNE.appex" ] && touch -A -000600 "$DST/Contents/PlugIns/FlameNE.appex"

echo "==> 清理非 ${DST} 的 Flame.app / FlameNE.appex 副本"
rm -rf "$SRC" dist/Flame.app build/remediation-vm-e2e/Products/Flame.app \
    "$HOME"/Library/Developer/Xcode/DerivedData/SDP-*/Build/Products/*/Flame.app \
    "$HOME"/Library/Developer/Xcode/DerivedData/SDP-*/Build/Products/*/FlameNE.appex 2>/dev/null || true
find build -maxdepth 6 \( -name "Flame.app" -o -name "FlameNE.appex" \) -type d -exec rm -rf {} + 2>/dev/null || true

LSREG=/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister
echo "==> 重建 LaunchServices 数据库并重启 pkd（清除失效书签）"
$LSREG -r -domain local -domain system -domain user 2>/dev/null || true
killall -9 pkd 2>/dev/null || true
sleep 1
$LSREG -f "$DST" 2>/dev/null || true

# 扩展进程不随 UI 重启而更新：bundle 换掉后，正在跑的旧扩展会继续用旧代码。
# 必须在启动新 App 之前停掉旧扩展，否则 open 之后按名字杀 FlameNE 会把刚拉起的
# 新扩展一起杀掉，测试可能又落到旧代码或反复重启。
echo "==> 重载 NE 扩展（在启动新 App 之前停掉旧扩展）"
if pgrep -x FlameNE >/dev/null 2>&1; then
    scutil --nc stop "Flame" >/dev/null 2>&1 || true
    for i in $(seq 1 10); do
        pgrep -x FlameNE >/dev/null 2>&1 || break
        sleep 0.5
    done
    pgrep -x FlameNE >/dev/null 2>&1 && { pkill -x FlameNE 2>/dev/null || true; sleep 1; }
    echo "    旧扩展已停止"
else
    echo "    无运行中的扩展"
fi

echo "==> 以「总开关=开」启动（App 的 reload() 会重新保存配置并置 isEnabled=true）"
defaults write com.alick.flame "flame.merged.vpnWanted" -bool true 2>/dev/null || true
rm -f /tmp/sdpvpn.log
open -a "$DST"

echo "==> 等待隧道建立"
for i in $(seq 1 25); do
    if scutil --nc list 2>/dev/null | grep -q "com.alick.flame.*Connected"; then
        echo "    已连接（第 ${i} 次检查）"
        break
    fi
    # 隧道被停掉时，UI 的 OnDemand / 自动重启会把它拉起；若没有则手动触发
    if [ "$i" = "6" ]; then
        scutil --nc start "Flame" >/dev/null 2>&1 || true
    fi
    sleep 1
done

echo "==> 状态"
scutil --nc list | grep -i "com.alick.flame" || echo "(无配置)"
pgrep -lf "FlameNE" | head -3 || echo "(扩展未运行)"
