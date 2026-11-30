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
    xcodebuild build -project SDP.xcodeproj -scheme SDP \
        -configuration Release -derivedDataPath build/DerivedData \
        > /tmp/sdp-build.log 2>&1 \
        || { echo "编译失败，详见 /tmp/sdp-build.log" >&2; tail -20 /tmp/sdp-build.log >&2; exit 1; }
fi

[ -d "$SRC" ] || { echo "构建产物不存在: $SRC" >&2; exit 1; }

echo "==> 停掉正在运行的 Flame"
pkill -f "$DST/Contents/MacOS/Flame" 2>/dev/null || true
sleep 1

# 关键：注销其它位置的同 bundle ID 副本。
#
# 实测根因：LaunchServices 里同时存在多份 com.alick.sdp-proxy
# （/Applications + build/DerivedData/... + dist/...），UI 每次启动时
# pkd 会比对这些副本的版本，发现不一致就执行
#   remove all extension instances: caller = pkd, extension = com.alick.sdp-proxy.tunnel
# 把正在跑的 NE 扩展 SIGTERM 掉。表现就是「UI 一启动，VPN 断一下重连」。
# LaunchServices / PlugInKit 一致性。
#
# 实测根因（日志证据）：
#   pkd: could not resolve URL while initializing a bundle record!
#   pkd: LaunchServices observer: Uninstalled plugins
#        → remove all extension instances: extension = com.alick.sdp-proxy.tunnel
#        → Terminated: 15
# 即：LS 里存在**失效的 bundle 书签**时，pkd 每次 UI 启动都收到「插件已卸载」，
# 于是杀掉正在运行的 NE 扩展，表现为「UI 一开 VPN 就断一下重连」。
# 单独用 `-u` 注销记录只会留下更脏的书签，必须整库重建才干净。
LSREG=/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister
echo "==> 重建 LaunchServices 数据库（清除失效书签）"
$LSREG -r -domain local -domain system -domain user 2>/dev/null || true
killall -9 pkd 2>/dev/null || true
sleep 1

echo "==> 安装到 $DST"
rm -rf "$DST"
cp -R "$SRC" "$DST"
xattr -cr "$DST"
$LSREG -f "$DST" 2>/dev/null || true
# Xcode 每构建一次就会把 build 产物注册进 LaunchServices；同一 bundle ID 的
# 多份副本会让 pkd 在 UI 启动时判定「插件被卸载」并杀掉正在跑的 NE 扩展。
# 装好后注销构建产物那份，只保留 /Applications 的记录。
$LSREG -u "$SRC" 2>/dev/null || true

echo "==> 以「总开关=开」启动（App 的 reload() 会重新保存配置并置 isEnabled=true）"
defaults write com.alick.flame "sdp.merged.vpnWanted" -bool true 2>/dev/null || true
rm -f /tmp/sdpvpn.log
open -a "$DST"

# 扩展进程不随 UI 重启而更新：bundle 换掉后，正在跑的旧扩展会继续用旧代码，
# 必须显式停掉一次隧道让它重新拉起，否则测的还是上一版。
echo "==> 重载 NE 扩展（确保加载新二进制）"
if pgrep -x FlameNE >/dev/null 2>&1; then
    scutil --nc stop "Flame" >/dev/null 2>&1 || true
    # 等旧进程退出
    for i in $(seq 1 10); do
        pgrep -x FlameNE >/dev/null 2>&1 || break
        sleep 0.5
    done
    pgrep -x FlameNE >/dev/null 2>&1 && { pkill -x FlameNE 2>/dev/null || true; sleep 1; }
    echo "    旧扩展已停止"
else
    echo "    无运行中的扩展"
fi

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
