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

echo "==> 停掉正在运行的 Flame（主界面与菜单栏常驻进程）"
pkill -f "$DST/Contents/MacOS/Flame" 2>/dev/null || true
pkill -f "FlameNU --menubar" 2>/dev/null || true
sleep 1

# LaunchServices / PlugInKit 一致性。
#
# 实测根因（日志证据）：
#   neagent: Failed to create LSPlugInKitProxy object (after sorting) for <private>
#   nesessionmanager: Found 0 registrations for com.alick.flame.tunnel
# 即：LS 里存在失效书签或 build/ 下残留同 bundle ID 的 Flame.app 副本时，
# UI 每次启动都会触发 lsd 重新注册并让 neagent/nesessionmanager 判定插件注册失效，
# 直接 SIGKILL 正在跑的 FlameNE（表现为「UI 一开 VPN 就断一下重连」）。
# 正确顺序：先装到 /Applications、删掉 build/ 下的重复 Flame.app 产物，再整库
# `lsregister -kill -r` 重建并只注册 /Applications/Flame.app（不要再用 `-u` 留脏书签）。
echo "==> 安装到 $DST"
rm -rf "$DST"
cp -R "$SRC" "$DST"
xattr -cr "$DST"

echo "==> 清理重复 Flame.app 副本（保留 DerivedData 编译缓存）"
rm -rf "$SRC" dist/Flame.app build/remediation-vm-e2e/Products/Flame.app \
    "$HOME"/Library/Developer/Xcode/DerivedData/SDP-*/Build/Products/*/Flame.app 2>/dev/null || true
find build -maxdepth 5 -name "Flame.app" -type d -exec rm -rf {} + 2>/dev/null || true

LSREG=/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister

# 逐个注销「除 $DST 之外」所有同 bundle ID 的注册记录，不论路径是否还
# 存在。每轮构建都会往 LS 里留一条 build/DerivedData*/.../Flame.app 书签，
# 这些副本 CDHash 各不相同；UI 一启动，lsd 在多个副本间重新比对，
# neagent 就判定插件注册失效并 SIGKILL 正在运行的 FlameNE。
# 只做 `-f $DST` 而不 `-u` 历史副本，失效书签会一直累积——实测攒到 204 条。
echo "==> 注销非 ${DST} 的 Flame 注册记录"
# 只匹配 .app 本体结尾的路径：内嵌的 FlameNE.appex 是 App 的一部分，
# 单独 -u 它会让 pluginkit 丢掉插件注册，NE 反而起不来。
$LSREG -dump 2>/dev/null \
    | sed -n 's/^ *path: *\(.*\) (0x[0-9a-f]*)$/\1/p' \
    | grep -E 'Flame\.app$' \
    | grep -vxF "$DST" \
    | sort -u \
    | while IFS= read -r stale; do
        $LSREG -u "$stale" 2>/dev/null || true
    done
$LSREG -f "$DST" 2>/dev/null || true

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
