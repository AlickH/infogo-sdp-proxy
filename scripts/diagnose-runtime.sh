#!/bin/bash
# 只读诊断：NE 注册、多副本、当前系统代理、本地代理监听。
# 不修改任何系统设置；用于排查「开 App 断流」「VPN 打不开」「系统代理关不掉」。
set -uo pipefail
cd "$(dirname "$0")/.."

APP="${APP:-/Applications/Flame.app}"
EXT_ID="com.alick.sdp-proxy.tunnel"

section() { printf '\n== %s ==\n' "$1"; }

section "VPN 服务"
scutil --nc list | grep -i 'SDP' || echo "未找到 SDP VPN 配置"

section "进程"
pgrep -alf 'Flame.app/Contents/MacOS/Flame|SDPNE' || echo "Flame/SDPNE 未运行"

section "应用签名/位置"
if [ -d "$APP" ]; then
  codesign -dv --verbose=4 "$APP" 2>&1 | grep -E 'Identifier|CDHash|TeamIdentifier|Authority' | head -8
else
  echo "$APP 不存在"
fi

section "LaunchServices 多副本"
mdfind "kMDItemCFBundleIdentifier == 'com.alick.sdp-proxy'" 2>/dev/null | sed 's/^/  /' || true
echo "（多于一条时重点检查旧副本是否仍被注册）"

section "PlugInKit 注册"
pluginkit -m -p com.apple.networkextension.packet-tunnel -v 2>&1 | grep -E "$EXT_ID|$APP" || \
  echo "未看到 $EXT_ID 注册"

section "本地代理监听"
lsof -nP -iTCP:11096 -iTCP:11095 2>/dev/null | tail -5 || true

section "当前生效的系统代理"
scutil --proxy

section "各网络服务的代理（历史值，不等于当前生效）"
networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | while IFS= read -r svc; do
  [ -z "$svc" ] && continue
  case "$svc" in \**) continue;; esac
  web=$(networksetup -getwebproxy "$svc" 2>/dev/null | tr '\n' ' ')
  secure=$(networksetup -getsecurewebproxy "$svc" 2>/dev/null | tr '\n' ' ')
  printf '  %s\n    HTTP: %s\n    HTTPS: %s\n' "$svc" "$web" "$secure"
done

section "最近 NE 错误"
log show --style compact --last 5m --predicate 'process == "neagent" OR process == "nesessionmanager"' 2>/dev/null \
  | grep -Ei 'alick|died unexpectedly|Found 0 registrations|failed' | tail -20 || true

echo
echo "诊断完成（只读，未修改系统设置）"
