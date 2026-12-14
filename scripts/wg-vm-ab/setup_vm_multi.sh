#!/bin/bash
# VM 内：安装 App、注入「两个 WG 节点」档案、起两个回显服务端、拉起 VPN。
# 用于多节点回归（两个引擎、两条不同 allowedIPs 的隧道同时在线）。
set -u
BASE="$HOME/sdp-e2e-wg"
G="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"
DATA="$G/data"
APP=/Applications/SDP.app
ZIP="$BASE/Flame.zip"

echo "=== 0. 停旧隧道/进程"
scutil --nc stop "SDP" >/dev/null 2>&1
sleep 1
pkill -f "/Applications/SDP.app/Contents/MacOS/" 2>/dev/null
pkill -f "SDPNE.appex/Contents/MacOS/SDPNE" 2>/dev/null
pkill -f "sdp-e2e-wg/wg-server" 2>/dev/null
pkill -f "sdp-e2e-wg/wg-server-a" 2>/dev/null
pkill -f "sdp-e2e-wg/wg-server-b" 2>/dev/null
sleep 1

echo "=== 1. 安装 App"
rm -rf /tmp/sdp-multi-install && mkdir -p /tmp/sdp-multi-install
ditto -x -k "$ZIP" /tmp/sdp-multi-install || exit 1
rm -rf "$APP"; mv /tmp/sdp-multi-install/Flame.app "$APP"
xattr -cr "$APP" 2>/dev/null
LSREG=/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister
$LSREG -f "$APP"
codesign --verify --deep --strict "$APP" && echo "codesign OK"

echo "=== 2. 注入多节点档案 + 清运行时配置"
mkdir -p "$DATA/profiles"
cp "$BASE/profiles-multi.json" "$DATA/profiles.json"
cp "$BASE/profile-multi.yaml" "$DATA/profiles/e2e.yaml"
cp "$BASE/profile-multi.yaml" "$DATA/profile.yaml"
rm -f "$DATA/secrets.json" "$DATA/fakeip.json" "$G/fakeip.json"
[ -f "$G/flame-ne.log" ] && mv "$G/flame-ne.log" "$G/flame-ne.log.prev"
defaults export com.alick.sdp-proxy /tmp/sdp-prefs.plist 2>/dev/null
python3 - <<'PY'
import plistlib
try:
    d = plistlib.load(open("/tmp/sdp-prefs.plist", "rb"))
except Exception:
    d = {}
# 清掉旧的本机节点运行时配置：多节点测试只认 profile 里的 WG-A / WG-B，
# 否则 ne-config/prefs 里的旧 wg 会把第一个 WG 节点覆盖回旧 endpoint。
d["sdp.merged.configs"] = {}
plistlib.dump(d, open("/tmp/sdp-prefs2.plist", "wb"))
PY
defaults import com.alick.sdp-proxy /tmp/sdp-prefs2.plist 2>/dev/null || true
python3 - <<'PY'
import json, os
p = os.path.expanduser("~/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy/data/ne-config.json")
try:
    c = json.loads(open(p).read())
except Exception:
    c = {}
c["wg"] = {}
c["sdp"] = {}
c["rules"] = []
json.dump(c, open(p, "w"), indent=1)
print("ne-config wg/sdp 已清空")
PY

echo "=== 3. 启动两个 WG 回显服务端"
: > "$BASE/server-a.log"; : > "$BASE/server-b.log"
nohup "$BASE/wg-server-a" -config "$BASE/server-multi-a.json" >> "$BASE/server-a.log" 2>&1 &
echo $! > "$BASE/server-a.pid"
nohup "$BASE/wg-server-b" -config "$BASE/server-multi-b.json" >> "$BASE/server-b.log" 2>&1 &
echo $! > "$BASE/server-b.pid"
for i in $(seq 1 80); do
  [ -s "$BASE/server-52888-status.json" ] && [ -s "$BASE/server-53888-status.json" ] && break
  sleep 0.1
done
cat "$BASE/server-52888-status.json" 2>/dev/null; echo
cat "$BASE/server-53888-status.json" 2>/dev/null; echo

echo "=== 4. 启动 App（--vpn-on）"
open -a "$APP" --args --vpn-on
for i in $(seq 1 60); do
  [ "$(scutil --nc status 'SDP' 2>/dev/null | head -1)" = "Connected" ] && break
  sleep 2
done
scutil --nc status "SDP" 2>&1 | head -3
echo "=== 两条隧道路由"
netstat -rn -f inet | grep -E "^10\.(66|67)/24"
