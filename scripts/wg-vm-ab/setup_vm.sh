#!/bin/bash
# VM 内：安装当前 App、注入 WG 测试档案、启动 WG echo 服务端、拉起 VPN。
set -u
BASE="$HOME/sdp-e2e-wg"
G="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"
DATA="$G/data"
APP=/Applications/SDP.app
ZIP="$HOME/sdp-e2e-wg/Flame.zip"

echo "=== 0. 停旧隧道/进程"
scutil --nc stop "SDP" >/dev/null 2>&1
sleep 1
pkill -f "/Applications/SDP.app/Contents/MacOS/" 2>/dev/null
pkill -f "SDPNE.appex/Contents/MacOS/SDPNE" 2>/dev/null
pkill -f "sdp-e2e-wg/wg-server" 2>/dev/null
pkill -f "$HOME/sdp-e2e/bin/mihomo" 2>/dev/null
pkill -f "echo_server.py" 2>/dev/null
sleep 1

echo "=== 1. 安装新 App"
rm -rf /tmp/sdp-wgperf-install && mkdir -p /tmp/sdp-wgperf-install
ditto -x -k "$ZIP" /tmp/sdp-wgperf-install || exit 1
if [ -d "$APP" ] && [ ! -d "$HOME/sdp-e2e-backup/SDP.app.prev" ]; then
  mkdir -p "$HOME/sdp-e2e-backup"
  ditto "$APP" "$HOME/sdp-e2e-backup/SDP.app.prev" || true
fi
rm -rf "$APP"
mv /tmp/sdp-wgperf-install/Flame.app "$APP"
xattr -cr "$APP" 2>/dev/null
LSREG=/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister
$LSREG -f "$APP"
codesign --verify --deep --strict "$APP" && echo "codesign OK"

echo "=== 2. 注入 WG 档案"
mkdir -p "$DATA/profiles"
cp "$BASE/profiles-e2e.json" "$DATA/profiles.json"
cp "$BASE/profile-e2e.yaml" "$DATA/profiles/e2e.yaml"
cp "$BASE/profile-e2e.yaml" "$DATA/profile.yaml"
rm -f "$DATA/secrets.json" "$G/fakeip.json" "$DATA/fakeip.json"
[ -f "$G/flame-ne.log" ] && mv "$G/flame-ne.log" "$G/flame-ne.log.prev"
[ -f "$G/app.log" ] && mv "$G/app.log" "$G/app.log.prev"
cat "$DATA/profile.yaml"

echo "=== 2.5 覆盖 App 运行时配置（UserDefaults + ne-config.json）"
# 运行时配置（ne-config.json / sdp.merged.configs）优先级高于 profile 字段，
# 不清掉的话 NE 会拿旧 WG 节点（10.0.0.x）的 endpoint/allowedIPs 覆盖测试节点。
defaults export com.alick.sdp-proxy /tmp/sdp-prefs.plist 2>/dev/null
python3 - "$BASE/server.json" <<'PY'
import json, plistlib, sys
base = sys.argv[1]
wg = {
    "addresses": ["10.66.0.9/32"],
    "allowedIPs": ["10.66.0.0/24"],
    "endpoint": "127.0.0.1:51888",
    "mtu": 1280,
    "persistentKeepalive": 25,
    "dns": [],
}
import os
prof = open(os.path.join(os.path.dirname(base), "profile-e2e.yaml")).read()
for line in prof.splitlines():
    line = line.strip()
    if line.startswith("privateKey:"):
        wg["privateKey"] = line.split(":", 1)[1].strip()
    elif line.startswith("peerPublicKey:"):
        wg["peerPublicKey"] = line.split(":", 1)[1].strip()
# 1) App UserDefaults
try:
    d = plistlib.load(open("/tmp/sdp-prefs.plist", "rb"))
except Exception:
    d = {}
cfgs = d.get("sdp.merged.configs", {})
cfgs["wg"] = wg
d["sdp.merged.configs"] = cfgs
plistlib.dump(d, open("/tmp/sdp-prefs2.plist", "wb"))
# 2) NE 共享配置
import pathlib
ne = pathlib.Path(os.path.expanduser("~/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy/data/ne-config.json"))
try:
    c = json.loads(ne.read_text())
except Exception:
    c = {}
c["wg"] = wg
ne.write_text(json.dumps(c, indent=1))
print("patched wg runtime config", wg["endpoint"], wg["allowedIPs"])
PY
defaults import com.alick.sdp-proxy /tmp/sdp-prefs2.plist 2>/dev/null || true
rm -f /tmp/sdp-prefs.plist /tmp/sdp-prefs2.plist

echo "=== 3. 启动 WG echo 服务端"
chmod +x "$BASE/wg-server"
: > "$BASE/server.log"
nohup "$BASE/wg-server" -config "$BASE/server.json" >> "$BASE/server.log" 2>&1 &
echo $! > "$BASE/server.pid"
for i in $(seq 1 60); do [ -s "$BASE/server-status.json" ] && break; sleep 0.1; done
[ -s "$BASE/server-status.json" ] || { echo "FAIL 服务端未就绪"; tail -5 "$BASE/server.log"; exit 1; }
echo "server ready"; cat "$BASE/server-status.json"; echo

echo "=== 4. 启动 App（--vpn-on）"
open -a "$APP" --args --vpn-on
for i in $(seq 1 45); do
  st=$(scutil --nc status "SDP" 2>/dev/null | head -1)
  [ "$st" = "Connected" ] && { echo "connected at t=${i}s"; break; }
  sleep 2
done
scutil --nc status "SDP" 2>&1 | head -4
echo "=== utun 10.66 路由"
netstat -rn -f inet | grep -E "^10\.66" | head -3
echo "=== NE 进程"
ps aux | grep -E "SDPNE.appex" | grep -v grep | awk '{print $2, $11}'
