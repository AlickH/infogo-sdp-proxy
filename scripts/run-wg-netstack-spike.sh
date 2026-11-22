#!/bin/bash
# L3 dialStream 可行性验证：用 tun/netstack 建一个独立 WG 网络栈，
# 与 wg-selftest-server 完成真实握手并收 UDP echo。
#
# 注意：这是可行性探针，不是生产路径；它用第二个 WG device（同一密钥）验证
# netstack 拨号可行，生产接入还要解决与主 device 共享会话/端点的设计。
set -euo pipefail
cd "$(dirname "$0")/.."
WORK="$(mktemp -d -t wg-netstack-spike)"
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "==> 编译 wg-selftest-server"
( cd Tools/wg-selftest-server && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$WORK/wg-selftest-server" . ) || { echo "❌ 服务端编译失败"; exit 1; }

echo "==> 编译 netstack 探针"
( cd Tools/wg-netstack-probe && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$WORK/wg-netstack-probe" . ) || { echo "❌ 探针编译失败"; exit 1; }

echo "==> 生成密钥与配置"
python3 - "$WORK" <<'PY'
import base64, json, os, socket, subprocess, sys
work = sys.argv[1]
def genkey():
    out = subprocess.check_output([os.path.join(work, "wg-selftest-server"), "-genkey"])
    return json.loads(out)
server = genkey()
client = genkey()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
cfg = {
    "impl": "standard",
    "private_key": server["private_key"],
    "listen_port": port,
    "peers": [{"public_key": client["public_key"],
               "allowed_ips": ["10.66.0.9/32"]}],
    "echo_port": 7801,
    "run_seconds": 30,
    "status_file": os.path.join(work, "status.json"),
}
json.dump(cfg, open(os.path.join(work, "server.json"), "w"))
json.dump({"port": port, "client_private": client["private_key"],
           "server_public": server["public_key"]},
          open(os.path.join(work, "client.json"), "w"))
print(f"  server UDP 127.0.0.1:{port}  peer=10.66.0.9  echo=10.66.0.1:7801")
PY

"$WORK/wg-selftest-server" -config "$WORK/server.json" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
  [ -s "$WORK/status.json" ] && break
  sleep 0.05
done
sleep 0.3

PORT=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["port"])' "$WORK/client.json")
PRIV=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["client_private"])' "$WORK/client.json")
PUB=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["server_public"])' "$WORK/client.json")

echo "==> 运行 netstack 探针"
set +e
"$WORK/wg-netstack-probe" -private-key "$PRIV" -peer-public-key "$PUB" \
  -endpoint "127.0.0.1:$PORT" -local 10.66.0.9 -target 10.66.0.1:7801 \
  -timeout 10s
RC=$?
set -e

if [ "$RC" -ne 0 ]; then
  echo "==> 服务端日志（末尾）"
  tail -30 "$WORK/server.log" || true
fi
exit "$RC"
