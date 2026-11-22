#!/bin/bash
# WG dialStream 的 TCP 端到端自检：
# 客户端 = tsbridge 共享 netstack（WgDialTCP + WGStream），
# 服务端 = Tools/wg-netstack-server（gVisor netstack 上的 TCP echo）。
set -euo pipefail
cd "$(dirname "$0")/.."
WORK="$(mktemp -d -t wg-tcp-selftest)"
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

FW="Vendor/Tsbridge.xcframework/macos-arm64_x86_64"
[ -d "$FW/Tsbridge.framework" ] || { echo "❌ 缺少重建后的 Tsbridge framework"; exit 1; }

echo "==> 编译服务端与 keygen"
( cd Tools/wg-netstack-server && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$WORK/wg-netstack-server" . ) || { echo "❌ 服务端编译失败"; exit 1; }
( cd Tools/wg-selftest-server && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$WORK/wg-selftest-server" . ) || { echo "❌ keygen 编译失败"; exit 1; }

echo "==> 编译 Swift 探针"
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/Core/ProxyStream.swift \
  ne/Proxy/WireGuard/WGStream.swift \
  Tools/WGStreamSelfTest.swift \
  -F "$FW" -framework Tsbridge -framework Network \
  -o "$WORK/wg-stream-selftest" || { echo "❌ 探针编译失败"; exit 1; }

echo "==> 生成密钥"
python3 - "$WORK" <<'PY'
import json, os, socket, subprocess, sys
work = sys.argv[1]
def genkey():
    return json.loads(subprocess.check_output([os.path.join(work, "wg-selftest-server"), "-genkey"]))
server = genkey()
client = genkey()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.bind(("127.0.0.1", 0))
client_port = c.getsockname()[1]
c.close()
json.dump({"server": server, "client": client, "port": port,
           "client_port": client_port},
          open(os.path.join(work, "keys.json"), "w"))
print(f"  server UDP 127.0.0.1:{port}  client UDP {client_port}  tcp echo=10.66.0.1:7802")
PY
PORT=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["port"])' "$WORK/keys.json")
SPRIV=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["server"]["private_key"])' "$WORK/keys.json")
CPUB=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["client"]["public_key"])' "$WORK/keys.json")
CPRIV=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["client"]["private_key"])' "$WORK/keys.json")
CPORT=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["client_port"])' "$WORK/keys.json")
SPUB=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["server"]["public_key"])' "$WORK/keys.json")

"$WORK/wg-netstack-server" -private-key "$SPRIV" -client-public-key "$CPUB" \
  -client-endpoint "127.0.0.1:$CPORT" \
  -listen-port "$PORT" -local 10.66.0.1 -echo-port 7802 >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
  grep -q "^READY" "$WORK/server.log" 2>/dev/null && break
  sleep 0.05
done
grep -q "^READY" "$WORK/server.log" || { echo "❌ 服务端未就绪"; cat "$WORK/server.log"; exit 1; }
sleep 0.2

echo "==> 运行 TCP 探针"
set +e
"$WORK/wg-stream-selftest" --private-key "$CPRIV" --peer-public-key "$SPUB" \
  --endpoint "127.0.0.1:$PORT" --local 10.66.0.9 --target 10.66.0.1:7802 \
  --protocol tcp --listen-port "$CPORT"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "==> 服务端日志（末尾）"; tail -30 "$WORK/server.log" || true
fi
exit "$RC"
