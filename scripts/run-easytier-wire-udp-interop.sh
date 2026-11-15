#!/bin/bash
# EasyTier 官方 UDP 隧道线级互通验收。
#
# 需要：
#   - 官方 easytier-core 2.6.x（推荐 2.6.4）在 PATH 里，或用
#     EASYTIER_CORE=/path/to/easytier-core 指定
#   - 本机可用 UDP 端口：官方 21230，Swift 节点 23012/23013
#   - 本机 TCP 9998、UDP 9999 由脚本自己起测试服务
#
# 流程：
#   1. 编译 Tools/EasyTierWireInteropTest.swift + Vendor/SpotierCore 为 CLI
#   2. 起 UDP echo（9999）与 TCP echo（9998）服务
#   3. 官方节点只监听 udp://127.0.0.1:21230，并导出 127.0.0.1/32 子网
#   4. Swift B 用 udp:// 连官方并监听 udp://0.0.0.0:23013
#   5. Swift A 用 udp:// 同时连官方与 B，向 B 发 ICMP/UDP；
#      再通过官方子网代理对 127.0.0.1:9998 做裸 TCP 握手与数据交换
#   6. 断言官方 peer 列表里的 tunnel 是 udp，且 A/B 都 DIRECT
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p build

CORE="${EASYTIER_CORE:-$(command -v easytier-core || true)}"
if [[ -z "$CORE" || ! -x "$CORE" ]]; then
  echo "error: 找不到官方 easytier-core；用 EASYTIER_CORE=/path/to/easytier-core 指定" >&2
  exit 1
fi
CLI="$(dirname "$CORE")/easytier-cli"
if [[ ! -x "$CLI" ]]; then
  CLI="$(command -v easytier-cli || true)"
fi

NETWORK="wire-udp"
SECRET="wire-udp-secret"
OFFICIAL_PORT=21230
A_PORT=23012
B_PORT=23013
A_IP=10.144.146.2
B_IP=10.144.146.3

echo "==> 编译 Swift wire 互通工具"
swiftc -O -swift-version 5 -parse-as-library \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/EasyTierWireInteropTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/easytier-wire-interop

cleanup() {
  [[ -n "${CORE_PID:-}" ]] && kill "$CORE_PID" 2>/dev/null || true
  [[ -n "${UDP_ECHO_PID:-}" ]] && kill "$UDP_ECHO_PID" 2>/dev/null || true
  [[ -n "${TCP_ECHO_PID:-}" ]] && kill "$TCP_ECHO_PID" 2>/dev/null || true
  pkill -f "build/easytier-wire-interop wire-udp" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 起本机 UDP:9999 / TCP:9998 echo 服务"
python3 - <<'PY' >/tmp/easytier-wire-udp-echo.log 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 9999))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(b"echo:" + data, addr)
PY
UDP_ECHO_PID=$!
python3 - <<'PY' >/tmp/easytier-wire-tcp-echo.log 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 9998))
s.listen(5)
while True:
    c, _ = s.accept()
    try:
        data = c.recv(256)
        c.sendall(b"spoter-tcp-ok:" + data)
    finally:
        c.close()
PY
TCP_ECHO_PID=$!
sleep 1

echo "==> 起官方节点（只监听 udp://127.0.0.1:${OFFICIAL_PORT}）"
"$CORE" --no-tun -i 10.144.146.1/24 -n 127.0.0.1/32 \
  --network-name "$NETWORK" --network-secret "$SECRET" \
  -l udp://127.0.0.1:$OFFICIAL_PORT >/tmp/easytier-wire-udp-official.log 2>&1 &
CORE_PID=$!
sleep 2

echo "==> 起 Swift 节点 B（${B_IP}，监听 udp://0.0.0.0:${B_PORT}）"
./build/easytier-wire-interop "$NETWORK" "$SECRET" "$B_IP" \
  udp://127.0.0.1:$OFFICIAL_PORT udp://0.0.0.0:$B_PORT "" 28 \
  >/tmp/easytier-wire-udp-b.log 2>&1 &
B_PID=$!
sleep 2

echo "==> 起 Swift 节点 A（${A_IP}，udp:// 连官方与 B，并做 TCP 服务探测）"
set +e
./build/easytier-wire-interop "$NETWORK" "$SECRET" "$A_IP" \
  "udp://127.0.0.1:$OFFICIAL_PORT,udp://127.0.0.1:$B_PORT" $A_PORT "$B_IP" 14 "" \
  127.0.0.1:9998 >/tmp/easytier-wire-udp-a.log 2>&1 &
A_PID=$!
sleep 10

echo
echo "==> 官方 peer 列表（tunnel 应为 udp）"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" peer 2>&1 | tee /tmp/easytier-wire-udp-peers.txt || true
  echo
  echo "==> 官方 route（A/B 应 DIRECT）"
  "$CLI" route 2>&1 | tee /tmp/easytier-wire-udp-routes.txt || true
fi

wait "$A_PID"
A_STATUS=$?
set -e
wait "$B_PID" 2>/dev/null || true

echo
echo "==> A 侧结果"
grep -E "ICMP echo reply|UDP service reply|TCP SYN-ACK|TCP service reply|results|FAIL|OK|链路建立" \
  /tmp/easytier-wire-udp-a.log || true
echo "==> B 侧结果"
grep -E "answered|监听 udp|链路建立" /tmp/easytier-wire-udp-b.log || true

if [[ $A_STATUS -ne 0 ]]; then
  echo "FAIL: A 节点未拿到 ICMP/UDP/TCP 回包（日志 /tmp/easytier-wire-udp-a.log）" >&2
  exit 1
fi
if ! grep -q "ICMP echo reply" /tmp/easytier-wire-udp-a.log; then
  echo "FAIL: A 没有收到 ICMP 回包" >&2
  exit 1
fi
if ! grep -q "UDP service reply" /tmp/easytier-wire-udp-a.log; then
  echo "FAIL: A 没有收到 UDP 服务回包" >&2
  exit 1
fi
if ! grep -q "TCP SYN-ACK" /tmp/easytier-wire-udp-a.log \
  || ! grep -q "TCP service reply" /tmp/easytier-wire-udp-a.log; then
  echo "FAIL: 经官方子网代理的 TCP 服务不通" >&2
  exit 1
fi
if ! grep -q "隧道.*udp\|udp://" /tmp/easytier-wire-udp-a.log; then
  echo "FAIL: A 没有建立 udp 隧道" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "udp"' /tmp/easytier-wire-udp-official.log; then
  echo "FAIL: 官方节点没有看到 udp 隧道" >&2
  exit 1
fi
if [[ -s /tmp/easytier-wire-udp-peers.txt ]]; then
  if ! grep -q "| udp " /tmp/easytier-wire-udp-peers.txt && ! grep -q "udp" /tmp/easytier-wire-udp-peers.txt; then
    echo "FAIL: 官方 peer 列表里没有 udp 隧道" >&2
    exit 1
  fi
fi
if [[ -s /tmp/easytier-wire-udp-routes.txt ]] && ! grep -q "DIRECT" /tmp/easytier-wire-udp-routes.txt; then
  echo "FAIL: 官方 route 里没有 DIRECT" >&2
  exit 1
fi

echo
echo "PASS: 官方 easytier-core udp:// 监听与 Swift udp:// 隧道互通，"
echo "      ICMP/UDP 服务、经官方子网代理的 TCP 服务都可用"
