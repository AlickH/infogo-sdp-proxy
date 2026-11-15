#!/bin/bash
# EasyTier 官方节点线级互通验收（默认 TCP 传输，不启动 SDP 的 VPN/NE）。
#
# 需要：
#   - 官方 easytier-core 2.6.x 在 PATH 里，或用 EASYTIER_CORE=/path/to/easytier-core 指定
#   - 本机可用 tcp 端口：官方 11220/15888，Swift 节点 23002/23003
#
# 流程：
#   1. 编译 Tools/EasyTierWireInteropTest.swift + Vendor/SpotierCore 为 CLI
#   2. 起官方节点（--no-tun + 虚拟 IP 10.144.144.1/24）
#   3. 起两个 Swift 节点（.2 / .3），都连官方节点
#   4. A 向 B 发 ICMP Echo 与 UDP:9999（B 上的 echo 服务）
#   5. 断言双向都通，并打印官方 easytier-cli 看到的路由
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

echo "==> 编译 Swift wire 互通工具"
swiftc -O -swift-version 5 -parse-as-library \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/EasyTierWireInteropTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/easytier-wire-interop

cleanup() {
  [[ -n "${CORE_PID:-}" ]] && kill "$CORE_PID" 2>/dev/null || true
  pkill -f easytier-wire-interop 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 起官方节点 $CORE"
"$CORE" --no-tun -i 10.144.144.1/24 -n 127.0.0.1/32 \
  --network-name wire-interop --network-secret wire-secret \
  -l tcp://0.0.0.0:11220 >/tmp/easytier-wire-official.log 2>&1 &
CORE_PID=$!
sleep 2

echo "==> 起 Swift 节点 B（10.144.144.3）"
./build/easytier-wire-interop wire-interop wire-secret 10.144.144.3 \
  tcp://127.0.0.1:11220 23003 "" 26 >/tmp/easytier-wire-b.log 2>&1 &
B_PID=$!
sleep 2

echo "==> 起 Swift 节点 A（10.144.144.2），向 B 发 ICMP + UDP 服务请求"
set +e
./build/easytier-wire-interop wire-interop wire-secret 10.144.144.2 \
  tcp://127.0.0.1:11220 23002 10.144.144.3 24 >/tmp/easytier-wire-a.log 2>&1 &
A_PID=$!
sleep 8

echo
echo "==> 官方节点看到的路由（A/B 在线时）"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" route 2>&1 | tee /tmp/easytier-wire-routes.txt || true
fi

wait "$A_PID"
A_STATUS=$?
set -e
wait "$B_PID" 2>/dev/null || true

echo
echo "==> A 侧结果"
grep -E "ICMP echo reply|UDP service reply|results|FAIL|OK" /tmp/easytier-wire-a.log || true
echo "==> B 侧结果"
grep -E "answered" /tmp/easytier-wire-b.log || true

if [[ $A_STATUS -ne 0 ]]; then
  echo "FAIL: A 节点未拿到 ICMP/UDP 回包（日志 /tmp/easytier-wire-a.log）" >&2
  exit 1
fi

# 访问官方节点所在主机的服务：官方节点把 127.0.0.1/32 作为子网代理导出，
# Swift 节点把目的为 127.0.0.1:9999 的 UDP 包发给官方节点，由它 NAT 到主机
# loopback 上的 echo 服务。
echo
echo "==> 官方节点子网代理：Swift 节点访问 127.0.0.1:9999 的 UDP 服务"
python3 - <<'PY' >/tmp/easytier-wire-udp-echo.log 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 9999))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(b"echo:" + data, addr)
PY
ECHO_PID=$!
sleep 1
set +e
./build/easytier-wire-interop wire-interop wire-secret 10.144.144.4 \
  tcp://127.0.0.1:11220 23004 127.0.0.1 10 >/tmp/easytier-wire-proxy.log 2>&1
set -e
kill "$ECHO_PID" 2>/dev/null || true
if ! grep -q "UDP service reply" /tmp/easytier-wire-proxy.log; then
  echo "FAIL: 经官方节点子网代理访问 127.0.0.1:9999 失败（日志 /tmp/easytier-wire-proxy.log）" >&2
  exit 1
fi
grep -m1 "UDP service reply" /tmp/easytier-wire-proxy.log
echo "PASS: Swift 节点经官方 easytier-core 完成双向 ICMP、UDP 服务与子网代理访问"
