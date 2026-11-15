#!/bin/bash
# EasyTier 官方 WebSocket 传输线级互通验收（ws:// 与 wss://，不启动 VPN/NE）。
#
# 需要：
#   - 官方 easytier-core 2.6.x（推荐 2.6.4）在 PATH 里，或用
#     EASYTIER_CORE=/path/to/easytier-core 指定
#   - 本机可用 TCP 端口：官方 21240/21242，Swift 节点 23022-23027
#
# 跑三个场景：
#   1. 官方用 ws:// 监听，两个 Swift 节点接入；B 另外监听 ws://，
#      A 直连 B。断言 ICMP/UDP 服务互通、官方 peer 列表 tunnel=ws。
#   2. Swift 监听 ws://，官方 easytier-core 作为客户端接入；断言官方
#      日志里 tunnel_type=ws，且经官方子网代理访问本机 UDP:9999 通。
#   3. wss://：官方用 wss:// 监听（自签证书），Swift A/B 用 wss:// 接入，
#      B 监听 wss:// 供 A 直连；断言 tunnel=wss 且 ICMP/UDP 通。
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

BIN=./build/easytier-wire-ws-interop

echo "==> 编译 Swift wire 互通工具"
swiftc -O -swift-version 5 -parse-as-library \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/EasyTierWireInteropTest.swift \
  -framework NetworkExtension -framework Network -framework Security \
  -o "$BIN"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  pkill -f "easytier-wire-ws-interop" 2>/dev/null || true
  pkill -f "easytier-core.*wire-ws" 2>/dev/null || true
  pkill -f "easytier-core.*wire-wss" 2>/dev/null || true
}
trap cleanup EXIT

start_udp_echo() {
  python3 - <<'PY' >/tmp/easytier-ws-udp-echo.log 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 9999))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(b"echo:" + data, addr)
PY
  PIDS+=($!)
}

echo
echo "########## 场景 1：官方 ws:// 监听 + 两个 Swift 节点（ICMP/UDP） ##########"
"$CORE" --no-tun -i 10.144.153.1/24 -n 127.0.0.1/32 \
  --network-name wire-ws --network-secret wire-ws-secret \
  -l ws://127.0.0.1:21240 >/tmp/easytier-ws-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 2

"$BIN" wire-ws wire-ws-secret 10.144.153.3 \
  ws://127.0.0.1:21240 ws://0.0.0.0:23023 "" 30 >/tmp/easytier-ws-b.log 2>&1 &
B_PID=$!
PIDS+=($B_PID)
sleep 2

set +e
"$BIN" wire-ws wire-ws-secret 10.144.153.2 \
  "ws://127.0.0.1:21240,ws://127.0.0.1:23023" 23022 10.144.153.3 16 \
  >/tmp/easytier-ws-a.log 2>&1
A_STATUS=$?
set -e

echo "==> 官方 peer / route"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" peer 2>&1 | tee /tmp/easytier-ws-peers.txt || true
fi
grep -E "ICMP echo reply|UDP service reply|results|FAIL|OK" /tmp/easytier-ws-a.log || true

if [[ $A_STATUS -ne 0 ]] || ! grep -q "ICMP echo reply" /tmp/easytier-ws-a.log \
  || ! grep -q "UDP service reply" /tmp/easytier-ws-a.log; then
  echo "FAIL: ws:// 场景下 ICMP/UDP 不通（/tmp/easytier-ws-a.log）" >&2
  exit 1
fi
if ! grep -q "链路建立.*ws://127.0.0.1:21240" /tmp/easytier-ws-a.log \
  || ! grep -q "链路建立.*ws://127.0.0.1:23023" /tmp/easytier-ws-a.log; then
  echo "FAIL: Swift 节点没有通过 ws:// 建立链路" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "ws"' /tmp/easytier-ws-official.log; then
  echo "FAIL: 官方节点没有看到 ws 隧道" >&2
  exit 1
fi
kill "$B_PID" "$CORE_PID" 2>/dev/null || true
sleep 1

echo
echo "########## 场景 2：Swift 监听 ws://，官方作为客户端接入 ##########"
start_udp_echo
"$BIN" wire-ws-listen wire-ws-listen-secret 10.144.154.2 \
  "" ws://0.0.0.0:23024 127.0.0.1 20 >/tmp/easytier-ws-listen-swift.log 2>&1 &
SWIFT_PID=$!
PIDS+=($SWIFT_PID)
sleep 2
"$CORE" --no-tun -i 10.144.154.1/24 -n 127.0.0.1/32 \
  --network-name wire-ws-listen --network-secret wire-ws-listen-secret \
  -p ws://127.0.0.1:23024 >/tmp/easytier-ws-listen-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 8

grep -E "链路建立|监听|UDP service reply|results|FAIL|OK" /tmp/easytier-ws-listen-swift.log || true
if ! grep -q "链路建立.*ws (inbound)" /tmp/easytier-ws-listen-swift.log; then
  echo "FAIL: 官方客户端没有连上 Swift 的 ws:// 监听" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "ws"' /tmp/easytier-ws-listen-official.log; then
  echo "FAIL: 官方客户端没有建立 ws 隧道" >&2
  exit 1
fi
if ! grep -q "UDP service reply" /tmp/easytier-ws-listen-swift.log; then
  echo "FAIL: Swift 监听 ws:// 时经官方子网代理的 UDP 不通" >&2
  exit 1
fi
kill "$SWIFT_PID" "$CORE_PID" 2>/dev/null || true
pkill -f "easytier-ws-udp-echo" 2>/dev/null || true
sleep 1

echo
echo "########## 场景 3：wss://（官方自签证书 + Swift 现场生成自签证书） ##########"
"$CORE" --no-tun -i 10.144.155.1/24 -n 127.0.0.1/32 \
  --network-name wire-wss --network-secret wire-wss-secret \
  -l wss://127.0.0.1:21242 >/tmp/easytier-wss-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 2

"$BIN" wire-wss wire-wss-secret 10.144.155.3 \
  wss://127.0.0.1:21242 wss://0.0.0.0:23026 "" 30 >/tmp/easytier-wss-b.log 2>&1 &
B_PID=$!
PIDS+=($B_PID)
sleep 2

set +e
"$BIN" wire-wss wire-wss-secret 10.144.155.2 \
  "wss://127.0.0.1:21242,wss://127.0.0.1:23026" 23022 10.144.155.3 16 \
  >/tmp/easytier-wss-a.log 2>&1
A_STATUS=$?
set -e

grep -E "链路建立|ICMP echo reply|UDP service reply|results|FAIL|OK" /tmp/easytier-wss-a.log || true
if [[ $A_STATUS -ne 0 ]] || ! grep -q "ICMP echo reply" /tmp/easytier-wss-a.log \
  || ! grep -q "UDP service reply" /tmp/easytier-wss-a.log; then
  echo "FAIL: wss:// 场景下 ICMP/UDP 不通（/tmp/easytier-wss-a.log）" >&2
  exit 1
fi
if ! grep -q "链路建立.*wss://127.0.0.1:21242" /tmp/easytier-wss-a.log \
  || ! grep -q "链路建立.*wss://127.0.0.1:23026" /tmp/easytier-wss-a.log; then
  echo "FAIL: Swift 节点没有通过 wss:// 建立链路" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "wss"' /tmp/easytier-wss-official.log; then
  echo "FAIL: 官方节点没有看到 wss 隧道" >&2
  exit 1
fi

echo
echo "PASS: 官方 easytier-core 2.6.4 的 ws:// / wss:// 与 Swift 实现双向互通"
echo "      （Swift 客户端 / Swift 监听 / Swift↔Swift 直连），ICMP 与 UDP 服务都可用"
