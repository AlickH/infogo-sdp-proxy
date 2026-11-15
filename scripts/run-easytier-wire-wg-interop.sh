#!/bin/bash
# EasyTier wg://（WireGuard Noise IK + ChaCha20-Poly1305）线级互通验收，
# 不启动 SDP 的 VPN/NE。
#
# 需要：
#   - 官方 easytier-core 2.6.x（EASYTIER_CORE=/path/to/easytier-core）
#   - 本机可用 UDP 端口：官方 21270，Swift 23020
#
# 覆盖两个方向：
#   1. 官方 -l wg://127.0.0.1:21270，两个 Swift 节点以 wg:// 接入：
#      官方 easytier-cli peer 显示 tunnel=wg，双向 ICMP 与 UDP:9999 通。
#   2. Swift 监听 wg://0.0.0.0:23020，官方以 -p wg:// 接入：
#      官方日志 tunnel_type="wg"，Swift 侧经官方子网代理访问本机 UDP:9999。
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

BIN=./build/easytier-wire-wg-interop

echo "==> 编译 Swift wire 互通工具"
scripts/build-easytier-wire-tool.sh "$BIN" \
  Tools/EasyTierWireInteropTest.swift

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  pkill -f "easytier-wire-wg-interop" 2>/dev/null || true
  pkill -f "easytier-core.*wire-wg" 2>/dev/null || true
}
trap cleanup EXIT

start_udp_echo() {
  python3 - <<'PY' >/tmp/easytier-wg-udp-echo.log 2>&1 &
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
echo "########## 场景 1：官方 wg:// 监听 + 两个 Swift 节点（ICMP/UDP） ##########"
"$CORE" --no-tun -i 10.144.157.1/24 -n 127.0.0.1/32 \
  --network-name wire-wg --network-secret wire-wg-secret \
  -l wg://127.0.0.1:21270 >/tmp/easytier-wg-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 2

"$BIN" wire-wg wire-wg-secret 10.144.157.3 \
  wg://127.0.0.1:21270 - "" 30 >/tmp/easytier-wg-b.log 2>&1 &
B_PID=$!
PIDS+=($B_PID)
sleep 2

set +e
"$BIN" wire-wg wire-wg-secret 10.144.157.2 \
  wg://127.0.0.1:21270 - 10.144.157.3 16 \
  >/tmp/easytier-wg-a.log 2>&1 &
A_PID=$!
PIDS+=($A_PID)
sleep 8

echo "==> 官方 peer / route"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" peer 2>&1 | tee /tmp/easytier-wg-peers.txt || true
  "$CLI" route 2>&1 | tee /tmp/easytier-wg-routes.txt || true
fi
wait "$A_PID"
A_STATUS=$?
set -e
grep -E "ICMP echo reply|UDP service reply|results|FAIL|OK" /tmp/easytier-wg-a.log || true

if [[ $A_STATUS -ne 0 ]] || ! grep -q "ICMP echo reply" /tmp/easytier-wg-a.log \
  || ! grep -q "UDP service reply" /tmp/easytier-wg-a.log; then
  echo "FAIL: wg:// 场景下 ICMP/UDP 不通（/tmp/easytier-wg-a.log）" >&2
  exit 1
fi
if ! grep -q "链路建立.*wg://127.0.0.1:21270" /tmp/easytier-wg-a.log \
  || ! grep -q "链路建立.*wg://127.0.0.1:21270" /tmp/easytier-wg-b.log; then
  echo "FAIL: Swift 节点没有通过 wg:// 建立链路" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "wg"' /tmp/easytier-wg-official.log; then
  echo "FAIL: 官方节点没有看到 wg 隧道" >&2
  exit 1
fi
if [[ -s /tmp/easytier-wg-peers.txt ]] \
  && ! grep -Eq "10\.144\.157\.2/24.*wg" /tmp/easytier-wg-peers.txt; then
  echo "FAIL: 官方 easytier-cli peer 没有把 Swift 节点的隧道显示为 wg" >&2
  exit 1
fi
kill "$B_PID" "$CORE_PID" 2>/dev/null || true
sleep 1

echo
echo "########## 场景 2：Swift 监听 wg://，官方作为客户端接入 ##########"
start_udp_echo
"$BIN" wire-wg-listen wire-wg-listen-secret 10.144.158.2 \
  "" wg://0.0.0.0:23020 127.0.0.1 20 >/tmp/easytier-wg-listen-swift.log 2>&1 &
SWIFT_PID=$!
PIDS+=($SWIFT_PID)
sleep 2
"$CORE" --no-tun -i 10.144.158.1/24 -n 127.0.0.1/32 --no-listener \
  --network-name wire-wg-listen --network-secret wire-wg-listen-secret \
  -p wg://127.0.0.1:23020 >/tmp/easytier-wg-listen-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 10

grep -E "链路建立|监听|UDP service reply|results|FAIL|OK" \
  /tmp/easytier-wg-listen-swift.log || true
if ! grep -q "链路建立.*wg://" /tmp/easytier-wg-listen-swift.log; then
  echo "FAIL: 官方客户端没有连上 Swift 的 wg:// 监听" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "wg"' /tmp/easytier-wg-listen-official.log; then
  echo "FAIL: 官方客户端没有建立 wg 隧道" >&2
  exit 1
fi
if ! grep -q "UDP service reply" /tmp/easytier-wg-listen-swift.log; then
  echo "FAIL: Swift 监听 wg:// 时经官方子网代理的 UDP 不通" >&2
  exit 1
fi
kill "$SWIFT_PID" "$CORE_PID" 2>/dev/null || true
pkill -f "easytier-wg-udp-echo" 2>/dev/null || true
sleep 1

echo
echo "########## 场景 3：P2P 直连（官方 TCP relay + Swift B 监听 wg://） ##########"
"$CORE" --no-tun -i 10.144.159.1/24 \
  --network-name wire-wg-p2p --network-secret wire-wg-p2p-secret \
  -l tcp://127.0.0.1:21273 >/tmp/easytier-wg-p2p-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 2

"$BIN" wire-wg-p2p wire-wg-p2p-secret 10.144.159.3 \
  tcp://127.0.0.1:21273 wg://0.0.0.0:23030 "" 32 \
  >/tmp/easytier-wg-p2p-b.log 2>&1 &
B_PID=$!
PIDS+=($B_PID)
sleep 2

set +e
"$BIN" wire-wg-p2p wire-wg-p2p-secret 10.144.159.2 \
  tcp://127.0.0.1:21273 - 10.144.159.3 20 \
  >/tmp/easytier-wg-p2p-a.log 2>&1 &
A_PID=$!
PIDS+=($A_PID)
sleep 12
wait "$A_PID"
A_STATUS=$?
set -e

grep -E "P2P|链路建立|ICMP echo reply|UDP service reply|results|FAIL|OK" \
  /tmp/easytier-wg-p2p-a.log || true
if [[ $A_STATUS -ne 0 ]] || ! grep -q "ICMP echo reply" /tmp/easytier-wg-p2p-a.log \
  || ! grep -q "UDP service reply" /tmp/easytier-wg-p2p-a.log; then
  echo "FAIL: wg:// P2P 场景下 ICMP/UDP 不通（/tmp/easytier-wg-p2p-a.log）" >&2
  exit 1
fi
if ! grep -q "P2P：wg 直连成功" /tmp/easytier-wg-p2p-a.log \
  || ! grep -q "已切到直连" /tmp/easytier-wg-p2p-a.log; then
  echo "FAIL: A 没有通过 DirectConnectorRpc 建立 wg:// P2P 直连" >&2
  exit 1
fi
kill "$B_PID" "$CORE_PID" 2>/dev/null || true
sleep 1

echo
echo "PASS: wg:// 双向互通（官方监听 + 两个 Swift 节点；Swift 监听 + 官方 -p；"
echo "      DirectConnectorRpc 候选地址 + wg:// P2P 直连）"
