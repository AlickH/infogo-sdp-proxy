#!/bin/bash
# EasyTier quic://（quinn-plaintext 0.3.0）线级互通验收，不启动 SDP 的 VPN/NE。
#
# 需要：
#   - 官方 easytier-core 2.6.x（EASYTIER_CORE=/path/to/easytier-core）
#   - 本机可用 UDP 端口：官方 21250，Swift 23025
#
# 覆盖两个方向：
#   1. 官方 -l quic://127.0.0.1:21250，两个 Swift 节点以 quic:// 接入：
#      官方 easytier-cli peer 显示 tunnel=quic，双向 ICMP 与 UDP:9999 通。
#   2. Swift 监听 quic://0.0.0.0:23025，官方以 -p quic:// 接入：
#      官方日志 tunnel_type="quic"，Swift 侧 UDP 回包经官方子网代理可达。
set -euo pipefail

cd "$(dirname "$0")/.."

CORE="${EASYTIER_CORE:-$(command -v easytier-core || true)}"
if [[ -z "$CORE" || ! -x "$CORE" ]]; then
  echo "error: 找不到官方 easytier-core；用 EASYTIER_CORE=/path/to/easytier-core 指定" >&2
  exit 1
fi
CLI="$(dirname "$CORE")/easytier-cli"
if [[ ! -x "$CLI" ]]; then
  CLI="$(command -v easytier-cli || true)"
fi

BIN=./build/easytier-wire-quic-interop

echo "==> 编译 Swift wire 互通工具"
scripts/build-easytier-wire-tool.sh "$BIN" \
  Tools/EasyTierWireInteropTest.swift

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  pkill -f "easytier-wire-quic-interop" 2>/dev/null || true
  pkill -f "easytier-core.*wire-quic" 2>/dev/null || true
  pkill -f "easytier-quic-udp-echo" 2>/dev/null || true
}
trap cleanup EXIT

start_udp_echo() {
  python3 - <<'PY' >/tmp/easytier-quic-udp-echo.log 2>&1 &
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
echo "########## 场景 1：官方 quic:// 监听 + 两个 Swift 节点（ICMP/UDP） ##########"
"$CORE" --no-tun -i 10.144.152.1/24 -n 127.0.0.1/32 \
  --network-name wire-quic --network-secret wire-quic-secret \
  -l quic://127.0.0.1:21250 >/tmp/easytier-quic-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 2

"$BIN" wire-quic wire-quic-secret 10.144.152.3 \
  quic://127.0.0.1:21250 - "" 30 >/tmp/easytier-quic-b.log 2>&1 &
B_PID=$!
PIDS+=($B_PID)
sleep 2

set +e
"$BIN" wire-quic wire-quic-secret 10.144.152.2 \
  "quic://127.0.0.1:21250" - 10.144.152.3 16 \
  >/tmp/easytier-quic-a.log 2>&1 &
A_PID=$!
PIDS+=($A_PID)
sleep 6

echo "==> 官方 peer（A/B 都在线时）"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" peer 2>&1 | tee /tmp/easytier-quic-peers.txt || true
fi

wait "$A_PID"
A_STATUS=$?
set -e
grep -E "ICMP echo reply|UDP service reply|results|FAIL|OK" /tmp/easytier-quic-a.log || true

if [[ $A_STATUS -ne 0 ]] || ! grep -q "ICMP echo reply" /tmp/easytier-quic-a.log \
  || ! grep -q "UDP service reply" /tmp/easytier-quic-a.log; then
  echo "FAIL: quic:// 场景下 ICMP/UDP 不通（/tmp/easytier-quic-a.log）" >&2
  exit 1
fi
if ! grep -q "链路建立.*quic://127.0.0.1:21250" /tmp/easytier-quic-a.log \
  || ! grep -q "链路建立.*quic://127.0.0.1:21250" /tmp/easytier-quic-b.log; then
  echo "FAIL: Swift 节点没有通过 quic:// 建立链路" >&2
  exit 1
fi
if ! grep -Eq "10\.144\.152\.2/24.*quic" /tmp/easytier-quic-peers.txt \
  || ! grep -Eq "10\.144\.152\.3/24.*quic" /tmp/easytier-quic-peers.txt; then
  echo "FAIL: 官方 easytier-cli peer 没有把两个 Swift 节点的隧道显示为 quic" >&2
  exit 1
fi
kill "$B_PID" "$CORE_PID" 2>/dev/null || true
sleep 1

echo
echo "########## 场景 2：Swift 监听 quic://，官方作为客户端接入 ##########"
start_udp_echo
"$BIN" wire-quic-listen wire-quic-listen-secret 10.144.153.2 \
  "" quic://0.0.0.0:23025 127.0.0.1 20 >/tmp/easytier-quic-listen-swift.log 2>&1 &
SWIFT_PID=$!
PIDS+=($SWIFT_PID)
sleep 2
"$CORE" --no-tun -i 10.144.153.1/24 -n 127.0.0.1/32 \
  --network-name wire-quic-listen --network-secret wire-quic-listen-secret \
  -p quic://127.0.0.1:23025 >/tmp/easytier-quic-listen-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 8

grep -E "链路建立|监听|UDP service reply|results|FAIL|OK" \
  /tmp/easytier-quic-listen-swift.log || true
if ! grep -q "链路建立.*quic://.* (inbound)" /tmp/easytier-quic-listen-swift.log; then
  echo "FAIL: 官方客户端没有连上 Swift 的 quic:// 监听" >&2
  exit 1
fi
if ! grep -q 'tunnel_type: "quic"' /tmp/easytier-quic-listen-official.log; then
  echo "FAIL: 官方客户端没有建立 quic 隧道" >&2
  exit 1
fi
if ! grep -q "UDP service reply" /tmp/easytier-quic-listen-swift.log; then
  echo "FAIL: Swift 监听 quic:// 时经官方子网代理的 UDP 不通" >&2
  exit 1
fi
kill "$SWIFT_PID" "$CORE_PID" 2>/dev/null || true
pkill -f "easytier-quic-udp-echo" 2>/dev/null || true
sleep 1

echo
echo "PASS: quic:// 双向互通（官方监听 + 两个 Swift 节点；Swift 监听 + 官方 -p）"
