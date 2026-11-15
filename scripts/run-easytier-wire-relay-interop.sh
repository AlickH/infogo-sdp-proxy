#!/bin/bash
# EasyTier secure mode 的 **relay 数据面**验收（RelayHandshake / Noise_IK）。
#
# 场景：官方 easytier-core 以 --secure-mode 作中继；两个 Swift 节点都
# secure mode 且**不监听任何端口**（listeners 传 "-"），因此它们之间没有直连
# 链路，ICMP/UDP 只能经官方节点中继。按官方 `relay_peer_map.rs` 的语义，
# 此时必须先做端到端 RelayHandshake（Noise_IK）建立 relay session，数据面
# 用与直连相同的 SecureDatagramSession 加密。
#
# 需要：
#   - 官方 easytier-core 2.6.x（推荐 2.6.4），用 EASYTIER_CORE 指定
#   - 本机可用 TCP 端口：官方 21250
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

BIN=./build/easytier-wire-relay-interop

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
  pkill -f "easytier-wire-relay-interop" 2>/dev/null || true
  pkill -f "easytier-core.*wire-relay" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 起官方 secure mode 中继（tcp://127.0.0.1:21250）"
"$CORE" --no-tun -i 10.144.156.1/24 \
  --network-name wire-relay --network-secret wire-relay-secret \
  --secure-mode -l tcp://127.0.0.1:21250 >/tmp/easytier-relay-official.log 2>&1 &
CORE_PID=$!
PIDS+=($CORE_PID)
sleep 2

echo "==> 起 Swift B（10.144.156.3，secure，不监听）"
"$BIN" wire-relay wire-relay-secret 10.144.156.3 \
  tcp://127.0.0.1:21250 - "" 50 1 >/tmp/easytier-relay-b.log 2>&1 &
B_PID=$!
PIDS+=($B_PID)
sleep 3

echo "==> 起 Swift A（10.144.156.2，secure，不监听），向 B 发 ICMP/UDP"
set +e
"$BIN" wire-relay wire-relay-secret 10.144.156.2 \
  tcp://127.0.0.1:21250 - 10.144.156.3 20 1 >/tmp/easytier-relay-a.log 2>&1
A_STATUS=$?
set -e

echo
echo "==> 官方 relay 的 peer / route"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" peer 2>&1 | tee /tmp/easytier-relay-peers.txt || true
  "$CLI" route 2>&1 | tee /tmp/easytier-relay-routes.txt || true
fi

echo
echo "==> A 侧结果"
grep -E "链路建立|relay|ICMP echo reply|UDP service reply|results|FAIL|OK" \
  /tmp/easytier-relay-a.log || true
echo "==> B 侧结果"
grep -E "链路建立|relay|answered" /tmp/easytier-relay-b.log || true

if [[ $A_STATUS -ne 0 ]]; then
  echo "FAIL: A 节点未拿到 ICMP/UDP 回包（/tmp/easytier-relay-a.log）" >&2
  exit 1
fi
if ! grep -q "relay 会话建立 peer=" /tmp/easytier-relay-a.log; then
  echo "FAIL: A 没有完成端到端 RelayHandshake" >&2
  exit 1
fi
if ! grep -q "relay 会话建立后发送缓冲数据包" /tmp/easytier-relay-a.log; then
  echo "FAIL: relay 会话建立前的数据没有缓冲补发" >&2
  exit 1
fi
if ! grep -q "relay 会话应答 peer=" /tmp/easytier-relay-b.log; then
  echo "FAIL: B 没有作为 responder 处理 RelayHandshake" >&2
  exit 1
fi
if ! grep -q "ICMP echo reply" /tmp/easytier-relay-a.log; then
  echo "FAIL: secure mode 经中继的 ICMP 不通" >&2
  exit 1
fi
if ! grep -q "UDP service reply" /tmp/easytier-relay-a.log; then
  echo "FAIL: secure mode 经中继的 UDP 服务不通" >&2
  exit 1
fi
# 两个节点都不监听，A/B 之间不应该有直连链路（必须经官方 relay）。
if ! grep -q "没有可用的 listener（对端未监听）" /tmp/easytier-relay-b.log; then
  echo "FAIL: 预期 A/B 无直连（B 没有报告对端未监听）" >&2
  exit 1
fi
kill "$B_PID" "$CORE_PID" 2>/dev/null || true
sleep 1

echo
echo "########## 场景 2：Swift 与**官方** secure 节点做端到端 relay 会话 ##########"
echo "（用 snow 的 responder 校验我们的 Noise_IK 是否逐字节兼容）"
python3 - <<'PY' >/tmp/easytier-relay-udp-echo.log 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 9999))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(b"echo:" + data, addr)
PY
PIDS+=($!)

"$CORE" --no-tun -i 10.144.159.1/24 \
  --network-name wire-relay-official --network-secret wire-relay-official-secret \
  --secure-mode --disable-p2p -l tcp://127.0.0.1:21251 \
  >/tmp/easytier-relay-official-r.log 2>&1 &
R_PID=$!
PIDS+=($R_PID)
sleep 2
"$CORE" --no-tun -i 10.144.159.3/24 -n 127.0.0.1/32 \
  --network-name wire-relay-official --network-secret wire-relay-official-secret \
  --secure-mode --disable-p2p --no-listener -p tcp://127.0.0.1:21251 \
  >/tmp/easytier-relay-official-o.log 2>&1 &
O_PID=$!
PIDS+=($O_PID)
sleep 3

# target 选 127.0.0.1：官方拒绝节点会把 UDP 转发到主机上的 echo 服务；ICMP 不是
# 官方子网代理的服务，工具会以 exit 1 结束，这里只断言 UDP 与 relay 会话。
set +e
"$BIN" wire-relay-official wire-relay-official-secret 10.144.159.2 \
  tcp://127.0.0.1:21251 - 127.0.0.1 16 1 >/tmp/easytier-relay-official-a.log 2>&1
set -e

grep -E "relay|UDP service reply|results|FAIL|OK" \
  /tmp/easytier-relay-official-a.log || true
if ! grep -q "relay 会话建立 peer=" /tmp/easytier-relay-official-a.log; then
  echo "FAIL: Swift 没有与官方 secure 节点建立端到端 relay 会话" >&2
  exit 1
fi
if ! grep -q "UDP service reply" /tmp/easytier-relay-official-a.log; then
  echo "FAIL: 官方 secure 节点经 relay 转发/加密的 UDP 回包没有解密成功" >&2
  exit 1
fi
kill "$O_PID" "$R_PID" 2>/dev/null || true
pkill -f "easytier-relay-udp-echo" 2>/dev/null || true

echo
echo "PASS: secure mode 下两个不监听的 Swift 节点经官方 easytier-core 中继互通，"
echo "      端到端 RelayHandshake（Noise_IK）建立 relay session，ICMP/UDP 都可用；"
echo "      另用官方 secure 节点作 responder 验证了 Noise_IK 与 snow 的逐字节兼容"
