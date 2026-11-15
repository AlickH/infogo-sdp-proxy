#!/bin/bash
# EasyTier KCP 代理（--enable-kcp-proxy）验收。
#
# 需要：官方 easytier-core 2.6.x（推荐 2.6.4），可用 EASYTIER_CORE 指定。
#
# 覆盖：
#   0. 两个 Swift 节点经官方节点中继，Swift A 开启 KCP 代理向 Swift B 的
#      虚拟 IP 发一条 TCP 流（B 的 KCP 目的侧拨本机真实 TCP echo）；
#   1. 官方节点作 KCP 目的端：Swift A 向官方子网代理导出的
#      127.0.0.1:9998 发 TCP 流，验证 KcpSrc/KcpDst 与 kcp-sys 线级互通；
#   2. 回退路径：官方节点 --disable-kcp-input（kcp_input=false）时，Swift A
#      放弃 KCP 改走普通 TCP，传输仍然成功；
#   3. 丢包对比：A 经「UDP 丢包 8% + 抖动 10ms」代理连官方中继，向官方导出
#      的 TCP 服务发同一笔 120KB 传输，分别开/关 KCP 代理，比较完成时间与
#      重传次数。
#
# 说明：场景 3 的目的端用官方节点的 TCP 代理（smoltcp），因为「关闭 KCP」
# 时 Swift 节点本身没有把入站 TCP 流转到本地服务的实现（官方是 TcpProxy
# + smoltcp）；用官方节点作为同一目的地，才能保证开/关两轮只有 KCP 这一
# 个变量不同。Swift↔Swift 的 KCP 路径由场景 0 覆盖。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/et-kcpproxy

CORE="${EASYTIER_CORE:-$(command -v easytier-core || true)}"
if [[ -z "$CORE" || ! -x "$CORE" ]]; then
  echo "error: 找不到官方 easytier-core；用 EASYTIER_CORE=/path/to/easytier-core 指定" >&2
  exit 1
fi
CLI="$(dirname "$CORE")/easytier-cli"
[[ -x "$CLI" ]] || CLI="$(command -v easytier-cli || true)"

NETWORK="wire-kcp-proxy"
SECRET="wire-kcp-proxy-secret"
PORT_TCP_0=21290
PORT_TCP_1=21292
PORT_TCP_2=21293
PORT_TCP_3=21294
PORT_UDP=21291
PORT_LOSS=21390
A_IP=10.144.150.2
B_IP=10.144.150.3
TOOL=build/et-kcpproxy/kcp-proxy-test
PAYLOAD_BYTES=120000
TCP_ECHO_PORT=9998

echo "==> 编译 KCP 代理验收工具"
"$TOOL" --help >/dev/null 2>&1 || true
scripts/build-easytier-kcp-proxy-tool.sh "$TOOL"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  pkill -f "kcp-proxy-test (client|server)" 2>/dev/null || true
  pkill -f "kcp_lossy_udp.py" 2>/dev/null || true
  [[ -n "${TCP_ECHO_PID:-}" ]] && kill "$TCP_ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT

start_echo_tcp() {
  python3 - <<'PY' >/tmp/et-kcp-tcp-echo.log 2>&1 &
import socket, threading
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 9998))
s.listen(16)
def serve(c):
    try:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(bytes(b - 32 if 97 <= b <= 122 else b for b in data))
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
  echo $!
}

wait_for_line() {
  local file="$1" pattern="$2" timeout="${3:-15}"
  local end=$((SECONDS + timeout))
  while (( SECONDS < end )); do
    if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
    sleep 0.2
  done
  return 1
}

SCENARIO_FAILED=0
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; SCENARIO_FAILED=1; }

TCP_ECHO_PID=$(start_echo_tcp)
PIDS+=("$TCP_ECHO_PID")
sleep 0.5

# ---------------------------------------------------------------------------
echo
echo "=== 场景 0：两个 Swift 节点经官方中继，Swift A → Swift B 的 TCP 流走 KCP ==="
"$CORE" --no-tun -i 10.144.150.1/24 \
  --network-name "$NETWORK" --network-secret "$SECRET" \
  --enable-kcp-proxy \
  -l tcp://127.0.0.1:$PORT_TCP_0 >/tmp/et-kcp-official-0.log 2>&1 &
OFFICIAL_0_PID=$!
PIDS+=("$OFFICIAL_0_PID")
sleep 3

"$TOOL" server --network "$NETWORK" --secret "$SECRET" --ip "$B_IP" \
  --peer tcp://127.0.0.1:$PORT_TCP_0 --echo-port 9988 --timeout 90 \
  >/tmp/et-kcp-server-0.log 2>&1 &
B_PID=$!
PIDS+=("$B_PID")
wait_for_line /tmp/et-kcp-server-0.log "SERVER_READY" 20 || true
B_ECHO_PORT=$(sed -n 's/.*SERVER_READY echoPort=\([0-9]*\).*/\1/p' /tmp/et-kcp-server-0.log | head -1)

"$TOOL" client --network "$NETWORK" --secret "$SECRET" --ip "$A_IP" \
  --peer tcp://127.0.0.1:$PORT_TCP_0 --target "$B_IP:$B_ECHO_PORT" \
  --bytes "$PAYLOAD_BYTES" --enable-kcp --timeout 40 \
  >/tmp/et-kcp-client-0.log 2>&1 || true
grep -E "KCP_RESULT|KCP 代理流建立" /tmp/et-kcp-client-0.log | tail -3 || true
if grep -q '"ok":true' /tmp/et-kcp-client-0.log && \
   grep -q '"kcpFlows":1' /tmp/et-kcp-client-0.log; then
  pass "Swift↔Swift：120KB TCP 经 KCP 代理完成"
else
  fail "Swift↔Swift：KCP 传输失败"
fi
kill "$B_PID" "$OFFICIAL_0_PID" 2>/dev/null || true

# ---------------------------------------------------------------------------
echo
echo "=== 场景 1：官方节点作 KCP 目的端（Swift A 启用 KCP 代理 → 官方导出 127.0.0.1:9998） ==="
"$CORE" --no-tun -i 10.144.151.1/24 -n 127.0.0.1/32 \
  --network-name "$NETWORK" --network-secret "$SECRET" \
  --enable-kcp-proxy \
  -l tcp://127.0.0.1:$PORT_TCP_1 >/tmp/et-kcp-official-1.log 2>&1 &
OFFICIAL_1_PID=$!
PIDS+=("$OFFICIAL_1_PID")
sleep 2

"$TOOL" client --network "$NETWORK" --secret "$SECRET" --ip "$A_IP" \
  --peer tcp://127.0.0.1:$PORT_TCP_1 --target 127.0.0.1:$TCP_ECHO_PORT \
  --bytes "$PAYLOAD_BYTES" --enable-kcp --timeout 40 \
  >/tmp/et-kcp-client-1.log 2>&1 || true
grep -E "KCP_RESULT|KCP 代理流建立|回退" /tmp/et-kcp-client-1.log | tail -3 || true
if grep -q '"ok":true' /tmp/et-kcp-client-1.log && \
   grep -q '"kcpFlows":1' /tmp/et-kcp-client-1.log && \
   grep -q "KCP 代理流建立" /tmp/et-kcp-client-1.log; then
  pass "官方 KCP 目的端：TCP 传输成功且走 KCP 代理（与 kcp-sys 线级互通）"
else
  fail "官方 KCP 目的端：未成功走 KCP 或传输失败"
fi
kill "$OFFICIAL_1_PID" 2>/dev/null || true

# ---------------------------------------------------------------------------
echo
echo "=== 场景 2：官方 --disable-kcp-input 时的回退路径 ==="
"$CORE" --no-tun -i 10.144.152.1/24 -n 127.0.0.1/32 \
  --network-name "$NETWORK" --network-secret "$SECRET" \
  --enable-kcp-proxy --disable-kcp-input \
  -l tcp://127.0.0.1:$PORT_TCP_2 >/tmp/et-kcp-official-2.log 2>&1 &
OFFICIAL_2_PID=$!
PIDS+=("$OFFICIAL_2_PID")
sleep 2

"$TOOL" client --network "$NETWORK" --secret "$SECRET" --ip "$A_IP" \
  --peer tcp://127.0.0.1:$PORT_TCP_2 --target 127.0.0.1:$TCP_ECHO_PORT \
  --bytes "$PAYLOAD_BYTES" --enable-kcp --timeout 40 \
  >/tmp/et-kcp-client-2.log 2>&1 || true
grep -E "KCP_RESULT|不支持 KCP|回退" /tmp/et-kcp-client-2.log | tail -3 || true
if grep -q '"ok":true' /tmp/et-kcp-client-2.log && \
   grep -q '"kcpFlows":0' /tmp/et-kcp-client-2.log && \
   grep -q "不支持 KCP" /tmp/et-kcp-client-2.log; then
  pass "目的节点不支持 KCP 时回退普通 TCP，传输仍成功且日志记录了原因"
else
  fail "回退路径失败"
fi
kill "$OFFICIAL_2_PID" 2>/dev/null || true

# ---------------------------------------------------------------------------
echo
echo "=== 场景 3：8% 丢包 + 10ms 抖动下，KCP 开/关的同一笔 120KB TCP 传输 ==="
"$CORE" --no-tun -i 10.144.153.1/24 -n 127.0.0.1/32 \
  --network-name "$NETWORK" --network-secret "$SECRET" \
  --enable-kcp-proxy \
  -l tcp://127.0.0.1:$PORT_TCP_3 \
  -l udp://127.0.0.1:$PORT_UDP >/tmp/et-kcp-official-3.log 2>&1 &
OFFICIAL_3_PID=$!
PIDS+=("$OFFICIAL_3_PID")
sleep 2

run_lossy_case() {
  local label="$1" extra="$2"
  pkill -f "kcp_lossy_udp.py" 2>/dev/null || true
  sleep 0.3
  python3 scripts/kcp_lossy_udp.py \
    --listen 127.0.0.1:$PORT_LOSS --server 127.0.0.1:$PORT_UDP \
    --drop 0.08 --jitter 10 --warmup 4 \
    >"/tmp/et-kcp-loss-$label.log" 2>&1 &
  local loss_pid=$!
  PIDS+=("$loss_pid")
  wait_for_line "/tmp/et-kcp-loss-$label.log" "READY" 10 || true
  # shellcheck disable=SC2086
  "$TOOL" client --network "$NETWORK" --secret "$SECRET" --ip "$A_IP" \
    --peer udp://127.0.0.1:$PORT_LOSS \
    --target 127.0.0.1:$TCP_ECHO_PORT \
    --bytes "$PAYLOAD_BYTES" --timeout 60 --start-delay 5 \
    $extra >"/tmp/et-kcp-client-3-$label.log" 2>&1 || true
  grep -E "KCP_RESULT" "/tmp/et-kcp-client-3-$label.log" | tail -1 || true
  kill "$loss_pid" 2>/dev/null || true
  sleep 0.5
}

ON_RESULT=$(run_lossy_case kcp-on "--enable-kcp")
OFF_RESULT=$(run_lossy_case kcp-off "")
ON_ELAPSED=$(sed -n 's/.*"elapsedMs":\([0-9]*\).*/\1/p' <<<"$ON_RESULT")
OFF_ELAPSED=$(sed -n 's/.*"elapsedMs":\([0-9]*\).*/\1/p' <<<"$OFF_RESULT")
ON_XMIT=$(sed -n 's/.*"kcpRetransmissions":\([0-9]*\).*/\1/p' <<<"$ON_RESULT")
ON_TCP_RETX=$(sed -n 's/.*"tcpRetransmissions":\([0-9]*\).*/\1/p' <<<"$ON_RESULT")
OFF_TCP_RETX=$(sed -n 's/.*"tcpRetransmissions":\([0-9]*\).*/\1/p' <<<"$OFF_RESULT")

echo
echo "  KCP 开启：$ON_RESULT"
echo "  KCP 关闭：$OFF_RESULT"
if grep -q '"ok":true' <<<"$ON_RESULT" && grep -q '"kcpFlows":1' <<<"$ON_RESULT"; then
  pass "丢包线路下 KCP 代理传输完成且确实走 KCP"
else
  fail "KCP 代理传输失败"
fi
if grep -q '"ok":true' <<<"$OFF_RESULT" && grep -q '"kcpFlows":0' <<<"$OFF_RESULT"; then
  pass "关闭 KCP 后同一笔 TCP 传输经普通 TCP 完成"
else
  fail "关闭 KCP 的对照传输失败"
fi
if [[ "${ON_XMIT:-0}" -gt 0 ]]; then
  pass "KCP 侧观测到重传（8% 丢包生效）：$ON_XMIT 次"
else
  echo "  WARN  KCP 线路未观测到重传（丢包率或随机性偏低）"
fi
if [[ -n "$ON_ELAPSED" && -n "$OFF_ELAPSED" ]]; then
  echo "  完成时间：KCP 开启 ${ON_ELAPSED}ms，关闭 ${OFF_ELAPSED}ms"
  echo "  TCP 层重传：KCP 开启 ${ON_TCP_RETX:-0}，关闭 ${OFF_TCP_RETX:-0}"
  if (( ON_ELAPSED < OFF_ELAPSED )); then
    pass "KCP 代理完成时间更短（${ON_ELAPSED}ms < ${OFF_ELAPSED}ms）"
  else
    echo "  WARN  本轮 KCP 未跑赢（${ON_ELAPSED}ms >= ${OFF_ELAPSED}ms），与丢包随机性有关"
  fi
fi
if [[ -n "$CLI" && -x "$CLI" ]]; then
  echo
  echo "==> 官方 route（A 应为 DIRECT/relay 一跳）"
  "$CLI" route 2>&1 | head -8 || true
fi
kill "$OFFICIAL_3_PID" 2>/dev/null || true

echo
if (( SCENARIO_FAILED == 0 )); then
  echo "==> KCP 代理验收 PASS"
  exit 0
fi
echo "==> KCP 代理验收 FAIL"
exit 1
