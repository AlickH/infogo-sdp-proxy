#!/bin/bash
# EasyTier wire P2P（NAT 打洞 / 直连）验收。
#
# 需要：
#   - 官方 easytier-core 2.6.x（推荐 2.6.4）在 PATH 里，或用
#     EASYTIER_CORE=/path/to/easytier-core 指定
#   - Python 3（脚本内含一个最小 STUN 服务器）
#
# 两个场景：
#   1. 两个 Swift 节点都监听 udp://：DirectConnectorRpc.GetIpList 交换地址后
#      直接拨号建立直连（官方 route/peer-center 应显示 DIRECT / 互连）；
#   2. 两个 Swift 节点都不监听：只能走 UdpHolePunchRpc（SelectPunchListener /
#      SendPunchPacketCone）+ 打洞包建连。
#
# 每个场景在直连建立后**杀掉官方 relay**，断言之后 A↔B 的 ICMP 仍能互通，
# 证明数据面已经切到 P2P 直连而不是继续走中继。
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
if [[ -z "$CLI" || ! -x "$CLI" ]]; then
  echo "error: 找不到 easytier-cli" >&2
  exit 1
fi

STUN_PID=""
OFFICIAL_PID=""
A_PID=""
B_PID=""

cleanup() {
  [[ -n "$A_PID" ]] && kill "$A_PID" 2>/dev/null || true
  [[ -n "$B_PID" ]] && kill "$B_PID" 2>/dev/null || true
  [[ -n "$OFFICIAL_PID" ]] && kill "$OFFICIAL_PID" 2>/dev/null || true
  [[ -n "$STUN_PID" ]] && kill "$STUN_PID" 2>/dev/null || true
}
trap cleanup EXIT

if [[ ! -x build/easytier-p2p-test ]] \
  || find Vendor/SpotierCore scripts/easytier-wire-p2p-test.swift \
       -newer build/easytier-p2p-test | grep -q .; then
  echo "==> 编译 Swift P2P 验收工具"
  swiftc -O -swift-version 5 -parse-as-library \
    $(find Vendor/SpotierCore -name '*.swift') \
    scripts/easytier-wire-p2p-test.swift \
    -framework NetworkExtension -framework Network \
    -o build/easytier-p2p-test
fi

echo "==> 起 STUN 服务器（127.0.0.1:34780 / 34781）"
python3 scripts/easytier-stun-server.py 127.0.0.1:34780 127.0.0.1:34781 \
  >/tmp/easytier-p2p-stun.log 2>&1 &
STUN_PID=$!
sleep 1
STUN_URLS="udp://127.0.0.1:34780,udp://127.0.0.1:34781"

# wait_for_pattern <file> <pattern> <timeout-seconds>
wait_for_pattern() {
  local file="$1" pattern="$2" timeout="${3:-30}"
  for _ in $(seq 1 "$timeout"); do
    if grep -qE "$pattern" "$file" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "FAIL: 等待 ${file} 里的 '${pattern}' 超时（${timeout}s）" >&2
  return 1
}

# run_scenario <name> <network> <a-ip> <b-ip> <listen-a|-> <listen-b|-> <official-port> <rpc-port>
run_scenario() {
  local name="$1" network="$2" a_ip="$3" b_ip="$4" listen_a="$5" listen_b="$6"
  local official_port="$7" rpc_port="$8"
  local prefix="/tmp/easytier-p2p-${name}"
  local kill_flag="${prefix}-relay-kill"

  echo
  echo "============ 场景 ${name} ============"
  rm -f "$kill_flag" "${prefix}-a.log" "${prefix}-b.log" \
    "${prefix}-official.log" "${prefix}-route.txt" "${prefix}-peer-center.txt"

  "$CORE" --no-tun -i "10.144.151.1/24" -n 127.0.0.1/32 \
    --network-name "$network" --network-secret "${network}-secret" \
    -l "udp://127.0.0.1:${official_port}" \
    --stun-servers 127.0.0.1:34780 127.0.0.1:34781 \
    --rpc-portal "127.0.0.1:${rpc_port}" \
    >"${prefix}-official.log" 2>&1 &
  OFFICIAL_PID=$!
  sleep 2

  P2P_KILL_FLAG="$kill_flag" ./build/easytier-p2p-test \
    "$network" "${network}-secret" "$b_ip" \
    "udp://127.0.0.1:${official_port}" "$listen_b" "$a_ip" 75 "$STUN_URLS" \
    >"${prefix}-b.log" 2>&1 &
  B_PID=$!
  sleep 2
  P2P_KILL_FLAG="$kill_flag" ./build/easytier-p2p-test \
    "$network" "${network}-secret" "$a_ip" \
    "udp://127.0.0.1:${official_port}" "$listen_a" "$b_ip" 70 "$STUN_URLS" \
    >"${prefix}-a.log" 2>&1 &
  A_PID=$!

  wait_for_pattern "${prefix}-a.log" "\[p2p\] DIRECT" 45

  echo "==> 官方 route"
  "$CLI" -p "127.0.0.1:${rpc_port}" route >"${prefix}-route.txt" 2>&1 || true
  grep -E "10\.144\.152\.|DIRECT" "${prefix}-route.txt" || true
  echo "==> 官方 peer-center（应看到两个 Swift 节点互为 direct）"
  # peer-center 的数据由 period job 每 5~15s 更新；轮询到两个节点都出现。
  local a_id b_id
  a_id=$(grep -oE "^\[p2p\] started peer=[0-9]+" "${prefix}-a.log" | head -1 | cut -d= -f2 || true)
  b_id=$(grep -oE "^\[p2p\] started peer=[0-9]+" "${prefix}-b.log" | head -1 | cut -d= -f2 || true)
  for _ in $(seq 1 30); do
    "$CLI" -p "127.0.0.1:${rpc_port}" peer-center >"${prefix}-peer-center.txt" 2>&1 || true
    if grep -q "$a_id" "${prefix}-peer-center.txt" && grep -q "$b_id" "${prefix}-peer-center.txt"; then
      break
    fi
    sleep 1
  done
  cat "${prefix}-peer-center.txt"

  echo "==> 杀掉官方 relay，验证数据面仍通"
  touch "$kill_flag"
  kill "$OFFICIAL_PID" 2>/dev/null || true
  wait "$OFFICIAL_PID" 2>/dev/null || true
  OFFICIAL_PID=""

  A_STATUS=0
  wait "$A_PID" || A_STATUS=$?
  A_PID=""
  B_STATUS=0
  wait "$B_PID" 2>/dev/null || B_STATUS=$?
  B_PID=""

  echo "==> A 结果"
  grep -E "DIRECT|RELAY_DOWN|results|FAIL|OK|UDP 直连|打洞" "${prefix}-a.log" | tail -12 || true
  echo "==> B 结果"
  grep -E "DIRECT|RELAY_DOWN|results|FAIL|OK|UDP 直连|打洞" "${prefix}-b.log" | tail -12 || true

  [[ $A_STATUS -eq 0 ]] || { echo "FAIL: ${name} A 退出码 ${A_STATUS}" >&2; exit 1; }
  [[ $B_STATUS -eq 0 ]] || { echo "FAIL: ${name} B 退出码 ${B_STATUS}" >&2; exit 1; }
  grep -q "results: .*repliesAfterRelayDown=[1-9]" "${prefix}-a.log" \
    || { echo "FAIL: ${name} 断开 relay 后 A 没有回包" >&2; exit 1; }
  grep -q "results: .*repliesAfterRelayDown=[1-9]" "${prefix}-b.log" \
    || { echo "FAIL: ${name} 断开 relay 后 B 没有回包" >&2; exit 1; }
  grep -q "DIRECT peer=" "${prefix}-a.log" \
    || { echo "FAIL: ${name} A 没有看到 DIRECT" >&2; exit 1; }
  grep -q "DIRECT" "${prefix}-route.txt" \
    || { echo "FAIL: ${name} 官方 route 没有 DIRECT" >&2; exit 1; }
  if [[ "$name" == "punch" ]]; then
    grep -q "没有可用的 listener" "${prefix}-a.log" "${prefix}-b.log" \
      || { echo "FAIL: ${name} 没有记录 GetIpList 无候选（说明不是打洞路径）" >&2; exit 1; }
    if grep -q "UDP 直连成功" "${prefix}-a.log" "${prefix}-b.log"; then
      echo "FAIL: ${name} 意外走了 DirectConnector（双方都没有 listener）" >&2
      exit 1
    fi
    grep -q "打洞监听" "${prefix}-a.log" "${prefix}-b.log" \
      || { echo "FAIL: ${name} 没有创建打洞监听" >&2; exit 1; }
    grep -q "UDP 打洞（cone↔cone） 成功" "${prefix}-a.log" "${prefix}-b.log" \
      || { echo "FAIL: ${name} 没有打洞成功日志" >&2; exit 1; }
  else
    grep -q "UDP 直连成功" "${prefix}-a.log" "${prefix}-b.log" \
      || { echo "FAIL: ${name} 没有 DirectConnector 直连成功日志" >&2; exit 1; }
  fi
  grep -q "$b_id" "${prefix}-peer-center.txt" \
    || { echo "FAIL: ${name} peer-center 里没有 B(${b_id})" >&2; exit 1; }
  grep -q "$a_id" "${prefix}-peer-center.txt" \
    || { echo "FAIL: ${name} peer-center 里没有 A(${a_id})" >&2; exit 1; }
  echo "PASS: 场景 ${name}"
}


# 3) 打洞失败回退：两个节点都不监听、也不配 STUN → 只能中继。
#    断言日志明确写出回退原因，并且数据仍经 relay 互通（不静默）。
run_fallback_scenario() {
  local network="p2p-fallback"
  local prefix="/tmp/easytier-p2p-fallback"
  echo
  echo "============ 场景 fallback（无 STUN / 无 listener） ============"
  rm -f "${prefix}-a.log" "${prefix}-b.log" "${prefix}-official.log"
  "$CORE" --no-tun -i "10.144.151.1/24" -n 127.0.0.1/32 \
    --network-name "$network" --network-secret "${network}-secret" \
    -l "udp://127.0.0.1:21244" \
    --rpc-portal "127.0.0.1:15893" \
    >"${prefix}-official.log" 2>&1 &
  OFFICIAL_PID=$!
  sleep 2
  ./build/easytier-p2p-test "$network" "${network}-secret" "10.144.152.7" \
    "udp://127.0.0.1:21244" "-" "10.144.152.6" 30 "" >"${prefix}-b.log" 2>&1 &
  B_PID=$!
  sleep 2
  ./build/easytier-p2p-test "$network" "${network}-secret" "10.144.152.6" \
    "udp://127.0.0.1:21244" "-" "10.144.152.7" 25 "" >"${prefix}-a.log" 2>&1 &
  A_PID=$!
  A_STATUS=0
  wait "$A_PID" || A_STATUS=$?
  A_PID=""
  B_STATUS=0
  wait "$B_PID" 2>/dev/null || B_STATUS=$?
  B_PID=""
  kill "$OFFICIAL_PID" 2>/dev/null || true
  wait "$OFFICIAL_PID" 2>/dev/null || true
  OFFICIAL_PID=""

  grep -E "P2P|results|OK|FAIL" "${prefix}-a.log" | tail -12 || true
  [[ $A_STATUS -eq 0 && $B_STATUS -eq 0 ]] \
    || { echo "FAIL: fallback 场景节点退出码异常 A=${A_STATUS} B=${B_STATUS}" >&2; exit 1; }
  grep -q "未配置 STUN，跳过 UDP 打洞" "${prefix}-a.log" \
    || { echo "FAIL: fallback 场景没有记录 STUN 缺失原因" >&2; exit 1; }
  grep -q "回退中继转发" "${prefix}-a.log" \
    || { echo "FAIL: fallback 场景没有记录回退中继" >&2; exit 1; }
  grep -q "results: replies=[1-9]" "${prefix}-a.log" \
    || { echo "FAIL: fallback 场景经中继没有数据" >&2; exit 1; }
  echo "PASS: 场景 fallback"
}

# 1) 双方都监听 udp://：DirectConnector 直接建连。
run_scenario "direct" "p2p-direct" "10.144.152.2" "10.144.152.3" \
  "udp://0.0.0.0:23032" "udp://0.0.0.0:23033" 21242 15891

# 2) 双方都不监听：只能靠 UdpHolePunchRpc 打洞。
run_scenario "punch" "p2p-punch" "10.144.152.4" "10.144.152.5" \
  "-" "-" 21243 15892

# 3) 打洞不可用时显式回退中继（见上面的函数定义）。
run_fallback_scenario

echo
echo "PASS: EasyTier P2P 直连与 UDP 打洞均建立成功，断开官方 relay 后数据仍通。"
