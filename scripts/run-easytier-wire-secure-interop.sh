#!/bin/bash
# EasyTier 官方 secure mode（Noise_XX）线级互通验收。
#
# 需要：
#   - 官方 easytier-core 2.6.x（推荐 2.6.4）在 PATH 里，或用
#     EASYTIER_CORE=/path/to/easytier-core 指定
#   - 本机可用 tcp 端口：官方 21220，Swift 节点 23002/23003
#
# 流程：
#   1. 编译 Tools/EasyTierWireInteropTest.swift + Vendor/SpotierCore 为 CLI
#   2. 起官方节点：--secure-mode，tcp://127.0.0.1:21220
#   3. 起两个 Swift 节点（都 secure mode）：B 连官方，A 同时连官方与 B
#   4. A 向 B 发 ICMP Echo 与 UDP:9999，断言双向都通
#   5. 官方 easytier-cli route 里 A/B 都是 DIRECT
#   6. 负向：错误 network secret、空 secret 必须被拒绝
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

NETWORK="wire-secure"
SECRET="wire-secure-secret"
OFFICIAL_PORT=21220
A_PORT=23002
B_PORT=23003
A_IP=10.144.144.2
B_IP=10.144.144.3

echo "==> 编译 Swift wire 互通工具"
swiftc -O -swift-version 5 -parse-as-library \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/EasyTierWireInteropTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/easytier-wire-interop

cleanup() {
  [[ -n "${CORE_PID:-}" ]] && kill "$CORE_PID" 2>/dev/null || true
  pkill -f "build/easytier-wire-interop wire-secure" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 起官方 secure mode 节点 $CORE"
"$CORE" --no-tun -i 10.144.144.1/24 -n 127.0.0.1/32 \
  --network-name "$NETWORK" --network-secret "$SECRET" --secure-mode \
  -l tcp://127.0.0.1:$OFFICIAL_PORT >/tmp/easytier-wire-secure-official.log 2>&1 &
CORE_PID=$!
sleep 2

echo "==> 起 Swift 节点 B（${B_IP}，secure mode）"
./build/easytier-wire-interop "$NETWORK" "$SECRET" "$B_IP" \
  tcp://127.0.0.1:$OFFICIAL_PORT $B_PORT "" 30 secure \
  >/tmp/easytier-wire-secure-b.log 2>&1 &
B_PID=$!
sleep 2

echo "==> 起 Swift 节点 A（${A_IP}，secure mode），A 直连 B 并连官方"
set +e
./build/easytier-wire-interop "$NETWORK" "$SECRET" "$A_IP" \
  "tcp://127.0.0.1:$OFFICIAL_PORT,tcp://127.0.0.1:$B_PORT" $A_PORT "$B_IP" 12 secure \
  >/tmp/easytier-wire-secure-a.log 2>&1 &
A_PID=$!
sleep 9

echo
echo "==> 官方节点看到的路由（A/B 在线，secure mode）"
if [[ -n "$CLI" && -x "$CLI" ]]; then
  "$CLI" route 2>&1 | tee /tmp/easytier-wire-secure-routes.txt || true
fi

wait "$A_PID"
A_STATUS=$?
set -e
wait "$B_PID" 2>/dev/null || true

echo
echo "==> A 侧结果"
grep -E "ICMP echo reply|UDP service reply|results|FAIL|OK|secure mode 握手完成" \
  /tmp/easytier-wire-secure-a.log || true
echo "==> B 侧结果"
grep -E "answered|secure mode 入站握手完成" /tmp/easytier-wire-secure-b.log || true

if [[ $A_STATUS -ne 0 ]]; then
  echo "FAIL: A 节点未拿到 ICMP/UDP 回包（日志 /tmp/easytier-wire-secure-a.log）" >&2
  exit 1
fi
if ! grep -q "secure mode 握手完成" /tmp/easytier-wire-secure-a.log; then
  echo "FAIL: A 没有完成 Noise 握手（日志 /tmp/easytier-wire-secure-a.log）" >&2
  exit 1
fi
if ! grep -q "secure mode 入站握手完成" /tmp/easytier-wire-secure-b.log; then
  echo "FAIL: B 没有完成 Noise 入站握手（日志 /tmp/easytier-wire-secure-b.log）" >&2
  exit 1
fi
if [[ -s /tmp/easytier-wire-secure-routes.txt ]] \
  && ! grep -q "DIRECT" /tmp/easytier-wire-secure-routes.txt; then
  echo "FAIL: 官方 route 里没有 DIRECT 路由" >&2
  exit 1
fi

echo
echo "==> 负向 1：错误 network secret 必须被拒绝"
set +e
./build/easytier-wire-interop "$NETWORK" "wrong-secret" 10.144.144.8 \
  tcp://127.0.0.1:$OFFICIAL_PORT 23008 "" 3 secure \
  >/tmp/easytier-wire-secure-badsecret.log 2>&1
BAD_STATUS=$?
set -e
if grep -qE "secure mode 握手完成" /tmp/easytier-wire-secure-badsecret.log; then
  echo "FAIL: 错误 secret 竟然握手成功" >&2
  exit 1
fi
if ! grep -q "network secret proof 校验失败" /tmp/easytier-wire-secure-badsecret.log; then
  echo "FAIL: 错误 secret 没有出现 proof 校验失败（日志 /tmp/easytier-wire-secure-badsecret.log）" >&2
  exit 1
fi
grep -m1 "network secret proof 校验失败" /tmp/easytier-wire-secure-badsecret.log
echo "    exit=${BAD_STATUS}（工具只验证日志，不把拨号失败当退出码）"

echo "==> 负向 2：缺少 credential/secret 必须被拒绝"
set +e
./build/easytier-wire-interop "$NETWORK" "" 10.144.144.9 \
  tcp://127.0.0.1:$OFFICIAL_PORT 23009 "" 2 secure \
  >/tmp/easytier-wire-secure-nosecret.log 2>&1
NONE_STATUS=$?
set -e
if grep -q "secure mode 握手完成" /tmp/easytier-wire-secure-nosecret.log; then
  echo "FAIL: 无 secret 竟然握手成功" >&2
  exit 1
fi
if ! grep -q "secure mode 需要 network secret" /tmp/easytier-wire-secure-nosecret.log; then
  echo "FAIL: 无 secret 没有出现拒绝原因（日志 /tmp/easytier-wire-secure-nosecret.log）" >&2
  exit 1
fi
grep -m1 "secure mode 需要 network secret" /tmp/easytier-wire-secure-nosecret.log
echo "    exit=${NONE_STATUS}（工具只验证日志，不把拨号失败当退出码）"

kill "$CORE_PID" 2>/dev/null || true
CORE_PID=""

echo
echo "PASS: 官方 easytier-core secure mode 与两个 Swift Secure 节点完成 Noise_XX 互通，"
echo "      双向 ICMP/UDP 服务可用，错误/缺失 secret 均被拒绝"
