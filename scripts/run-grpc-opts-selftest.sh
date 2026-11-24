#!/bin/bash
# gRPC 传输选项自检：`grpc-user-agent` / `ping-interval` / 未实现的连接池参数拒绝。
#
# 组成：
#   - 服务端：Tools/GrpcOptsServer（Go 写的最小 h2c 服务端，只用标准库）：
#       * 解 HPACK 字面量头，打印并回显 `user-agent`；
#       * 回显收到的 gRPC Hunk{data}；
#       * PING 计数 + ACK；`-ping-visible` 把 PING 事件作为数据消息发回；
#         `-no-ack` 不回 ACK（验证客户端 ping 超时断流）。
#   - 客户端：Tools/TransportOptsSelfTest（链接 ne/Proxy 的真实 GRPCTransport /
#     TransportLayer 与 ProfileYAML），YAML → Profile.maps → 线上 HTTP/2 头。
#
# 覆盖：
#   1) `grpc-opts.grpc-user-agent` 与平铺 `grpc-user-agent` 都能覆盖 HTTP/2
#      User-Agent（服务端实测收到的值）；
#   2) `ping-interval`：空闲时发 HTTP/2 PING（服务端计数，不多发），收到 ACK；
#   3) 负向：服务端不回 PING ACK 时，客户端明确断流报错（约 15 秒）；
#   4) 未实现：`max-connections`/`min-streams`/`max-streams` 在 supports()/建连
#      阶段明确拒绝，不静默按单流跑。
#
# 依赖：go 工具链（只用标准库，离线可编译）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/ws-grpc"

mkdir -p "$WORK"

# JLS.swift（VLESS/Trojan 的 jls-opts）用 QUICTLSBridge 的 AES-256-GCM。
FW="$SELFTEST_TRANSPORT_FW"
cat > "$WORK/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$WORK/QUICTLSBridge.o"

PY="${PYTHON:-python3}"
command -v go >/dev/null 2>&1 || { echo "缺少 go 工具链（编译 h2c 服务端）" >&2; exit 1; }

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

VLESS_SOURCE="${VLESS_SOURCE:-ne/Proxy/VLESS/VLESSDialer.swift}"
echo "==> 编译传输层探针（ne/Proxy 真实实现 + ProfileYAML）"
swiftc -swift-version 6 -O -strict-concurrency=minimal -suppress-warnings \
    -import-objc-header "$WORK/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SingMux.swift \
    "$VLESS_SOURCE" \
    ne/Proxy/VMess/VMessCrypto.swift ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    macapp/Core/Profile.swift macapp/Core/ProfileYAML.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/TransportOptsSelfTest/Support.swift Tools/TransportOptsSelfTest/main.swift \
    "$WORK/QUICTLSBridge.o" -F "$FW" -framework SDPTransport -framework Network -framework Foundation -framework Security \
    -Xlinker -rpath -Xlinker "$FW" -lc++ -o "$WORK/transport-opts-selftest"
PROBE="$WORK/transport-opts-selftest"

echo "==> 编译 Go h2c 服务端（仅标准库）"
(cd Tools/GrpcOptsServer && GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off \
    go build -o "$WORK/grpc-opts-server" .)
SERVER="$WORK/grpc-opts-server"

ECHO_PORT=$(free_port)
NORMAL_PORT=$(free_port)
NOACK_PORT=$(free_port)
rm -f "$WORK/grpc-normal.log" "$WORK/grpc-noack.log"

echo "==> 启动 h2c 服务端 normal=:${NORMAL_PORT}（ping-visible）no-ack=:$NOACK_PORT"
"$SERVER" -listen "127.0.0.1:$NORMAL_PORT" -ping-visible \
    > "$WORK/grpc-normal.log" 2>&1 &
PIDS="$PIDS $!"
"$SERVER" -listen "127.0.0.1:$NOACK_PORT" -no-ack \
    > "$WORK/grpc-noack.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$WORK/grpc-normal.log" 2>/dev/null && \
        grep -q READY "$WORK/grpc-noack.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$WORK/grpc-normal.log" || { echo "h2c 服务端(normal) 启动失败"; cat "$WORK/grpc-normal.log"; exit 1; }
grep -q READY "$WORK/grpc-noack.log" || { echo "h2c 服务端(no-ack) 启动失败"; cat "$WORK/grpc-noack.log"; exit 1; }

echo "==> 生成 YAML（grpc-opts 两种写法 + ping + 连接池参数）"
PROFILE="$WORK/grpc-opts.yaml"
cat > "$PROFILE" <<YAML
proxies:
  - name: grpc-nested-ua
    type: vmess
    server: 127.0.0.1
    port: $NORMAL_PORT
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    grpc-opts:
      grpc-service-name: NestedService
      grpc-user-agent: "probe-agent/2.1"
    expected-user-agent: "probe-agent/2.1"
  - name: grpc-flat-ua
    type: vless
    server: 127.0.0.1
    port: $NORMAL_PORT
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    grpc-user-agent: "flat-agent/1.0"
    expected-user-agent: "flat-agent/1.0"
  - name: grpc-ping
    type: vmess
    server: 127.0.0.1
    port: $NORMAL_PORT
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    grpc-opts:
      grpc-service-name: PingService
      grpc-user-agent: "ping-probe/1.0"
      ping-interval: 1
    expected-user-agent: "ping-probe/1.0"
  - name: grpc-ping-noack
    type: vmess
    server: 127.0.0.1
    port: $NOACK_PORT
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    grpc-opts:
      grpc-service-name: NoAckService
      ping-interval: 1
    expected-user-agent: "grpc-swift/1.0"
  - name: grpc-bad-ua
    type: vmess
    server: 127.0.0.1
    port: $NORMAL_PORT
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    grpc-opts:
      grpc-user-agent: "real-agent/3.0"
    expected-user-agent: "wrong-agent/9.9"
  - name: grpc-pool-invalid
    type: vmess
    server: 127.0.0.1
    port: $NORMAL_PORT
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: grpc
    grpc-opts:
      max-connections: -1
    expected-user-agent: "grpc-swift/1.0"
YAML

FAIL=0
pass() { echo "PASS $*"; }
record_fail() { echo "FAIL $*"; FAIL=1; }

echo ""
echo "--- static：gun 连接池参数合法值支持 / 非法值拒绝"
SUPPORTS_OUT="$("$PROBE" supports 2>&1)"
echo "$SUPPORTS_OUT" | grep -q "^PASS vmess grpc max-connections=4 → 支持（连接池）" \
    && pass "vmess supports() 接受合法 max-connections" \
    || record_fail "vmess supports() 未接受合法 max-connections"
echo "$SUPPORTS_OUT" | grep -q "^PASS vless grpc min-streams=2 → 支持（连接池）" \
    && pass "vless supports() 接受合法 min-streams" \
    || record_fail "vless supports() 未接受合法 min-streams"
echo "$SUPPORTS_OUT" | grep -q "^PASS vless grpc max-streams=8 → 支持（连接池）" \
    && pass "vless supports() 接受合法 max-streams" \
    || record_fail "vless supports() 未接受合法 max-streams"
echo "$SUPPORTS_OUT" | grep -q "^PASS vmess grpc max-connections=0 → 支持（视为未设）" \
    && pass "vmess supports() 接受 max-connections=0（视为未设）" \
    || record_fail "vmess supports() 未接受 max-connections=0"
echo "$SUPPORTS_OUT" | grep -q "^PASS vmess grpc max-connections=-1 → 拒绝" \
    && pass "vmess supports() 拒绝 max-connections=-1" \
    || record_fail "vmess supports() 未拒绝 max-connections=-1"
echo "$SUPPORTS_OUT" | grep -q "^PASS vmess grpc min-streams=3 > max-streams=2 → 拒绝" \
    && pass "vmess supports() 拒绝 min-streams > max-streams" \
    || record_fail "vmess supports() 未拒绝 min-streams > max-streams"
if echo "$SUPPORTS_OUT" | grep -q "^FAIL"; then
    echo "FAIL supports() 矩阵有失败项："
    echo "$SUPPORTS_OUT" | grep "^FAIL"
    FAIL=1
fi

echo ""
echo "--- 正向：grpc-opts 内 / 平铺 grpc-user-agent 覆盖 HTTP/2 User-Agent"
if "$PROBE" grpc "$PROFILE" grpc-nested-ua 1200 2>&1 | tee "$WORK/grpc-ua-nested.out"; then
    pass "grpc-opts.grpc-user-agent 端到端回显 + 服务端读到期望 UA"
else
    record_fail "grpc-opts.grpc-user-agent 用例失败"
fi
if "$PROBE" grpc "$PROFILE" grpc-flat-ua 8192 2>&1 | tee "$WORK/grpc-ua-flat.out"; then
    pass "平铺 grpc-user-agent 端到端回显 + 服务端读到期望 UA"
else
    record_fail "平铺 grpc-user-agent 用例失败"
fi

echo ""
echo "--- ping-interval：空闲时发 PING（服务端计数）且不影响数据回显"
if "$PROBE" grpc-ping "$PROFILE" grpc-ping 1200 2>&1 | tee "$WORK/grpc-ping.out"; then
    pass "空闲时发出 HTTP/2 PING，PING 之后数据回显一致"
else
    record_fail "ping-interval 正向用例失败"
fi
PING_COUNT=$(grep -c "^PING " "$WORK/grpc-normal.log" || true)
[ "$PING_COUNT" -eq 1 ] && pass "normal 服务端只看到 1 次 PING（数据活跃时不发）" \
    || record_fail "normal 服务端 PING 次数 ${PING_COUNT} != 1"

echo ""
echo "--- 负向：服务端不回 PING ACK 必须明确断流（约 15 秒）"
if "$PROBE" grpc-ping-timeout "$PROFILE" grpc-ping-noack 25 2>&1 | tee "$WORK/grpc-ping-timeout.out"; then
    pass "ping 无 ACK 时客户端明确报错断流"
else
    record_fail "ping 超时负向用例失败"
fi
grep -q "gRPC 健康检查失败" "$WORK/grpc-ping-timeout.out" \
    && pass "错误信息明确指向 PING/健康检查" \
    || record_fail "错误信息没有明确说明 ping 超时"

echo ""
echo "--- 负向：expected UA 不符时探针必须失败（确认 UA 断言不是空跑）"
if "$PROBE" grpc "$PROFILE" grpc-bad-ua 64 > "$WORK/grpc-bad-ua.out" 2>&1; then
    record_fail "UA 不符的用例竟然通过"
else
    pass "UA 断言失败路径有效"
fi

echo ""
echo "--- 负向：非法连接池参数在 supports()/建连阶段必须明确拒绝"
if "$PROBE" grpc "$PROFILE" grpc-pool-invalid 64 > "$WORK/grpc-pool.out" 2>&1; then
    record_fail "max-connections=-1 的节点竟然连上了"
else
    grep -q "max-connections 不能为负" "$WORK/grpc-pool.out" \
        && pass "max-connections=-1 被明确拒绝（不能为负）" \
        || record_fail "拒绝信息没有点出 max-connections 不能为负"
fi

echo ""
echo "--- 服务端日志证据"
grep -E 'REQUEST path=/NestedService/Tun user-agent="probe-agent/2.1"' "$WORK/grpc-normal.log" >/dev/null \
    && pass "服务端日志：/NestedService/Tun 收到 user-agent=probe-agent/2.1" \
    || record_fail "服务端日志里没有 NestedService 的 user-agent"
grep -E 'REQUEST path=/GunService/Tun user-agent="flat-agent/1.0"' "$WORK/grpc-normal.log" >/dev/null \
    && pass "服务端日志：默认 GunService path + 平铺 user-agent=flat-agent/1.0" \
    || record_fail "服务端日志里没有平铺 user-agent"
grep -q "^DATA 1200" "$WORK/grpc-normal.log" \
    && pass "服务端日志：收到 1200B gRPC 消息" \
    || record_fail "服务端没有收到 1200B 数据"
grep -q "^PING 1" "$WORK/grpc-noack.log" \
    && pass "no-ack 服务端日志：确实收到了客户端的 PING" \
    || record_fail "no-ack 服务端没有收到 PING"

echo ""
echo "--- gun 连接池：合法参数由 scripts/run-grpc-pool-selftest.sh 做端到端验证；"
echo "--- 本脚本只验证默认（无 pool 参数）路径与非法参数拒绝。"

if [ "$FAIL" -ne 0 ]; then
    echo ""
    echo "FAIL gRPC 传输选项自检"
    exit 1
fi
echo ""
echo "PASS gRPC 传输选项（user-agent ×2 写法 × ping/无 ACK 超时 × 连接池参数明确拒绝）"
