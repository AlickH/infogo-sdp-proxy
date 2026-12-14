#!/bin/bash
# ShadowQuic JLS 0-RTT 自检：本机 Go JLS 服务端 + TCP echo。
#
# 覆盖：
#   1. 同一客户端进程连两次：第一次拿 NewSessionTicket（落盘到 session 目录），
#      第二次在握手完成前用 0-RTT 发出 CONNECT 请求与数据，服务端接受；
#   2. 服务端拒绝早数据：换一个「同一 ticket key、Allow0RTT=false」的服务端，
#      客户端复用同一张票恢复会话（resumed=1）但 0-RTT 被拒，数据按 1-RTT
#      重发且回显一致（不丢数据）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/shadowquic-zerortt-selftest"
mkdir -p "$D"

free_udp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
free_tcp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

QUIC_PORT="$(free_udp_port)"
ECHO_PORT="$(free_tcp_port)"
TICKET_KEY="$(python3 -c 'print("11" * 32)')"
STALE_TICKET_KEY="$(python3 -c 'print("22" * 32)')"
SESSION_ACCEPT="$D/session-accept"
SESSION_REJECT="$D/session-reject"
SESSION_STALE="$D/session-stale"
rm -rf "$SESSION_ACCEPT" "$SESSION_REJECT" "$SESSION_STALE"

echo "==> 编译 ShadowQuic 服务端与 Swift 客户端"
(cd Tools/ShadowQUICServer && go build -o "$D/server" .)
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
cat > "$D/bridge.h" <<'H'
#import "QUICTLSBridge.h"
H
swiftc -O -swift-version 5 -parse-as-library \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDP/SDPDialer.swift ne/Proxy/Sudoku/SudokuDialer.swift ne/Proxy/Sudoku/SudokuTunnel.swift ne/Proxy/Sudoku/SudokuMultiplex.swift \
    ne/Proxy/Sudoku/SudokuUDP.swift \
    ne/Proxy/Sudoku/SudokuEd25519.swift ne/Proxy/Mieru/MieruDialer.swift ne/Proxy/Mieru/MieruLowEntropy.swift \
    ne/Proxy/Mieru/MieruTrafficPattern.swift ne/Proxy/Mieru/MieruUDPTransport.swift ne/Proxy/Mieru/MieruPacketUnderlay.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift ne/Proxy/SwiftQUIC/QUICJLSHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    ne/Proxy/ShadowQUIC/ShadowQUICClient.swift ne/Proxy/ShadowQUIC/ShadowQUICDialer.swift \
    ne/Proxy/ShadowQUIC/ShadowQUICUDPTransport.swift \
    Tools/ShadowQUICZeroRTTTest.swift "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

SERVER_PID=""
start_server() {
    local log="$1" port="$2" allow="$3" key="${4:-$TICKET_KEY}"
    stop_server
    "$D/server" -addr "127.0.0.1:$port" -echo "127.0.0.1:$ECHO_PORT" \
        -user alice -pass s3cret -allow-0rtt="$allow" \
        -ticket-key "$key" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 200); do
        grep -q READY "$log" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "服务端启动失败" >&2
    cat "$log" >&2
    exit 1
}
stop_server() {
    [ -n "$SERVER_PID" ] || return 0
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}
trap stop_server EXIT

run_probe() {
    local phase="$1" expect="$2" log="$3" dir="$4"
    FLAME_SHADOWQUIC_SESSION_DIR="$dir" \
    SQ_PHASE="$phase" SQ_EXPECT_EARLY="$expect" \
        "$D/probe" 127.0.0.1 "$QUIC_PORT" alice s3cret \
        127.0.0.1 "$ECHO_PORT" 8192 | tee "$log"
}

echo "==> 0-RTT 接受：同一客户端两次连接（第一次 seed，第二次 0-RTT）"
start_server "$D/server-accept.log" "$QUIC_PORT" true
run_probe both accept "$D/accept.log" "$SESSION_ACCEPT"
grep -q "RESUME resumed=1 offered=1 accepted=1 rejected=0" "$D/accept.log" || {
    echo "FAIL 客户端没有报告 0-RTT 被接受" >&2
    exit 1
}
grep -Eq "0rtt=true" "$D/server-accept.log" || {
    echo "FAIL 服务端日志没有确认使用 0-RTT" >&2
    cat "$D/server-accept.log" >&2
    exit 1
}
CACHE_FILES=$(find "$SESSION_ACCEPT" -name '*.json' | wc -l | tr -d ' ')
[ "$CACHE_FILES" -ge 1 ] || {
    echo "FAIL session ticket 没有落盘（$SESSION_ACCEPT）" >&2
    exit 1
}
echo "PASS 0-RTT 接受（ticket 落盘文件 $CACHE_FILES 个，服务端 0rtt=true）"

echo "==> 0-RTT 拒绝：同一 ticket key 的新服务端 Allow0RTT=false"
stop_server
start_server "$D/server-seed2.log" "$QUIC_PORT" true
run_probe seed "" "$D/seed-reject.log" "$SESSION_REJECT"
stop_server
start_server "$D/server-reject.log" "$QUIC_PORT" false
run_probe resume reject "$D/reject.log" "$SESSION_REJECT"
grep -q "RESUME resumed=1 offered=1 accepted=0 rejected=1" "$D/reject.log" || {
    echo "FAIL 客户端没有报告「恢复会话但拒绝 0-RTT」" >&2
    exit 1
}
grep -Eq "0rtt=false resumed=true" "$D/server-reject.log" || {
    echo "FAIL 服务端日志不是 resumed=true 0rtt=false" >&2
    cat "$D/server-reject.log" >&2
    exit 1
}
echo "PASS 0-RTT 拒绝后回退 1-RTT，数据回显一致（未丢失）"

echo "==> 0-RTT 拒绝（ticket key 不可用）：完整握手 + 1-RTT 重发"
stop_server
start_server "$D/server-seed3.log" "$QUIC_PORT" true
run_probe seed "" "$D/seed-stale.log" "$SESSION_STALE"
stop_server
start_server "$D/server-stale.log" "$QUIC_PORT" true "$STALE_TICKET_KEY"
run_probe resume reject-noresume "$D/stale.log" "$SESSION_STALE"
grep -q "RESUME resumed=0 offered=1 accepted=0 rejected=1" "$D/stale.log" || {
    echo "FAIL 客户端没有报告「PSK 不可用、早数据被拒」" >&2
    exit 1
}
grep -Eq "0rtt=false resumed=false" "$D/server-stale.log" || {
    echo "FAIL 换 ticket key 后服务端日志不是完整握手" >&2
    cat "$D/server-stale.log" >&2
    exit 1
}
echo "PASS PSK 不可用时回退完整握手，0-RTT 数据按 1-RTT 重发且回显一致"

grep -E "CONN|STREAM" "$D/server-accept.log" | head -6
grep -E "CONN|STREAM" "$D/server-reject.log" | head -6
echo "PASS shadowquic JLS 0-RTT（接受/拒绝回退）"
