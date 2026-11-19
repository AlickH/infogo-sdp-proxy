#!/bin/bash
# ShadowQuic UDP 自检：本机 Go JLS 服务端（JLS + QUIC）+ UDP/TCP echo。
#
# 覆盖：CommandAssociateStream（0x04）控制流「地址 + u16 id」映射、
# 客户端单向流 u16 len + payload、服务端单向流下行按 id 分发，
# 以及 TCP connect 回归。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/shadowquic-udp-selftest"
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
UDP_ECHO_PORT="$(free_udp_port)"
TCP_ECHO_PORT="$(free_tcp_port)"
RELAY_PORT="$(free_udp_port)"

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
    Tools/ShadowQUICUDPTest.swift "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

"$D/server" -addr "127.0.0.1:$QUIC_PORT" -echo "127.0.0.1:$TCP_ECHO_PORT" \
    -udp-echo "127.0.0.1:$UDP_ECHO_PORT" -user alice -pass s3cret \
    > "$D/server.log" 2>&1 &
SERVER_PID=$!

# UDP 中继：统计客户端在空闲窗口内发出的 QUIC 数据报（明文不可见，但
# keep-alive PING 会以周期性 UDP 包出现）。
RELAY_LOG="$D/relay.log"
rm -f "$RELAY_LOG"
cat > "$D/relay.py" <<'RELAY_PY'
import select, socket, sys, time
listen = int(sys.argv[1])
target = ("127.0.0.1", int(sys.argv[2]))
log = open(sys.argv[3], "a", buffering=1)
cs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
cs.bind(("127.0.0.1", listen))
ss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ss.bind(("127.0.0.1", 0))
client = None
print("ready", flush=True)
while True:
    r, _, _ = select.select([cs, ss], [], [], 1.0)
    if cs in r:
        data, addr = cs.recvfrom(65535)
        client = addr
        ss.sendto(data, target)
        log.write("%.6f client %d\n" % (time.time(), len(data)))
    if ss in r:
        data, _ = ss.recvfrom(65535)
        if client:
            cs.sendto(data, client)
            log.write("%.6f server %d\n" % (time.time(), len(data)))
RELAY_PY
python3 "$D/relay.py" "$RELAY_PORT" "$QUIC_PORT" "$RELAY_LOG" > "$D/relay.out" 2>&1 &
RELAY_PID=$!
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 200); do
    grep -q READY "$D/server.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/server.log" || { echo "服务端启动失败" >&2; cat "$D/server.log" >&2; exit 1; }
for _ in $(seq 1 100); do
    grep -q ready "$D/relay.out" 2>/dev/null && break
    sleep 0.05
done
grep -q ready "$D/relay.out" || { echo "中继启动失败" >&2; cat "$D/relay.out" >&2; exit 1; }

run_probe() {
    local label="$1" keepalive="$2" idle="${3:-3000}"
    local out="$D/$label.probe.log"
    echo "==> shadowquic ${label}（quic=$RELAY_PORT udp=$UDP_ECHO_PORT tcp=${TCP_ECHO_PORT}）"
    SQ_PORT="$RELAY_PORT" SQ_UDP_TARGET_PORT="$UDP_ECHO_PORT" \
    SQ_TCP_TARGET_PORT="$TCP_ECHO_PORT" SQ_USER=alice SQ_PASS=s3cret \
    SQ_KEEP_ALIVE_MS="$keepalive" SQ_IDLE_MS="$idle" "$D/probe" | tee "$out"
    if ! grep -q "UDPSTREAM" "$D/server.log"; then
        echo "FAIL 服务端没有收到 UDP 关联流" >&2
        tail -20 "$D/server.log" >&2
        exit 1
    fi
}

idle_packets() {
    local out="$1"
    local begin end
    begin=$(awk '/IDLE_BEGIN/{print $2}' "$out")
    end=$(awk '/IDLE_END/{print $2}' "$out")
    [ -n "$begin" ] && [ -n "$end" ] || { echo 0; return; }
    awk -v b="$begin" -v e="$end" '$2=="client" && $1>=b && $1<=e' "$RELAY_LOG" | wc -l | tr -d ' '
}

run_probe "keepalive-off" "0"
OFF_COUNT=$(idle_packets "$D/keepalive-off.probe.log")
run_probe "keepalive-500ms" "500"
ON_COUNT=$(idle_packets "$D/keepalive-500ms.probe.log")

echo "空闲 3s 内客户端 UDP 包：keepalive-off=$OFF_COUNT keepalive-500ms=${ON_COUNT}"
if [ "$OFF_COUNT" -gt 1 ]; then
    echo "FAIL 关闭 keep-alive 时不应有周期性发包（${OFF_COUNT}）" >&2
    exit 1
fi
if [ "$ON_COUNT" -lt 3 ]; then
    echo "FAIL keep-alive=500ms 时 3s 内应至少 3 个包（实际 ${ON_COUNT}）" >&2
    exit 1
fi

# Brutal：up=8 Mbps（1,000,000 B/s），持续 32 × 8192B，用本机 UDP 中继
# 的收发日志核对实际 pacing 吞吐，而不是只看客户端自报。
echo "==> shadowquic Brutal UDP 吞吐（up=8 Mbps）"
SQ_UP="8 Mbps" SQ_DOWN="64 Mbps" SQ_BULK_COUNT=32 \
    run_probe "brutal-8mbps" "0" "0"
BULK_LOG="$D/brutal-8mbps.probe.log"
if ! grep -q "cc=brutal" "$BULK_LOG"; then
    echo "FAIL Brutal UDP 连接没有使用 cc=brutal" >&2
    cat "$BULK_LOG" >&2
    exit 1
fi
if ! grep -q "pacing_rate=1000000" "$BULK_LOG"; then
    echo "FAIL Brutal pacing_rate 不是 1000000 B/s（8 Mbps）" >&2
    grep UDPSTATS "$BULK_LOG" >&2
    exit 1
fi
BULK_BEGIN=$(awk '/BULK_BEGIN/{print $2}' "$BULK_LOG")
BULK_END=$(awk '/BULK_END/{print $2}' "$BULK_LOG")
python3 - "$RELAY_LOG" "$BULK_BEGIN" "$BULK_END" <<'PY'
import sys
path, begin, end = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
total = 0
for line in open(path):
    parts = line.split()
    if len(parts) != 3:
        continue
    timestamp, side, length = float(parts[0]), parts[1], int(parts[2])
    if side == "client" and begin <= timestamp <= end:
        total += length
seconds = end - begin
rate = total / seconds if seconds > 0 else 0
print("中继统计：窗口 %.3fs 客户端字节 %d，速率 %.3f MiB/s（目标 0.95 MiB/s）"
      % (seconds, total, rate / (1024 * 1024)))
if seconds < 0.2:
    sys.exit("FAIL Brutal 窗口 %.3fs 太短，pacing 没有生效" % seconds)
if not (0.70 <= rate / (1024 * 1024) <= 1.35):
    sys.exit("FAIL 中继实测 %.3f MiB/s 偏离 8 Mbps 配置" % (rate / (1024 * 1024)))
PY

grep -E "CONN|STREAM|UDPMAP|UDPSTREAM" "$D/server.log" | head -8
echo "PASS shadowquic UDP associate + keep-alive + Brutal + TCP 回归"
