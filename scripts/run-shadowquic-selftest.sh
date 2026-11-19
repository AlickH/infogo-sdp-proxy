#!/bin/bash
# ShadowQuic 原生客户端自检：本机 Go jls 服务端（JLS + QUIC）+ TCP 回显。
#
# 覆盖：JLS ClientHello/ServerHello 双向认证、QUIC 握手、ShadowQuic 命令字
# 0x01 + SOCKS5 地址、流双向传输、半关闭（FIN）、64KB 与 1MB 回显；
# 另用错误口令确认 JLS 认证失败时握手被服务端拒绝。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/shadowquic-tcp-selftest"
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
LOG="$D/server.log"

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
    Tools/ShadowQUICClientTest.swift "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

"$D/server" -addr "127.0.0.1:$QUIC_PORT" -echo "127.0.0.1:$ECHO_PORT" \
    -user alice -pass s3cret > "$LOG" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 200); do
    grep -q READY "$LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$LOG" || { echo "服务端启动失败" >&2; cat "$LOG" >&2; exit 1; }

echo "==> JLS + TCP 64KB"
"$D/probe" 127.0.0.1 "$QUIC_PORT" alice s3cret 127.0.0.1 "$ECHO_PORT" 65536
echo "==> JLS + TCP 1MB"
"$D/probe" 127.0.0.1 "$QUIC_PORT" alice s3cret 127.0.0.1 "$ECHO_PORT" 1048576 \
    | tee "$D/newreno.log"

echo "==> Brutal（up=20 Mbps / down=100 Mbps）"
SQ_UP="20 Mbps" SQ_DOWN="100 Mbps" \
    "$D/probe" 127.0.0.1 "$QUIC_PORT" alice s3cret 127.0.0.1 "$ECHO_PORT" 1048576 \
    | tee "$D/brutal.log"
if ! grep -q "cc=brutal" "$D/brutal.log"; then
    echo "FAIL Brutal 连接没有使用 cc=brutal" >&2
    cat "$D/brutal.log" >&2
    exit 1
fi
PACING=$(sed -n 's/.*pacing_rate=\([0-9][0-9]*\).*/\1/p' "$D/brutal.log" | head -1)
BRUTAL_ELAPSED=$(sed -n 's/.*elapsed=\([0-9][0-9.]*\).*/\1/p' "$D/brutal.log" | head -1)
NEWRENO_ELAPSED=$(sed -n 's/.*elapsed=\([0-9][0-9.]*\).*/\1/p' "$D/newreno.log" | head -1)
if [ "$PACING" != "2500000" ]; then
    echo "FAIL brutal pacing_rate=$PACING，期望 2500000 B/s（20 Mbps）" >&2
    exit 1
fi
python3 - "$BRUTAL_ELAPSED" "$NEWRENO_ELAPSED" <<'PY'
import sys
brutal, newreno = float(sys.argv[1]), float(sys.argv[2])
rate = 1048576 / brutal
print("Brutal 1MB elapsed=%.3fs 实测 %.2f MiB/s（pacing 目标 2.50 MB/s）；"
      "NewReno 同载荷 %.3fs" % (brutal, rate / 1048576, newreno))
# 允许握手/尾部 ACK 的固定开销，但必须明显被 20 Mbps pacing 限制住。
if brutal < 0.35:
    sys.exit("FAIL Brutal 1MB 用时 %.3fs，低于 20 Mbps 的理论下限（pacing 未生效）" % brutal)
if brutal > 2.0:
    sys.exit("FAIL Brutal 1MB 用时 %.3fs，pacing 速率明显低于配置" % brutal)
if newreno >= brutal:
    sys.exit("FAIL NewReno（%.3fs）没有快于 Brutal（%.3fs），配置未生效" % (newreno, brutal))
PY

if ! grep -q 'CONN jls=2 user="alice"' "$LOG"; then
    echo "FAIL 服务端没有把连接标记为 JLS 已认证" >&2
    cat "$LOG" >&2
    exit 1
fi
grep -E "CONN|STREAM" "$LOG" | head -5

echo "==> 错误口令必须被 JLS 拒绝"
if "$D/probe" 127.0.0.1 "$QUIC_PORT" alice wrong-password \
      127.0.0.1 "$ECHO_PORT" 64 > "$D/wrong-password.log" 2>&1; then
    echo "FAIL 错误口令仍然握手成功" >&2
    exit 1
fi
echo "PASS shadowquic JLS + TCP 64KB/1MB 回显，错误口令被拒（预期失败：$(head -1 "$D/wrong-password.log")）"
