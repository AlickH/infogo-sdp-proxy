#!/bin/bash
# ShadowQuic 原生客户端自检：本机 Go jls 服务端（JLS + QUIC）+ TCP 回显。
#
# 覆盖：JLS ClientHello/ServerHello 双向认证、QUIC 握手、ShadowQuic 命令字
# 0x01 + SOCKS5 地址、流双向传输、半关闭（FIN）、64KB 与 1MB 回显；
# 另用错误口令确认 JLS 认证失败时握手被服务端拒绝。
set -euo pipefail
cd "$(dirname "$0")/.."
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
    -Ine/Proxy/SwiftQUIC -I"$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
cat > "$D/bridge.h" <<'H'
#import "QUICTLSBridge.h"
H
swiftc -O -swift-version 5 -parse-as-library \
    -import-objc-header "$D/bridge.h" \
    -I ne/Proxy/SwiftQUIC \
    ne/Proxy/ProxyStream.swift \
    ne/Merged/Diag.swift ne/Merged/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDPDialer.swift ne/Proxy/SudokuTunnel.swift ne/Proxy/SudokuMultiplex.swift \
    ne/Proxy/SudokuEd25519.swift ne/Proxy/MieruLowEntropy.swift \
    ne/Proxy/MieruTrafficPattern.swift ne/Proxy/MieruUDPTransport.swift \
    ne/Proxy/SOCKS5Address.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift ne/Proxy/SwiftQUIC/QUICJLSHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    ne/Proxy/ShadowQUICClient.swift ne/Proxy/ShadowQUICDialer.swift \
    ne/Proxy/ShadowQUICUDPTransport.swift \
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
"$D/probe" 127.0.0.1 "$QUIC_PORT" alice s3cret 127.0.0.1 "$ECHO_PORT" 1048576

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
