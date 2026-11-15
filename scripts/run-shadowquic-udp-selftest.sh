#!/bin/bash
# ShadowQuic UDP 自检：本机 Go JLS 服务端（JLS + QUIC）+ UDP/TCP echo。
#
# 覆盖：CommandAssociateStream（0x04）控制流「地址 + u16 id」映射、
# 客户端单向流 u16 len + payload、服务端单向流下行按 id 分发，
# 以及 TCP connect 回归。
set -euo pipefail
cd "$(dirname "$0")/.."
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

echo "==> 编译 ShadowQuic 服务端与 ObjC 客户端"
(cd Tools/ShadowQUICServer && go build -o "$D/server" .)
./scripts/build-shadowquic-obj.sh >/dev/null
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
swiftc -O -swift-version 5 -parse-as-library \
    -import-objc-header Tools/ShadowQUICProbe-Bridging.h \
    -Xcc -Ine/Proxy \
    ne/Proxy/ProxyStream.swift ne/Merged/Diag.swift ne/Merged/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDPDialer.swift ne/Proxy/SudokuTunnel.swift ne/Proxy/SudokuMultiplex.swift \
    ne/Proxy/SudokuEd25519.swift ne/Proxy/MieruLowEntropy.swift \
    ne/Proxy/MieruTrafficPattern.swift ne/Proxy/MieruUDPTransport.swift \
    ne/Proxy/ShadowQUICDialer.swift ne/Proxy/ShadowQUICUDPTransport.swift \
    Tools/ShadowQUICUDPTest.swift \
    "$ROOT/build/ShadowQUICC.o" \
    -F "$(dirname "$FW")" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$(dirname "$FW")" \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

"$D/server" -addr "127.0.0.1:$QUIC_PORT" -echo "127.0.0.1:$TCP_ECHO_PORT" \
    -udp-echo "127.0.0.1:$UDP_ECHO_PORT" -user alice -pass s3cret \
    > "$D/server.log" 2>&1 &
SERVER_PID=$!
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 1 200); do
    grep -q READY "$D/server.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/server.log" || { echo "服务端启动失败" >&2; cat "$D/server.log" >&2; exit 1; }

echo "==> shadowquic UDP（quic=$QUIC_PORT udp=$UDP_ECHO_PORT tcp=${TCP_ECHO_PORT}）"
SQ_PORT="$QUIC_PORT" SQ_UDP_TARGET_PORT="$UDP_ECHO_PORT" \
SQ_TCP_TARGET_PORT="$TCP_ECHO_PORT" SQ_USER=alice SQ_PASS=s3cret \
    "$D/probe"

if ! grep -q "UDPSTREAM" "$D/server.log"; then
    echo "FAIL 服务端没有收到 UDP 关联流" >&2
    tail -20 "$D/server.log" >&2
    exit 1
fi
grep -E "CONN|STREAM|UDPMAP|UDPSTREAM" "$D/server.log" | head -8
echo "PASS shadowquic UDP associate + TCP 回归"
