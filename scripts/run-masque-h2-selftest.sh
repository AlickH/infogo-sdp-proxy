#!/bin/bash
# MASQUE `network: h2` 原生客户端自检（CONNECT-IP + CONNECT-UDP）。
#
# 覆盖：TLS + ALPN h2、客户端证书、服务端公钥 pin；
#   - CONNECT-IP：CONNECT + cf-connect-proto: cf-connect-ip、
#     ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT、IP 包 DATAGRAM capsule 双向
#     回显、握手 RTT、L4 请求的明确拒绝；
#   - CONNECT-UDP：RFC 8441 扩展 CONNECT（:protocol=connect-udp）+
#     RFC 9298，同一连接上两条并发流，32/1200/8192B 真实 UDP 中继回显；
#     服务端不开 SETTINGS_ENABLE_CONNECT_PROTOCOL 时客户端明确拒绝；
#   - Swift MASQUEDialer 的 udpTransport 走 h2。
#
# 依赖：python3 + h2（建议 venv）。可用 MASQUE_PYTHON 指定解释器：
#   python3 -m venv build/masque-h2-venv
#   build/masque-h2-venv/bin/pip install h2
#   MASQUE_PYTHON=build/masque-h2-venv/bin/python ./scripts/run-masque-h2-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
mkdir -p build/masque-h2

PY="${MASQUE_PYTHON:-python3}"
if ! "$PY" -c 'import h2' 2>/dev/null; then
    echo "缺少 h2：$PY -m pip install h2（或设置 MASQUE_PYTHON）" >&2
    exit 1
fi

CERT_DIR="$PWD/build/masque-h2"
if [ ! -f "$CERT_DIR/server-cert.pem" ] || [ ! -f "$CERT_DIR/client-key.pem" ]; then
    rm -rf "$CERT_DIR"
    mkdir -p "$CERT_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$CERT_DIR/server-key.pem" -out "$CERT_DIR/server-cert.pem" \
        -days 2 -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1
    openssl ecparam -genkey -name prime256v1 -noout \
        -out "$CERT_DIR/client-key.pem"
fi

# 客户端 pin 的是服务端叶子证书的 SPKI（PKIX DER）base64。
SERVER_PUB=$(openssl x509 -in "$CERT_DIR/server-cert.pem" -pubkey -noout \
    | openssl pkey -pubin -outform DER | base64 | tr -d '\n')
CLIENT_PRIV=$(openssl ec -in "$CERT_DIR/client-key.pem" -outform DER 2>/dev/null \
    | base64 | tr -d '\n')
if [ -z "$SERVER_PUB" ] || [ -z "$CLIENT_PRIV" ]; then
    echo "生成证书/公钥失败" >&2
    exit 1
fi

PORT=$("$PY" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)

FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
D="build/masque-h2"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers")
echo "==> 编译 ObjC 包装层 + TLS 桥 + C 层自检"
clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/QUICTLSBridge.o"
clang++ "${CXXFLAGS[@]}" -c ne/Proxy/HTTP2/HTTP2TLS.mm -o "$D/HTTP2TLS.o"
clang++ "${CXXFLAGS[@]}" -c ne/Proxy/MASQUE/MASQUEC.mm -o "$D/MASQUEC.o"
clang++ "${CXXFLAGS[@]}" -Wno-arc-retain-cycles \
    -c Tools/MASQUEH2SelfTest/main.mm -o "$D/masque-h2-main.o"
clang++ "${CXXFLAGS[@]}" -Wno-arc-retain-cycles \
    -c Tools/MASQUEH2UDPSelfTest/main.mm -o "$D/masque-h2-udp-main.o"

# HTTP/2 帧、HPACK、CAPSULE 全在 Swift；这里链接真实的 SwiftQUIC + HTTP2Client。
STACK=(
    ne/Proxy/SwiftQUIC/QUICVarint.swift
    ne/Proxy/SwiftQUIC/QUICCrypto.swift
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift
    ne/Proxy/SwiftQUIC/QUICDatagram.swift
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift
    ne/Proxy/SwiftQUIC/QUICPacket.swift
    ne/Proxy/SwiftQUIC/QUICFrames.swift
    ne/Proxy/SwiftQUIC/QUICTransportParameters.swift
    ne/Proxy/SwiftQUIC/QUICHandshake.swift
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift
    ne/Proxy/SwiftQUIC/QUICConnection.swift
    ne/Proxy/SwiftQUIC/QUICStream.swift
    ne/Proxy/SwiftQUIC/QUICHuffman.swift
    ne/Proxy/SwiftQUIC/QUICH3QPACK.swift
    ne/Proxy/SwiftQUIC/QUICH3.swift
    ne/Proxy/MASQUE/MASQUELog.swift
    ne/Proxy/HTTP2/HPACK.swift
    ne/Proxy/HTTP2/HTTP2Client.swift
    ne/Proxy/MASQUE/MASQUETransport.swift
    ne/Proxy/MASQUE/MASQUEH2Transport.swift
    ne/Proxy/MASQUE/MASQUECore.swift
    # remote-dns-resolve / 隧道内 DNS 自检用的 DNS 报文构造与解析
    ne/Merged/Net/DnsMessage.swift
)
link_swift() {
    local out="$1"; shift
    swiftc -swift-version 6 -O -suppress-warnings \
        -Xfrontend -strict-concurrency=minimal \
        -import-objc-header Tools/MASQUEBridge.h \
        "${SELFTEST_INCLUDES[@]}" -Ine -I"$FW/Headers" \
        -F"$FWDIR" "$@" \
        "$D/MASQUEC.o" "$D/QUICTLSBridge.o" "$D/HTTP2TLS.o" \
        -framework SDPTransport -framework Foundation -framework Network \
        -framework Security -lc++ \
        -Xlinker -rpath -Xlinker "$FWDIR" -o "$out"
}

link_swift "$D/masque-h2-selftest" ne/Proxy/Core/ProxyStream.swift \
    "${STACK[@]}" "$D/masque-h2-main.o"
link_swift "$D/masque-h2-udp-selftest" ne/Proxy/Core/ProxyStream.swift \
    "${STACK[@]}" "$D/masque-h2-udp-main.o"
link_swift "$D/masque-h2-engine-selftest" ne/Merged/Core/EngineProtocol.swift \
    ne/Merged/Core/Diag.swift ne/Proxy/MASQUE/MASQUEEngine.swift \
    Tools/MASQUEEngineSelfTest/main.swift ne/Proxy/Core/ProxyStream.swift \
    "${STACK[@]}"
link_swift "$D/masque-h2-swift-selftest" Tools/MASQUESwiftSelfTest/main.swift \
    ne/Proxy/MASQUE/MASQUEDialer.swift "${STACK[@]}"

free_udp_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

UDP_PORT1=$(free_udp_port)
UDP_PORT2=$(free_udp_port)
ECHO_LOG="build/masque-h2/udp-echo.log"
"$PY" - "$UDP_PORT1" "$UDP_PORT2" > "$ECHO_LOG" 2>&1 <<'PYECHO' &
import select
import socket
import sys

ports = [int(sys.argv[1]), int(sys.argv[2])]
sockets = []
for port in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    sockets.append(s)
print("READY", flush=True)
while True:
    ready, _, _ = select.select(sockets, [], [], 3600)
    for s in ready:
        payload, peer = s.recvfrom(65536)
        s.sendto(payload, peer)
PYECHO
ECHO_PID=$!
cleanup() {
    kill "$ECHO_PID" 2>/dev/null || true
    if [ -n "${SERVER_PID:-}" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    if [ -n "${BAD_PID:-}" ]; then kill "$BAD_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT
for _ in $(seq 1 100); do
    grep -q READY "$ECHO_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$ECHO_LOG" || { echo "UDP 回显服务启动失败"; cat "$ECHO_LOG"; exit 1; }

LOG="build/masque-h2/server.log"
"$PY" Tools/MASQUEH2Server/masque_h2_server.py \
    --host 127.0.0.1 --port "$PORT" \
    --cert "$CERT_DIR/server-cert.pem" --key "$CERT_DIR/server-key.pem" \
    > "$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 200); do
    grep -q READY "$LOG" 2>/dev/null && break
    sleep 0.05
done
if ! grep -q READY "$LOG"; then
    echo "服务端启动失败"; cat "$LOG"; exit 1
fi

echo "==> h2 CONNECT-UDP C 层自检（双流 + 32/1200/8192B）"
./build/masque-h2/masque-h2-udp-selftest 127.0.0.1 "$PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" "$UDP_PORT1" "$UDP_PORT2"

echo "==> h2 CONNECT-UDP Swift 拨号器自检"
./build/masque-h2/masque-h2-swift-selftest 127.0.0.1 "$PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" 0 "$UDP_PORT1" 0 h2

echo "==> 负向：服务端不开 SETTINGS_ENABLE_CONNECT_PROTOCOL"
BAD_PORT=$("$PY" - <<'PYBAD'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYBAD
)
BAD_LOG="build/masque-h2/server-no-extended-connect.log"
"$PY" Tools/MASQUEH2Server/masque_h2_server.py \
    --host 127.0.0.1 --port "$BAD_PORT" \
    --cert "$CERT_DIR/server-cert.pem" --key "$CERT_DIR/server-key.pem" \
    --no-extended-connect > "$BAD_LOG" 2>&1 &
BAD_PID=$!
for _ in $(seq 1 200); do
    grep -q READY "$BAD_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$BAD_LOG" || { echo "负向服务端启动失败"; cat "$BAD_LOG"; exit 1; }
./build/masque-h2/masque-h2-udp-selftest 127.0.0.1 "$BAD_PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" "$UDP_PORT1" "$UDP_PORT2" --no-extended-connect
kill "$BAD_PID" 2>/dev/null || true

echo "==> h2 C 层 CONNECT-IP 自检 port=$PORT"
./build/masque-h2/masque-h2-selftest 127.0.0.1 "$PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" "https://cloudflareaccess.com"

echo "==> h2 + MASQUEEngine（Swift L3）"
./build/masque-h2/masque-h2-engine-selftest 127.0.0.1 "$PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" "https://cloudflareaccess.com" h2

# 服务端侧证据：真的协商了 h2、收到了客户端证书、按 CONNECT-IP 处理流。
grep -q "ALPN h2" "$LOG" || { echo "服务端没有协商 h2"; cat "$LOG"; exit 1; }
grep -q "CONNECT_HEADERS method=CONNECT .*proto=cf-connect-ip .*has_protocol=False" "$LOG" || {
    echo "CONNECT 请求头不符合 cf-connect-ip 形态"; cat "$LOG"; exit 1; }
grep -q "IP_CONNECTED" "$LOG" || { echo "CONNECT-IP 流未建立"; cat "$LOG"; exit 1; }
grep -q "IP_PACKET" "$LOG" || { echo "服务端没有收到 IP 包"; cat "$LOG"; exit 1; }
# CONNECT-IP 隧道内 DNS（L3 选项）：服务端在 IP 流里识别 DNS 查询并回 A。
grep -q "IP_DNS_QUERY name=masque-ip-dns.test" "$LOG" || {
    echo "服务端没有收到隧道内 DNS 查询"; cat "$LOG"; exit 1; }
grep -q "IP_DNS_REPLY name=masque-ip-dns.test A=198.51.100.7" "$LOG" || {
    echo "服务端没有回隧道内 DNS 应答"; cat "$LOG"; exit 1; }
grep -q "UDP_CONNECTED .*target=127.0.0.1:$UDP_PORT1" "$LOG" || {
    echo "服务端没有按 :path 连到第一条 UDP 目标"; cat "$LOG"; exit 1; }
grep -q "UDP_CONNECTED .*target=127.0.0.1:$UDP_PORT2" "$LOG" || {
    echo "服务端没有按 :path 连到第二条 UDP 目标"; cat "$LOG"; exit 1; }
grep -q "CONNECT_HEADERS .*protocol=connect-udp has_protocol=True" "$LOG" || {
    echo "CONNECT-UDP 请求头不符合 RFC 8441 形态"; cat "$LOG"; exit 1; }
grep -q "UDP_PAYLOAD 8192B" "$LOG" || { echo "服务端没有收到 8192B UDP 载荷"; cat "$LOG"; exit 1; }
grep -q "UDP_REPLY 8192B" "$LOG" || { echo "服务端没有回 8192B UDP 载荷"; cat "$LOG"; exit 1; }

echo "==> 服务端日志"
grep -E "READY|ALPN|CLIENT_CERT|CONNECT_HEADERS|IP_CONNECTED|IP_PACKET|CLIENT_CAPSULE|STREAM_ENDED|UDP_CONNECTED|UDP_PAYLOAD|UDP_REPLY" "$LOG" | head -40
echo "PASS masque network=h2（CONNECT-IP + CONNECT-UDP）"
