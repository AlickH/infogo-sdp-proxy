#!/bin/bash
# VMess 原生客户端自检：mihomo vmess inbound + 本机 TCP echo。
#
# 覆盖：
#   - 旧认证头（alterId>0）+ AES-128-GCM / ChaCha20-Poly1305 / none 数据层；
#   - alterId=0 的 AEAD 头回归；
#   - 旧认证握手的逐字节向量（由 Go sing-vmess 的 Key/AlterId/CFB 实现生成）。
#
# 依赖 build/servers/mihomo/mihomo；可用 MIHOMO=... 指定别的二进制。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
mkdir -p build/vmess

# JLS.swift（VMessDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
# 本探针不跑 JLS，但生产代码编译/链接需要这份桥与符号（与 run-jls-vmess 一致）。
FW="$SELFTEST_TRANSPORT_FW"
cat > "build/vmess/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "build/vmess/QUICTLSBridge.o"


MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }

PY="${PYTHON:-python3}"

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

echo "==> 编译 VMessDialer 自检"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header build/vmess/jls-bridge.h \
    -I "$FW/SDPTransport.framework/Headers" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/SSRDialer.swift ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/RestlsSelfTestStub.swift \
    Tools/VMessSelfTest/main.swift \
    build/vmess/QUICTLSBridge.o \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation \
    -Xlinker -rpath -Xlinker "$FW" -lc++ \
    -o build/vmess/vmess-selftest

echo "==> 旧认证握手向量"
./build/vmess/vmess-selftest --vector

ECHO_PORT=$(free_port)
ECHO_LOG="build/vmess/echo.log"
"$PY" - "$ECHO_PORT" > "$ECHO_LOG" 2>&1 <<'PYECHO' &
import socket
import sys
import threading

port = int(sys.argv[1])
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(16)
print("READY", flush=True)

def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()

while True:
    client, _ = server.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PYECHO
ECHO_PID=$!
SERVER_PID=""
cleanup() {
    kill "$ECHO_PID" 2>/dev/null || true
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT
for _ in $(seq 1 100); do
    grep -q READY "$ECHO_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$ECHO_LOG" || { echo "echo 服务启动失败"; cat "$ECHO_LOG"; exit 1; }

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
VMESS_PORT=$(free_port)
VMESS_WS_PORT=$(free_port)
HOME_DIR="build/vmess/mihomo-home"
mkdir -p "$HOME_DIR"
CONFIG="$HOME_DIR/config.yaml"
cat > "$CONFIG" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vmess-tcp
    type: vmess
    port: $VMESS_PORT
    listen: 127.0.0.1
    users:
      - username: u1
        uuid: $UUID
        alterId: 8
  - name: vmess-ws
    type: vmess
    port: $VMESS_WS_PORT
    listen: 127.0.0.1
    ws-path: /vmessws
    grpc-service-name: vmessgun
    users:
      - username: u1
        uuid: $UUID
        alterId: 8
rules:
  - MATCH,DIRECT
YAML

echo "==> 启动 mihomo vmess inbound tcp:$VMESS_PORT ws/grpc:$VMESS_WS_PORT"
"$MIHOMO" -d "$HOME_DIR" -f "$CONFIG" > build/vmess/mihomo.log 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 200); do
    grep -q "proxy listening" build/vmess/mihomo.log 2>/dev/null && break
    sleep 0.05
done
grep -q "proxy listening" build/vmess/mihomo.log \
    || { echo "mihomo 启动失败"; cat build/vmess/mihomo.log; exit 1; }

run_case() {
    local port="$1" alterId="$2" cipher="$3" network="${4:-}" transport="${5:-}"
    echo "==> alterId=$alterId cipher=$cipher network=${network:-tcp}"
    for size in 64 1200 8192 65536; do
        ./build/vmess/vmess-selftest 127.0.0.1 "$port" "$UUID" \
            "$alterId" "$cipher" 127.0.0.1 "$ECHO_PORT" "$size" \
            "$network" "$transport"
    done
}

run_case "$VMESS_PORT" 0 auto
run_case "$VMESS_PORT" 0 aes-128-gcm
run_case "$VMESS_PORT" 8 auto
run_case "$VMESS_PORT" 8 chacha20-poly1305
run_case "$VMESS_PORT" 8 none
run_case "$VMESS_WS_PORT" 0 auto ws /vmessws
run_case "$VMESS_WS_PORT" 8 auto ws /vmessws
run_case "$VMESS_WS_PORT" 0 auto grpc vmessgun
run_case "$VMESS_WS_PORT" 8 auto grpc vmessgun

echo "PASS VMess 原生客户端（tcp/ws/grpc × alterId=0 AEAD / alterId>0 旧认证）"
