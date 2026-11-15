#!/bin/bash
# SwiftQUIC 阶段 1 自检：本机 aioquic 回显服务端，真实 QUIC 1-RTT 握手 +
# 双向流 1KB/64KB 回显。可选 LOSS=1 通过 UDP 丢包代理验证重传。
#
#   QUIC_PYTHON=/path/to/python3（需装 aioquic，默认 python3）
#   LOSS=1 DROP=0.05 DELAY=5 ./scripts/run-swift-quic-selftest.sh
#
# 不启动 VPN。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/swift-quic-selftest"
mkdir -p "$D"
PY="${QUIC_PYTHON:-python3}"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"

if ! "$PY" -c 'import aioquic' 2>/dev/null; then
    echo "缺少 aioquic：$PY -m pip install aioquic（或设置 QUIC_PYTHON）" >&2
    exit 2
fi
if [ ! -f "$FW/SDPTransport" ]; then
    echo "缺少 SDPTransport：$FW" >&2
    exit 1
fi

free_udp_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

if [ ! -f "$D/cert.pem" ] || [ ! -f "$D/key.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$D/key.pem" -out "$D/cert.pem" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi

echo "==> 编译 SwiftQUIC 探针"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -Ine/Proxy/SwiftQUIC -I"$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"

cat > "$D/bridge.h" <<'H'
#import "QUICTLSBridge.h"
H

xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    -import-objc-header "$D/bridge.h" \
    -I ne/Proxy/SwiftQUIC \
    ne/Proxy/ProxyStream.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift \
    ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift \
    ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift \
    ne/Proxy/SwiftQUIC/QUICStream.swift \
    Tools/SwiftQUICSelfTest.swift \
    "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport \
    -framework Foundation -framework Network -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$D/probe"

SERVER_PID=""
PROXY_PID=""
cleanup() {
    [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

SERVER_PORT=$(free_udp_port)
RETRY_ARGS=""
if [ "${RETRY:-0}" = "1" ]; then RETRY_ARGS="--retry"; fi
"$PY" Tools/SwiftQUICEchoServer/echo_server.py \
    --host 127.0.0.1 --port "$SERVER_PORT" \
    --cert "$D/cert.pem" --key "$D/key.pem" --qlog "$D/server-qlog.json" $RETRY_ARGS \
    > "$D/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
    grep -q READY "$D/server.log" 2>/dev/null && break
    sleep 0.05
done
if ! grep -q READY "$D/server.log" 2>/dev/null; then
    echo "aioquic 服务端启动失败"; cat "$D/server.log"; exit 1
fi

TEST_PORT="$SERVER_PORT"
if [ "${LOSS:-0}" = "1" ]; then
    PROXY_PORT=$(free_udp_port)
    "$PY" Tools/SwiftQUICEchoServer/udp_loss_proxy.py \
        --listen "127.0.0.1:$PROXY_PORT" \
        --server "127.0.0.1:$SERVER_PORT" \
        --drop "${DROP:-0.05}" --delay "${DELAY:-2}" \
        > "$D/proxy.log" 2>&1 &
    PROXY_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$D/proxy.log" 2>/dev/null && break
        sleep 0.05
    done
    TEST_PORT="$PROXY_PORT"
    echo "==> 丢包注入：drop=${DROP:-0.05} delay=${DELAY:-2}ms"
fi

QLOG="$D/qlog.jsonl"
rm -f "$QLOG"
echo "==> 连接 127.0.0.1:$TEST_PORT"
QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$TEST_PORT" \
QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
QUIC_TEST_DATAGRAM="${DATAGRAM:-1}" \
QUIC_QLOG="$QLOG" \
    "$D/probe"

if [ -f "$QLOG" ]; then
    "$PY" - "$QLOG" <<'PY'
import json, sys
counts = {}
metrics = {}
with open(sys.argv[1]) as f:
    for line in f:
        try: e = json.loads(line)
        except Exception: continue
        counts[e.get("name", "?")] = counts.get(e.get("name", "?"), 0) + 1
        if e.get("name") == "recovery:metrics_updated":
            metrics = e.get("data", {})
print("QLOG events:", dict(sorted(counts.items())))
if metrics:
    print("QLOG last metrics: srtt=%.1fms cwnd=%s inflight=%s" % (
        metrics.get("smoothed_rtt", 0), metrics.get("congestion_window"),
        metrics.get("bytes_in_flight")))
PY
fi
echo "==> OK"
