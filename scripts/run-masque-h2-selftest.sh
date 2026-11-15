#!/bin/bash
# MASQUE `network: h2`（HTTP/2 CONNECT-IP）原生客户端自检。
#
# 覆盖：TLS + ALPN h2、客户端证书、服务端公钥 pin、CONNECT +
# cf-connect-proto: cf-connect-ip、ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT、
# IP 包 DATAGRAM capsule 双向回显、握手 RTT、L4 请求的明确拒绝。
#
# 依赖：python3 + h2（建议 venv）。可用 MASQUE_PYTHON 指定解释器：
#   python3 -m venv build/masque-h2-venv
#   build/masque-h2-venv/bin/pip install h2
#   MASQUE_PYTHON=build/masque-h2-venv/bin/python ./scripts/run-masque-h2-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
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
echo "==> 编译 MASQUEC.mm"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -Ine/Proxy -I"$FW/Headers" \
    -c ne/Proxy/MASQUEC.mm -o build/masque-h2/MASQUEC.o
echo "==> 编译 h2 C 层自检"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -Ine/Proxy -I"$FW/Headers" -Wno-arc-retain-cycles \
    Tools/MASQUEH2SelfTest/main.mm build/masque-h2/MASQUEC.o \
    -F"$(dirname "$FW")" -framework SDPTransport -framework Foundation -lc++ \
    -Wl,-rpath,"$(dirname "$FW")" -o build/masque-h2/masque-h2-selftest
echo "==> 编译 MASQUEEngine 自检（Swift，network=h2）"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header Tools/MASQUEEngineSelfTest/Bridge.h \
    -I ne/Proxy -I ne/Merged -I"$FW/Headers" -F"$(dirname "$FW")" \
    -framework SDPTransport -framework Foundation -framework NetworkExtension \
    ne/Merged/EngineProtocol.swift ne/Merged/Diag.swift ne/Merged/MASQUEEngine.swift \
    Tools/MASQUEEngineSelfTest/main.swift build/masque-h2/MASQUEC.o -lc++ \
    -Xlinker -rpath -Xlinker "$(dirname "$FW")" \
    -o build/masque-h2/masque-h2-engine-selftest

LOG="build/masque-h2/server.log"
"$PY" Tools/MASQUEH2Server/masque_h2_server.py \
    --host 127.0.0.1 --port "$PORT" \
    --cert "$CERT_DIR/server-cert.pem" --key "$CERT_DIR/server-key.pem" \
    > "$LOG" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 200); do
    grep -q READY "$LOG" 2>/dev/null && break
    sleep 0.05
done
if ! grep -q READY "$LOG"; then
    echo "服务端启动失败"; cat "$LOG"; exit 1
fi

echo "==> h2 C 层自检 port=$PORT"
./build/masque-h2/masque-h2-selftest 127.0.0.1 "$PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" "https://cloudflareaccess.com"

echo "==> h2 + MASQUEEngine（Swift L3）"
./build/masque-h2/masque-h2-engine-selftest 127.0.0.1 "$PORT" "$SERVER_PUB" \
    "$CLIENT_PRIV" "https://cloudflareaccess.com" h2

# 服务端侧证据：真的协商了 h2、收到了客户端证书、按 CONNECT-IP 处理流。
grep -q "ALPN h2" "$LOG" || { echo "服务端没有协商 h2"; cat "$LOG"; exit 1; }
grep -q "CONNECT_HEADERS method=CONNECT .*proto=cf-connect-ip has_protocol=False" "$LOG" || {
    echo "CONNECT 请求头不符合 cf-connect-ip 形态"; cat "$LOG"; exit 1; }
grep -q "IP_CONNECTED" "$LOG" || { echo "CONNECT-IP 流未建立"; cat "$LOG"; exit 1; }
grep -q "IP_PACKET" "$LOG" || { echo "服务端没有收到 IP 包"; cat "$LOG"; exit 1; }

echo "==> 服务端日志"
grep -E "READY|ALPN|CLIENT_CERT|CONNECT_HEADERS|IP_CONNECTED|IP_PACKET|CLIENT_CAPSULE|STREAM_ENDED" "$LOG" | head -20
echo "PASS masque network=h2（HTTP/2 CONNECT-IP）"
