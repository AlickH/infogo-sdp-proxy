#!/bin/bash
# ShadowQuic 原生客户端自检：本机 Go jls 服务端（JLS + QUIC）+ TCP 回显。
#
# 覆盖：JLS ClientHello/ServerHello 双向认证、QUIC 握手、ShadowQuic 命令字
# 0x01 + SOCKS5 地址、流双向传输、半关闭（FIN）、1MB 回显。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

QUIC_PORT=$(python3 - <<'PY'
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)
ECHO_PORT=$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)
LOG=build/shadowquic-selftest-server.log
(cd Tools/ShadowQUICServer && go build -o ../../build/shadowquic-selftest-server .)
./build/shadowquic-selftest-server -addr "127.0.0.1:$QUIC_PORT" -echo "127.0.0.1:$ECHO_PORT" \
    -user alice -pass s3cret > "$LOG" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
    grep -q READY "$LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$LOG" || { echo "server failed to start"; cat "$LOG"; exit 1; }

./scripts/build-shadowquic-obj.sh
FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -Ine/Proxy -I"$FW/Headers" \
    Tools/ShadowQUICSelfTest/main.mm build/ShadowQUICC.o \
    -F"$(dirname "$FW")" -framework SDPTransport -framework Foundation -lc++ \
    -Wl,-rpath,"$(dirname "$FW")" -o build/shadowquic-selftest
./build/shadowquic-selftest 127.0.0.1 "$QUIC_PORT" alice s3cret 127.0.0.1 "$ECHO_PORT" 1048576
grep -E "CONN|STREAM" "$LOG" | head -5
