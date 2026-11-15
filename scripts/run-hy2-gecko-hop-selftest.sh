#!/bin/bash
# Hysteria2 gecko 混淆 + 端口跳跃自检（真实 hysteria2 服务端）。
#
# 需要 hysteria2 v2 服务端二进制：
#   HYSTERIA2=/path/to/hysteria2 ./scripts/run-hy2-gecko-hop-selftest.sh
#
# 端口跳跃用 Tools/Hy2PortRelay 做本地 UDP NAT（生产环境对应防火墙 DNAT），
# 不修改系统防火墙。测试会等过一个跳跃周期后再拨一次，验证连接迁移可用。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/hy2-selftest

SERVER_BIN="${HYSTERIA2:-$PWD/build/hysteria2}"
if [ ! -x "$SERVER_BIN" ]; then
    SERVER_BIN="$(command -v hysteria2 || true)"
fi
if [ -z "${SERVER_BIN:-}" ] || [ ! -x "$SERVER_BIN" ]; then
    cat >&2 <<'EOF'
未找到 hysteria2 服务端。下载（macOS arm64）：
  curl -fL -o build/hysteria2 \
    "https://github.com/apernet/hysteria/releases/download/app%2Fv2.14.0/hysteria-darwin-arm64"
  chmod +x build/hysteria2
或设置 HYSTERIA2=/path/to/hysteria2。
EOF
    exit 1
fi

CERT_DIR="$PWD/build/hy2-selftest"
if [ ! -f "$CERT_DIR/cert.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi

read -r SERVER_PORT HOP_BASE <<EOF
$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
server = s.getsockname()[1]
s.close()
# 找一段连续 3 个空闲端口给端口跳跃
for base in range(30000, 45000, 3):
    socks = []
    ok = True
    for offset in range(3):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.bind(("127.0.0.1", base + offset))
            socks.append(probe)
        except OSError:
            ok = False
            probe.close()
            break
    for sock in socks:
        sock.close()
    if ok:
        print(server, base)
        break
PY
)
EOF
if [ -z "${HOP_BASE:-}" ]; then
    echo "找不到空闲端口段" >&2
    exit 1
fi

CONFIG="$CERT_DIR/server.yaml"
cat > "$CONFIG" <<EOF
listen: 127.0.0.1:$SERVER_PORT
tls:
  cert: $CERT_DIR/cert.pem
  key: $CERT_DIR/key.pem
obfs:
  type: gecko
  gecko:
    password: gecko-selftest
auth:
  type: password
  password: hy2-selftest
EOF

SERVER_LOG="$CERT_DIR/server.log"
RELAY_LOG="$CERT_DIR/relay.log"
"$SERVER_BIN" server -c "$CONFIG" > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!
python3 Tools/Hy2PortRelay/udp_port_relay.py \
    --listen-ports "$HOP_BASE-$((HOP_BASE + 2))" \
    --target "127.0.0.1:$SERVER_PORT" > "$RELAY_LOG" 2>&1 &
RELAY_PID=$!
trap 'kill $SERVER_PID $RELAY_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 200); do
    grep -q "server up and running" "$SERVER_LOG" 2>/dev/null && \
        grep -q READY "$RELAY_LOG" 2>/dev/null && break
    sleep 0.05
done
if ! grep -q "server up and running" "$SERVER_LOG"; then
    echo "hysteria2 服务端启动失败"; cat "$SERVER_LOG"; exit 1
fi

echo "==> hy2 gecko + 端口跳跃 $HOP_BASE-$((HOP_BASE + 2)) → $SERVER_PORT"
cd tsbridge
GOSUMDB=off HY2_E2E_SERVER=127.0.0.1 \
    HY2_E2E_PORT="$SERVER_PORT" \
    HY2_E2E_AUTH=hy2-selftest \
    HY2_E2E_OBFS=gecko \
    HY2_E2E_OBFS_PASSWORD=gecko-selftest \
    HY2_E2E_PORTS="$HOP_BASE-$((HOP_BASE + 2))" \
    HY2_E2E_HOP_SECONDS=5 \
    HY2_E2E_HOLD_SECONDS=12 \
    go test -run TestHy2GeckoHopEndToEnd -v -count=1 .
cd ..
echo "==> 服务端日志"
grep -E "server up and running|client connected|authentication" "$SERVER_LOG" | head -10
echo "PASS hysteria2 gecko + 端口跳跃（真实服务端）"
