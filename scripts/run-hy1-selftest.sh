#!/bin/bash
# Hysteria v1 原生客户端自检：本机编译并启动真实的 hysteria v1 服务端，
# 用 tsbridge 的 Hy1* 桥做 TCP + UDP 端到端验证。
#
# 服务端来自 https://github.com/apernet/hysteria 的 app/v1.3.5（MIT）。
# 它锁死 quic-go v0.34，只能在 Go 1.20 下编译；脚本会用 GOTOOLCHAIN
# 自动下载 go1.20.14（首次运行会下载工具链）。
#
#   HYSTERIA_V1=/path/to/hysteria ./scripts/run-hy1-selftest.sh
#
# 已编译好的服务端可以跳过构建。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/hy1-selftest

SERVER_BIN="${HYSTERIA_V1:-$PWD/build/hysteria-v1}"
if [ ! -x "$SERVER_BIN" ]; then
    SRC="$PWD/build/hysteria-v1-src"
    if [ ! -d "$SRC" ]; then
        echo "==> 拉取 hysteria v1 源码（app/v1.3.5）"
        git clone --depth 1 --branch app/v1.3.5 \
            https://github.com/apernet/hysteria.git "$SRC"
    fi
    echo "==> 用 Go 1.20 编译 hysteria v1 服务端"
    ( cd "$SRC/app/cmd" && GOTOOLCHAIN=go1.20.14 go build -o "$SERVER_BIN" . )
fi

CERT_DIR="$PWD/build/hy1-selftest"
if [ ! -f "$CERT_DIR/cert.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi

PORT=$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)

# hysteria v1 的配置文件是 JSON5（不是 YAML）。
CONFIG="$CERT_DIR/server.json"
cat > "$CONFIG" <<EOF
{
  "listen": "127.0.0.1:$PORT",
  "protocol": "udp",
  "cert": "$CERT_DIR/cert.pem",
  "key": "$CERT_DIR/key.pem",
  "up_mbps": 100,
  "down_mbps": 100,
  "auth": {
    "mode": "password",
    "config": { "password": "selftest-secret" }
  }
}
EOF

LOG="$CERT_DIR/server.log"
"$SERVER_BIN" server -c "$CONFIG" > "$LOG" 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 200); do
    grep -q "Server up and running" "$LOG" 2>/dev/null && break
    sleep 0.05
done
if ! grep -q "Server up and running" "$LOG"; then
    echo "hysteria v1 服务端启动失败"; cat "$LOG"; exit 1
fi

echo "==> 运行 tsbridge Hy1 端到端测试 port=$PORT"
cd tsbridge
GOSUMDB=off HY1_E2E_SERVER=127.0.0.1 HY1_E2E_PORT="$PORT" \
    HY1_E2E_AUTH=selftest-secret HY1_E2E_INSECURE=1 \
    go test -run TestHy1EndToEnd -v -count=1 .
cd ..
echo "==> 服务端日志"
grep -E "Server up and running|Client connected|Authentication failed" "$LOG" | head -10
echo "PASS hysteria v1（TCP + UDP，真实服务端）"
