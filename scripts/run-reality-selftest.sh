#!/bin/bash
# VLESS REALITY 原生客户端自检（不启动 VPN）。
#
# 组成：
#   - 服务端：本机 Xray-core（**仅测试对端**，不链接进 App），VLESS + REALITY，
#     两个 client：一个 flow=xtls-rprx-vision，一个无 flow。
#   - 组件：Tools/RealityServer（Go，测试用）提供
#       dest    —— REALITY 的 fallback 目标（普通 TLS 1.3 HTTPS）
#       echo    —— TCP 回显
#       tlsfake —— 先发伪造 TLS 1.3 ServerHello + 一条完整应用数据记录再回显，
#                  用来触发并验证 vision 的 Direct（绕过外层 TLS）切换
#   - 客户端：ne/Proxy/Reality/RealityTLS.mm + RealityVision.swift + VLESSProtocol.swift
#     编译成命令行自检程序（与 App 用同一份源码）。
#
# 覆盖：
#   1) 自写 TLS 1.3 握手 + REALITY 认证（session_id / 临时证书 pin / Finished）
#   2) REALITY auth 逐字节向量：客户端算出的 AuthKey 必须与服务端日志里的完全一致
#   3) VLESS + vision 1MB 回显（不触发 Direct，走完整封帧）
#   4) VLESS + vision 1MB 回显 + Direct 切换（内层 TLS 形态，双向绕过外层 TLS）
#   5) REALITY + VLESS（无 flow）1MB 回显
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
mkdir -p build

free_port() {
    python3 - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
}

REALITY_PORT=$(free_port)
DEST_PORT=$(free_port)
ECHO_PORT=$(free_port)
FAKE_PORT=$(free_port)

echo "=== 准备测试服务端（Xray-core 仅作对端）==="
# xray 必须先构建：下面要用它生成 UUID/密钥。
[ -x "$ROOT/build/xray" ] || (cd Tools/XrayServer && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" GOSUMDB=off \
    go build -o "$ROOT/build/xray" github.com/xtls/xray-core/main)
[ -x "$ROOT/build/reality-server" ] || (cd Tools/RealityServer && go build -o "$ROOT/build/reality-server" .)
UUID_VISION=$("$ROOT/build/xray" uuid)
UUID_PLAIN=$("$ROOT/build/xray" uuid)

KEYS=$("$ROOT/build/xray" x25519)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/Password \(PublicKey\)/{print $2}')
SHORT_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')

cat > build/reality-selftest-server.json <<JSON
{
  "log": {"loglevel": "debug"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": $REALITY_PORT,
    "protocol": "vless",
    "settings": {
      "clients": [
        {"id": "$UUID_VISION", "flow": "xtls-rprx-vision"},
        {"id": "$UUID_PLAIN"}
      ],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "show": true,
        "dest": "127.0.0.1:$DEST_PORT",
        "serverNames": ["www.apple.com"],
        "privateKey": "$PRIVATE_KEY",
        "shortIds": ["$SHORT_ID"],
        "maxTimeDiff": 0
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON

./build/reality-server -mode dest -addr "127.0.0.1:$DEST_PORT" > build/reality-dest.log 2>&1 &
PIDS=$!
./build/reality-server -mode echo -addr "127.0.0.1:$ECHO_PORT" > build/reality-echo.log 2>&1 &
PIDS="$PIDS $!"
./build/reality-server -mode tlsfake -addr "127.0.0.1:$FAKE_PORT" > build/reality-tlsfake.log 2>&1 &
PIDS="$PIDS $!"
./build/xray run -c build/reality-selftest-server.json > build/reality-server.log 2>&1 &
PIDS="$PIDS $!"
trap 'kill $PIDS 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
    grep -q "started" build/reality-server.log 2>/dev/null && break
    sleep 0.05
done
grep -q "started" build/reality-server.log || { echo "xray 服务端启动失败"; cat build/reality-server.log; exit 1; }

echo "=== 编译原生客户端自检程序（与 App 同一份源码）==="
swiftc -O -swift-version 6 -strict-concurrency=minimal \
    "${SELFTEST_INCLUDES[@]}"  \
    Tools/RealitySelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Merged/Core/Diag.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift ne/Proxy/SwiftQUIC/QUICConnection.swift \
    ne/Proxy/SwiftQUIC/QUICStream.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/Reality/RealityTLSFingerprints.swift \
    ne/Proxy/Reality/RealityTLSHandshake.swift \
    ne/Proxy/Reality/RealityTLSStream.swift \
    -framework Foundation \
    -framework Network  ne/Proxy/SwiftTLS/*.swift ne/Proxy/SwiftQUIC/QUICTLSBridge.swift -framework Security -o build/reality-selftest

run_test() {
    local label="$1"; local log="$2"; shift 2
    echo ""
    echo "--- $label ---"
    CLIENT_LOG="build/reality-client-$log.log"
    set +e
    # 日志走 FLAME_REALITY_LOG 显式指定的文件：默认路径在 NE 容器里，
    # 自检进程读不到（RTL_DEBUG 那个环境变量早已随 RTLLog 改造失效）。
    rm -f "$CLIENT_LOG"
    RV_DEBUG=1 FLAME_REALITY_LOG="$CLIENT_LOG" \
        "$ROOT/build/reality-selftest" "$@" >> "$CLIENT_LOG" 2>&1
    local rc=$?
    set -e
    grep -E "PASS|FAIL|sent |mode=" "$CLIENT_LOG" || true
    if [ $rc -ne 0 ] || ! grep -q "^PASS" "$CLIENT_LOG"; then
        echo "FAIL ${label}（rc=${rc}）"
        grep -E "FAIL|error|failed" "$CLIENT_LOG" | head -5 || true
        exit 1
    fi
}

COMMON=("$REALITY_PORT" "www.apple.com" "$PUBLIC_KEY" "$SHORT_ID")

run_test "vision + 1MB 回显（完整封帧）" stream \
    "${COMMON[@]}" "$UUID_VISION" vision 127.0.0.1 "$ECHO_PORT" 1048576 127.0.0.1
# AuthKey 摘要对齐：客户端不再打印明文 AuthKey（安全修复），只打印前 16 字节的
# SHA-256 摘要前 8 字节（authKeyDigest）；服务端 xray 日志暴露 AuthKey 前 16 字节，
# 对其做同样的摘要计算后比对。
CLIENT_DIGEST=$(grep -o "authKeyDigest [0-9a-f]*" build/reality-client-stream.log | head -1 | awk '{print $2}')
SERVER_AUTH=$(grep -o "hs.c.AuthKey\[:16\]: \[[0-9 ]*\]" build/reality-server.log | tail -1 \
    | python3 -c 'import sys,re; m=re.search(r"\[([0-9 ]+)\]", sys.stdin.read()); print("".join("%02x"%int(n) for n in m.group(1).split()) if m else "")')
SERVER_DIGEST=$(printf %s "$SERVER_AUTH" | python3 -c 'import sys,hashlib; h=sys.stdin.read().strip(); print(hashlib.sha256(bytes.fromhex(h)).digest()[:8].hex() if h else "")')
if [ -z "$CLIENT_DIGEST" ] || [ -z "$SERVER_DIGEST" ]; then
    echo "FAIL AuthKey 摘要：缺少日志（client='$CLIENT_DIGEST' server='$SERVER_DIGEST'）"; exit 1
fi
if [ "$CLIENT_DIGEST" = "$SERVER_DIGEST" ]; then
    echo "PASS REALITY AuthKey 摘要一致（SHA256前16字节摘要 ${SERVER_DIGEST}）"
else
    echo "FAIL AuthKey 摘要不一致 client=$CLIENT_DIGEST server=$SERVER_DIGEST"; exit 1
fi

run_test "vision + 1MB 回显 + Direct 切换（内层 TLS 形态）" direct \
    "${COMMON[@]}" "$UUID_VISION" vision 127.0.0.1 "$FAKE_PORT" 1048576 127.0.0.1 records
# Direct 必须真的发生：上行发过 cmd=2，下行也收到 cmd=2
grep -q "tx block cmd=2" "build/reality-client-direct.log" \
    || { echo "FAIL Direct：上行没有发出 cmd=2"; exit 1; }
grep -q "downlink framing ends cmd=2" "build/reality-client-direct.log" \
    || { echo "FAIL Direct：下行没有收到 cmd=2"; exit 1; }
echo "PASS vision Direct 双向切换（cmd=2，后续字节绕过外层 TLS）"

run_test "REALITY + VLESS（无 flow）1MB 回显" plain \
    "${COMMON[@]}" "$UUID_PLAIN" none 127.0.0.1 "$ECHO_PORT" 1048576 127.0.0.1

echo ""
echo "=== 全部通过 ==="
