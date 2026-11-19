#!/bin/bash
# ws `headers` + early data 自检（VLESS / VMess，真实 mihomo ws inbound）。
#
# 组成：
#   - 服务端：本机 mihomo（build/servers/mihomo/mihomo）的 vless / vmess
#     `ws-path` inbound；
#   - 校验型 Python WS 代理（scripts/ws_header_proxy.py）：检查 Upgrade 请求
#     里的自定义 header，并把老 V2Ray 的 path 形态 early data 改写成
#     `Sec-WebSocket-Protocol`（mihomo 服务端只认 header 形态）；
#   - 客户端：Tools/TransportOptsSelfTest（链接 ne/Proxy 的真实实现），
#     YAML → Profile.Proxy.maps → 线上字节整条链路都走一遍；
#   - 目标：本机 TCP echo，64/1200/8192B 回显。
#
# 覆盖：
#   1) ws-opts.headers 解析（块式两层）/ 序列化 → 传输层还原成请求头；
#   2) 任意 header（X-Test-Header、User-Agent 覆盖）+ Host 覆盖；
#   3) VLESS / VMess 都能用（不再在 supports() 拒绝 ws-opts.headers）；
#   4) early data 两种形态：`Sec-WebSocket-Protocol` 头形态、path 追加形态；
#      `path: /x?ed=2048` 的 Xray 形态（自动切到 Sec-WebSocket-Protocol）；
#   5) 负向：缺必需 header 时校验代理 400，客户端必须明确失败。
#
# 依赖：build/servers/mihomo/mihomo（可用 MIHOMO=... 覆盖）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/ws-grpc"

mkdir -p "$WORK"

# JLS.swift（VLESS/Trojan 的 jls-opts）用 QUICTLSBridge 的 AES-256-GCM。
FW="$SELFTEST_TRANSPORT_FW"
cat > "$WORK/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$WORK/QUICTLSBridge.o"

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

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
ECHO_PORT=$(free_port)
VLESS_WS_PORT=$(free_port)
VMESS_WS_PORT=$(free_port)
VLESS_PROXY_PORT=$(free_port)
VMESS_PROXY_PORT=$(free_port)

PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
    pkill -f "ws_header_proxy.py --listen 127.0.0.1:$VLESS_PROXY_PORT" 2>/dev/null || true
    pkill -f "ws_header_proxy.py --listen 127.0.0.1:$VMESS_PROXY_PORT" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 编译传输层探针（ne/Proxy 真实实现 + ProfileYAML）"
swiftc -swift-version 6 -O -strict-concurrency=minimal -suppress-warnings \
    -import-objc-header "$WORK/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessCrypto.swift ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    macapp/Core/Profile.swift macapp/Core/ProfileYAML.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/TransportOptsSelfTest/Support.swift Tools/TransportOptsSelfTest/main.swift \
    "$WORK/QUICTLSBridge.o" -F "$FW" -framework SDPTransport -framework Network -framework Foundation -framework Security \
    -Xlinker -rpath -Xlinker "$FW" -lc++ -o "$WORK/transport-opts-selftest"
PROBE="$WORK/transport-opts-selftest"

echo "==> 目标 TCP echo :$ECHO_PORT"
"$PY" - "$ECHO_PORT" > "$WORK/ws-echo.log" 2>&1 <<'PYECHO' &
import socket, sys, threading
port = int(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(64)
print("READY", flush=True)
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    client, _ = srv.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PYECHO
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$WORK/ws-echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$WORK/ws-echo.log" || { echo "echo 服务启动失败"; cat "$WORK/ws-echo.log"; exit 1; }

echo "==> 启动 mihomo vless/vmess ws inbound"
MIHOMO_DIR="$WORK/mihomo-home"
mkdir -p "$MIHOMO_DIR"
CONFIG="$MIHOMO_DIR/config.yaml"
LOG_LEVEL_FOR_TEST="${WS_SELFTEST_LOG_LEVEL:-info}"
cat > "$CONFIG" <<YAML
log-level: $LOG_LEVEL_FOR_TEST
mode: rule
ipv6: false
listeners:
  - name: vless-ws
    type: vless
    port: $VLESS_WS_PORT
    listen: 127.0.0.1
    allow-insecure: true
    ws-path: /vless-ws
    users:
      - username: u1
        uuid: $UUID
  - name: vmess-ws
    type: vmess
    port: $VMESS_WS_PORT
    listen: 127.0.0.1
    ws-path: /vmess-ws
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
rules:
  - MATCH,DIRECT
YAML
"$MIHOMO" -d "$MIHOMO_DIR" -f "$CONFIG" > "$WORK/mihomo.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 200); do
    grep -q "proxy listening" "$WORK/mihomo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "proxy listening" "$WORK/mihomo.log" \
    || { echo "mihomo 启动失败"; cat "$WORK/mihomo.log"; exit 1; }

echo "==> 启动校验型 WS 代理 :$VLESS_PROXY_PORT(vless) :$VMESS_PROXY_PORT(vmess)"
VLESS_PROXY_LOG="$WORK/proxy-vless.log"
VMESS_PROXY_LOG="$WORK/proxy-vmess.log"
: > "$VLESS_PROXY_LOG"
: > "$VMESS_PROXY_LOG"
"$PY" scripts/ws_header_proxy.py \
    --listen "127.0.0.1:$VLESS_PROXY_PORT" \
    --backend "127.0.0.1:$VLESS_WS_PORT" \
    --base-path /vless-ws \
    --expect-host ws.example.com \
    --log "$VLESS_PROXY_LOG" > "$WORK/proxy-vless.stderr" 2>&1 &
PIDS="$PIDS $!"
"$PY" scripts/ws_header_proxy.py \
    --listen "127.0.0.1:$VMESS_PROXY_PORT" \
    --backend "127.0.0.1:$VMESS_WS_PORT" \
    --base-path /vmess-ws \
    --expect-host ws.example.com \
    --log "$VMESS_PROXY_LOG" > "$WORK/proxy-vmess.stderr" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$VLESS_PROXY_LOG" 2>/dev/null && \
        grep -q READY "$VMESS_PROXY_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$VLESS_PROXY_LOG" || { echo "vless 校验代理启动失败"; cat "$WORK/proxy-vless.stderr"; exit 1; }
grep -q READY "$VMESS_PROXY_LOG" || { echo "vmess 校验代理启动失败"; cat "$WORK/proxy-vmess.stderr"; exit 1; }

echo "==> 生成 YAML（ws-opts.headers 用块式两层写法）"
PROFILE="$WORK/ws-headers.yaml"
cat > "$PROFILE" <<YAML
proxies:
  - name: vless-ws-headers
    type: vless
    server: 127.0.0.1
    port: $VLESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vless-ws
      headers:
        Host: ws.example.com
        X-Required: "yes"
        X-Test-Header: hello
        User-Agent: ws-probe/2.0
  - name: vmess-ws-headers
    type: vmess
    server: 127.0.0.1
    port: $VMESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vmess-ws
      headers:
        Host: ws.example.com
        X-Required: "yes"
        X-Test-Header: hello
  - name: vless-ws-early-header
    type: vless
    server: 127.0.0.1
    port: $VLESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vless-ws
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
      headers:
        Host: ws.example.com
        X-Required: "yes"
        X-Test-Header: hello
  - name: vless-ws-early-path
    type: vless
    server: 127.0.0.1
    port: $VLESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vless-ws
      max-early-data: 2048
      headers:
        Host: ws.example.com
        X-Required: "yes"
        X-Test-Header: hello
  - name: vless-ws-early-custom-header
    type: vless
    server: 127.0.0.1
    port: $VLESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vless-ws
      max-early-data: 2048
      early-data-header-name: X-Early-Data
      headers:
        Host: ws.example.com
        X-Required: "yes"
  - name: vmess-ws-ed-query
    type: vmess
    server: 127.0.0.1
    port: $VMESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vmess-ws?ed=2048
      headers:
        Host: ws.example.com
        X-Required: "yes"
        X-Test-Header: hello
  - name: vless-ws-missing-header
    type: vless
    server: 127.0.0.1
    port: $VLESS_PROXY_PORT
    uuid: $UUID
    network: ws
    ws-opts:
      path: /vless-ws
      headers:
        Host: ws.example.com
        X-Test-Header: hello
YAML

FAIL=0
pass() { echo "PASS $*"; }
check_contains() {
    local label="$1" haystack="$2" needle="$3"
    if printf '%s' "$haystack" | grep -qF -- "$needle"; then
        pass "$label"
    else
        echo "FAIL ${label}（缺 ${needle}）"
        printf '%s\n' "$haystack"
        FAIL=1
    fi
}

echo ""
echo "--- ws 选项解析（YAML → Profile.maps → WebSocketOptions）"
OUT="$("$PROBE" ws-options "$PROFILE" vless-ws-early-header 2>&1)"
check_contains "max-early-data=2048 解析" "$OUT" "EARLY_MAX=2048"
check_contains "early-data-header-name 解析" "$OUT" "EARLY_HEADER=Sec-WebSocket-Protocol"
check_contains "headers.Host 还原成 Host" "$OUT" "HOST=ws.example.com"

OUT="$("$PROBE" ws-options "$PROFILE" vless-ws-headers 2>&1)"
check_contains "任意 header 进请求头列表" "$OUT" "HEADER X-Test-Header=hello"
check_contains "User-Agent 覆盖进请求头列表" "$OUT" "HEADER User-Agent=ws-probe/2.0"
check_contains "headers.Host 覆盖请求行 Host" "$OUT" "HOST=ws.example.com"

OUT="$("$PROBE" ws-options "$PROFILE" vmess-ws-ed-query 2>&1)"
check_contains "path 的 ?ed=2048 被取走" "$OUT" "PATH=/vmess-ws"
check_contains "?ed= 自动切到 Sec-WebSocket-Protocol" "$OUT" "EARLY_HEADER=Sec-WebSocket-Protocol"
check_contains "?ed= 设置 EARLY_MAX" "$OUT" "EARLY_MAX=2048"

echo ""
echo "--- early data 请求形态（不连服务端，只看 Upgrade 报文）"
REQ="$("$PROBE" ws-request "$PROFILE" vless-ws-early-header 64 2>&1)"
check_contains "头形态：Sec-WebSocket-Protocol 带 base64url" "$REQ" "Sec-WebSocket-Protocol: "
check_contains "头形态：path 保持原样" "$REQ" "GET /vless-ws HTTP/1.1"
REQ="$("$PROBE" ws-request "$PROFILE" vless-ws-early-path 64 2>&1)"
check_contains "path 形态：base64url 追加到 path" "$REQ" "GET /vless-ws"
if printf '%s' "$REQ" | grep -q "Sec-WebSocket-Protocol"; then
    echo "FAIL path 形态不应带 Sec-WebSocket-Protocol 头"
    printf '%s\n' "$REQ"; FAIL=1
else
    pass "path 形态：不带 early data 头"
fi
REQ="$("$PROBE" ws-request "$PROFILE" vless-ws-early-custom-header 32 2>&1)"
check_contains "自定义 early-data-header-name 被使用" "$REQ" "X-Early-Data: "

echo ""
echo "--- 端到端：VLESS / VMess ws headers 64/1200/8192B"
"$PROBE" ws "$PROFILE" vless-ws-headers 127.0.0.1 "$ECHO_PORT" 64,1200,8192
"$PROBE" ws "$PROFILE" vmess-ws-headers 127.0.0.1 "$ECHO_PORT" 64,1200,8192

echo ""
echo "--- 端到端：early data（header 形态 / path 形态 / ?ed= 形态）"
"$PROBE" ws "$PROFILE" vless-ws-early-header 127.0.0.1 "$ECHO_PORT" 64,1200
"$PROBE" ws "$PROFILE" vless-ws-early-path 127.0.0.1 "$ECHO_PORT" 64,1200
"$PROBE" ws "$PROFILE" vmess-ws-ed-query 127.0.0.1 "$ECHO_PORT" 64,1200

echo ""
echo "--- 负向：缺 X-Required 必须被校验代理拒绝"
"$PROBE" ws-neg "$PROFILE" vless-ws-missing-header 127.0.0.1 "$ECHO_PORT"

echo ""
echo "--- 校验代理日志断言"
VLESS_LOG="$(cat "$VLESS_PROXY_LOG")"
VMESS_LOG="$(cat "$VMESS_PROXY_LOG")"
BOTH="$VLESS_LOG
$VMESS_LOG"
request_count=$(printf '%s\n' "$BOTH" | grep -c "^REQUEST" || true)
[ "$request_count" -eq 5 ] && pass "共 5 次 Upgrade 请求（2 headers + 3 early data 形态）" \
    || { echo "FAIL Upgrade 请求数 ${request_count} != 5"; FAIL=1; }
host_count=$(printf '%s\n' "$BOTH" | grep -c "^REQUEST.*host=ws.example.com" || true)
[ "$host_count" -eq 5 ] && pass "5 次请求的 Host 都被覆盖成 ws.example.com" \
    || { echo "FAIL Host 覆盖次数 ${host_count} != 5"; FAIL=1; }
required_count=$(printf '%s\n' "$BOTH" | grep -c "^REQUEST.*required=yes" || true)
[ "$required_count" -eq 5 ] && pass "5 次请求都带 X-Required: yes" \
    || { echo "FAIL X-Required 次数 ${required_count} != 5"; FAIL=1; }
test_count=$(printf '%s\n' "$BOTH" | grep -c "^REQUEST.*test=hello" || true)
[ "$test_count" -eq 5 ] && pass "5 次请求都带 X-Test-Header: hello" \
    || { echo "FAIL X-Test-Header 次数 ${test_count} != 5"; FAIL=1; }
ua_count=$(printf '%s\n' "$BOTH" | grep -c "ua=ws-probe/2.0" || true)
[ "$ua_count" -eq 1 ] && pass "User-Agent 覆盖生效（ws-probe/2.0）" \
    || { echo "FAIL User-Agent 覆盖次数 ${ua_count} != 1"; FAIL=1; }
early_header_count=$(printf '%s\n' "$BOTH" | grep -c "early_header_len=[1-9]" || true)
[ "$early_header_count" -eq 3 ] && pass "3 次请求最终用 Sec-WebSocket-Protocol 携带 early data（含 path 形态经代理还原）" \
    || { echo "FAIL header 形态 early data 次数 ${early_header_count} != 3"; FAIL=1; }
early_path_count=$(printf '%s\n' "$BOTH" | grep -c "early_path_len=[1-9]" || true)
[ "$early_path_count" -eq 1 ] && pass "1 次请求用 path 追加形态携带 early data（代理还原成 header 后 mihomo 接受）" \
    || { echo "FAIL path 形态 early data 次数 ${early_path_count} != 1"; FAIL=1; }
reject_count=$(printf '%s\n' "$BOTH" | grep -c "REJECT missing=x-required" || true)
[ "$reject_count" -eq 1 ] && pass "缺 header 的 Upgrade 被 400 拒绝" \
    || { echo "FAIL REJECT 次数 ${reject_count} != 1"; FAIL=1; }
if printf '%s\n' "$BOTH" | grep -q "ERROR"; then
    echo "FAIL 校验代理报错："
    printf '%s\n' "$BOTH" | grep "ERROR"
    FAIL=1
fi

if [ "$FAIL" -ne 0 ]; then
    echo ""
    echo "FAIL ws headers / early data 自检"
    exit 1
fi
echo ""
echo "PASS ws headers + early data（VLESS/VMess × Host/任意 header/User-Agent × header/path/ed 三种 early data × 负向）"
