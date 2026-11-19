#!/bin/bash
# VMess `network: http`（HTTP/1.1 obfs）自检：真实服务端 + 本机 TCP echo。
#
# 为什么服务端是 sing-box 而不是 Xray/v2ray-core：
#   - Xray 26.3.27 已经把 HTTP transport 标记为 removed feature
#     （`infra/conf/transport_internet.go` 里 "h2"/"h3"/"http" 直接返回
#     PrintRemovedFeatureError），只保留 tcp/ws/grpc/h2(http2)/xhttp 等；
#   - v2ray-core v4.45 / v5.54 的 `network: http` 也已经是 HTTP/2 transport
#     （`transport/internet/http/dialer.go` 用 http2.Transport，且强制 TLS），
#     不是 mihomo/Clash 里 `network: http` 的 HTTP/1.1 obfs 语义；
#   - sing-box 的 `transport/v2rayhttp` 是现存维护实现，vmess inbound 支持
#     `"transport": {"type": "http", ...}`（v2rayhttp.NewServer），与本仓库
#     客户端要打通的「HTTP 请求头 + body 即 VMess 握手、响应头后裸流」完全一致。
#   所以这里用真实 sing-box 二进制做服务端（SING_BOX= 可指定，缺省从
#   ~/go/bin、PATH、build/servers 找；都没有时用 go install 离线缓存构建）。
#
# 覆盖：
#   1) 默认形态（不发 http-opts）：GET /，host=服务器地址；
#   2) http-opts：GET + path + host；POST + path + host + 自定义 headers，
#      并在客户端与服务端之间插一个记录转发器，断言请求行/请求头真的发出；
#   3) 64/1200/8192/65536B 回显逐字节一致（AEAD 头，alterId=0）；
#   4) 负向：method/path/host 不匹配、服务端不支持 HTTP obfs（mihomo vmess
#      tcp inbound）都必须明确失败，不能挂死或静默成功；
#   5) 默认 tcp/ws/grpc 回归（scripts/run-vmess-selftest.sh，可用
#      SKIP_TCP_REGRESSION=1 跳过）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/vmess-http"
mkdir -p "$D"

# JLS.swift（VMessDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
# 本探针不跑 JLS，但生产代码编译/链接需要这份桥与符号（与 run-jls-vmess 一致）。
FW="$SELFTEST_TRANSPORT_FW"
mkdir -p "$D"
cat > "$D/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"


MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }
PY="${PYTHON:-python3}"
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"

SING_BOX="${SING_BOX:-}"
if [ -z "$SING_BOX" ]; then
    for candidate in "$ROOT/build/servers/sing-box" \
                     "$(command -v sing-box || true)" "$HOME/go/bin/sing-box"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then SING_BOX="$candidate"; break; fi
    done
fi
if [ -z "$SING_BOX" ]; then
    echo "==> 未找到 sing-box，用 go install 构建（github.com/sagernet/sing-box/cmd/sing-box@v1.14.4）"
    GOBIN="$ROOT/build/servers" GOFLAGS=-mod=mod \
        go install github.com/sagernet/sing-box/cmd/sing-box@v1.14.4
    SING_BOX="$ROOT/build/servers/sing-box"
fi
[ -x "$SING_BOX" ] || { echo "sing-box 不可执行：$SING_BOX" >&2; exit 1; }
echo "==> 服务端 sing-box：${SING_BOX}（$("$SING_BOX" version 2>&1 | head -1)）"

free_tcp_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

echo "==> 编译 VMess 探针"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header "$D/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/SSRDialer.swift \
    ne/Proxy/VMess/VMessCrypto.swift ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/RestlsSelfTestStub.swift \
    Tools/VMessSelfTest/main.swift \
    "$D/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -framework CryptoKit \
    -Xlinker -rpath -Xlinker "$FW" -lc++ \
    -o "$D/vmess-http-selftest"
PROBE="$D/vmess-http-selftest"

echo "==> supports() 接受/拒绝语义（含 network=http / http-opts）"
"$PROBE" --variants

# ---- 目标：本机 TCP echo ----
ECHO_PORT=$(free_tcp_port)
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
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

# ---- 服务端：sing-box 三个 vmess + http obfs inbound ----
GET_PORT=$(free_tcp_port)
POST_PORT=$(free_tcp_port)
DEFAULT_PORT=$(free_tcp_port)
RECORDER_PORT=$(free_tcp_port)
MIHOMO_PORT=$(free_tcp_port)
SING_CONFIG="$D/sing-box.json"
cat > "$SING_CONFIG" <<JSON
{
  "log": {"level": "debug", "timestamp": true},
  "inbounds": [
    {
      "type": "vmess", "tag": "vmess-http-get",
      "listen": "127.0.0.1", "listen_port": $GET_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "transport": {
        "type": "http",
        "host": ["example.com"],
        "path": "/vmesshttp",
        "method": "GET",
        "headers": {"X-Obfs-Resp": "get"}
      }
    },
    {
      "type": "vmess", "tag": "vmess-http-post",
      "listen": "127.0.0.1", "listen_port": $POST_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "transport": {
        "type": "http",
        "host": ["post.example"],
        "path": "/post",
        "method": "POST",
        "headers": {"X-Obfs-Resp": "post"}
      }
    },
    {
      "type": "vmess", "tag": "vmess-http-default",
      "listen": "127.0.0.1", "listen_port": $DEFAULT_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "transport": {"type": "http"}
    }
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
"$SING_BOX" check -c "$SING_CONFIG"

# 记录转发器：把客户端发出的 HTTP 请求头原样记下来再转发到 POST inbound，
# 用于断言 http-opts 的 method/path/host/自定义 headers 真的写在线上。
cat > "$D/recorder.py" <<'PYREC'
import socket
import sys
import threading

listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", listen_port))
server.listen(8)
lock = threading.Lock()
print("READY", flush=True)


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client):
    upstream = socket.create_connection(("127.0.0.1", target_port))
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        data = client.recv(4096)
        if not data:
            break
        buffer += data
    head, _, rest = buffer.partition(b"\r\n\r\n")
    with lock:
        with open(log_path, "ab") as handle_log:
            handle_log.write(head + b"\r\n\r\n" + b"-----REQEND-----\n")
    upstream.sendall(head + b"\r\n\r\n")
    if rest:
        upstream.sendall(rest)
    reader = threading.Thread(target=pipe, args=(client, upstream), daemon=True)
    reader.start()
    pipe(upstream, client)
    reader.join(timeout=2)
    for sock in (upstream, client):
        try:
            sock.close()
        except OSError:
            pass


while True:
    conn, _ = server.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYREC
rm -f "$D/request.log"
"$PY" "$D/recorder.py" "$RECORDER_PORT" "$POST_PORT" "$D/request.log" \
    > "$D/recorder.log" 2>&1 &
RECORDER_PID=$!

# 负向用：mihomo 的普通 vmess tcp inbound（不是 HTTP obfs）。
MIHOMO_HOME="$D/mihomo-home"
mkdir -p "$MIHOMO_HOME"
cat > "$D/mihomo.yaml" <<YAML
log-level: warning
mode: rule
listeners:
  - name: vmess-tcp
    type: vmess
    port: $MIHOMO_PORT
    listen: 127.0.0.1
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
rules:
  - MATCH,DIRECT
YAML

SING_PID=""
MIHOMO_PID=""
cleanup() {
    kill "$ECHO_PID" 2>/dev/null || true
    kill "$RECORDER_PID" 2>/dev/null || true
    if [ -n "$SING_PID" ]; then kill "$SING_PID" 2>/dev/null || true; fi
    if [ -n "$MIHOMO_PID" ]; then kill "$MIHOMO_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

for log in "$D/echo.log" "$D/recorder.log"; do
    for _ in $(seq 1 100); do
        grep -q READY "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q READY "$log" || { echo "启动失败：$log"; cat "$log"; exit 1; }
done

echo "==> 启动 sing-box vmess+http inbound get:$GET_PORT post:$POST_PORT default:${DEFAULT_PORT}（echo:${ECHO_PORT}）"
"$SING_BOX" run -c "$SING_CONFIG" > "$D/sing-box.log" 2>&1 &
SING_PID=$!
for _ in $(seq 1 200); do
    [ "$(grep -c "tcp server started" "$D/sing-box.log" 2>/dev/null || true)" -ge 3 ] && break
    sleep 0.05
done
[ "$(grep -c "tcp server started" "$D/sing-box.log" 2>/dev/null || true)" -ge 3 ] \
    || { echo "sing-box 启动失败"; cat "$D/sing-box.log"; exit 1; }

echo "==> 启动 mihomo vmess tcp inbound（负向：非 HTTP obfs）:$MIHOMO_PORT"
"$MIHOMO" -d "$MIHOMO_HOME" -f "$D/mihomo.yaml" > "$D/mihomo.log" 2>&1 &
MIHOMO_PID=$!
for _ in $(seq 1 200); do
    "$PY" - "$MIHOMO_PORT" 2>/dev/null <<'PYWAIT' && break
import socket
import sys
s = socket.socket()
s.settimeout(0.2)
ok = s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0
s.close()
sys.exit(0 if ok else 1)
PYWAIT
    sleep 0.05
done

# ---- 正向 ----
run_case() {
    local label="$1" port="$2" size="$3" path="$4" method="$5" host="$6" headers="$7"
    local -a extra=()
    if [ -n "$headers" ]; then extra=("$headers"); fi
    echo "==> ${label}（${size} B）"
    "$PROBE" --http 127.0.0.1 "$port" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$size" "$path" "$method" "$host" ${extra[@]+"${extra[@]}"}
}

echo "--- 默认形态：不发 http-opts（GET /，Host=服务器地址）"
for size in 64 1200 8192 65536; do
    echo "==> 默认 GET /（$size B）"
    "$PROBE" --http 127.0.0.1 "$DEFAULT_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$size" / GET ""
done

echo "--- http-opts：GET + path + host"
for size in 64 1200 8192 65536; do
    run_case "GET /vmesshttp host=example.com" "$GET_PORT" "$size" \
        /vmesshttp GET example.com ""
done

echo "--- http-opts.headers.Host 覆盖请求 Host（mihomo 语义）"
run_case "GET /vmesshttp host 来自 headers.Host" "$GET_PORT" 1200 \
    /vmesshttp GET "" "Host: example.com"

echo "--- http-opts：POST + path + host + 自定义 headers（经记录转发器）"
for size in 1200 8192; do
    run_case "POST /post host=post.example + headers" "$RECORDER_PORT" "$size" \
        /post POST post.example "X-Custom-Header: hello;X-Another: 42"
done

echo "--- 断言记录转发器捕获的请求行与请求头"
REQ_LOG="$D/request.log"
REQ_CLEAN="$D/request.clean"
# 线上的 HTTP 头是 CRLF 结尾，去掉 \r 再按整行断言。
tr -d '\r' < "$REQ_LOG" > "$REQ_CLEAN"
fail=0
for pattern in '^POST /post HTTP/1\.1$' '^Host: post\.example$' \
               '^X-Custom-Header: hello$' '^X-Another: 42$'; do
    if grep -Eq "$pattern" "$REQ_CLEAN"; then
        echo "PASS 请求头断言 /$pattern/"
    else
        echo "FAIL 记录里缺少 /$pattern/"; cat "$REQ_CLEAN"; fail=1
    fi
done
[ "$fail" -eq 0 ] || exit 1

# ---- 负向：必须明确失败（非零退出，且不能挂死）----
expect_negative() {
    local label="$1"; shift
    local output
    if output=$("$@" 2>&1); then
        echo "FAIL $label 本应失败却成功"; echo "$output"; exit 1
    fi
    echo "PASS $label 明确失败：$(echo "$output" | tail -1)"
}
echo "--- 负向：http-opts 不匹配"
expect_negative "method 不匹配（服务端 GET，客户端 POST）" \
    "$PROBE" --http 127.0.0.1 "$GET_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" 64 /vmesshttp POST example.com
expect_negative "path 不匹配" \
    "$PROBE" --http 127.0.0.1 "$GET_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" 64 /wrongpath GET example.com
expect_negative "host 不匹配" \
    "$PROBE" --http 127.0.0.1 "$GET_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" 64 /vmesshttp GET wrong.example
echo "--- 负向：服务端不是 HTTP obfs（mihomo vmess tcp inbound）"
expect_negative "服务端非 HTTP obfs" \
    "$PROBE" --http 127.0.0.1 "$MIHOMO_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" 64 / GET example.com

# ---- 默认路径回归 ----
if [ "${SKIP_TCP_REGRESSION:-0}" = "1" ]; then
    echo "==> 跳过 tcp/ws/grpc 回归（SKIP_TCP_REGRESSION=1）"
else
    echo "==> 默认 tcp/ws/grpc 回归（scripts/run-vmess-selftest.sh）"
    "$ROOT/scripts/run-vmess-selftest.sh" > "$D/tcp-regression.log" 2>&1
    tail -1 "$D/tcp-regression.log"
fi

echo "PASS VMess HTTP/1.1 obfs（network: http；sing-box v2rayhttp 服务端；"
echo "     默认/自定义 http-opts × 64/1200/8192/65536B；负向 4 项明确失败；"
echo "     tcp/ws/grpc 回归）"
