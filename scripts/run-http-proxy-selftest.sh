#!/bin/bash
# HTTP / HTTPS 代理（CONNECT）自检：本地 CONNECT 代理桩 + TCP echo。
#
# 覆盖：
#   - 明文 HTTP 代理（type: http）CONNECT 64B/1200B/8192B 回显；
#   - 节点 `headers` 自定义头（新增 + 覆盖默认 User-Agent）；
#   - Basic 认证（用户名密码都填才发）；
#   - TLS 到代理（type: https）skip-cert-verify 正向 / 不做 skip 的证书负向；
#   - 缺必需头 / 缺认证的负向（代理 400 / 407，客户端明确报错）；
#   - `connectRequest` 线上字节断言（默认头、自定义头覆盖、认证头顺序）。
#
# 不依赖 NE/VPN，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/http-proxy"
mkdir -p "$D"

PY="${PYTHON:-python3}"
PROBE="$D/http-proxy-selftest"

echo "==> 编译 HTTP 代理自检"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/HTTPProxyDialer.swift ne/Merged/Core/Diag.swift \
    Tools/HTTPProxySelfTest/main.swift \
    -framework Network -framework Security -framework Foundation \
    -o "$PROBE"

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

# ── 代理桩 ────────────────────────────────────────────────────────────
# 读完 CONNECT 请求头后校验（可选），再连目标并双向转发。
# 请求头原文追加到 --log，供脚本断言。
cat > "$D/connect_proxy.py" <<'PYPROXY'
import argparse
import base64
import socket
import ssl
import sys
import threading

parser = argparse.ArgumentParser()
parser.add_argument("--listen", required=True)
parser.add_argument("--log", required=True)
parser.add_argument("--require-header", default="")
parser.add_argument("--require-auth", default="")
parser.add_argument("--tls-cert", default="")
parser.add_argument("--tls-key", default="")
parser.add_argument("--greet", default="")
args = parser.parse_args()

host, port = args.listen.rsplit(":", 1)
port = int(port)
log_lock = threading.Lock()


def log_request(text):
    with log_lock, open(args.log, "a") as handle:
        handle.write(text)
        handle.write("\n---\n")


def read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return None, b""
        data += chunk
    head, leftover = data.split(b"\r\n\r\n", 1)
    return head, leftover


def respond(conn, status, extra=b""):
    reason = {200: "Connection established", 400: "Bad Request",
              407: "Proxy Authentication Required"}[status]
    # extra 故意和响应头放在同一次发送里：客户端读响应头时会一次读到
    # 「头 + 目标数据」，用来验证多读的字节被缓存而不是丢掉。
    conn.sendall(("HTTP/1.1 %d %s\r\n\r\n" % (status, reason)).encode() + extra)


def pipe(src, dst):
    try:
        while True:
            chunk = src.recv(65536)
            if not chunk:
                break
            dst.sendall(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn):
    try:
        head, leftover = read_head(conn)
        if head is None:
            return
        text = head.decode("iso-8859-1")
        log_request(text)
        lines = text.split("\r\n")
        request_line = lines[0]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        if args.require_header:
            want_key, want_value = args.require_header.split(":", 1)
            if headers.get(want_key.strip().lower(), "") != want_value.strip():
                respond(conn, 400)
                return
        if args.require_auth:
            want = "Basic " + base64.b64encode(args.require_auth.encode()).decode()
            if headers.get("proxy-authorization", "") != want:
                respond(conn, 407)
                return
        parts = request_line.split(" ")
        if len(parts) < 2 or parts[0] != "CONNECT":
            respond(conn, 400)
            return
        authority = parts[1]
        if authority.startswith("["):
            host_part, port_part = authority[1:].split("]")
            target_port = int(port_part.lstrip(":"))
        else:
            host_part, port_part = authority.rsplit(":", 1)
            target_port = int(port_part)
        upstream = socket.create_connection((host_part, target_port), timeout=10)
        respond(conn, 200, args.greet.encode())
        if leftover:
            upstream.sendall(leftover)
        threading.Thread(target=pipe, args=(conn, upstream), daemon=True).start()
        pipe(upstream, conn)
    except Exception as error:  # 代理桩：把异常写出来，便于定位
        print("proxy error: %r" % (error,), file=sys.stderr, flush=True)
    finally:
        try:
            conn.close()
        except OSError:
            pass


listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind((host, port))
listener.listen(64)
context = None
if args.tls_cert:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.tls_cert, args.tls_key)
print("READY", flush=True)

while True:
    client, _ = listener.accept()
    if context is not None:
        try:
            client = context.wrap_socket(client, server_side=True)
        except ssl.SSLError as error:
            print("tls handshake error: %r" % (error,), file=sys.stderr, flush=True)
            client.close()
            continue
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYPROXY

# ── echo 服务 ─────────────────────────────────────────────────────────
ECHO_PORT=$(free_port)
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket
import sys
import threading

port = int(sys.argv[1])
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(64)
print("READY", flush=True)


def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()


while True:
    client, _ = server.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PYECHO
ECHO_PID=$!

# ── TLS 代理自签证书 ──────────────────────────────────────────────────
CERT="$D/proxy-cert.pem"
KEY="$D/proxy-key.pem"
if [ ! -f "$CERT" ] || [ ! -f "$KEY" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" \
        -days 30 -subj "/CN=localhost" >/dev/null 2>&1
fi

PROXY_PID=""
stop_proxy() {
    if [ -n "$PROXY_PID" ]; then
        kill "$PROXY_PID" 2>/dev/null || true
        wait "$PROXY_PID" 2>/dev/null || true
        PROXY_PID=""
    fi
}
cleanup() {
    stop_proxy
    kill "$ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || { echo "echo 启动失败"; cat "$D/echo.log"; exit 1; }

start_proxy() {
    stop_proxy
    PROXY_PORT=$(free_port)
    PROXY_LOG="$D/proxy-$PROXY_PORT.log"
    : > "$PROXY_LOG"
    "$PY" "$D/connect_proxy.py" --listen "127.0.0.1:$PROXY_PORT" --log "$PROXY_LOG" \
        "$@" > "$D/proxy-stdout-$PROXY_PORT.log" 2>&1 &
    PROXY_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$D/proxy-stdout-$PROXY_PORT.log" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "代理桩启动失败（$*）"; cat "$D/proxy-stdout-$PROXY_PORT.log"; exit 1
}

connection() { echo "127.0.0.1:$PROXY_PORT"; }
target() { echo "127.0.0.1:$ECHO_PORT"; }

# ── 1. 明文 CONNECT + 自定义头 ────────────────────────────────────────
echo "==> 明文 CONNECT + headers（64/1200/8192B）"
start_proxy --require-header "X-Test: yes"
for size in 64 1200 8192; do
    "$PROBE" --proxy "$(connection)" --target "$(target)" --bytes "$size" \
        --header "X-Test: yes"
done
grep -q "X-Test: yes" "$PROXY_LOG" || { echo "代理没收到自定义头"; cat "$PROXY_LOG"; exit 1; }
grep -q "User-Agent: Go-http-client/1.1" "$PROXY_LOG" \
    || { echo "默认 User-Agent 不对"; cat "$PROXY_LOG"; exit 1; }
echo "PASS 自定义头 + 默认头"

# ── 1b. 服务端先说话：CONNECT 头后多余的字节必须不丢 ──────────────────
echo "==> 服务端先说话（CONNECT 响应头 + greeting 同包）"
start_proxy --require-header "X-Test: yes" --greet "HELLO-SERVER-FIRST"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 1200 \
    --header "X-Test: yes" --expect-greeting "HELLO-SERVER-FIRST"
echo "PASS 服务端先说话"

# ── 2. headers 覆盖默认 User-Agent ────────────────────────────────────
echo "==> headers 覆盖默认头"
start_proxy --require-header "User-Agent: sdp-selftest/2.0"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 8192 \
    --header "User-Agent: sdp-selftest/2.0"
grep -q "User-Agent: Go-http-client/1.1" "$PROXY_LOG" \
    && { echo "自定义 User-Agent 没覆盖默认值"; cat "$PROXY_LOG"; exit 1; }
echo "PASS 覆盖默认头"

# ── 3. Basic 认证 ─────────────────────────────────────────────────────
echo "==> Basic 认证"
start_proxy --require-auth "u1:p1"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 1200 \
    --user u1 --pass p1
grep -q "Proxy-Authorization: Basic dTE6cDE=" "$PROXY_LOG" \
    || { echo "认证头不对"; cat "$PROXY_LOG"; exit 1; }
echo "PASS Basic 认证"

# ── 4. TLS 到代理（https） ────────────────────────────────────────────
echo "==> TLS 到代理（skip-cert-verify 正向）"
start_proxy --tls-cert "$CERT" --tls-key "$KEY" --require-header "X-Tls: 1"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 8192 \
    --tls --skip-cert-verify --header "X-Tls: 1"
echo "==> TLS 到代理（不 skip 证书的负向）"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 64 \
    --tls --header "X-Tls: 1" --expect-fail
echo "PASS TLS 到代理"

# ── 5. 负向：缺必需头 / 缺认证 ────────────────────────────────────────
echo "==> 负向：缺必需头（代理 400）"
start_proxy --require-header "X-Required: 1"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 64 --expect-fail
echo "==> 负向：缺认证（代理 407）"
start_proxy --require-auth "u1:p1"
"$PROBE" --proxy "$(connection)" --target "$(target)" --bytes 64 --expect-fail
echo "PASS 负向"

# ── 6. connectRequest 线上字节 ────────────────────────────────────────
echo "==> connectRequest 线上字节"
REQUEST="$("$PROBE" --dump-request --user u1 --pass p1 \
    --header "User-Agent: custom/1" --header "X-A: 1" | tr -d '\r')"
echo "$REQUEST" | head -1 | grep -qx "CONNECT example.com:443 HTTP/1.1" \
    || { echo "请求行不对：$(echo "$REQUEST" | head -1)"; exit 1; }
echo "$REQUEST" | grep -qx "User-Agent: custom/1" \
    || { echo "自定义 User-Agent 没生效"; echo "$REQUEST"; exit 1; }
echo "$REQUEST" | grep -qx "User-Agent: Go-http-client/1.1" \
    && { echo "默认 User-Agent 与自定义重复"; echo "$REQUEST"; exit 1; }
echo "$REQUEST" | grep -qx "Proxy-Authorization: Basic dTE6cDE=" \
    || { echo "认证头缺失"; echo "$REQUEST"; exit 1; }
# 只填用户名/密码之一：不发认证头（mihomo 语义）
REQUEST="$("$PROBE" --dump-request --user u1 | tr -d '\r')"
echo "$REQUEST" | grep -q "Proxy-Authorization" \
    && { echo "只有用户名也发了认证头"; echo "$REQUEST"; exit 1; }
echo "PASS connectRequest 字节"

echo
echo "PASS HTTP/HTTPS 代理（CONNECT、headers、Basic 认证、TLS 到代理、负向、字节断言）"
