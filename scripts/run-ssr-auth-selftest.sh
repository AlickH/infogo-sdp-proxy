#!/bin/bash
# SSR 原生客户端（SSRDialer）自检：本机参考服务端 + TCP 回显。
#
# 覆盖：
#   - cipher：aes-128/192/256-cfb；
#   - protocol：origin、auth_sha1_v4（后续 auth_aes128_* / obfs 也在这里加）；
#   - obfs：plain；
#   - 每条组合 64 / 1200 / 8192 / 65536B 回显逐字节一致。
#
# 参考服务端是 Tools/SSRServer/ssr_server.py：按公开协议格式独立实现的
# 服务端方向（不是上游代码）。它已与上游 Python SSR 3.4.0 客户端做过
# 互操作验证（见 docs/NATIVE-PROXY.md 的 SSR 一节）。
#
# 依赖：python3 + cryptography。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
mkdir -p build/ssr

PY="${SSR_PYTHON:-python3}"
if ! "$PY" -c 'import cryptography' 2>/dev/null; then
    echo "缺少 cryptography：$PY -m pip install cryptography" >&2
    exit 1
fi

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

echo "==> 编译 SSRDialer 自检"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/SSRDialer.swift \
    Tools/SSRSelfTest/main.swift \
    -framework Network -framework Security -framework Foundation \
    -o build/ssr/ssr-selftest

ECHO_PORT=$(free_port)
ECHO_LOG="build/ssr/echo.log"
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

run_case() {
    local cipher="$1" protocol="$2" obfs="$3" param="${4:-}"
    local port log
    port=$(free_port)
    log="build/ssr/server-$protocol-$obfs-$cipher${param:+-user}.log"
    local extra=()
    if [ -n "$param" ]; then extra+=(--protocol-param "$param"); fi
    "$PY" Tools/SSRServer/ssr_server.py \
        --host 127.0.0.1 --port "$port" --password testpass \
        --method "$cipher" --protocol "$protocol" --obfs "$obfs" \
        ${extra[@]+"${extra[@]}"} > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q READY "$log" || { echo "SSR 服务端启动失败"; cat "$log"; exit 1; }
    echo "==> $protocol / $obfs / $cipher ${param:+(user $param)}"
    for size in 64 1200 8192 65536; do
        ./build/ssr/ssr-selftest 127.0.0.1 "$port" testpass "$cipher" \
            "$protocol" "$obfs" 127.0.0.1 "$ECHO_PORT" "$size" "$param"
    done
    grep -q "CONNECT" "$log" || { echo "服务端没有建立目标连接"; cat "$log"; exit 1; }
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

run_case aes-256-cfb origin plain
run_case aes-256-cfb auth_sha1_v4 plain
run_case aes-128-cfb auth_sha1_v4 plain
run_case aes-192-cfb auth_sha1_v4 plain
run_case aes-256-cfb auth_aes128_md5 plain
run_case aes-256-cfb auth_aes128_sha1 plain
# 多用户形态：uid:password（userKey = hash(password)）。
run_case aes-256-cfb auth_aes128_md5 plain "1000:userpass"
run_case aes-256-cfb auth_aes128_sha1 plain "2000:userpass"

echo "PASS SSR 原生客户端（origin / auth_sha1_v4 / auth_aes128_*）"
