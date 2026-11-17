#!/bin/bash
# SSR 原生客户端的 obfs 层自检：tls1.2_ticket_auth / http_simple /
# http_post / random_head。服务端用**上游 Python SSR 3.4.0**（obfs 的
# 服务端方向不在本仓库的参考服务端里实现，避免两份实现互相「对齐」）。
#
# 依赖：
#   - python3 + cryptography
#   - 上游 SSR 3.4.0 源码目录：SSR_UPSTREAM_DIR（默认 /tmp/ssrpy2）
#     形如 https://github.com/shadowsocksrr/shadowsocksr 的 checkout
#
# 每条组合 64 / 1200 / 8192 / 65536B 回显逐字节一致。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
mkdir -p build/ssr

PY="${SSR_PYTHON:-python3}"
UPSTREAM="${SSR_UPSTREAM_DIR:-/tmp/ssrpy2}"
if [ ! -f "$UPSTREAM/shadowsocks/server.py" ]; then
    echo "缺少上游 SSR 3.4.0 源码：${UPSTREAM}（设 SSR_UPSTREAM_DIR）" >&2
    exit 1
fi
if ! grep -q "3.4.0" "$UPSTREAM/shadowsocks/version.py" 2>/dev/null; then
    echo "上游版本不是 3.4.0：$UPSTREAM" >&2
    exit 1
fi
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
ECHO_LOG="build/ssr/echo-obfs.log"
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

# SSR 服务端用上游实现；每个 case 一个干净进程（obfs 状态机不跨连接复用）。
run_case() {
    local protocol="$1" obfs="$2" obfs_param="${3:-}"
    local port cfg log
    port=$(free_port)
    cfg="build/ssr/upstream-${protocol}-${obfs}.json"
    log="build/ssr/upstream-${protocol}-${obfs}.log"
    "$PY" - "$port" "$protocol" "$obfs" "$obfs_param" > "$cfg" <<'PYCFG'
import json
import sys
port, protocol, obfs, param = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
print(json.dumps({
    "server": "127.0.0.1", "server_port": int(port),
    "password": "testpass", "method": "aes-256-cfb",
    "protocol": protocol, "protocol_param": "",
    "obfs": obfs, "obfs_param": param,
    "timeout": 60, "workers": 1,
    "forbidden_ip": "255.255.255.255/32", "verbose": 1,
}))
PYCFG
    # server.py 自己会 chdir 到源码目录，不要套子 shell：否则 kill 只杀
    # 子 shell，Python 服务端会残留在后台。
    "$PY" "$UPSTREAM/shadowsocks/server.py" -c "$PWD/$cfg" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 200); do
        grep -q "server start" "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q "server start" "$log" \
        || { echo "SSR 服务端启动失败"; cat "$log"; exit 1; }
    echo "==> $protocol / $obfs / aes-256-cfb"
    for size in 64 1200 8192 65536; do
        ./build/ssr/ssr-selftest 127.0.0.1 "$port" testpass aes-256-cfb \
            "$protocol" "$obfs" 127.0.0.1 "$ECHO_PORT" "$size"
    done
    grep -q "TCP request" "$log" || { echo "服务端没有建立目标连接"; cat "$log"; exit 1; }
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

run_case origin tls1.2_ticket_auth
run_case auth_sha1_v4 tls1.2_ticket_auth
run_case auth_aes128_md5 tls1.2_ticket_auth
run_case origin tls1.2_ticket_auth_compatible

run_case origin http_simple
run_case auth_sha1_v4 http_simple
run_case origin http_simple_compatible
run_case origin http_post
run_case auth_sha1_v4 http_post
run_case origin random_head
run_case auth_sha1_v4 random_head
run_case origin random_head_compatible

echo "PASS SSR obfs 层（tls1.2_ticket_auth / http_simple / http_post / random_head）"
