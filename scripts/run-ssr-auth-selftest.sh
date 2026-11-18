#!/bin/bash
# SSR 原生客户端（SSRDialer）自检：本机参考服务端 + TCP 回显。
#
# 覆盖：
#   - cipher：aes-128/192/256-cfb；
#   - protocol：origin、auth_sha1_v4、auth_aes128_md5/sha1、
#     auth_chain_a/b/c/d（矩阵全覆盖）；
#   - obfs：plain；
#   - 每条组合 64 / 1200 / 8192 / 65536B 回显逐字节一致；
#   - protocol-param 多用户形态（auth_aes128_* 哈希、auth_chain_* 原文）；
#   - 负向：错 password、客户端/服务端 protocol 不匹配必须收不到回显，
#     参考服务端日志给出 SESSION_ERROR；
#   - 明确拒绝：auth_chain_e/f 尚未实现，supports() 必须返回 false。
#
# 参考服务端是 Tools/SSRServer/ssr_server.py：按公开协议格式独立实现的
# 服务端方向（不是上游代码）。auth_chain 的 TCP 帧格式已用上游
# ssr-native 服务端（独立 C 实现）做过互操作验证。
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

echo "==> cipher × protocol 矩阵（64/1200/8192/65536B）"
for cipher in aes-128-cfb aes-192-cfb aes-256-cfb; do
    for protocol in origin auth_sha1_v4 auth_aes128_md5 \
                    auth_aes128_sha1 auth_chain_a auth_chain_b \
                    auth_chain_c auth_chain_d; do
        run_case "$cipher" "$protocol" plain
    done
done

echo "==> protocol-param 多用户形态"
# auth_aes128_*：userKey = hash(password)；auth_chain_*：userKey = 原文。
run_case aes-256-cfb auth_aes128_md5 plain "1000:userpass"
run_case aes-256-cfb auth_aes128_sha1 plain "2000:userpass"
run_case aes-256-cfb auth_chain_a plain "3000:chainpass"
run_case aes-256-cfb auth_chain_b plain "3001:chainpass"
run_case aes-256-cfb auth_chain_c plain "3002:chainpass"
run_case aes-256-cfb auth_chain_d plain "3003:chainpass"

# ── 负向：错 password / protocol 不匹配都必须收不到回显 ──────────────────
run_negative() { # 标签 客户端password 客户端protocol 服务端protocol
    local tag="$1" clientPassword="$2" clientProtocol="$3"
    local serverProtocol="$4"
    local port log output
    port=$(free_port)
    log="build/ssr/negative-${tag}.log"
    echo "==> 负向 ${tag}：客户端 protocol=${clientProtocol} " \
         "password=${clientPassword} / 服务端 protocol=${serverProtocol}"
    "$PY" Tools/SSRServer/ssr_server.py \
        --host 127.0.0.1 --port "$port" --password testpass \
        --method aes-256-cfb --protocol "$serverProtocol" --obfs plain \
        > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q READY "$log" || { echo "SSR 服务端启动失败"; cat "$log"; exit 1; }
    output=$(SSR_TCP_EXPECT_NO_ECHO=1 SSR_TCP_TIMEOUT=8 \
        ./build/ssr/ssr-selftest 127.0.0.1 "$port" "$clientPassword" \
        aes-256-cfb "$clientProtocol" plain 127.0.0.1 "$ECHO_PORT" 1200 2>&1) \
        || { echo "FAIL 负向用例客户端异常退出：$output"; exit 1; }
    case "$output" in
        *"PASS SSR TCP 无回显"*)
            echo "PASS 负向 ${tag}（收不到回显）" ;;
        *)
            echo "FAIL 负向 ${tag}：$output"; exit 1 ;;
    esac
    grep -q "SESSION_ERROR" "$log" \
        || { echo "FAIL 服务端没有给出 SESSION_ERROR（${tag}）"; cat "$log"; exit 1; }
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

# origin 没有认证层，错密码解出的随机字节可能碰巧被解析成目标地址；用带
# 认证的 auth_sha1_v4 才能让服务端确定性地识别 auth 失败。
run_negative wrong-password wrongpass auth_sha1_v4 auth_sha1_v4
run_negative protocol-mismatch-chain testpass auth_chain_c auth_chain_a
run_negative protocol-mismatch-chain-d testpass auth_chain_d auth_chain_b

# ── e/f 必须明确拒绝 ────────────────────────────────────────────────────
supports_of() { # cipher protocol obfs
    ./build/ssr/ssr-selftest supports 127.0.0.1 1 testpass "$1" "$2" "$3"
}

reject_client() { # protocol
    local protocol="$1" output
    output=$(supports_of aes-256-cfb "$protocol" plain)
    if [ "$output" = "SUPPORTS false" ]; then
        echo "PASS 拒绝 ${protocol}（supports() == false）"
    else
        echo "FAIL ${protocol}：supports() 应返回 false，实际：$output"; exit 1
    fi
}

echo "==> 未实现变体必须明确拒绝"
reject_client auth_chain_e
reject_client auth_chain_f

# 已知的 obfs 组合限制：b/c/d 的 TCP 填充长度依赖 protocol overhead，带
# tls1.2_ticket_fastauth 时和服务端对不齐，supports() 必须拒绝；a 不受影响。
reject_variant() { # protocol obfs
    local protocol="$1" obfs="$2" output
    output=$(supports_of aes-256-cfb "$protocol" "$obfs")
    if [ "$output" = "SUPPORTS false" ]; then
        echo "PASS 拒绝 ${protocol}+${obfs}（supports() == false）"
    else
        echo "FAIL ${protocol}+${obfs}：supports() 应返回 false，实际：$output"
        exit 1
    fi
}

accept_supports() { # protocol obfs
    local protocol="$1" obfs="$2" output
    output=$(supports_of aes-256-cfb "$protocol" "$obfs")
    if [ "$output" = "SUPPORTS true" ]; then
        echo "PASS 放行 ${protocol}+${obfs}（supports() == true）"
    else
        echo "FAIL ${protocol}+${obfs}：不应被 supports() 拒绝，实际：$output"
        exit 1
    fi
}

reject_variant auth_chain_b tls1.2_ticket_fastauth
reject_variant auth_chain_c tls1.2_ticket_fastauth
reject_variant auth_chain_d tls1.2_ticket_fastauth
accept_supports auth_chain_a tls1.2_ticket_fastauth

echo "PASS SSR 原生客户端（origin / auth_sha1_v4 / auth_aes128_* / auth_chain_a-d，TCP）"
