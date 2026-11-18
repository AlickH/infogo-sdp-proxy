#!/bin/bash
# SSR 原生客户端（SSRDialer）UDP 自检：本机参考服务端 + UDP echo。
#
# 覆盖：
#   - cipher × protocol 全矩阵：aes-128/192/256-cfb ×
#     origin / auth_sha1_v4 / auth_aes128_md5 / auth_aes128_sha1 /
#     auth_chain_a / auth_chain_b / auth_chain_c / auth_chain_d；
#   - IPv4 与域名目标；32 / 1200 / 8192B 回包逐字节一致，且回包地址正确
#     （域名目标由服务端解析，回包地址是解析后的 IP）；
#   - protocol-param 多用户形态：auth_aes128_*（userKey = hash(password)）、
#     auth_chain_*（userKey = password 原文）；
#   - 负向：错 password、客户端/服务端 protocol 不匹配时必须在等待窗口内
#     收不到回包，且参考服务端日志给出明确的 UDP_ERROR；
#   - 明确拒绝：不支持的 cipher / protocol 在 SSRDialer.supports() 与服务端
#     启动阶段就要失败，不允许静默降级。
#
# 参考服务端是 Tools/SSRServer/ssr_server.py：按公开协议格式独立实现的服务端
# 方向（不是上游代码），UDP 部分与 TCP 共用同一端口。
#
# 编译参数用 scripts/selftest-env.sh 的最小子集。这里用
# Tools/SSRSelfTest/ProxyTransportStub.swift 替身而不是真实 ProxyTransport：
# UDP 数据报直接走 NWConnection(.udp)，完全不经过 TCP 传输层；真实
# ProxyTransport 现在牵着 BoringTLS（mTLS / ECH）的 ObjC++ / BoringSSL 编译链，
# 与 UDP 无关。SSRDialer 的 TCP 路径由 scripts/run-ssr-auth-selftest.sh 用
# 真实 ProxyTransport 覆盖。
#
# 依赖：python3 + cryptography。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
BUILD=build/ssr-udp
mkdir -p "$BUILD"

PY="${SSR_PYTHON:-python3}"
if ! "$PY" -c 'import cryptography' 2>/dev/null; then
    echo "缺少 cryptography：$PY -m pip install cryptography" >&2
    exit 1
fi

echo "==> 编译 SSRDialer UDP 自检"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/SSRDialer.swift \
    Tools/SSRSelfTest/ProxyTransportStub.swift Tools/SSRSelfTest/main.swift \
    -framework Network -framework Security -framework Foundation \
    -o "$BUILD/ssr-selftest"

free_port() {
    "$PY" - <<'PYPORT'
import socket
for _ in range(100):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", 0))
    port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp.bind(("127.0.0.1", port))
    except OSError:
        tcp.close()
        udp.close()
        continue
    tcp.close()
    udp.close()
    print(port)
    break
PYPORT
}

# ── UDP echo（回什么收什么，只绑 IPv4 回环）─────────────────────────────
ECHO_PORT=$(free_port)
ECHO_LOG="$BUILD/echo.log"
"$PY" - "$ECHO_PORT" > "$ECHO_LOG" 2>&1 <<'PYECHO' &
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
print("READY", flush=True)
while True:
    data, peer = sock.recvfrom(65535)
    sock.sendto(data, peer)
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
grep -q READY "$ECHO_LOG" || { echo "UDP echo 启动失败"; cat "$ECHO_LOG"; exit 1; }

start_server() { # port cipher protocol param log
    local port="$1" cipher="$2" protocol="$3" param="$4" log="$5"
    local extra=()
    if [ -n "$param" ]; then extra+=(--protocol-param "$param"); fi
    "$PY" Tools/SSRServer/ssr_server.py \
        --host 127.0.0.1 --port "$port" --password testpass \
        --method "$cipher" --protocol "$protocol" --obfs plain \
        ${extra[@]+"${extra[@]}"} > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q READY "$log" || { echo "SSR 服务端启动失败"; cat "$log"; exit 1; }
}

stop_server() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
}

probe_udp() { # port cipher protocol target size param expectedAddress
    local port="$1" cipher="$2" protocol="$3" target="$4" size="$5"
    local param="$6" expected="$7"
    "$BUILD/ssr-selftest" udp 127.0.0.1 "$port" testpass "$cipher" \
        "$protocol" plain "$target" "$ECHO_PORT" "$size" "$param" "$expected"
}

# 一条组合：新起一个参考服务端，跑 32/1200/8192B 三个尺寸。
run_case() { # cipher protocol target param
    local cipher="$1" protocol="$2" target="$3" param="${4:-}"
    local port log tag
    port=$(free_port)
    tag="$protocol-$cipher-$target"
    if [ -n "$param" ]; then
        echo "==> $protocol / $cipher / target=$target / param=$param"
    else
        echo "==> $protocol / $cipher / target=$target"
    fi
    log="$BUILD/server-$tag.log"
    start_server "$port" "$cipher" "$protocol" "$param" "$log"
    for size in 32 1200 8192; do
        probe_udp "$port" "$cipher" "$protocol" "$target" "$size" \
            "$param" "127.0.0.1:$ECHO_PORT"
    done
    grep -q "UDP_FORWARD" "$log" \
        || { echo "FAIL 服务端没有转发 UDP（${tag}）"; cat "$log"; exit 1; }
    stop_server
}

echo "==> cipher × protocol 矩阵（IPv4 目标，32/1200/8192B）"
for cipher in aes-128-cfb aes-192-cfb aes-256-cfb; do
    for protocol in origin auth_sha1_v4 auth_aes128_md5 \
                    auth_aes128_sha1 auth_chain_a auth_chain_b \
                    auth_chain_c auth_chain_d; do
        run_case "$cipher" "$protocol" 127.0.0.1
    done
done

echo "==> 域名目标（服务端解析，回包地址是解析后的 127.0.0.1）"
for protocol in origin auth_sha1_v4 auth_aes128_md5 \
                auth_aes128_sha1 auth_chain_a auth_chain_b \
                auth_chain_c auth_chain_d; do
    run_case aes-256-cfb "$protocol" localhost
done

echo "==> protocol-param 多用户形态"
run_case aes-256-cfb auth_aes128_md5 127.0.0.1 "1000:userpass"
run_case aes-256-cfb auth_aes128_sha1 127.0.0.1 "2000:userpass"
run_case aes-256-cfb auth_chain_a 127.0.0.1 "3000:chainpass"
run_case aes-256-cfb auth_chain_b 127.0.0.1 "4000:chainpass"
run_case aes-256-cfb auth_chain_c 127.0.0.1 "5000:chainpass"
run_case aes-256-cfb auth_chain_d 127.0.0.1 "6000:chainpass"

# ── 负向 ────────────────────────────────────────────────────────────────
run_negative() { # 标签 客户端password 客户端protocol 服务端protocol 期望日志
    local tag="$1" clientPassword="$2" clientProtocol="$3"
    local serverProtocol="$4" expectedLog="$5"
    local port log
    port=$(free_port)
    log="$BUILD/negative-$tag.log"
    echo "==> 负向 ${tag}：客户端 protocol=$clientProtocol " \
         "password=$clientPassword / 服务端 protocol=$serverProtocol"
    start_server "$port" aes-256-cfb "$serverProtocol" "" "$log"
    SSR_UDP_EXPECT_NO_REPLY=1 "$BUILD/ssr-selftest" udp 127.0.0.1 "$port" \
        "$clientPassword" aes-256-cfb "$clientProtocol" plain 127.0.0.1 \
        "$ECHO_PORT" 32 "" "127.0.0.1:$ECHO_PORT"
    grep -q "$expectedLog" "$log" \
        || { echo "FAIL 服务端没有给出预期错误（${tag}）"; cat "$log"; exit 1; }
    stop_server
}

# origin 没有认证层，错密码解出的随机字节可能碰巧被解析成目标地址；用带
# 认证的 auth_sha1_v4 才能让服务端确定性地识别 auth 失败。
run_negative wrong-password wrongpass auth_sha1_v4 auth_sha1_v4 "UDP_ERROR"
run_negative protocol-mismatch-aes testpass origin auth_aes128_sha1 "UDP_ERROR"
# 注意：auth_chain_a/b/c/d 的 UDP 数据报格式完全相同（上游 c/d 继承 a 的
# UDP 实现，差异只在 TCP 填充长度），所以链式变体之间互连是合法的，不能当
# 负向用例；这里用 auth_aes128_* 服务端制造确定性的协议封装不匹配。
run_negative protocol-mismatch-chain testpass auth_chain_a auth_aes128_md5 "UDP_ERROR"
run_negative protocol-mismatch-chain-c testpass auth_chain_c auth_aes128_sha1 "UDP_ERROR"
run_negative protocol-mismatch-chain-d testpass auth_chain_d auth_aes128_md5 "UDP_ERROR"

# ── 明确拒绝 ────────────────────────────────────────────────────────────
echo "==> 不支持的组合必须明确拒绝"
reject_client() { # cipher protocol 说明
    local cipher="$1" protocol="$2" label="$3"
    local output
    output=$("$BUILD/ssr-selftest" supports 127.0.0.1 1 testpass "$cipher" \
        "$protocol" plain)
    if [ "$output" = "SUPPORTS false" ]; then
        echo "PASS 拒绝 ${label}（supports() == false）"
    else
        echo "FAIL ${label}：supports() 应返回 false，实际：$output"; exit 1
    fi
}

reject_client chacha20-ietf-poly1305 origin "cipher=chacha20-ietf-poly1305"
reject_client aes-256-cfb auth_chain_e "protocol=auth_chain_e"
reject_client aes-256-cfb auth_chain_f "protocol=auth_chain_f"

SERVER_REJECT_PORT=$(free_port)
SERVER_REJECT_LOG="$BUILD/server-reject.log"
if "$PY" Tools/SSRServer/ssr_server.py --host 127.0.0.1 \
        --port "$SERVER_REJECT_PORT" --password testpass \
        --method aes-256-cfb --protocol auth_chain_e --obfs plain \
        > "$SERVER_REJECT_LOG" 2>&1; then
    echo "FAIL 服务端应拒绝 protocol=auth_chain_e"
    cat "$SERVER_REJECT_LOG"
    exit 1
fi
grep -q "UDP 不支持的 protocol" "$SERVER_REJECT_LOG" \
    || { echo "FAIL 服务端拒绝原因不符合预期"; cat "$SERVER_REJECT_LOG"; exit 1; }
echo "PASS 服务端启动阶段拒绝 protocol=auth_chain_e"

echo "PASS SSR UDP 原生客户端（8 protocol × 3 cipher 矩阵 + 域名目标 + 多用户 + 负向）"
