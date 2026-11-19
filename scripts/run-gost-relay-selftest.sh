#!/bin/bash
# GostRelay（gost relay 出站）端到端自检：真实 gost v3 relay 服务端 + 本机
# TCP/UDP echo，驱动 ne/Proxy/Core/GostRelay*.swift 的生产实现。
#
# 覆盖：
#   - 明文 / TLS（自签 + skip-cert-verify）TCP 64/1200/8192/65536B 回显；
#   - TLS 证书负向：不 skip 时明确失败（BoringSSL：CERTIFICATE_VERIFY_FAILED）；
#   - relay UDP 关联：32/1200/8192B，IPv4 与域名目标，逐字节一致；
#   - UDP over TLS；
#   - 认证：正确 username/password 通过；错误凭据 TCP 明确报 status 0x02，
#     UDP 关联关闭且不产生回包（服务端日志出现 relay: unauthorized）；
#   - 服务端不在/端口错：明确失败；
#   - mux（smux v1）：
#       * `relay+mtls`（TLS + mux）上 N 条并发流只占 1 条 TCP 连接；
#       * `relay+mtcp?mux.version=1`（明文 mux）同上；
#       * 不开 mux 的对照：N 条流占 N 条 TCP 连接；
#       * mux + UDP；
#       * 普通 `relay://` / `relay+tls://` 监听器不支持 mux —— 明确失败（拒绝证据）；
#   - supports() 配置矩阵。
#
# 依赖：gost v3 二进制（GOST_BIN，默认 /tmp/gost-build/gost）、python3、openssl。
# 缺依赖直接非 0 退出，不跳过任何用例。可重复跑：端口随机、进程退出清理。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="${PWD}"
D="${ROOT}/build/gost-relay-selftest"
mkdir -p "${D}"

GOST_BIN="${GOST_BIN:-/tmp/gost-build/gost}"
PY="${PYTHON:-python3}"

fail() { echo "FAIL $*" >&2; exit 1; }

if [ ! -x "${GOST_BIN}" ]; then
    cat >&2 <<EOF
需要 gost v3 二进制：${GOST_BIN}
  构建：go install github.com/go-gost/gost/cmd/gost@latest
        然后 cp "\$(go env GOPATH)/bin/gost" build/servers/gost/gost
  指定：GOST_BIN=/path/to/gost $0
EOF
    exit 2
fi
command -v "${PY}" >/dev/null 2>&1 || fail "缺少 python3"
command -v openssl >/dev/null 2>&1 || fail "缺少 openssl"

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
    local pid
    for pid in "${PIDS[@]:-}"; do
        [ -n "${pid}" ] && kill "${pid}" 2>/dev/null || true
    done
    for pid in "${PIDS[@]:-}"; do
        [ -n "${pid}" ] && wait "${pid}" 2>/dev/null || true
    done
    rm -rf "${WORK}"
}
trap cleanup EXIT

free_port() {
    "${PY}" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

wait_log() { # file marker timeout(0.05s steps)
    local file="$1" marker="$2" limit="${3:-200}"
    local i
    for i in $(seq 1 "${limit}"); do
        grep -q "${marker}" "${file}" 2>/dev/null && return 0
        sleep 0.05
    done
    return 1
}

echo "==> gost 版本"
"${GOST_BIN}" -V | sed 's/^/    /'

# ── 本机 echo（TCP + UDP，127.0.0.1 与 ::1 同一个端口）──────────────
cat > "${WORK}/echo.py" <<'PYECHO'
import socket, sys, threading

port = int(sys.argv[1])

def tcp_echo(sock):
    while True:
        try:
            c, _ = sock.accept()
        except OSError:
            return
        def serve(conn=c):
            try:
                while True:
                    d = conn.recv(65536)
                    if not d: break
                    conn.sendall(d)
            except OSError:
                pass
            finally:
                conn.close()
        threading.Thread(target=serve, daemon=True).start()

def udp_echo(sock):
    while True:
        try:
            d, a = sock.recvfrom(65535)
            sock.sendto(d, a)
        except OSError:
            return

sockets = []
try:
    t4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t4.bind(("127.0.0.1", port)); t4.listen(64)
    sockets.append(t4)
    u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u4.bind(("127.0.0.1", port))
    sockets.append(u4)
    t6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    t6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    t6.bind(("::1", port)); t6.listen(64)
    sockets.append(t6)
    u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    u6.bind(("::1", port))
    sockets.append(u6)
except OSError as e:
    print("bind-failed", e, flush=True)
    sys.exit(1)

for sock in sockets:
    threading.Thread(target=tcp_echo if sock.type == socket.SOCK_STREAM else udp_echo,
                     args=(sock,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
PYECHO

cat > "${WORK}/count_forward.py" <<'PYCOUNT'
import argparse, socket, threading

parser = argparse.ArgumentParser()
parser.add_argument("--listen", type=int, required=True)
parser.add_argument("--target", required=True)
parser.add_argument("--count-file", required=True)
args = parser.parse_args()
host, port = args.target.rsplit(":", 1)
port = int(port)
accepted = 0
lock = threading.Lock()

def bump():
    global accepted
    with lock:
        accepted += 1
        with open(args.count_file, "w") as handle:
            handle.write(str(accepted))

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass

def serve(client):
    try:
        up = socket.create_connection((host, port))
    except OSError:
        client.close()
        return
    first = threading.Thread(target=pipe, args=(client, up))
    second = threading.Thread(target=pipe, args=(up, client))
    first.start(); second.start()
    first.join(); second.join()
    for sock in (client, up):
        try: sock.close()
        except OSError: pass

server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", args.listen)); server.listen(64)
with open(args.count_file, "w") as handle:
    handle.write("0")
print("ready", flush=True)
while True:
    connection, _ = server.accept()
    bump()
    threading.Thread(target=serve, args=(connection,), daemon=True).start()
PYCOUNT

ECHO_PORT=""
for attempt in 1 2 3 4 5; do
    candidate="$(free_port)"
    "${PY}" "${WORK}/echo.py" "${candidate}" > "${WORK}/echo.log" 2>&1 & ECHO_PID=$!
    PIDS+=("${ECHO_PID}")
    sleep 0.1
    if grep -q ready "${WORK}/echo.log" 2>/dev/null; then
        ECHO_PORT="${candidate}"
        break
    fi
    kill "${ECHO_PID}" 2>/dev/null || true
    tail -1 "${WORK}/echo.log" >&2 || true
done
[ -n "${ECHO_PORT}" ] || fail "本机 echo 端口绑定失败（5 次重试）"
echo "==> 本机 echo 127.0.0.1/::1 :${ECHO_PORT}（TCP+UDP）"

# ── 探针编译（生产实现 + BoringTLS）────────────────────────────────
echo "==> 编译探针（ne/Proxy/Core/GostRelay*.swift + BoringTLS）"
FW="${SELFTEST_TRANSPORT_FW}"
mkdir -p "${D}/obj"
if [ ! -f "${D}/obj/BoringTLS.o" ] || [ ne/Proxy/Core/BoringTLS.mm -nt "${D}/obj/BoringTLS.o" ]; then
    clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
        -I ne -I "${FW}/SDPTransport.framework/Headers" \
        -c ne/Proxy/Core/BoringTLS.mm -o "${D}/obj/BoringTLS.o" \
        || fail "BoringTLS.mm 编译失败"
fi
PROBE="${D}/probe"
build_probe() {
    swiftc -swift-version 6 -O -suppress-warnings \
        -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
        -I ne -I "${FW}/SDPTransport.framework/Headers" \
        "${SELFTEST_INCLUDES[@]}" \
        -import-objc-header Tools/GostRelaySelfTest/bridge.h \
        ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
        ne/Proxy/Core/BoringTLSStream.swift \
        ne/Proxy/Core/GostRelayDialer.swift ne/Proxy/Core/GostRelayMux.swift \
        ne/Proxy/Core/GostRelayUDPTransport.swift ne/Proxy/Core/SOCKS5Address.swift \
        ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
        ne/Merged/Net/DirectEgress.swift ne/Merged/Core/EngineProtocol.swift \
        Tools/GostRelaySelfTest/main.swift \
        "${D}/obj/BoringTLS.o" \
        -F "${FW}" -framework SDPTransport \
        -framework Network -framework Security -framework Foundation -lc++ \
        -Xlinker -rpath -Xlinker "${FW}" \
        -o "${PROBE}" 2>"${D}/build.log"
}
attempt=0
while true; do
    attempt=$((attempt + 1))
    if build_probe; then break; fi
    if [ "${attempt}" -lt 4 ] && grep -q "was modified during the build" "${D}/build.log"; then
        echo "    编译窗口内源文件被其它任务修改，重试（${attempt}/4）"
        sleep 3
        continue
    fi
    echo "探针编译失败：" >&2
    grep -E "\.swift:[0-9]+:[0-9]+: error:" "${D}/build.log" | head -20 >&2 || true
    exit 1
done

# ── gost 服务端 ─────────────────────────────────────────────────────
openssl req -x509 -newkey rsa:2048 -nodes -keyout "${WORK}/tls.key" \
    -out "${WORK}/tls.crt" -days 1 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1 \
    || fail "openssl 生成自签证书失败"

P_PLAIN="$(free_port)"
P_TLS="$(free_port)"
P_MTLS="$(free_port)"
P_MTCP="$(free_port)"
P_AUTH="$(free_port)"

start_gost() { # log args...
    local log="$1"; shift
    "${GOST_BIN}" "$@" > "${WORK}/${log}" 2>&1 &
    PIDS+=("$!")
    wait_log "${WORK}/${log}" "listening on" 400 \
        || { echo "gost 启动失败（${log}）：" >&2; cat "${WORK}/${log}" >&2; exit 1; }
}

echo "==> 启动 gost relay 服务端"
start_gost plain.log -L "relay://:${P_PLAIN}"
start_gost tls.log -L "relay+tls://:${P_TLS}?cert=${WORK}/tls.crt&key=${WORK}/tls.key"
start_gost mtls.log -L "relay+mtls://:${P_MTLS}?cert=${WORK}/tls.crt&key=${WORK}/tls.key"
# mtcp 默认 smux v2；客户端按 mihomo/metacubex smux 默认实现 v1，可配 mux.version=1。
start_gost mtcp.log -L "relay+mtcp://:${P_MTCP}?mux.version=1"
start_gost auth.log -L "relay://gostuser:gostpass@:${P_AUTH}"
grep -h "listening on" "${WORK}"/plain.log "${WORK}"/tls.log "${WORK}"/mtls.log \
    "${WORK}"/mtcp.log "${WORK}"/auth.log | sed 's/^/    /'

run_case() { # label probe-args...
    local label="$1"; shift
    echo "==> ${label}"
    if ! "${PROBE}" "$@" 2>&1 | sed 's/^/    /'; then
        fail "${label}"
    fi
}

FORWARD_PORT=""
start_forwarder() { # target
    local target="$1"
    local port; port="$(free_port)"
    local countfile="${WORK}/count-${port}.txt"
    "${PY}" "${WORK}/count_forward.py" --listen "${port}" --target "${target}" \
        --count-file "${countfile}" > "${WORK}/fwd-${port}.log" 2>&1 &
    PIDS+=("$!")
    wait_log "${WORK}/fwd-${port}.log" "ready" 200 || fail "计数转发器启动失败"
    FORWARD_PORT="${port}"
    FORWARD_COUNT="${countfile}"
}

assert_count() { # want label
    local want="$1" label="$2"
    local got=""
    local i
    for i in $(seq 1 100); do
        got="$(cat "${FORWARD_COUNT}" 2>/dev/null || echo "")"
        [ "${got}" = "${want}" ] && break
        sleep 0.05
    done
    if [ "${got}" != "${want}" ]; then
        fail "${label}：期望 ${want} 条 TCP 连接，实际 ${got:-?}"
    fi
    echo "    PASS ${label}：TCP 连接数=${got}"
}

# ── 用例 ───────────────────────────────────────────────────────────
run_case "明文 TCP 64/1200/8192/65536B" \
    tcp --server 127.0.0.1 --port "${P_PLAIN}" \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 64,1200,8192,65536

run_case "TLS TCP 64/1200/8192/65536B（自签 + skip-cert-verify）" \
    tcp --server 127.0.0.1 --port "${P_TLS}" --tls --skip-cert-verify --sni localhost \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 64,1200,8192,65536

echo "==> TLS 证书负向：不 skip 时必须明确失败"
"${PROBE}" tcp-expect-fail --server 127.0.0.1 --port "${P_TLS}" --tls --sni localhost \
    --target "127.0.0.1:${ECHO_PORT}" --expect CERTIFICATE_VERIFY_FAILED 2>&1 | sed 's/^/    /' \
    || fail "TLS 证书负向"

run_case "relay UDP 32/1200/8192B（IPv4 目标）" \
    udp --server 127.0.0.1 --port "${P_PLAIN}" \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 32,1200,8192

run_case "relay UDP 32/1200B（域名目标 localhost，由服务端解析）" \
    udp --server 127.0.0.1 --port "${P_PLAIN}" \
    --target "localhost:${ECHO_PORT}" --sizes 32,1200

run_case "relay UDP over TLS 32/1200/8192B" \
    udp --server 127.0.0.1 --port "${P_TLS}" --tls --skip-cert-verify --sni localhost \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 32,1200,8192

echo "==> UDP 稳定性：同一关联连续 200 个数据报（32/1200/8192 混合，逐字节）"
"$PROBE" udp-stress --server 127.0.0.1 --port "$P_PLAIN" \
    --target "127.0.0.1:$ECHO_PORT" --sizes 32,1200,8192 --count 200 \
    2>&1 | sed 's/^/    /' || fail "UDP 稳定性（200 个数据报）"

run_case "认证：正确 username/password" \
    tcp --server 127.0.0.1 --port "${P_AUTH}" --username gostuser --password gostpass \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 64,1200

echo "==> 认证负向：错误密码 TCP 必须明确报 relay status 0x02"
"${PROBE}" tcp-expect-fail --server 127.0.0.1 --port "${P_AUTH}" \
    --username gostuser --password wrong --target "127.0.0.1:${ECHO_PORT}" \
    --expect 0x02 2>&1 | sed 's/^/    /' || fail "认证负向（TCP）"

echo "==> 认证负向：错误密码 UDP 关联必须关闭且无回包"
"${PROBE}" udp-expect-fail --server 127.0.0.1 --port "${P_AUTH}" \
    --username gostuser --password wrong --target "127.0.0.1:${ECHO_PORT}" \
    2>&1 | sed 's/^/    /' || fail "认证负向（UDP）"
grep -q "relay: unauthorized" "${WORK}/auth.log" \
    || fail "gost 服务端日志没有记录 relay: unauthorized"
echo "    PASS gost 服务端日志记录 relay: unauthorized"

echo "==> 服务端不在（端口错）必须明确失败"
"${PROBE}" tcp-expect-fail --server 127.0.0.1 --port 1 \
    --target "127.0.0.1:${ECHO_PORT}" 2>&1 | sed 's/^/    /' || fail "服务端不在"

echo "==> mux：relay+mtls（TLS+smux v1）上 4 条并发流"
start_forwarder "127.0.0.1:${P_MTLS}"
"${PROBE}" tcp --server 127.0.0.1 --port "${FORWARD_PORT}" --tls --mux \
    --skip-cert-verify --sni localhost \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 64,1200,8192,65536 --streams 4 \
    2>&1 | sed 's/^/    /' || fail "mux TLS 并发流"
assert_count 1 "mux TLS：4 条并发流复用 1 条 TCP 连接"

echo "==> 对照：不开 mux 时 4 条流各占一条连接"
start_forwarder "127.0.0.1:${P_TLS}"
"${PROBE}" tcp --server 127.0.0.1 --port "${FORWARD_PORT}" --tls \
    --skip-cert-verify --sni localhost \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 64,1200,8192,65536 --streams 4 \
    2>&1 | sed 's/^/    /' || fail "非 mux 对照"
assert_count 4 "非 mux 对照：4 条流 = 4 条 TCP 连接"

echo "==> mux：relay+mtcp（明文 smux v1）上 3 条并发流"
start_forwarder "127.0.0.1:${P_MTCP}"
"${PROBE}" tcp --server 127.0.0.1 --port "${FORWARD_PORT}" --mux \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 64,1200,8192 --streams 3 \
    2>&1 | sed 's/^/    /' || fail "mux 明文并发流"
assert_count 1 "mux 明文：3 条并发流复用 1 条 TCP 连接"

echo "==> mux + UDP：relay+mtls 上 3 条 UDP 关联"
start_forwarder "127.0.0.1:${P_MTLS}"
"${PROBE}" udp --server 127.0.0.1 --port "${FORWARD_PORT}" --tls --mux \
    --skip-cert-verify --sni localhost \
    --target "127.0.0.1:${ECHO_PORT}" --sizes 32,1200,8192 \
    2>&1 | sed 's/^/    /' || fail "mux UDP"
assert_count 1 "mux UDP：3 条关联复用 1 条 TCP 连接"

echo "==> mux 拒绝证据：普通 relay:// 监听器不支持 smux"
"${PROBE}" tcp-expect-fail --server 127.0.0.1 --port "${P_PLAIN}" --mux \
    --target "127.0.0.1:${ECHO_PORT}" 2>&1 | sed 's/^/    /' \
    || fail "普通 relay:// + mux 应当失败"

echo "==> mux 拒绝证据：普通 relay+tls:// 监听器不支持 smux"
"${PROBE}" tcp-expect-fail --server 127.0.0.1 --port "${P_TLS}" --tls --mux \
    --skip-cert-verify --sni localhost --target "127.0.0.1:${ECHO_PORT}" \
    2>&1 | sed 's/^/    /' || fail "relay+tls:// + mux 应当失败"

run_case "supports() 配置矩阵" supports-matrix

echo
echo "==> 全部 GostRelay 自检通过"
