#!/bin/bash
# RealityTLS 握手完成前 sendBytes 的完成回调自检（pendingPayloads 泄漏回归）。
#
# 背景：`RTLSClient::send()` 在 ready 之前把 {data, completion} 排进
# pendingPayloads；旧版 fail()/cancel() 只对已入队 `sends` 调 completeSends，
# 握手失败 / 取消时排队在 pendingPayloads 里的 completion 永远不被回调。
# 修复后本脚本断言：
#   1) pending-close：对端在握手阶段直接断开（EOF）→ ready 前排队的 3 条
#      send 全部在 5s 内以 RTLErrorConnectionClosed 回调，且没有二次回调；
#   2) pending-alert：对端回 fatal handshake_failure alert → 同样全部在 5s 内
#      以 RTLErrorHandshake 回调，且没有二次回调；
#   3) pending-cancel：ready 前 sendBytes × 3 后 cancel() → 全部在 5s 内以
#      RTLErrorCanceled 回调，且没有二次回调；
#   4) echo：正常 TLS 1.3 握手完成后 send 3 段、逐字节回显（原有成功语义）。
#
# 探针全部用生产代码 `RealityTLSStream`（plain TLS 1.3 路径与 REALITY 路径共用
# 同一个 send/pendingPayloads/fail/cancel 实现）；对端是脚本里的真实 TCP/TLS
# 服务端，端口/证书每次动态生成，可重复跑。缺依赖明确非 0 退出，不假 PASS。
#
# 依赖：clang++、swiftc、python3(ssl)、openssl、Vendor/SDPTransport.xcframework。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/reality-pending-send"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
mkdir -p "$D"

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

# 并发开发时别的 agent 可能在编译窗口内改源码（swiftc 会报
# "input file ... was modified during the build"），重试即可。
retry_build() {
    local attempt=1
    while true; do
        if "$@"; then return 0; fi
        if [ "$attempt" -ge 3 ]; then return 1; fi
        echo "  编译失败（可能有并发修改），重试 $attempt/3"
        attempt=$((attempt + 1))
        sleep 1
    done
}

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap cleanup EXIT

info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
"$PY" -c "import ssl; ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)" >/dev/null 2>&1 \
    || fail "python3 没有可用的 ssl 模块"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
[ -d "$FW/SDPTransport.framework" ] || fail "缺少 $FW/SDPTransport.framework（先跑 scripts/build-transport-libs.sh）"

# ── 编译探针 ────────────────────────────────────────────────────────────
info "编译 RealityTLS + pending-send 探针"
retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o" \
    || fail "RealityTLS.mm 编译失败"
retry_build swiftc -O -swift-version 6 -strict-concurrency=minimal \
    -suppress-warnings -parse-as-library \
    -import-objc-header Tools/RealityPendingPayloadSelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" \
    "$D/RealityTLS.o" \
    Tools/RealityPendingPayloadSelfTest/main.swift \
    -F "$FW" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$D/probe" || fail "pending-send 探针编译失败"
PROBE="$D/probe"

# ── 对端服务端（真实 TCP / TLS）─────────────────────────────────────────
info "生成自签证书（TLS 1.3 echo 服务端用）"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$D/echo.key" \
    -out "$D/echo.crt" -days 1 -subj "/CN=pending-send.test" >/dev/null 2>&1 \
    || fail "openssl 生成自签证书失败"

cat > "$D/server.py" <<'PYSERVER'
import socket, ssl, sys, threading, time

mode, port, cert, key = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
print("READY", flush=True)

ctx = None
if mode == "echo":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2", "http/1.1"])

def handle(conn):
    try:
        if mode == "close":
            # 先读掉 ClientHello 再关闭，这样对端收到的是 FIN 而不是 RST：
            # 客户端读到的是真正的 EOF，走「握手完成前对端关闭」失败路径。
            conn.settimeout(2)
            conn.recv(65536)
            time.sleep(0.8)
            conn.close()
            return
        if mode == "alert":
            # 收下 ClientHello 后回 fatal handshake_failure(40) alert。
            time.sleep(0.5)
            conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
            time.sleep(0.5)
            conn.close()
            return
        if mode == "hold":
            # 握手一直不完成（让客户端的 send 留在 pendingPayloads 里）。
            time.sleep(10)
            conn.close()
            return
        # echo：正常 TLS 1.3 握手后逐字节回显。
        tls = ctx.wrap_socket(conn, server_side=True)
        while True:
            data = tls.recv(65536)
            if not data:
                break
            tls.sendall(data)
    except (OSError, ssl.SSLError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYSERVER

start_server() { # mode port logfile
    "$PY" "$D/server.py" "$1" "$2" "$D/echo.crt" "$D/echo.key" > "$3" 2>&1 &
    PIDS+=($!)
    local i
    for i in $(seq 1 100); do
        grep -q READY "$3" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "服务端启动失败（$1）："
    cat "$3" 2>/dev/null || true
    exit 1
}

PASS=0
run_case() { # <label> <probe args...>
    local label="$1"
    shift
    echo ""
    echo "--- $label"
    "$PROBE" "$@" || fail "$label"
    PASS=$((PASS + 1))
}

# ── 1) 握手失败：对端断开（EOF）────────────────────────────────────────
info "1) pending-close：对端握手阶段断开，ready 前 3 条 send 必须全部报错"
CLOSE_PORT=$(free_port)
start_server close "$CLOSE_PORT" "$D/close.log"
run_case "pending-close" pending-close "$CLOSE_PORT"

# ── 2) 握手失败：对端 fatal alert ──────────────────────────────────────
info "2) pending-alert：对端拒绝握手，ready 前 3 条 send 必须全部报错"
ALERT_PORT=$(free_port)
start_server alert "$ALERT_PORT" "$D/alert.log"
run_case "pending-alert" pending-alert "$ALERT_PORT"

# ── 3) 取消：ready 前 send → cancel() ──────────────────────────────────
info "3) pending-cancel：ready 前 sendBytes × 3 后 cancel()，必须全部回调 canceled"
HOLD_PORT=$(free_port)
start_server hold "$HOLD_PORT" "$D/hold.log"
run_case "pending-cancel" pending-cancel "$HOLD_PORT"

# ── 4) 正常路径回归：握手后发送 + 回显 ─────────────────────────────────
info "4) echo：正常 TLS 1.3 握手后发送，逐字节回显"
ECHO_PORT=$(free_port)
start_server echo "$ECHO_PORT" "$D/echo.log"
for size in 64 512 1200; do
    run_case "echo ${size}B" echo "$ECHO_PORT" "$size"
done

echo ""
echo "=== 全部通过：pendingPayloads completion 泄漏修复（$PASS 组断言）==="
