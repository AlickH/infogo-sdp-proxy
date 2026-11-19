#!/bin/bash
# gRPC gun 连接池自检（max-connections / min-streams / max-streams）。
#
# 组成：
#   - 服务端 A：Tools/GrpcOptsServer（Go 标准库最小 h2c），带连接/stream 计数：
#       CONN #n / STREAM_OPEN active=k / STREAM_CLOSE / CONN_CLOSED max_active=… /
#       SUMMARY tcp_conns=… max_conn_active=… total_streams=…（SIGTERM 打印）。
#   - 客户端 A：探针 pool-transport / pool-seq / pool-transport-recover，
#     直接驱动 ne/Proxy/Core/GRPCTransport.swift 的真实池化传输层。
#   - 服务端 B：本机 mihomo v1.19.34 的 vless `grpc-service-name` inbound +
#     一个 Python TCP 计数转发器（统计真实协议下客户端开了几条底层 TCP）；
#   - 客户端 B：探针 pool-protocol，用真实 VLESS 握手端到端回显。
#
# 覆盖：
#   1) max-connections=1 / max-streams=4：4 条并发 proxied stream →
#      服务端 1 条 TCP 连接、4 条并发 stream；
#   2) max-connections=2 / max-streams=1：6 条并发 → 最多 2 条 TCP 连接，全部回显；
#   3) min-streams 真实生效：max-connections=3 + min-streams=2 顺序开 3 条 →
#      2 条连接；无 min-streams 的对照 → 3 条连接；
#   4) 自愈：服务端 idle-close 断开空闲连接后，后续拨号重建连接并回显；
#   5) 真实协议 VLESS：同一节点 4 条并发 VLESS 连接 → mihomo 侧 1 条 TCP；
#   6) 非法参数（0/-1/非整数/min>max）supports()/建连阶段明确拒绝；
#   7) 默认（无 pool 参数）路径回归：scripts/run-grpc-opts-selftest.sh 全 PASS。
#
# 依赖：go（标准库，离线可编译）、build/servers/mihomo/mihomo、python3。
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
command -v go >/dev/null 2>&1 || { echo "缺少 go 工具链（编译 h2c 服务端）" >&2; exit 1; }
PY="${PYTHON:-python3}"

PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

FAIL=0
pass() { echo "PASS $*"; }
record_fail() { echo "FAIL $*"; FAIL=1; }

summary_field() {
    local log="$1" field="$2"
    sed -n "s/.*${field}=\\([0-9]*\\).*/\\1/p" "$log" | tail -1
}

wait_for_ready() {
    local log="$1"
    for _ in $(seq 1 200); do
        grep -q "^READY" "$log" 2>/dev/null && return 0
        sleep 0.05
    done
    return 1
}

VLESS_SOURCE="${VLESS_SOURCE:-ne/Proxy/VLESS/VLESSDialer.swift}"
echo "==> 编译传输层探针（ne/Proxy 真实实现 + ProfileYAML）"
swiftc -swift-version 6 -O -strict-concurrency=minimal -suppress-warnings \
    -import-objc-header "$WORK/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SingMux.swift \
    "$VLESS_SOURCE" \
    ne/Proxy/VMess/VMessCrypto.swift ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    macapp/Core/Profile.swift macapp/Core/ProfileYAML.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/TransportOptsSelfTest/Support.swift Tools/TransportOptsSelfTest/main.swift \
    "$WORK/QUICTLSBridge.o" -F "$FW" -framework SDPTransport -framework Network -framework Foundation -framework Security \
    -Xlinker -rpath -Xlinker "$FW" -lc++ -o "$WORK/transport-opts-selftest"
PROBE="$WORK/transport-opts-selftest"

echo "==> 编译 Go h2c 服务端（仅标准库）"
(cd Tools/GrpcOptsServer && GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off \
    go build -o "$WORK/grpc-opts-server" .)
SERVER="$WORK/grpc-opts-server"

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"

# 起一个带计数功能的 h2c 服务端，返回端口（端口写入 POOL_PORT）。
start_counting_server() {
    local label="$1"; shift
    POOL_PORT=$(free_port)
    POOL_LOG="$WORK/pool-${label}-server.log"
    rm -f "$POOL_LOG"
    "$SERVER" -listen "127.0.0.1:$POOL_PORT" "$@" > "$POOL_LOG" 2>&1 &
    POOL_PID=$!
    PIDS="$PIDS $POOL_PID"
    wait_for_ready "$POOL_LOG" || {
        echo "h2c 服务端（${label}）启动失败"; cat "$POOL_LOG"; exit 1
    }
}

# 停掉当前服务端并取 SUMMARY。
stop_counting_server() {
    kill -TERM "$POOL_PID" 2>/dev/null || true
    for _ in $(seq 1 100); do
        grep -q "^SUMMARY" "$POOL_LOG" 2>/dev/null && break
        sleep 0.05
    done
    POOL_SUMMARY="$(grep "^SUMMARY" "$POOL_LOG" | tail -1)"
    echo "    服务端计数：$POOL_SUMMARY"
}

make_transport_yaml() {
    local path="$1" node="$2" port="$3" service="$4" pool_yaml="$5"
    cat > "$path" <<YAML
proxies:
  - name: $node
    type: vmess
    server: 127.0.0.1
    port: $port
    uuid: $UUID
    network: grpc
    grpc-opts:
      grpc-service-name: $service
$pool_yaml
    expected-user-agent: "grpc-swift/1.0"
YAML
}

echo ""
echo "=== 1) max-connections=1 / max-streams=4：4 并发 → 1 条 TCP + 4 条并发 stream ==="
start_counting_server "one"
make_transport_yaml "$WORK/pool-one.yaml" POOL_ONE "$POOL_PORT" PoolOne \
"      max-connections: 1
      max-streams: 4"
if "$PROBE" pool-transport "$WORK/pool-one.yaml" POOL_ONE 4 1200 2>&1; then
    pass "4 条并发 pooled stream 全部回显一致"
else
    record_fail "4 条并发 pooled stream 回显失败"
fi
stop_counting_server
CONNS=$(summary_field "$POOL_LOG" tcp_conns)
ACTIVE=$(summary_field "$POOL_LOG" max_conn_active)
STREAMS=$(summary_field "$POOL_LOG" total_streams)
[ "$CONNS" = "1" ] && pass "服务端只看到 1 条 TCP 连接（实际 ${CONNS}）" \
    || record_fail "TCP 连接数 $CONNS != 1"
[ "$ACTIVE" = "4" ] && pass "该连接上最大并发 stream = 4（实际 ${ACTIVE}）" \
    || record_fail "最大并发 stream $ACTIVE != 4"
[ "$STREAMS" = "4" ] && pass "共 4 条 stream（实际 ${STREAMS}）" \
    || record_fail "stream 总数 $STREAMS != 4"

echo ""
echo "=== 1b) 大 payload：2 条并发 stream × 64KB（拆帧/窗口/多 gRPC 消息） ==="
start_counting_server "large"
make_transport_yaml "$WORK/pool-large.yaml" POOL_LARGE "$POOL_PORT" PoolLarge \
"      max-connections: 1
      max-streams: 2"
if "$PROBE" pool-transport "$WORK/pool-large.yaml" POOL_LARGE 2 65536 2>&1; then
    pass "2 条并发 stream × 64KB 回显一致"
else
    record_fail "64KB pooled stream 回显失败"
fi
stop_counting_server
CONNS=$(summary_field "$POOL_LOG" tcp_conns)
ACTIVE=$(summary_field "$POOL_LOG" max_conn_active)
[ "$CONNS" = "1" ] && pass "64KB 用例仍复用 1 条连接（实际 ${CONNS}）" \
    || record_fail "64KB 用例 TCP 连接数 $CONNS != 1"
[ "$ACTIVE" = "2" ] && pass "64KB 用例并发 stream = 2（实际 ${ACTIVE}）" \
    || record_fail "64KB 用例最大并发 stream $ACTIVE != 2"

echo ""
echo "=== 2) max-connections=2 / max-streams=1：6 并发 → 最多 2 条 TCP，全部回显 ==="
start_counting_server "two"
make_transport_yaml "$WORK/pool-two.yaml" POOL_TWO "$POOL_PORT" PoolTwo \
"      max-connections: 2
      max-streams: 1"
if "$PROBE" pool-transport "$WORK/pool-two.yaml" POOL_TWO 6 1200 2>&1; then
    pass "6 条并发 pooled stream 全部回显一致"
else
    record_fail "6 条并发 pooled stream 回显失败"
fi
stop_counting_server
CONNS=$(summary_field "$POOL_LOG" tcp_conns)
STREAMS=$(summary_field "$POOL_LOG" total_streams)
[ "$CONNS" = "2" ] && pass "TCP 连接数被 max-connections=2 限制为 2（实际 ${CONNS}）" \
    || record_fail "TCP 连接数 $CONNS != 2"
[ "$STREAMS" = "6" ] && pass "6 条 stream 全部成功（实际 ${STREAMS}）" \
    || record_fail "stream 总数 $STREAMS != 6"

echo ""
echo "=== 3) min-streams 真实生效：maxc=3 + min-streams=2 顺序 3 条 → 2 条连接 ==="
start_counting_server "min"
make_transport_yaml "$WORK/pool-min.yaml" POOL_MIN "$POOL_PORT" PoolMin \
"      max-connections: 3
      min-streams: 2"
if "$PROBE" pool-seq "$WORK/pool-min.yaml" POOL_MIN 3 1200 2>&1; then
    pass "min-streams 用例 3 条 stream 全部建立"
else
    record_fail "min-streams 用例开流失败"
fi
stop_counting_server
CONNS=$(summary_field "$POOL_LOG" tcp_conns)
[ "$CONNS" = "2" ] && pass "min-streams=2：3 条流只用了 2 条连接（实际 ${CONNS}）" \
    || record_fail "min-streams 用例连接数 $CONNS != 2"

echo ""
echo "=== 3b) 对照：maxc=3 无 min-streams，顺序 3 条 → 3 条连接 ==="
start_counting_server "nomin"
make_transport_yaml "$WORK/pool-nomin.yaml" POOL_NOMIN "$POOL_PORT" PoolNoMin \
"      max-connections: 3"
if "$PROBE" pool-seq "$WORK/pool-nomin.yaml" POOL_NOMIN 3 1200 2>&1; then
    pass "无 min-streams 对照 3 条 stream 全部建立"
else
    record_fail "无 min-streams 对照开流失败"
fi
stop_counting_server
CONNS=$(summary_field "$POOL_LOG" tcp_conns)
[ "$CONNS" = "3" ] && pass "无 min-streams 时顺序 3 条流各开一条连接（实际 ${CONNS}）" \
    || record_fail "无 min-streams 对照连接数 $CONNS != 3"

echo ""
echo "=== 4) 池自愈：服务端 idle-close 断开空闲连接后重建 ==="
start_counting_server "recover" -idle-close-seconds 2
make_transport_yaml "$WORK/pool-recover.yaml" POOL_RECOVER "$POOL_PORT" PoolRecover \
"      max-connections: 1"
if "$PROBE" pool-transport-recover "$WORK/pool-recover.yaml" POOL_RECOVER 1200 3500 2>&1; then
    pass "断开前后两次拨号回显都一致（池未卡死）"
else
    record_fail "池自愈用例失败"
fi
stop_counting_server
CONNS=$(summary_field "$POOL_LOG" tcp_conns)
grep -q "^IDLE_CLOSE" "$POOL_LOG" || record_fail "服务端没有发生 idle close（用例前提不成立）"
[ "$CONNS" = "2" ] && pass "服务端观察到重新建连：tcp_conns=2（实际 ${CONNS}）" \
    || record_fail "自愈用例 TCP 连接数 $CONNS != 2"

echo ""
echo "=== 5) 真实协议 VLESS：并发 4 条 → mihomo 侧 1 条 TCP 连接 ==="
ECHO_PORT=$(free_port)
VLESS_GRPC_PORT=$(free_port)
VMESS_GRPC_PORT=$(free_port)
RELAY_PORT=$(free_port)
RELAY_V_PORT=$(free_port)
"$PY" - "$ECHO_PORT" > "$WORK/pool-echo.log" 2>&1 <<'PYECHO' &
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
    grep -q READY "$WORK/pool-echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$WORK/pool-echo.log" || { echo "echo 服务启动失败"; cat "$WORK/pool-echo.log"; exit 1; }

RELAY_LOG="$WORK/pool-relay.log"
: > "$RELAY_LOG"
"$PY" - "$RELAY_PORT" "$VLESS_GRPC_PORT" "$RELAY_LOG" > "$WORK/pool-relay.stderr" 2>&1 <<'PYRELAY' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
count = 0
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64)
with open(log_path, "a") as f:
    f.write("READY\n"); f.flush()
def handle(client):
    global count
    upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
    with lock:
        count += 1
        with open(log_path, "a") as f:
            f.write("CONN %d\n" % count); f.flush()
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data: break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try: dst.shutdown(socket.SHUT_WR)
            except OSError: pass
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    pump(upstream, client)
while True:
    client, _ = srv.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYRELAY
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$RELAY_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$RELAY_LOG" || { echo "计数转发器启动失败"; cat "$WORK/pool-relay.stderr"; exit 1; }

MIHOMO_DIR="$WORK/pool-mihomo-home"
mkdir -p "$MIHOMO_DIR"
MIHOMO_CFG="$MIHOMO_DIR/config.yaml"
cat > "$MIHOMO_CFG" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vless-grpc
    type: vless
    port: $VLESS_GRPC_PORT
    listen: 127.0.0.1
    allow-insecure: true
    grpc-service-name: GunSvc
    users:
      - username: u1
        uuid: $UUID
  - name: vmess-grpc
    type: vmess
    port: $VMESS_GRPC_PORT
    listen: 127.0.0.1
    allow-insecure: true
    grpc-service-name: GunSvcV
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
rules:
  - MATCH,DIRECT
YAML
"$MIHOMO" -d "$MIHOMO_DIR" -f "$MIHOMO_CFG" > "$WORK/pool-mihomo.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 200); do
    grep -q "proxy listening" "$WORK/pool-mihomo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "proxy listening" "$WORK/pool-mihomo.log" \
    || { echo "mihomo 启动失败"; cat "$WORK/pool-mihomo.log"; exit 1; }

cat > "$WORK/pool-vless.yaml" <<YAML
proxies:
  - name: VLESS_POOL_ONE
    type: vless
    server: 127.0.0.1
    port: $RELAY_PORT
    uuid: $UUID
    network: grpc
    grpc-opts:
      grpc-service-name: GunSvc
      max-connections: 1
      max-streams: 4
  - name: VLESS_POOL_TWO
    type: vless
    server: 127.0.0.1
    port: $RELAY_PORT
    uuid: $UUID
    network: grpc
    grpc-opts:
      grpc-service-name: GunSvc
      max-connections: 2
      max-streams: 1
  - name: VMESS_POOL_ONE
    type: vmess
    server: 127.0.0.1
    port: $RELAY_V_PORT
    uuid: $UUID
    network: grpc
    grpc-opts:
      grpc-service-name: GunSvcV
      max-connections: 1
      max-streams: 4
YAML
if "$PROBE" pool-protocol "$WORK/pool-vless.yaml" VLESS_POOL_ONE 4 127.0.0.1 "$ECHO_PORT" 1200 2>&1; then
    pass "真实协议 VLESS 4 条并发连接全部回显一致"
else
    record_fail "真实协议 VLESS 并发连接失败"
fi
sleep 0.3
RELAY_CONNS=$(grep -c "^CONN " "$RELAY_LOG" || true)
[ "$RELAY_CONNS" = "1" ] && pass "mihomo 侧只看到 1 条 TCP 连接（实际 ${RELAY_CONNS}）" \
    || record_fail "真实协议并发 4 条用了 $RELAY_CONNS 条 TCP（期望 1）"

echo ""
echo "=== 5b) 真实协议 VLESS：maxc=2/maxs=1，并发 6 条 → mihomo 侧最多 2 条 TCP ==="
RELAY2_PORT=$(free_port)
RELAY2_LOG="$WORK/pool-relay2.log"
: > "$RELAY2_LOG"
"$PY" - "$RELAY2_PORT" "$VLESS_GRPC_PORT" "$RELAY2_LOG" > "$WORK/pool-relay2.stderr" 2>&1 <<'PYRELAY2' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock(); count = 0
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64)
with open(log_path, "a") as f:
    f.write("READY\n"); f.flush()
def handle(client):
    global count
    upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
    with lock:
        count += 1
        with open(log_path, "a") as f:
            f.write("CONN %d\n" % count); f.flush()
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data: break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try: dst.shutdown(socket.SHUT_WR)
            except OSError: pass
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    pump(upstream, client)
while True:
    client, _ = srv.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYRELAY2
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$RELAY2_LOG" 2>/dev/null && break
    sleep 0.05
done
sed "s/port: $RELAY_PORT/port: $RELAY2_PORT/" "$WORK/pool-vless.yaml" \
    > "$WORK/pool-vless2.yaml"
if "$PROBE" pool-protocol "$WORK/pool-vless2.yaml" VLESS_POOL_TWO 6 127.0.0.1 "$ECHO_PORT" 1200 2>&1; then
    pass "真实协议 VLESS 6 条并发连接全部回显一致"
else
    record_fail "真实协议 VLESS 6 条并发连接失败"
fi
sleep 0.3
RELAY2_CONNS=$(grep -c "^CONN " "$RELAY2_LOG" || true)
[ "$RELAY2_CONNS" = "2" ] && pass "mihomo 侧 TCP 连接数被限制为 2（实际 ${RELAY2_CONNS}）" \
    || record_fail "真实协议 6 条并发用了 $RELAY2_CONNS 条 TCP（期望 2）"

echo ""
echo "=== 5c) 真实协议 VMess：并发 4 条 → mihomo 侧 1 条 TCP 连接 ==="
RELAY_V_LOG="$WORK/pool-relay-v.log"
: > "$RELAY_V_LOG"
"$PY" - "$RELAY_V_PORT" "$VMESS_GRPC_PORT" "$RELAY_V_LOG" > "$WORK/pool-relay-v.stderr" 2>&1 <<'PYRELAYV' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock(); count = 0
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64)
with open(log_path, "a") as f:
    f.write("READY\n"); f.flush()
def handle(client):
    global count
    upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
    with lock:
        count += 1
        with open(log_path, "a") as f:
            f.write("CONN %d\n" % count); f.flush()
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data: break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try: dst.shutdown(socket.SHUT_WR)
            except OSError: pass
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    pump(upstream, client)
while True:
    client, _ = srv.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYRELAYV
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$RELAY_V_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$RELAY_V_LOG" || { echo "VMess 计数转发器启动失败"; cat "$WORK/pool-relay-v.stderr"; exit 1; }
if "$PROBE" pool-protocol "$WORK/pool-vless.yaml" VMESS_POOL_ONE 4 127.0.0.1 "$ECHO_PORT" 1200 2>&1; then
    pass "真实协议 VMess 4 条并发连接全部回显一致"
else
    record_fail "真实协议 VMess 并发连接失败"
fi
sleep 0.3
RELAY_V_CONNS=$(grep -c "^CONN " "$RELAY_V_LOG" || true)
[ "$RELAY_V_CONNS" = "1" ] && pass "VMess 池化后 mihomo 侧只看到 1 条 TCP 连接（实际 ${RELAY_V_CONNS}）" \
    || record_fail "真实协议 VMess 4 条并发用了 $RELAY_V_CONNS 条 TCP（期望 1）"

echo ""
echo "=== 6) 非法参数：supports()/建连阶段明确拒绝 ==="
INVALID_YAML="$WORK/pool-invalid.yaml"
cat > "$INVALID_YAML" <<YAML
proxies:
  - name: INV_MAXCONN_ZERO
    type: vmess
    server: 127.0.0.1
    port: 1
    uuid: $UUID
    network: grpc
    grpc-opts: { max-connections: 0 }
  - name: INV_MAXCONN_NEG
    type: vmess
    server: 127.0.0.1
    port: 1
    uuid: $UUID
    network: grpc
    grpc-opts: { max-connections: -1 }
  - name: INV_MAXSTREAM_ZERO
    type: vmess
    server: 127.0.0.1
    port: 1
    uuid: $UUID
    network: grpc
    grpc-opts: { max-streams: 0 }
  - name: INV_MIN_GT_MAX
    type: vmess
    server: 127.0.0.1
    port: 1
    uuid: $UUID
    network: grpc
    grpc-opts: { min-streams: 3, max-streams: 2 }
  - name: INV_NONINT
    type: vmess
    server: 127.0.0.1
    port: 1
    uuid: $UUID
    network: grpc
    grpc-opts: { max-connections: abc }
YAML
for NODE in INV_MAXCONN_ZERO INV_MAXCONN_NEG INV_MAXSTREAM_ZERO INV_MIN_GT_MAX INV_NONINT; do
    OUT="$("$PROBE" pool-supports "$INVALID_YAML" "$NODE" 2>&1)"
    if printf '%s' "$OUT" | grep -q "SUPPORTS=false" \
       && printf '%s' "$OUT" | grep -q "REJECTION=..*"; then
        pass "非法参数 $NODE 被 supports() 拒绝（$(printf '%s' "$OUT" | sed -n 's/^REJECTION=//p')）"
    else
        record_fail "非法参数 $NODE 没有被拒绝"
        printf '%s\n' "$OUT"
    fi
done

echo ""
echo "=== 7) 默认（无 pool 参数）路径回归：run-grpc-opts-selftest.sh ==="
if bash scripts/run-grpc-opts-selftest.sh > "$WORK/pool-grpc-opts-regression.log" 2>&1; then
    pass "run-grpc-opts-selftest.sh 全 PASS（默认路径未回归）"
else
    record_fail "run-grpc-opts-selftest.sh 失败"
    tail -20 "$WORK/pool-grpc-opts-regression.log"
fi

echo ""
echo "--- 说明：VMessDialer 的 gun 接线由 lead 收尾（本轮不碰该文件）。
--- 当前 VMess 遇到合法 pool 配置会在 TransportLayer 明确报错（不静默降级）。"

if [ "$FAIL" -ne 0 ]; then
    echo ""
    echo "FAIL gRPC gun 连接池自检"
    exit 1
fi
echo ""
echo "PASS gRPC gun 连接池（max-connections/min-streams/max-streams × 并发 stream 计数 × 自愈 × 真实 VLESS+VMess × 非法参数 × 默认路径回归）"
