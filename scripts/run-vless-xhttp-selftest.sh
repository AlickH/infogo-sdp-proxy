#!/bin/bash
# VLESS XHTTP 自检（本机 Xray-core 作服务端；TLS + xhttp）。
#
# 组成：
#   - 服务端：build/xray（Xray 26.3.27）VLESS inbound，network=xhttp，
#     security=tls（自签证书，客户端 skip-cert-verify）。
#   - 目标：本机 Python TCP echo（UDP echo 供 vision+XUDP 用例）。
#   - 客户端：Tools/VLESSMuxSelfTest（与 App 同一份 ne/Proxy/VLESS 源码）：
#       xhttp / xhttp-multi / xhttp-seq / udp / udp-reject 模式。
#
# 覆盖：
#   1) 三种 mode（stream-one / packet-up / stream-up）× 64/1200/8192B 回显；
#   2) 1MB 流控回归（每个 mode ≥5 轮，历史 flaky）；
#   3) xhttp-opts.headers（任意头 + Host 覆盖 + CRLF 拒绝）；
#   4) xmux 复用（reuse-settings）：连接/请求计数断言；
#   5) vision + UDP（XUDP over mux.cool）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/vless-xhttp"
mkdir -p "$WORK"

PY="${PYTHON:-python3}"
XRAY="${XRAY:-$ROOT/build/xray}"
[ -x "$XRAY" ] || { echo "缺少 xray：$XRAY" >&2; exit 1; }

free_port() {
    "$PY" - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
}

PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

echo "==> 编译 VLESS 探针（与 App 同一份源码）"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
cat > "$WORK/ProbeStub.swift" <<'EOF'
import Foundation
protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}
extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
    data.append(contentsOf: [UInt8(value >> 24), UInt8((value >> 16) & 0xff),
                             UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
}
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}
EOF
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$WORK/RealityTLS.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$WORK/QUICTLSBridge.o"
swiftc -O -swift-version 6 -strict-concurrency=minimal -suppress-warnings \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/Core/TransportLayer.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    "$WORK/ProbeStub.swift" "$WORK/RealityTLS.o" "$WORK/QUICTLSBridge.o" \
    Tools/VLESSMuxSelfTest/main.swift \
    -F "$(dirname "$FW")" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ -o "$WORK/vless-xhttp-selftest"
PROBE="$WORK/vless-xhttp-selftest"

echo "==> 目标回显 tcp/udp"
ECHO_PORT=$(free_port)
UDP_ECHO_PORT=$(free_port)
"$PY" - "$ECHO_PORT" "$UDP_ECHO_PORT" > "$WORK/echo.log" 2>&1 <<'PYECHO' &
import socket, sys, threading
tcp_port, udp_port = int(sys.argv[1]), int(sys.argv[2])
tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp.bind(("127.0.0.1", tcp_port)); tcp.listen(64)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("127.0.0.1", udp_port))
print("READY", flush=True)
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally:
        conn.close()
def tcp_loop():
    while True:
        client, _ = tcp.accept()
        threading.Thread(target=serve, args=(client,), daemon=True).start()
def udp_loop():
    while True:
        data, addr = udp.recvfrom(65536)
        udp.sendto(data, addr)
threading.Thread(target=tcp_loop, daemon=True).start()
threading.Thread(target=udp_loop, daemon=True).start()
while True:
    import time; time.sleep(3600)
PYECHO
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$WORK/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$WORK/echo.log" || { echo "echo 启动失败"; cat "$WORK/echo.log"; exit 1; }

echo "==> 生成自签证书"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" -days 2 \
    -subj "/CN=www.bing.com" > "$WORK/openssl.log" 2>&1

UUID=$("$XRAY" uuid)
XHTTP_PORT=$(free_port)
XHTTP_PLAIN_PORT=$(free_port)
cat > "$WORK/xray-xhttp.json" <<JSON
{
  "log": {"loglevel": "${XRAY_LOGLEVEL:-warning}"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": $XHTTP_PORT,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
    "streamSettings": {
      "network": "xhttp",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{
          "certificateFile": "$WORK/cert.pem",
          "keyFile": "$WORK/key.pem"
        }]
      },
      "xhttpSettings": {"path": "/xhttp", "host": "www.bing.com"}
    }
  }, {
    "listen": "127.0.0.1",
    "port": $XHTTP_PLAIN_PORT,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
    "streamSettings": {
      "network": "xhttp",
      "security": "none",
      "xhttpSettings": {"path": "/xhttp", "host": "xhttp.example.com"}
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
"$XRAY" run -c "$WORK/xray-xhttp.json" > "$WORK/xray.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 200); do
    grep -q "started" "$WORK/xray.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "started" "$WORK/xray.log" || { echo "xray 启动失败"; cat "$WORK/xray.log"; exit 1; }

echo "==> 启动明文 h2c 记录的 TCP 转发器（校验 xhttp headers 用）"
PLAIN_RELAY_PORT=$(free_port)
RELAY_LOG="$WORK/relay-raw.log"
: > "$RELAY_LOG"
"$PY" - "$PLAIN_RELAY_PORT" "$XHTTP_PLAIN_PORT" "$RELAY_LOG" > "$WORK/relay.stderr" 2>&1 <<'PYRELAY' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
def record(data):
    with lock:
        with open(log_path, "ab") as f:
            f.write(data)
        with open(log_path, "ab") as f:
            f.write(b"\n---\n")
def handle(client):
    upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
    def pump(src, dst, record_it):
        try:
            while True:
                data = src.recv(65536)
                if not data: break
                if record_it: record(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try: dst.shutdown(socket.SHUT_WR)
            except OSError: pass
    threading.Thread(target=pump, args=(client, upstream, True), daemon=True).start()
    pump(upstream, client, False)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64)
with open(log_path, "ab") as f:
    f.write(b"READY\n"); f.flush()
while True:
    client, _ = srv.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYRELAY
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -aq READY "$RELAY_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -aq READY "$RELAY_LOG" || { echo "明文转发器启动失败"; cat "$WORK/relay.stderr"; exit 1; }

FAIL=0
pass() { echo "PASS $*"; }
# 从探针 PASS 行里取 xhttp 统计（conns=/reqs=/closed=）。
expect_stat() {
    local output="$1" key="$2" want="$3" label="$4"
    local got
    got=$(printf '%s' "$output" | tr '\n' ' ' | sed -n "s/.*${key}=\([0-9]*\).*/\1/p")
    if [ "$got" = "$want" ]; then
        pass "${label}（${key}=${got}）"
    else
        record_fail "${label}：${key}=${got:-?}，期望 ${want}"
    fi
}
record_fail() { echo "FAIL $*"; FAIL=1; }

# 客户端 config/maps JSON（TLS + xhttp）。
client_json() {
    local mode="$1"
    local path="${2:-/xhttp}"
    printf '{"config":{"network":"xhttp","tls":"true","skip-cert-verify":"true","sni":"www.bing.com"},"maps":{"xhttp-opts":{"path":"%s","host":"www.bing.com","mode":"%s"}}}' "$path" "$mode"
}

run_xhttp() {
    local mode="$1" bytes="$2" label="$3"
    if "$PROBE" xhttp "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" "$mode" \
            "$bytes" "$(client_json "$mode")" 2>&1; then
        pass "$label"
    else
        record_fail "$label"
    fi
}

if [ "${XHTTP_ONLY_XMUX:-0}" != "1" ]; then
echo ""
echo "=== 1) 三种 mode × 64/1200/8192B ==="
for mode in stream-one packet-up stream-up; do
    for size in 64 1200 8192; do
        run_xhttp "$mode" "$size" "$mode ${size}B 回显一致"
    done
done

echo ""
echo "=== 2) 1MB 流控回归（每个 mode 5 轮） ==="
for mode in stream-one packet-up stream-up; do
    for round in 1 2 3 4 5; do
        run_xhttp "$mode" 1048576 "$mode 1MB 第 ${round} 轮"
    done
done

fi  # XHTTP_ONLY_XMUX（基础 + 并发 + headers 用例）
echo ""
echo "==> 启动 TLS xmux 计数转发器（服务端连接数与客户端统计交叉验证）"
TLS_RELAY_PORT=$(free_port)
TLS_RELAY_LOG="$WORK/tls-relay.log"
: > "$TLS_RELAY_LOG"
"$PY" - "$TLS_RELAY_PORT" "$XHTTP_PORT" "$TLS_RELAY_LOG" > "$WORK/tls-relay.stderr" 2>&1 <<'PYRELAY' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
count = 0
def handle(client):
    global count
    with lock:
        count += 1
        n = count
    with open(log_path, "a") as f:
        f.write(f"CONN {n}\n")
    try:
        upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
    except OSError:
        client.close(); return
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
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64)
with open(log_path, "a") as f:
    f.write("READY\n")
while True:
    client, _ = srv.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYRELAY
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -aq READY "$TLS_RELAY_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -aq READY "$TLS_RELAY_LOG" || { echo "TLS 计数转发器启动失败"; cat "$WORK/tls-relay.stderr"; exit 1; }

echo ""
echo "=== 3) xmux（xhttp-opts.reuse-settings）复用计数 ==="
# JSON 片段辅助：reuse 配置 + xhttp 基础配置（TLS）。
# Profile.maps 把 xhttp-opts.reuse-settings 扁平化成 "reuse-settings.<key>"，
# 这里也直接用扁平键，和生产配置解码后的形态一致。
reuse_json() {
    local mode="$1" reuse="$2"
    printf '{"config":{"network":"xhttp","tls":"true","skip-cert-verify":"true","sni":"www.bing.com"},"maps":{"xhttp-opts":{"path":"/xhttp","host":"www.bing.com","mode":"%s",%s}}}' "$mode" "$reuse"
}

# 1) max-connections=1 + 10 并发 stream-one：全部复用同一条 H2 连接
OUT=$("$PROBE" xhttp-multi "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 64 10 "$(reuse_json stream-one '"reuse-settings.max-connections":"1"')" 2>&1) \
    || { echo "$OUT"; record_fail "xmux max-connections=1 并发 10"; }
expect_stat "$OUT" conns 1 "xmux max-connections=1 并发 10 条 stream-one 会话复用一条连接"
expect_stat "$OUT" reqs 10 "xmux 10 个 stream-one 请求"
# 2) max-connections=2：连接数铺到 2 后复用
OUT=$("$PROBE" xhttp-multi "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 64 10 "$(reuse_json stream-one '"reuse-settings.max-connections":"2"')" 2>&1) \
    || record_fail "xmux max-connections=2 并发 10"
expect_stat "$OUT" conns 2 "xmux max-connections=2 并发 10 条会话只建 2 条连接"
# 2b) 交叉验证：同一个 10 并发用例，默认路径服务端看到 10 条 TCP 连接，
#     xmux max-connections=1 只看到 1 条（转发器计数，不依赖客户端统计）。
before=$(grep -c '^CONN' "$TLS_RELAY_LOG" || true)
"$PROBE" xhttp-multi "$TLS_RELAY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    stream-one 64 10 "$(client_json stream-one)" > /dev/null 2>&1 \
    || record_fail "默认路径经转发器并发 10 失败"
sleep 0.2
after=$(grep -c '^CONN' "$TLS_RELAY_LOG" || true)
if [ $((after - before)) -eq 10 ]; then
    pass "默认（无 xmux）10 并发 → 服务端 10 条 TCP 连接"
else
    record_fail "默认路径连接数：$((after - before))，期望 10"
fi
before=$(grep -c '^CONN' "$TLS_RELAY_LOG" || true)
"$PROBE" xhttp-multi "$TLS_RELAY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    stream-one 64 10 "$(reuse_json stream-one '"reuse-settings.max-connections":"1"')" \
    > /dev/null 2>&1 || record_fail "xmux 经转发器并发 10 失败"
sleep 0.2
after=$(grep -c '^CONN' "$TLS_RELAY_LOG" || true)
if [ $((after - before)) -eq 1 ]; then
    pass "xmux max-connections=1 的 10 并发 → 服务端只 1 条 TCP 连接（转发器计数）"
else
    record_fail "xmux 服务端连接数：$((after - before))，期望 1"
fi
# 3) maxConcurrency=2 + maxConnections=1：并发打满后新建（Xray 语义）
OUT=$("$PROBE" xhttp-multi "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 1048576 10 "$(reuse_json stream-one '"reuse-settings.max-connections":"1","reuse-settings.max-concurrency":"2"')" 2>&1) \
    || record_fail "xmux max-concurrency=2 并发 10"
expect_stat "$OUT" conns 5 "xmux max-concurrency=2 并发 10 条 1MB 会话每条连接最多 2 个并发请求（5 条连接）"
# 4) c-max-reuse-times=2：5 条顺序会话最多复用到 2 次/连接 → 3 条连接
OUT=$("$PROBE" xhttp-seq "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 64 5 "$(reuse_json stream-one '"reuse-settings.c-max-reuse-times":"2"')" 2>&1) \
    || record_fail "xmux c-max-reuse-times=2 顺序 5"
expect_stat "$OUT" conns 3 "xmux c-max-reuse-times=2 顺序 5 条会话建 3 条连接"
# 5) h-max-request-times=2：stream-one 每会话 1 请求 → 3 条连接
OUT=$("$PROBE" xhttp-seq "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 64 5 "$(reuse_json stream-one '"reuse-settings.h-max-request-times":"2"')" 2>&1) \
    || record_fail "xmux h-max-request-times=2 顺序 5"
expect_stat "$OUT" conns 3 "xmux h-max-request-times=2 顺序 5 条会话建 3 条连接"
# 6) packet-up：每会话 1 GET + 1 POST = 2 请求，h-max-request-times=2 → 每个会话一条连接
OUT=$("$PROBE" xhttp-seq "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        packet-up 64 3 "$(reuse_json packet-up '"reuse-settings.h-max-request-times":"3"')" 2>&1) \
    || record_fail "xmux packet-up h-max-request-times=3 顺序 3"
expect_stat "$OUT" conns 3 "xmux packet-up 3 请求/会话 + h-max-request-times=3 顺序 3 建 3 条连接"
# 7) stream-up：每会话 GET+POST=2 请求，c-max-reuse-times=1 → 每会话新建
OUT=$("$PROBE" xhttp-seq "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-up 8192 3 "$(reuse_json stream-up '"reuse-settings.c-max-reuse-times":"1"')" 2>&1) \
    || record_fail "xmux stream-up c-max-reuse-times=1 顺序 3"
expect_stat "$OUT" conns 3 "xmux stream-up c-max-reuse-times=1 顺序 3 建 3 条连接"
# 8) h-max-reusable-secs=1：空闲 1.2s 后不再复用 → 2 条连接
OUT=$("$PROBE" xhttp-seq "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 64 2 "$(reuse_json stream-one '"reuse-settings.h-max-reusable-secs":"1"')" 1300 2>&1) \
    || record_fail "xmux h-max-reusable-secs=1 空闲后新建"
expect_stat "$OUT" conns 2 "xmux h-max-reusable-secs=1 空闲 1.3s 后新建连接"
# 9) h-keep-alive-period=1：空闲 2s 后仍复用同一条连接（PING 保活）
OUT=$("$PROBE" xhttp-seq "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 64 2 "$(reuse_json stream-one '"reuse-settings.h-keep-alive-period":"1","reuse-settings.h-max-reusable-secs":"60"')" 2000 2>&1) \
    || record_fail "xmux h-keep-alive-period=1 空闲后复用"
expect_stat "$OUT" conns 1 "xmux h-keep-alive-period=1 空闲 2s 后复用同一条连接"
# 9b) headers 与 xmux 组合：自定义头 + 复用同一条连接
MIX_JSON='{"config":{"network":"xhttp","tls":"true","skip-cert-verify":"true","sni":"www.bing.com"},"maps":{"xhttp-opts":{"path":"/xhttp","host":"www.bing.com","mode":"stream-one","reuse-settings.max-connections":"1","headers.X-Custom-Header":"xmux-header"}}}'
OUT=$("$PROBE" xhttp-multi "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
        stream-one 1200 6 "$MIX_JSON" 2>&1) \
    || record_fail "xmux + headers 并发 6"
expect_stat "$OUT" conns 1 "xmux + 自定义 headers 并发 6 条会话复用一条连接"
# 10) 负向：未实现的 reuse 字段 / 区间写法 / REALITY+xmux 必须 supports()=false
for bad in \
    '{"config":{"network":"xhttp"},"maps":{"xhttp-opts":{"reuse-settings.foo":"1"}}}' \
    '{"config":{"network":"xhttp"},"maps":{"xhttp-opts":{"reuse-settings.max-concurrency":"1-2"}}}' \
    '{"config":{"network":"xhttp","tls":"true","sni":"www.bing.com"},"maps":{"reality-opts":{"public-key":"x","short-id":""},"xhttp-opts":{"reuse-settings.max-connections":"1"}}}' \
    '{"config":{"network":"xhttp"},"maps":{"xhttp-opts":{"download-settings.path":"/d"}}}'; do
    if "$PROBE" supports-json "$XHTTP_PORT" "$UUID" "$bad" no 2>&1; then
        pass "xhttp-opts 未实现/非法项被拒绝"
    else
        record_fail "xhttp-opts 未实现/非法项没有被拒绝：$bad"
    fi
done

if [ "${XHTTP_ONLY_XMUX:-0}" != "1" ]; then
echo ""
echo "=== 4) xhttp-opts.headers：任意头 + Host 覆盖 + CRLF 拒绝 ==="
PLAIN_JSON='{"config":{"network":"xhttp"},"maps":{"xhttp-opts":{"path":"/xhttp","host":"","mode":"stream-one","headers.Host":"xhttp.example.com","headers.X-Custom-Header":"hello-header","headers.User-Agent":"xhttp-probe/2.0"}}}'
if "$PROBE" xhttp "$PLAIN_RELAY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" stream-one \
        1200 "$PLAIN_JSON" 2>&1; then
    pass "明文 h2c + headers.Host 覆盖（服务端 xhttpSettings.host=xhttp.example.com 校验通过）"
else
    record_fail "明文 h2c + headers.Host 覆盖失败"
fi
sleep 0.3
for needle in "x-custom-header" "hello-header" "xhttp-probe/2.0" "xhttp.example.com"; do
    if grep -aq "$needle" "$RELAY_LOG"; then
        pass "转发器抓到自定义 header：$needle"
    else
        record_fail "转发器没有看到 header：$needle"
    fi
done
# 三种 mode 也都带 headers 走一遍（明文 h2c）
for mode in stream-one packet-up stream-up; do
    MODE_JSON=$(printf '{"config":{"network":"xhttp"},"maps":{"xhttp-opts":{"path":"/xhttp","mode":"%s","headers.Host":"xhttp.example.com","headers.X-Custom-Header":"hello-%s"}}}' "$mode" "$mode")
    if "$PROBE" xhttp "$PLAIN_RELAY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" "$mode" \
            8192 "$MODE_JSON" 2>&1; then
        pass "明文 h2c + headers ${mode} 8192B 回显一致"
    else
        record_fail "明文 h2c + headers ${mode} 失败"
    fi
done
sleep 0.3
for mode in stream-one packet-up stream-up; do
    if grep -aq "hello-${mode}" "$RELAY_LOG"; then
        pass "转发器抓到 ${mode} 的自定义 header 值"
    else
        record_fail "转发器没有看到 ${mode} 的自定义 header 值"
    fi
done
# 负向：headers 含 CRLF 必须 supports()=false
BAD_JSON='{"config":{"network":"xhttp"},"maps":{"xhttp-opts":{"path":"/xhttp","headers.X-Test":"a\r\nb"}}}'
if "$PROBE" supports-json "$XHTTP_PORT" "$UUID" "$BAD_JSON" no 2>&1; then
    pass "headers 值含 CRLF 被 supports() 明确拒绝"
else
    record_fail "headers 含 CRLF 没有被拒绝"
fi

fi  # XHTTP_ONLY_XMUX（headers 用例）
echo ""
if [ "${XHTTP_STRESS_ONLY:-0}" = "1" ]; then
    echo "=== 压测模式：packet-up 20 并发 × 1MB × ${XHTTP_STRESS_ROUNDS:-10} 轮 ==="
    for round in $(seq 1 "${XHTTP_STRESS_ROUNDS:-10}"); do
        if "$PROBE" xhttp-multi "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
                packet-up 1048576 20 "$(client_json packet-up)" 2>&1; then
            pass "packet-up 压测第 ${round} 轮"
        else
            record_fail "packet-up 压测第 ${round} 轮"
        fi
    done
    if [ "$FAIL" -ne 0 ]; then echo "FAIL XHTTP 压测"; exit 1; fi
    echo "PASS XHTTP 压测"; exit 0
fi
echo "=== 3) 并发会话（10/20 条）× 64/1200/8192B/1MB ==="
for mode in stream-one packet-up stream-up; do
    for concurrency in 10 20; do
        for size in 64 1200 8192 1048576; do
            if "$PROBE" xhttp-multi "$XHTTP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
                    "$mode" "$size" "$concurrency" "$(client_json "$mode")" 2>&1; then
                pass "$mode 并发 ${concurrency} × ${size}B"
            else
                record_fail "$mode 并发 ${concurrency} × ${size}B"
            fi
        done
    done
done

if [ "$FAIL" -ne 0 ]; then
    echo ""
    echo "FAIL VLESS XHTTP 自检"
    exit 1
fi
echo ""
echo "PASS VLESS XHTTP（三 mode × 64/1200/8192B + 1MB×15 轮 + 并发 10/20 + xmux 复用计数 + headers/Host 覆盖 + 负向）"
