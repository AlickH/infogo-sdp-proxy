#!/bin/bash
# Snell over Restls：默认脚本 + 稳定性的**可复现根因自检**。
#
# 这个脚本回答一个问题，并且在两种客户端实现上同时可跑：
#   「Snell over Restls 的间歇失败，是我方客户端的协议缺陷，还是 mihomo 服务端
#    （或上游）的问题？」
#
# ── 已定位的根因（2026-11-19，记录级对比）──────────────────────────────
# 不是客户端协议缺陷。失败在 mihomo 上游 `tunnel/tunnel.go` 的 inbound 预览：
#   1. snell inbound 解析完请求头、拨号目标后，tunnel 对 inbound conn 做 1 字节
#      `Peek(1)`：先 SetReadDeadline(now+200ms)，拨号完成后再 SetReadDeadline(now)
#      打断未完成的 peek。
#   2. 这个 conn 是 `snell tcpRequestConn`（包在 N.BufferedConn 内），peek 的读会
#      穿透 Snell v4 帧层（v4Reader.readFrame 用 io.ReadFull 读整帧）和 Restls 记录层
#      （restlsServerConn.Read → readTLSRecord）。
#   3. peek 被 deadline 打断时，已消费的「半个 Snell 帧」无法回滚：v4 的 nonce /
#      位置错位，下一次读把载荷当帧头 → `cipher: message authentication failed` →
#      中继关闭 inbound → snell inbound 在写出响应前 Close，回
#      CommandError(0x65, "Remote EOF") → 客户端 `服务端返回错误 (code=101, Remote EOF)`。
#   4. 触发条件 = 请求头解析完时 Restls 读缓冲里已有下一帧前缀（默认脚本第 0/1 行带
#      `<1`，客户端必须等 fake 记录才能继续发，服务端 peek 恰好在帧中间开始读），
#      且客户端补发的数据没能在 deadline 打断前到达。**纯时序竞态**：
#      - 同一 mihomo Go 参考客户端（RESTLS_REF=go）不加时延 0/100 失败、加一个 relay
#        增加时延后 6~17/20 失败，错误逐字相同；
#      - 显式脚本（不带 <1，run-ss-snell-tls-mods-selftest.sh 的用法）只是概率更低，
#        不是修复（高负载下一次 8192B 用例也复现了同样的 CommandError）。
#   5. 我方客户端写出的记录本身完全合规：服务端 trace 逐条 `readRestlsAppData OK`、
#      relay 独立解码逐条 MAC 通过且双向计数器一致。
# 细节证据：`RESTLS_TAP=1` 跑失败轮会留 build/snell-restls-default/EVIDENCE.md 的
# 素材（服务端 trace / relay 解码 / 客户端 Restls debug）。
#
# 因此本脚本是「缺陷可复现性」自检，不假装默认脚本 100% 稳定。上游修好后本脚本
# 应能全 PASS；当前预期有低概率失败（≈3~10%，随机器负载/时延变化）。
#
# ── 用法 ──────────────────────────────────────────────────────────────
#   scripts/run-snell-restls-default-script-stability.sh [size] [trials]
#
# 环境变量：
#   SNELL_RESTLS_SIZE / SNELL_RESTLS_TRIALS（或前两个位置参数）
#   RESTLS_REF=go      用 mihomo 进程 B（snell outbound + restls）当参考客户端，
#                      驱动脚本在 Tools/socks_echo_probe.py（SOCKS5 回显）
#   RESTLS_TAP=1       在客户端与服务端之间插记录级 relay（Tools/restls_record_tap.py），
#                      落 tap.jsonl + 每连接 Restls data 流（给 Tools/restls_tap_analyze.py）
#   KEEP_ALL=1         保留所有轮次的 Restls debug 日志（默认只留失败轮）
#   MIHOMO / CLIENT_MIHOMO  覆盖服务端/参考客户端 mihomo 二进制（可指向插桩构建，
#                      例如 build/mihomo-debug/mihomo-debug-bin 会打印 [SRV]/[PEEK]/[RELAY]）
#   PROBE              覆盖 Swift 客户端探针二进制（默认 build/snell-restls-default/probe）
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/snell-restls-default"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="${PROBE:-$D/probe}"
SIZE="${1:-${SNELL_RESTLS_SIZE:-1200}}"
TRIALS="${2:-${SNELL_RESTLS_TRIALS:-20}}"
mkdir -p "$D/obj" "$D/certs" "$D/mihomo-home" "$D/logs"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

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

wait_for_log() {
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 400); do
        if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：$label"
    cat "$file" 2>/dev/null || true
    exit 1
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}"

# ── 编译探针（production 代码）────────────────────────────────────────
if [ ! -x "$BIN" ]; then
    info "编译 SS/Snell Restls・JLS 自检探针 -> $BIN"
    CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
              "${SELFTEST_INCLUDES[@]}"
              -I "$FW/SDPTransport.framework/Headers")
    retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
        -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败"
    retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
        -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败"
    cat > "$D/bridge.h" <<'BRIDGE'
#import <Foundation/Foundation.h>
#import "RealityTLS.h"
#import "QUICTLSBridge.h"
BRIDGE
    cat > "$D/ProbeStub.swift" <<'STUB'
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
    var supportsChaining: Bool { get }
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
}
extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
    var supportsChaining: Bool { false }
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        base.cancel()
        completion(.failure(DialerError.transport("self-test stub")))
    }
}
STUB
    retry_build swiftc -O -swift-version 6 -suppress-warnings \
        -Xfrontend -strict-concurrency=minimal -D SHADOWTLS_DISABLED \
        -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
        -import-objc-header "$D/bridge.h" \
        "$D/ProbeStub.swift" \
        Tools/SSSnelTLSModsSelfTest.swift Tools/NativeSelfTestSupport.swift \
        ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
        ne/Proxy/Core/WebSocket.swift \
        ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
        ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift \
        ne/Proxy/Core/Blake3.swift \
        ne/Proxy/Core/Restls.swift ne/Proxy/Core/JLS.swift \
        ne/Proxy/Shadowsocks/ShadowsocksDialer.swift \
        ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
        ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
        ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
        Vendor/SpotierCore/EasyTierWire/ETKCP.swift ne/Proxy/KCPTun/*.swift \
        ne/Proxy/Snell/SnellCrypto.swift ne/Proxy/Snell/SnellDialer.swift \
        "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
        -F "$FW" -framework SDPTransport \
        -framework Network -framework Security -framework Foundation -framework CryptoKit \
        -lc++ -Xlinker -rpath -Xlinker "$FW" \
        -o "$BIN" || fail "探针编译失败"
fi
[ -x "$BIN" ] || fail "探针不可执行：$BIN"

# ── 本机服务 ─────────────────────────────────────────────────────────
info "启动本机服务（TCP echo / 伪装 TLS 站点）"
ECHO_PORT=$(free_port)
DEST_PORT=$(free_port)

"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
print("READY", flush=True)
def serve(c):
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PYECHO
PIDS+=("$!")

cat > "$D/tls_dest.py" <<'PYDEST'
import socket, ssl, sys, threading
port = int(sys.argv[1])
cert = sys.argv[2]
key = sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["http/1.1"])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
print("READY", flush=True)
def serve(c):
    try:
        print("ACCEPT", flush=True)
        t = ctx.wrap_socket(c, server_side=True)
        print("HANDSHAKE_OK version=%s" % t.version(), flush=True)
        t.settimeout(10)
        while True:
            try:
                d = t.recv(65536)
            except Exception as e:
                print("RECV_ERROR %s" % type(e).__name__, flush=True)
                break
            if not d:
                break
            print("APP_BYTES %d" % len(d), flush=True)
        t.close()
    except Exception as e:
        print("TLS_ERROR %s: %s" % (type(e).__name__, e), flush=True)
        try:
            c.close()
        except OSError:
            pass
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PYDEST

SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
if [ ! -f "$SELF_CERT" ]; then
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
        -out "$SELF_CERT" -days 30 -subj "/CN=mask.example.com" >/dev/null 2>&1 \
        || fail "自签证书生成失败"
fi

"$PY" "$D/tls_dest.py" "$DEST_PORT" "$SELF_CERT" "$SELF_KEY" \
    > "$D/tls-dest.log" 2>&1 &
PIDS+=("$!")

for log in "$D/echo.log" "$D/tls-dest.log"; do
    wait_for_log "$log" READY "本机服务 $log"
done

# ── mihomo：snell inbound + res-tls（默认脚本，不写 restls-script） ──
SNELL_PSK="snell-tls-mods-psk-0123456789"
RESTLS_PASSWORD="restls-protocol-pass"
SNI="mask.example.com"
SNELL_RESTLS_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

cat > "$CONFIG" <<EOF
log-level: debug
mode: rule
ipv6: false
listeners:
  - name: snell-restls
    type: snell
    listen: 127.0.0.1
    port: $SNELL_RESTLS_PORT
    psk: $SNELL_PSK
    version: 4
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
rules:
  - MATCH,DIRECT
EOF

info "启动 mihomo（snell + res-tls 默认脚本）port=$SNELL_RESTLS_PORT"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
wait_for_log "$D/mihomo.log" "127.0.0.1:$SNELL_RESTLS_PORT" "mihomo snell listener"

# ── 可选：Restls 记录级 relay（RESTLS_TAP=1）──────────────────────────
CLIENT_PORT="$SNELL_RESTLS_PORT"
if [ "${RESTLS_TAP:-0}" = "1" ]; then
    info "启动 Restls 记录级 relay（Tools/restls_record_tap.py）"
    TAP_PORT=$(free_port)
    TAP_LOG="$D/logs/tap.jsonl"
    "$PY" Tools/restls_record_tap.py --listen "$TAP_PORT" \
        --target "127.0.0.1:$SNELL_RESTLS_PORT" \
        --password "$RESTLS_PASSWORD" --log "$TAP_LOG" \
        --data-dir "$D/logs/tapdata" \
        > "$D/tap.log" 2>&1 &
    PIDS+=("$!")
    wait_for_log "$D/tap.log" READY "restls relay"
    CLIENT_PORT="$TAP_PORT"
fi

# ── Go 参考客户端（RESTLS_REF=go）：mihomo 进程 B（snell outbound + restls）
# 这是「记录级对比」的参考侧：同服务端、同默认脚本，换客户端实现。
CLIENT_MIHOMO_BIN="${CLIENT_MIHOMO:-$MIHOMO}"
if [ "${RESTLS_REF:-swift}" = "go" ]; then
    SNELL_SOCKS_PORT=$(free_port)
    CLIENT_CONFIG="$D/mihomo-client.yaml"
    cat > "$CLIENT_CONFIG" <<CLIENTCONF
log-level: debug
mode: rule
ipv6: false
listeners:
  - name: mixed-in
    type: mixed
    listen: 127.0.0.1
    port: $SNELL_SOCKS_PORT
    udp: false
proxies:
  - name: snell-restls-out
    type: snell
    server: 127.0.0.1
    port: $CLIENT_PORT
    psk: $SNELL_PSK
    version: 4
    obfs-opts:
      mode: restls
      host: $SNI
      password: $RESTLS_PASSWORD
      version-hint: tls13
      skip-cert-verify: true
rules:
  - MATCH,snell-restls-out
CLIENTCONF
    info "启动 Go 参考客户端 mihomo（mixed + snell/restls 默认脚本）port=$SNELL_SOCKS_PORT"
    "$CLIENT_MIHOMO_BIN" -d "$D/mihomo-client-home" -f "$CLIENT_CONFIG" \
        > "$D/mihomo-client.log" 2>&1 &
    PIDS+=("$!")
    wait_for_log "$D/mihomo-client.log" "127.0.0.1:$SNELL_SOCKS_PORT" "mihomo client listener"
fi

# ── 稳定性循环 ──────────────────────────────────────────────────────
if [ "${RESTLS_REF:-swift}" = "go" ]; then
    info "Snell Restls 默认脚本稳定性（Go 参考客户端）：size=$SIZE trials=$TRIALS"
else
    info "Snell Restls 默认脚本稳定性（Swift 客户端）：size=$SIZE trials=$TRIALS"
fi
pass=0
failures=0
for i in $(seq 1 "$TRIALS"); do
    log="$D/logs/trial-$i.log"
    restlsLog="$D/logs/trial-$i-restls.log"
    : > "$restlsLog"
    if [ "${RESTLS_REF:-swift}" = "go" ]; then
        run_ok=0
        "$PY" Tools/socks_echo_probe.py "$SNELL_SOCKS_PORT" "$SIZE" "$ECHO_PORT" \
            > "$log" 2>&1 && run_ok=1
    else
        run_ok=0
        env OBFS_HOST="$SNI" RESTLS_PASSWORD="$RESTLS_PASSWORD" \
            FLAME_RESTLS_LOG="$restlsLog" \
            PROTO=snell MODE=restls SNELL_SERVER=127.0.0.1 \
            SNELL_PORT="$CLIENT_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
            SIZES="$SIZE" "$BIN" > "$log" 2>&1 && run_ok=1
    fi
    if [ "$run_ok" = "1" ]; then
        pass=$((pass + 1))
        [ "${KEEP_ALL:-0}" = "1" ] || rm -f "$restlsLog"
    else
        failures=$((failures + 1))
        echo "FAIL trial $i: $(grep -m1 'FAIL' "$log" | head -c 300)"
    fi
done

echo ""
echo "RESULT size=$SIZE trials=$TRIALS pass=$pass fail=$failures"
echo "日志：$D/logs（只保留失败连接的 Restls debug 记录）"

if [ "$failures" -ne 0 ]; then
    echo ""
    echo "首个失败连接的 Restls 记录："
    first=$(ls "$D"/logs/trial-*-restls.log 2>/dev/null | head -1)
    [ -n "$first" ] && cat "$first"
    echo ""
    echo "mihomo 日志尾部："
    tail -30 "$D/mihomo.log"
    exit 1
fi
echo "PASS Snell Restls 默认脚本 $SIZE x $TRIALS 全部成功"
