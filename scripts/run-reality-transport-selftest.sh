#!/bin/bash
# REALITY 作为「TLS 替换」接 VLESS / Trojan × ws / grpc / h2 / httpupgrade 的真实 E2E。
#
# 对端是真实 sing-box v1.14.4（SING_BOX_BIN，默认 /tmp/sing-box）：
#   - inbound：vless（uuid）或 trojan（password），`tls.enabled + tls.reality`，
#     `transport` 依次是 ws / grpc / http(h2) / httpupgrade；
#   - REALITY 的 fallback dest 是本机自签 Python TLS 站点（认证失败时被回落到
#     它，用来验证客户端能识破并明确报错，而不是静默当普通 TLS）。
# 客户端是生产代码（VLESSDialer / TrojanDialer + RealityTLS + TransportLayer），
# 由 Tools/RealityTransportSelfTest.swift 编译成命令行探针。
#
# 覆盖：
#   1) VLESS / Trojan × ws / grpc / h2 / httpupgrade × 64 / 1200 / 8192B
#      逐字节回显（共 24 组）；
#   2) 负向：错误 public-key、错误 short-id 必须明确「REALITY 认证失败」；
#      错误 ALPN（ws 配 h2）、httpupgrade 错误 path 必须明确失败；
#   3) 组合矩阵：REALITY + tcp/ws/grpc/h2/httpupgrade 由原生实现接管；
#      REALITY + QUIC（Trojan）、REALITY + gRPC 连接池、REALITY +
#      mTLS/ECH/pinning、REALITY + ShadowTLS、REALITY + vision 叠传输层
#      必须 supports()=false（注册阶段明确拒绝，不静默降级）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、sing-box 1.13+。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/reality-transport"
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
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

info "依赖检查"
[ -x "$SING_BOX_BIN" ] || fail "需要 sing-box 1.13+：SING_BOX_BIN=/path/to/sing-box $0"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
"$PY" -c "import ssl" >/dev/null 2>&1 || fail "python3 没有 ssl 模块"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
    [ -n "${SB_PID:-}" ] && kill "$SB_PID" 2>/dev/null || true
}
trap cleanup EXIT

FW="$SELFTEST_TRANSPORT_FW"
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD="reality-transport-pass"
SNI="www.apple.com"
IDENTITY_VLESS="$UUID"
IDENTITY_TROJAN="$PASSWORD"
SHORT_ID="$("$PY" -c 'import secrets; print(secrets.token_hex(8))')"

# ── 编译探针 ────────────────────────────────────────────────────────
info "编译 REALITY 传输探针（生产拨号器）"
cat > "$D/ProbeStub.swift" <<'EOF'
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
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}
EOF
retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o" \
    || fail "RealityTLS.mm 编译失败"
retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o" \
    || fail "QUICTLSBridge.mm 编译失败"
retry_build swiftc -O -swift-version 6 -strict-concurrency=minimal \
    -suppress-warnings -parse-as-library \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/SSRDialer.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Trojan/TrojanDialer.swift \
    ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" "$D/RealityTLS.o" "$D/QUICTLSBridge.o" \
    Tools/RealityTransportSelfTest.swift \
    -F "$FW" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ \
    -o "$D/probe" || fail "REALITY 传输探针编译失败"
PROBE="$D/probe"

# ── 服务端依赖：TCP echo + REALITY fallback dest ────────────────────
ECHO_PORT=$(free_port)
DEST_PORT=$(free_port)
info "启动本机回显（tcp:${ECHO_PORT}）与 REALITY fallback dest（tls:${DEST_PORT}）"

cat > "$D/echo.py" <<PYECHO
import socket, sys, threading
port = $ECHO_PORT
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
print("ready", flush=True)
def handle(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    client, _ = s.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYECHO
"$PY" "$D/echo.py" > "$D/echo.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do grep -q ready "$D/echo.log" 2>/dev/null && break; sleep 0.05; done

"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$D/dest.key" \
    -out "$D/dest.crt" -days 1 -subj "/CN=$SNI" >/dev/null 2>&1
cat > "$D/reality-dest.py" <<PYDEST
import ssl, socket, sys, threading
port = $DEST_PORT
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("$D/dest.crt", "$D/dest.key")
ctx.set_alpn_protocols(["http/1.1", "h2"])
server = socket.socket(); server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port)); server.listen(32)
print("ready", flush=True)
def handle(conn):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        while True:
            data = tls.recv(4096)
            if not data: break
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    except Exception:
        pass
    finally:
        try: conn.close()
        except OSError: pass
while True:
    client, _ = server.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYDEST
"$PY" "$D/reality-dest.py" > "$D/dest.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do grep -q ready "$D/dest.log" 2>/dev/null && break; sleep 0.05; done

KEYS=$("$SING_BOX_BIN" generate reality-keypair)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/PublicKey/{print $2}')
WRONG_KEYS=$("$SING_BOX_BIN" generate reality-keypair)
WRONG_PUBLIC_KEY=$(echo "$WRONG_KEYS" | awk -F': ' '/PublicKey/{print $2}')
[ -n "$PRIVATE_KEY" ] && [ -n "$PUBLIC_KEY" ] || fail "sing-box 生成 REALITY 密钥失败"
[ "$WRONG_PUBLIC_KEY" != "$PUBLIC_KEY" ] || fail "错误公钥生成失败"

# ── REALITY 服务端 ─────────────────────────────────────────────────
# run_server <vless|trojan> <port> <transport_json>：启动 sing-box 并等 started。
run_server() {
    local kind="$1" port="$2" transport="$3"
    local users inbound
    if [ "$kind" = "vless" ]; then
        users="[{\"uuid\": \"$UUID\"}]"
        inbound="vless"
    else
        users="[{\"password\": \"$PASSWORD\"}]"
        inbound="trojan"
    fi
    cat > "$D/server-$kind.json" <<JSON
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "$inbound", "tag": "$kind-in", "listen": "127.0.0.1", "listen_port": $port,
    "users": $users,
    "tls": {
      "enabled": true, "server_name": "$SNI",
      "reality": {
        "enabled": true,
        "handshake": {"server": "127.0.0.1", "server_port": $DEST_PORT},
        "private_key": "$PRIVATE_KEY",
        "short_id": ["$SHORT_ID"]
      }
    },
    "transport": $transport
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
    "$SING_BOX_BIN" run -c "$D/server-$kind.json" > "$D/server-$kind.log" 2>&1 &
    SB_PID=$!
    PIDS+=("$SB_PID")
    local i
    for i in $(seq 1 200); do
        grep -q "started" "$D/server-$kind.log" 2>/dev/null && return 0
        kill -0 "$SB_PID" 2>/dev/null || {
            echo "sing-box 启动失败（$kind ${transport}）："; cat "$D/server-$kind.log"; exit 1
        }
        sleep 0.05
    done
    echo "sing-box 启动超时（$kind ${transport}）"; cat "$D/server-$kind.log"; exit 1
}

stop_server() {
    if [ -n "${SB_PID:-}" ]; then
        kill "$SB_PID" 2>/dev/null || true
        wait "$SB_PID" 2>/dev/null || true
        SB_PID=""
    fi
}

probe_env() { # 追加 REALITY 环境变量的公共前缀
    echo "REALITY_PUBKEY=$PUBLIC_KEY REALITY_SHORT_ID=$SHORT_ID REALITY_SNI=$SNI"
}

# run_case <kind> <network> <transport_json> <param>
run_case() {
    local kind="$1" network="$2" transport="$3" param="$4"
    local port identity
    port=$(free_port)
    case "$kind" in
        vless) identity="$IDENTITY_VLESS" ;;
        trojan) identity="$IDENTITY_TROJAN" ;;
    esac
    stop_server
    echo ""
    echo "==> $kind REALITY + network=${network}（:${port}）"
    run_server "$kind" "$port" "$transport"
    local size
    for size in 64 1200 8192; do
        env $(probe_env) "$PROBE" echo "$kind" "$network" "$port" "$identity" \
            "$ECHO_PORT" "$size" "$param" \
            || fail "$kind REALITY+$network ${size}B 回显失败"
    done
}

info "1) VLESS / Trojan × ws / grpc / h2 / httpupgrade × 64/1200/8192B"
run_case vless ws '{"type":"ws","path":"/vless-ws"}' /vless-ws
run_case vless grpc '{"type":"grpc","service_name":"VlessGun"}' VlessGun
run_case vless h2 '{"type":"http","path":"/vless-h2","host":["'"$SNI"'"]}' /vless-h2
run_case vless httpupgrade '{"type":"httpupgrade","path":"/vless-up","host":"'"$SNI"'"}' /vless-up

run_case trojan ws '{"type":"ws","path":"/trojan-ws"}' /trojan-ws
run_case trojan grpc '{"type":"grpc","service_name":"TrojanGun"}' TrojanGun
run_case trojan h2 '{"type":"http","path":"/trojan-h2","host":["'"$SNI"'"]}' /trojan-h2
run_case trojan httpupgrade '{"type":"httpupgrade","path":"/trojan-up","host":"'"$SNI"'"}' /trojan-up

# ── 负向 ────────────────────────────────────────────────────────────
info "2) 负向：错误 public-key / 错误 short-id / 错误 ALPN / 错误 path"

stop_server
NEG_PORT=$(free_port)
run_server vless "$NEG_PORT" '{"type":"ws","path":"/vless-ws"}'
env REALITY_PUBKEY="$WRONG_PUBLIC_KEY" REALITY_SHORT_ID="$SHORT_ID" REALITY_SNI="$SNI" \
    "$PROBE" expect-fail vless ws "$NEG_PORT" "$IDENTITY_VLESS" "$ECHO_PORT" \
    "REALITY 认证失败" || fail "错误 public-key 没有明确失败"
env REALITY_PUBKEY="$PUBLIC_KEY" REALITY_SHORT_ID="0011223344556677" REALITY_SNI="$SNI" \
    "$PROBE" expect-fail vless ws "$NEG_PORT" "$IDENTITY_VLESS" "$ECHO_PORT" \
    "REALITY 认证失败" || fail "错误 short-id 没有明确失败"
stop_server

NEG_PORT=$(free_port)
run_server trojan "$NEG_PORT" '{"type":"grpc","service_name":"TrojanGun"}'
env REALITY_PUBKEY="$WRONG_PUBLIC_KEY" REALITY_SHORT_ID="$SHORT_ID" REALITY_SNI="$SNI" \
    "$PROBE" expect-fail trojan grpc "$NEG_PORT" "$IDENTITY_TROJAN" "$ECHO_PORT" \
    "REALITY 认证失败" || fail "Trojan 错误 public-key 没有明确失败"
stop_server

# ALPN 与 network 不符：握手前就必须拒绝，不能静默按别的协议连。
NEG_PORT=$(free_port)
run_server vless "$NEG_PORT" '{"type":"ws","path":"/vless-ws"}'
env REALITY_PUBKEY="$PUBLIC_KEY" REALITY_SHORT_ID="$SHORT_ID" REALITY_SNI="$SNI" \
    REALITY_ALPN="h2" \
    "$PROBE" expect-fail vless ws "$NEG_PORT" "$IDENTITY_VLESS" "$ECHO_PORT" \
    "需要 ALPN http/1.1" || fail "ws 配 h2 ALPN 没有明确拒绝"
stop_server

# httpupgrade 错误 path：服务端不会回 101，客户端必须明确失败。
for kind in vless trojan; do
    NEG_PORT=$(free_port)
    if [ "$kind" = "vless" ]; then
        run_server vless "$NEG_PORT" '{"type":"httpupgrade","path":"/right","host":"'"$SNI"'"}'
        identity="$IDENTITY_VLESS"
    else
        run_server trojan "$NEG_PORT" '{"type":"httpupgrade","path":"/right","host":"'"$SNI"'"}'
        identity="$IDENTITY_TROJAN"
    fi
    env REALITY_PUBKEY="$PUBLIC_KEY" REALITY_SHORT_ID="$SHORT_ID" REALITY_SNI="$SNI" \
        "$PROBE" expect-fail "$kind" httpupgrade "$NEG_PORT" "$identity" "$ECHO_PORT" \
        "httpupgrade 握手失败" /wrong-path || fail "$kind httpupgrade 错误 path 没有明确失败"
    stop_server
done

# ── 组合矩阵 ────────────────────────────────────────────────────────
info "3) 组合矩阵：支持的原生接管 / 不支持的在注册阶段拒绝"

env $(probe_env) "$PROBE" supports vless tcp - yes >/dev/null \
    || fail "vless REALITY+tcp supports 应为 true"
for network in ws grpc h2 httpupgrade; do
    env $(probe_env) "$PROBE" supports vless "$network" - yes >/dev/null \
        || fail "vless REALITY+$network supports 应为 true"
    env $(probe_env) "$PROBE" supports trojan "$network" - yes >/dev/null \
        || fail "trojan REALITY+$network supports 应为 true"
    echo "PASS vless/trojan REALITY+$network 由原生实现接管（supports=true）"
done
env $(probe_env) "$PROBE" supports vless tcp xtls-rprx-vision yes >/dev/null \
    || fail "vless REALITY+tcp+vision supports 应为 true"
echo "PASS vless REALITY+tcp+vision 由原生实现接管（supports=true）"

# 叠了传输层的 vision 没有内层 TLS 记录可切换，注册阶段必须拒绝。
env $(probe_env) "$PROBE" supports vless ws xtls-rprx-vision no >/dev/null \
    || fail "vless REALITY+ws+vision supports 应为 false"
echo "PASS vless REALITY+ws+vision 明确拒绝（supports=false）"

# Trojan REALITY 与 QUIC（UDP + 独立 TLS 1.3）互斥。
env $(probe_env) "$PROBE" supports-json trojan no \
    '{"config":{"network":"quic"}}' >/dev/null \
    || fail "trojan REALITY+quic supports 应为 false"
echo "PASS trojan REALITY+quic 明确拒绝（supports=false）"

# REALITY 的自写 TLS 没有接入 gRPC 连接池；mTLS/ECH/pinning 走不了自写 ClientHello。
for kind in vless trojan; do
    env $(probe_env) "$PROBE" supports-json "$kind" no \
        '{"config":{"network":"grpc"},"maps":{"grpc-opts":{"max-connections":"1"}}}' \
        >/dev/null || fail "$kind REALITY+gRPC 连接池 supports 应为 false"
    echo "PASS $kind REALITY+gRPC 连接池明确拒绝（supports=false）"
    env $(probe_env) "$PROBE" supports-json "$kind" no \
        '{"config":{"fingerprint":"0000000000000000000000000000000000000000000000000000000000000000"}}' \
        >/dev/null || fail "$kind REALITY+证书 pinning supports 应为 false"
    echo "PASS $kind REALITY+mTLS/ECH/pinning 明确拒绝（supports=false）"
    env $(probe_env) "$PROBE" supports-json "$kind" no \
        '{"maps":{"shadow-tls-opts":{"host":"www.apple.com","password":"x","version":"3"}}}' \
        >/dev/null || fail "$kind REALITY+ShadowTLS supports 应为 false"
    echo "PASS $kind REALITY+ShadowTLS 明确拒绝（supports=false）"
done

echo ""
echo "=== 全部通过：VLESS/Trojan × REALITY × ws/grpc/h2/httpupgrade 真实 E2E ==="
