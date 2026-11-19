#!/bin/bash
# ShadowTLS v1 / v2 兼容性自检（真实 mihomo ss + shadow-tls 服务端）。
#
# ShadowTLS 客户端只实现 v3 很长时间。本脚本验证新增的 v1/v2：
#   - v1：TLS 握手后裸 TCP 透传（无认证，历史协议）；
#   - v2：握手字节 HMAC-SHA1 前缀 + TLS applicationData 记录层；
#   - v3：回归（避免重构破坏原有实现）。
# 服务端统一用 mihomo ss inbound 的 shadow-tls 插件，handshake dest 指向本地
# Python TLS 服务端（自签证书，客户端 skip-cert-verify=true）。
#
# 负向：v2 错误密码必须失败（服务端哈希不匹配，不会把数据交给 SS）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/shadowtls-v12"
mkdir -p "$D/mihomo-home" "$D/certs"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }
PY="${PYTHON:-python3}"

SS_PASSWORD="shadowtls-v12-ss-pass"
ST_PASSWORD="shadowtls-v12-pass"

# ── 编译探针（生产 ShadowsocksDialer + ShadowTLS + RealityTLS plain TLS）──
echo "==> 编译 ShadowTLS 探针"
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
                          maps: [String: [String: String]] = [:]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
EOF
REALITY_OBJ="$D/RealityTLS.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$SELFTEST_TRANSPORT_FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$REALITY_OBJ"
# v1 需要 BoringSSL 的 TLS 1.2 握手（v2/v3 走手写 TLS 1.3）。
BORING_OBJ="$D/BoringTLS.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$SELFTEST_TRANSPORT_FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/Core/BoringTLS.mm -o "$BORING_OBJ"
xcrun swiftc -O -swift-version 6 -suppress-warnings -D RESTLS_JLS_DISABLED \
    -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
    -import-objc-header Tools/ShadowTLSProbe-Bridging.h \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift ne/Proxy/KCPTun/*.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/BoringTLSStream.swift \
    "$REALITY_OBJ" "$BORING_OBJ" \
    Tools/ShadowTLSSelfTest.swift \
    -F "$SELFTEST_TRANSPORT_FW" -framework SDPTransport \
    -Xlinker -rpath -Xlinker "$SELFTEST_TRANSPORT_FW" \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -lc++ -o "$D/probe"

free_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
}

# ── TCP echo ────────────────────────────────────────────────────────────
ECHO_PORT=$(free_port)
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
print("READY", flush=True)
def h(c):
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
PY
ECHO_PID=$!

# ── handshake dest：真实 TLS 服务端（自签证书；只做握手） ────────────────
SELF_CERT="$D/selfsigned.pem"; SELF_KEY="$D/selfsigned.key"
if [ ! -f "$SELF_CERT" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" -out "$SELF_CERT" \
        -days 30 -subj "/CN=shadowtls-v12.test" >/dev/null 2>&1
fi
cat > "$D/tls_dest.py" <<'PY'
import socket, ssl, sys, threading
port = int(sys.argv[1]); cert = sys.argv[2]; key = sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["h2", "http/1.1"])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
print("READY", flush=True)
def h(c):
    try:
        t = ctx.wrap_socket(c, server_side=True)
        t.settimeout(5)
        try:
            t.recv(65536)
        except Exception:
            pass
        t.close()
    except Exception as e:
        print("dest handshake error: %r" % (e,), flush=True)
        try: c.close()
        except OSError: pass
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
PY
TLS_PORT=$(free_port)
"$PY" "$D/tls_dest.py" "$TLS_PORT" "$SELF_CERT" "$SELF_KEY" > "$D/tls-dest.log" 2>&1 &
TLS_PID=$!

for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null \
        && grep -q READY "$D/tls-dest.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || { echo "echo 启动失败"; cat "$D/echo.log"; exit 1; }
grep -q READY "$D/tls-dest.log" || { echo "TLS dest 启动失败"; cat "$D/tls-dest.log"; exit 1; }

MIHOMO_PID=""
cleanup() {
    [ -n "$MIHOMO_PID" ] && kill "$MIHOMO_PID" 2>/dev/null || true
    kill "$ECHO_PID" "$TLS_PID" 2>/dev/null || true
}
trap cleanup EXIT

# ── 每个版本一个 mihomo ss inbound ──────────────────────────────────────
SS_PORTS=()
CONFIG="$D/mihomo.yaml"
{
    echo "log-level: info"
    echo "mode: rule"
    echo "listeners:"
    for v in 1 2 3; do
        SS_PORT=$(free_port); SS_PORTS+=("$SS_PORT")
        cat <<EOF
  - name: ss-st-v$v
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_PORT
    cipher: aes-128-gcm
    password: $SS_PASSWORD
    udp: false
    shadow-tls:
      enable: true
      version: $v
      password: $ST_PASSWORD
      users:
        - name: st-user
          password: $ST_PASSWORD
      handshake:
        dest: 127.0.0.1:$TLS_PORT
EOF
    done
    echo "rules:"
    echo "  - MATCH,DIRECT"
} > "$CONFIG"

echo "==> 启动 mihomo ss+shadow-tls v1/v2/v3（dest :$TLS_PORT 自签证书）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
MIHOMO_PID=$!
for _ in $(seq 1 300); do
    [ "$(grep -c "proxy listening" "$D/mihomo.log" 2>/dev/null || true)" -ge 3 ] && break
    sleep 0.05
done
[ "$(grep -c "proxy listening" "$D/mihomo.log" 2>/dev/null || true)" -ge 3 ] \
    || { echo "mihomo 启动失败"; cat "$D/mihomo.log"; exit 1; }

probe() { # version ss_port password
    local version="$1" port="$2" password="$3"
    env SS_HOST=127.0.0.1 SS_PORT="$port" SS_PASSWORD="$SS_PASSWORD" \
        ECHO_HOST=127.0.0.1 ECHO_PORT="$ECHO_PORT" \
        SHADOWTLS_HOST=www.apple.com SHADOWTLS_PASSWORD="$password" \
        SHADOWTLS_VERSION="$version" SHADOWTLS_SKIP_VERIFY=1 \
        SIZES="64,8192" "$D/probe"
}

echo "==> v1：TLS 握手后裸 TCP 透传"
probe 1 "${SS_PORTS[0]}" "$ST_PASSWORD"

echo "==> v2：握手 HMAC 前缀 + 记录层"
probe 2 "${SS_PORTS[1]}" "$ST_PASSWORD"

echo "==> v3 回归"
probe 3 "${SS_PORTS[2]}" "$ST_PASSWORD"

echo "==> 负向：v2 错误密码必须失败"
rm -f "$D/negative.log"
if probe 2 "${SS_PORTS[1]}" "wrong-password" > "$D/negative.log" 2>&1; then
    echo "FAIL v2 错误密码竟然打通了"; cat "$D/negative.log"; exit 1
fi
grep -q "PASS" "$D/negative.log" && { echo "FAIL v2 错误密码部分成功"; cat "$D/negative.log"; exit 1; }
echo "PASS v2 错误密码明确失败（$(grep -m1 -o 'FAIL .*' "$D/negative.log" | head -c 100)）"

echo
echo "PASS ShadowTLS v1/v2/v3（真实 mihomo ss+shadow-tls；v2 错误密码负向）"
