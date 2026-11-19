#!/bin/bash
# ShadowTLS v3 目标站点证书链 / 主机名校验自检（真实 mihomo ss+shadow-tls 服务端）。
#
# 背景：ShadowTLS 的 TLS 握手对象是真实站点（handshake dest）。之前只支持
# skip-cert-verify: true，等于把「伪装目标」的证书完全放弃校验。现在 plain TLS
# 模式会做证书链（系统信任链）+ SNI 主机名 + CertificateVerify 签名校验。
#
# 覆盖：
#   1. 正向：handshake dest 用 Let's Encrypt 真证书（test.663407.xyz），客户端
#      skip-cert-verify=false → 握手通过、SS 回显一致；
#   2. 负向：SNI 换成错误主机名 → 主机名校验失败（明确报错，不是随便失败）；
#   3. 负向：handshake dest 换自签证书 → 证书链不受信，校验失败；
#   4. 对照：skip-cert-verify=true 时错误 SNI 仍能通（证明失败来自证书校验）。
#
# 证书来源：Ali VPS 上 Caddy 的 Let's Encrypt 证书（ssh 只读拷贝到本地缓存）。
# 可用 SHADOWTLS_CERT_DIR 指定已缓存的 fullchain.pem/key.pem。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/shadowtls-cert"
mkdir -p "$D/mihomo-home" "$D/certs"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }
PY="${PYTHON:-python3}"

CERT_HOST="${SHADOWTLS_CERT_HOST:-test.663407.xyz}"
WRONG_HOST="${SHADOWTLS_WRONG_HOST:-wrong.663407.xyz}"
ALI_VPS="${SHADOWTLS_CERT_SSH:-root@101.132.140.150}"
ALI_KEY="${SHADOWTLS_CERT_KEY:-$HOME/.ssh/ali_rsa}"
SS_PASSWORD="shadowtls-cert-ss-pass"
ST_PASSWORD="shadowtls-cert-pass"

# ── 证书：优先用缓存 / 显式目录，否则从 Ali VPS 只读拷一份 ────────────────
CERT_DIR="${SHADOWTLS_CERT_DIR:-$D/certs}"
FULLCHAIN="$CERT_DIR/fullchain.pem"
KEY_FILE="$CERT_DIR/key.pem"
if [ ! -f "$FULLCHAIN" ] || [ ! -f "$KEY_FILE" ]; then
    SRC="/etc/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/$CERT_HOST"
    echo "==> 从 Ali VPS 拷贝 $CERT_HOST 的 Let's Encrypt 证书"
    if ! ssh -i "$ALI_KEY" -o ConnectTimeout=8 "$ALI_VPS" \
        "cat '$SRC/$CERT_HOST.crt' '$SRC/$CERT_HOST.key'" > "$D/certs/combined.pem" 2>"$D/certs/ssh.err"; then
        echo "证书拷贝失败（$ALI_VPS:${SRC}）：" >&2
        cat "$D/certs/ssh.err" >&2
        echo "可用 SHADOWTLS_CERT_DIR 指定已有 fullchain.pem/key.pem" >&2
        exit 2
    fi
    # cert.crt 是 leaf + 中间链；key.pem 是私钥。Python ssl 需要分开传入。
    awk '/BEGIN CERTIFICATE/{on=1} on{print} /END CERTIFICATE/{on=0}' \
        "$D/certs/combined.pem" > "$FULLCHAIN"
    awk '/BEGIN .*PRIVATE KEY/{on=1} on{print} /END .*PRIVATE KEY/{on=0}' \
        "$D/certs/combined.pem" > "$KEY_FILE"
    rm -f "$D/certs/combined.pem"
fi
[ -s "$FULLCHAIN" ] && [ -s "$KEY_FILE" ] || { echo "证书为空：$FULLCHAIN / $KEY_FILE" >&2; exit 2; }
echo "==> 证书 host=$CERT_HOST chain=$(grep -c 'BEGIN CERTIFICATE' "$FULLCHAIN") 张"

# ── 编译探针（真实 ShadowsocksDialer + ShadowTLS + RealityTLS plain TLS）──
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
xcrun swiftc -O -swift-version 6 -suppress-warnings -D RESTLS_JLS_DISABLED \
    -Xfrontend -strict-concurrency=minimal \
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
    ne/Proxy/Core/ShadowTLS.swift \
    "$REALITY_OBJ" \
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

# ── TCP echo（探针经 SS+ShadowTLS 回显的目标） ──────────────────────────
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

# ── ShadowTLS handshake dest：真实 TLS 服务端（只做握手） ────────────────
cat > "$D/tls_dest.py" <<'PY'
import socket, ssl, sys, threading
port = int(sys.argv[1]); cert = sys.argv[2]; key = sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["http/1.1"])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
print("READY", flush=True)
def h(c):
    try:
        t = ctx.wrap_socket(c, server_side=True)
        # ShadowTLS 握手完成后服务端就不再向 dest 转发数据；读一次等 FIN 即可。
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
"$PY" "$D/tls_dest.py" "$TLS_PORT" "$FULLCHAIN" "$KEY_FILE" > "$D/tls-dest.log" 2>&1 &
TLS_PID=$!

# 自签证书 dest（负向：链不受信）
SELF_CERT="$D/selfsigned.pem"; SELF_KEY="$D/selfsigned.key"
if [ ! -f "$SELF_CERT" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" -out "$SELF_CERT" \
        -days 30 -subj "/CN=$CERT_HOST" >/dev/null 2>&1
fi
SELF_TLS_PORT=$(free_port)
"$PY" "$D/tls_dest.py" "$SELF_TLS_PORT" "$SELF_CERT" "$SELF_KEY" > "$D/tls-dest-self.log" 2>&1 &
SELF_TLS_PID=$!

for pid in "$ECHO_PID" "$TLS_PID" "$SELF_TLS_PID"; do
    :
done
for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null \
        && grep -q READY "$D/tls-dest.log" 2>/dev/null \
        && grep -q READY "$D/tls-dest-self.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || { echo "echo 启动失败"; cat "$D/echo.log"; exit 1; }
grep -q READY "$D/tls-dest.log" || { echo "TLS dest 启动失败"; cat "$D/tls-dest.log"; exit 1; }

cleanup() {
    [ -n "${MIHOMO_PID:-}" ] && kill "$MIHOMO_PID" 2>/dev/null || true
    kill "$ECHO_PID" "$TLS_PID" "$SELF_TLS_PID" 2>/dev/null || true
}
trap cleanup EXIT

SS_PORT=$(free_port)
SS_SELF_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"
cat > "$CONFIG" <<EOF
log-level: info
mode: rule
listeners:
  - name: ss-shadowtls
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_PORT
    cipher: aes-128-gcm
    password: $SS_PASSWORD
    udp: false
    shadow-tls:
      enable: true
      version: 3
      users:
        - name: st-user
          password: $ST_PASSWORD
      handshake:
        dest: 127.0.0.1:$TLS_PORT
  - name: ss-shadowtls-self
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_SELF_PORT
    cipher: aes-128-gcm
    password: $SS_PASSWORD
    udp: false
    shadow-tls:
      enable: true
      version: 3
      users:
        - name: st-user
          password: $ST_PASSWORD
      handshake:
        dest: 127.0.0.1:$SELF_TLS_PORT
rules:
  - MATCH,DIRECT
EOF

echo "==> 启动 mihomo ss+shadow-tls（dest 真证书 :$TLS_PORT / 自签 :${SELF_TLS_PORT}）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
MIHOMO_PID=$!
for _ in $(seq 1 300); do
    grep -q "proxy listening" "$D/mihomo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "proxy listening" "$D/mihomo.log" || { echo "mihomo 启动失败"; cat "$D/mihomo.log"; exit 1; }

probe() { # ss_port shadowtls_host skip_verify
    local port="$1" host="$2" skip="$3"
    env SS_HOST=127.0.0.1 SS_PORT="$port" SS_PASSWORD="$SS_PASSWORD" \
        ECHO_HOST=127.0.0.1 ECHO_PORT="$ECHO_PORT" \
        SHADOWTLS_HOST="$host" SHADOWTLS_PASSWORD="$ST_PASSWORD" \
        SHADOWTLS_VERSION=3 SHADOWTLS_SKIP_VERIFY="$skip" \
        SIZES="64,8192" "$D/probe"
}

expect_fail() { # label expected_substring command...
    local label="$1" needle="$2"; shift 2
    local out="$D/negative.log" rc=0
    "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "FAIL ${label}：预期失败但打通了"; cat "$out"; exit 1
    fi
    if ! grep -q "$needle" "$out"; then
        echo "FAIL ${label}：失败原因不是「${needle}」"; cat "$out"; exit 1
    fi
    echo "PASS ${label}（$(grep -m1 -o "FAIL.*" "$out" | head -c 120)…）"
}

echo "==> 1. 正向：真证书 + 主机名校验（skip=false）"
probe "$SS_PORT" "$CERT_HOST" 0

echo "==> 2. 负向：错误 SNI（证书名不匹配，skip=false）"
expect_fail "错误 SNI" "证书校验失败" probe "$SS_PORT" "$WRONG_HOST" 0

echo "==> 3. 负向：自签 dest（证书链不受信，skip=false）"
expect_fail "自签证书链" "证书校验失败" probe "$SS_SELF_PORT" "$CERT_HOST" 0

echo "==> 4. 对照：skip=true + 错误 SNI 能通（证明失败来自证书校验）"
probe "$SS_PORT" "$WRONG_HOST" 1

echo
echo "PASS ShadowTLS v3 目标站点证书链/主机名校验（真证书正向 + 错误 SNI + 自签链 + skip 对照）"
