#!/bin/bash
# 通用 `client-fingerprint: chrome`（Chrome 形态 ClientHello）自检。
#
# 客户端全部是生产代码：TrojanDialer（普通 TLS 链路）→ RealityTLS.mm 里 opt-in
# 的通用 Chrome 指纹路径（自建 Chrome 120 形态 ClientHello，含 ECH GREASE /
# BoringSSL padding，握手后仍是普通 TLS 记录层）。
#
# 三类断言：
#   1. ClientHello 原始字节对比（抓包 vs uTLS 参考）：
#      - 用 Python 服务端抓我们线上发出的 ClientHello；
#      - 用 Tools/ClientFingerprintReference（mihomo v1.19.34 实际依赖的
#        metacubex/utls 渲染器）生成两个参考：
#        a) canonical：uTLS HelloChrome_120 规格但不打乱扩展顺序、ECH GREASE
#           payload 长度固定，用于逐字段 + 归一化后逐字节对比；
#        b) stock：原样 HelloChrome_120（随机打乱扩展、随机 ECH payload），
#           用于断言扩展集合/内容一致（打乱顺序是 Chrome 106+ 的既定行为）；
#      - 逐项检查 cipher suites / 扩展顺序 / supported_groups / sigalgs /
#        ALPN / supported_versions / psk_modes / compress_certificate / ALPS /
#        ECH GREASE / padding / SNI / JA3，随机字段列在允许差异里；
#   2. 真实 mihomo trojan inbound（TLS 1.3）握手 + 64/1200/8192/65536B 逐字节回显；
#      负向：skip-cert-verify=false 时自签证书必须明确失败；
#   3. 注册期拒绝矩阵（supports()）：firefox/safari/未知指纹、与
#      ShadowTLS/Restls/JLS/mTLS/ECH/pinning/QUIC/网络选项/gRPC 连接池组合、
#      REALITY（已自带 Chrome 形态，仍接受）等。
#
# 依赖：swiftc、clang++、python3、openssl、go（module cache 里已有
# metacubex/utls；GOPROXY=off 也可构建）、build/servers/mihomo/mihomo。
# 端口/证书每次动态生成，可重复跑；缺依赖明确非 0 退出，不假 PASS。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/client-fingerprint"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
GO="${GO:-go}"
mkdir -p "$D"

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

wait_for_log() { # file pattern label
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 400); do
        if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：$label"
    cat "$file" 2>/dev/null || true
    exit 1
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
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
command -v "$GO" >/dev/null 2>&1 || fail "缺少 go"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：$MIHOMO（可用 MIHOMO=... 覆盖）"

# ── 1) uTLS 参考 ClientHello ─────────────────────────────────────────
info "编译 uTLS Chrome 参考（metacubex/utls，mihomo v1.19.34 实际依赖；GOPROXY=off）"
(
    cd Tools/ClientFingerprintReference
    env GOPROXY=off GOSUMDB=off GOFLAGS=-mod=mod "$GO" build -o "$D/cf-reference" .
) || fail "uTLS 参考编译失败（module cache 需要 metacubex/utls v1.9.0-alpha.1）"
"$D/cf-reference" example.com > "$D/reference.json" \
    || fail "uTLS 参考生成失败"
"$PY" - "$D/reference.json" <<'PYREF' || fail "uTLS 参考 JSON 不完整"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["sni"] == "example.com"
assert len(data["canonical"]) == 4, data["canonical"]
assert len(data["stock"]["hello"]) > 0
print("  uTLS 参考：canonical %d 份（ECH payload %s），stock %d 字节"
      % (len(data["canonical"]),
         [x["wire_payload"] for x in data["canonical"]],
         len(data["stock"]["hello"]) // 2))
PYREF

# ── 2) 生产代码探针 ─────────────────────────────────────────────────
info "编译客户端指纹探针（生产 TrojanDialer + RealityTLS.mm 自建 TLS）"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o" \
    || fail "RealityTLS.mm 编译失败"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o" \
    || fail "QUICTLSBridge.mm 编译失败"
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
EOF
swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/Blake3.swift ne/Proxy/Core/AESECB.swift ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/SSRDialer.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Trojan/TrojanDialer.swift ne/Proxy/Reality/RealityVision.swift \
    "$D/RealityTLS.o" "$D/QUICTLSBridge.o" \
    Tools/ClientFingerprintSelfTest.swift \
    -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
    -o "$D/probe" || fail "客户端指纹探针编译失败"
PROBE="$D/probe"

# ── 3) ClientHello 抓包 + 与 uTLS 参考逐字段对比 ─────────────────────
info "抓取线上 ClientHello 原始字节（Python 服务端只收不回）"
CAP_PORT="$(free_port)"
CAP_HEX="$D/ours-clienthello.hex"
rm -f "$CAP_HEX"
cat > "$D/capture_server.py" <<PYCAP
import socket, sys
port, outpath = int(sys.argv[1]), sys.argv[2]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
print("READY", flush=True)
conn, _ = srv.accept()
conn.settimeout(5)
try:
    header = b""
    while len(header) < 5:
        chunk = conn.recv(5 - len(header))
        if not chunk:
            break
        header += chunk
    if len(header) == 5:
        length = int.from_bytes(header[3:5], "big")
        body = b""
        while len(body) < length:
            chunk = conn.recv(length - len(body))
            if not chunk:
                break
            body += chunk
        with open(outpath, "w") as fh:
            fh.write((header + body).hex() + "\n")
finally:
    # 回一条 fatal handshake_failure alert，客户端的握手流程立刻明确失败。
    try:
        conn.sendall(bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]))
    except OSError:
        pass
    conn.close()
    srv.close()
PYCAP
"$PY" "$D/capture_server.py" "$CAP_PORT" "$CAP_HEX" > "$D/capture.log" 2>&1 &
CAP_PID=$!
PIDS+=("$CAP_PID")
wait_for_log "$D/capture.log" READY "ClientHello 抓包服务端"
CF_SNI=example.com "$PROBE" hello "$CAP_PORT" || fail "抓包用例失败"
for _ in $(seq 1 100); do [ -s "$CAP_HEX" ] && break; sleep 0.05; done
[ -s "$CAP_HEX" ] || fail "没有抓到 ClientHello 原始字节"
kill "$CAP_PID" 2>/dev/null || true
echo "  抓到 $(($(wc -c < "$CAP_HEX") / 2)) 字节 TLS 记录"

info "与 uTLS 参考逐字段对比（JA3 / 扩展顺序 / 扩展内容 / 归一化逐字节）"
"$PY" Tools/client_fingerprint_compare.py \
    --ours "$CAP_HEX" --reference "$D/reference.json" \
    --sni example.com --report "$D/clienthello-compare.log" \
    || fail "ClientHello 与 uTLS 参考对比失败"

# ── 4) 真实 mihomo trojan inbound E2E ───────────────────────────────
info "启动真实 mihomo trojan inbound（TLS 1.3 自签证书）"
# mihomo 只允许从 home 目录（或 SAFE_PATHS）读证书，证书直接放在 mihomo-home 下。
mkdir -p "$D/mihomo-home"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout "$D/mihomo-home/tls.key" -out "$D/mihomo-home/tls.crt" -days 1 \
    -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com" \
    >/dev/null 2>&1 || fail "自签证书生成失败"

ECHO_PORT="$(free_port)"
TROJAN_PORT="$(free_port)"
TROJAN_WS_PORT="$(free_port)"
cat > "$D/echo.py" <<PYECHO
import socket, threading
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", $ECHO_PORT))
srv.listen(16)
print("READY", flush=True)
def relay(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=relay, args=(conn,), daemon=True).start()
PYECHO
"$PY" "$D/echo.py" > "$D/echo.log" 2>&1 &
PIDS+=("$!")
wait_for_log "$D/echo.log" READY "本机 TCP echo"

cat > "$D/mihomo-config.yaml" <<YAML
log-level: info
mode: rule
listeners:
  - name: trojan-chrome
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_PORT
    users:
      - username: test
        password: testpass
    certificate: $D/mihomo-home/tls.crt
    private-key: $D/mihomo-home/tls.key
  - name: trojan-chrome-ws
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_WS_PORT
    users:
      - username: test
        password: testpass
    certificate: $D/mihomo-home/tls.crt
    private-key: $D/mihomo-home/tls.key
    ws-path: /ws
outbounds:
  - name: direct
    type: direct
YAML
mkdir -p "$D/mihomo-home"
"$MIHOMO" -d "$D/mihomo-home" -f "$D/mihomo-config.yaml" \
    > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
wait_for_log "$D/mihomo.log" "proxy listening at: 127.0.0.1:$TROJAN_PORT" "mihomo trojan inbound"
wait_for_log "$D/mihomo.log" "proxy listening at: 127.0.0.1:$TROJAN_WS_PORT" "mihomo trojan ws inbound"

info "真实握手 + 回显（64/1200/8192/65536B，Trojan over TLS 1.3）"
for size in 64 1200 8192 65536; do
    CF_SERVER=127.0.0.1 CF_SNI=example.com CF_PASSWORD=testpass \
        "$PROBE" echo "$TROJAN_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=chrome trojan/tcp ${size}B 回显失败"
done
# ws 叠在 Chrome 指纹 TLS 上（VerifierTransport 的 wrapTransportAndSend 路径）。
CF_SERVER=127.0.0.1 CF_SNI=example.com CF_PASSWORD=testpass \
    CF_NETWORK=ws CF_WS_PATH=/ws \
    "$PROBE" echo "$TROJAN_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=chrome trojan/ws 1200B 回显失败"

info "负向：skip-cert-verify=false 时自签证书必须明确失败"
CF_SERVER=127.0.0.1 CF_SNI=example.com CF_PASSWORD=testpass CF_SKIP_VERIFY=0 \
    "$PROBE" expect-fail "$TROJAN_PORT" "$ECHO_PORT" "证书" \
    || fail "自签证书未被拒绝"

# ── 5) 注册期拒绝矩阵 ───────────────────────────────────────────────
info "注册期矩阵（supports：支持 / 明确拒绝）"
run_supports() { # expected label json
    local expected="$1" label="$2" json="$3"
    local out
    out=$("$PROBE" supports-json "$expected" "$json") || {
        echo "$out"
        fail "supports 矩阵用例失败：$label"
    }
    echo "  $(echo "$out" | grep -m1 '^PASS' | sed 's/^PASS //')"
}

# 支持：普通 TLS 链路（tcp/ws/grpc/h2/httpupgrade 都能叠 TransportLayer）。
run_supports yes "chrome + tcp" '{"config":{}}'
run_supports yes "chrome + ws" '{"config":{"network":"ws"}}'
run_supports yes "chrome + grpc" '{"config":{"network":"grpc"}}'
run_supports yes "chrome + h2" '{"config":{"network":"h2"}}'
run_supports yes "chrome + httpupgrade" '{"config":{"network":"httpupgrade"}}'
run_supports yes "chrome + 自定义 alpn" '{"config":{"alpn":"h2"}}'
run_supports yes "chrome + skip-cert-verify" '{"config":{"skip-cert-verify":"true"}}'
# REALITY 本来就用同一份自建引擎的 Chrome 形态（既有语义，不重复接线）。
REALITY_KEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
run_supports yes "chrome + REALITY（既有语义）" \
    "{\"maps\":{\"reality-opts\":{\"public-key\":\"$REALITY_KEY\",\"short-id\":\"\"}}}"

# 拒绝：只支持 chrome。其它浏览器指纹不能假装实现。
run_supports no "firefox" '{"config":{"client-fingerprint":"firefox"}}'
run_supports no "safari" '{"config":{"client-fingerprint":"safari"}}'
run_supports no "ios" '{"config":{"client-fingerprint":"ios"}}'
run_supports no "unknown" '{"config":{"client-fingerprint":"netscape"}}'
# 拒绝：与其它外层 TLS 模式互斥（各自取代 TLS 层）。
run_supports no "ShadowTLS" \
    '{"maps":{"shadow-tls-opts":{"host":"example.com","password":"p","version":"3"}}}'
run_supports no "Restls" \
    '{"maps":{"restls-opts":{"password":"p","version-hint":"tls13"}}}'
run_supports no "JLS" \
    '{"maps":{"jls-opts":{"username":"u","password":"p"}}}'
# 拒绝：BoringTLS 的 ClientHello 修饰器（不是同一条 ClientHello）。
run_supports no "证书 pinning" \
    '{"config":{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
run_supports no "ECH" '{"maps":{"ech-opts":{"enable":"true","config":"AAAA"}}}'
# 拒绝：QUIC 的 TLS 不由 TCP 上这条路径接管。
run_supports no "network=quic" '{"config":{"network":"quic"}}'
# 拒绝：自建 socket 无法应用节点级网络选项。
run_supports no "interface-name" '{"config":{"interface-name":"lo0"}}'
# 拒绝：gRPC 连接池的建连工厂不走自建 TLS 引擎。
run_supports no "gRPC 连接池" \
    '{"config":{"network":"grpc"},"maps":{"grpc-opts":{"grpc-service-name":"GunService","max-connections":"2"}}}'

echo ""
echo "PASS client-fingerprint=chrome 全部自检通过"
echo "  报告：$D/clienthello-compare.log"
