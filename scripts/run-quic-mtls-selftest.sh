#!/bin/bash
# QUIC mTLS 自检：TUIC / Hysteria2 客户端证书（mihomo inbound 要求并校验
# 客户端证书），真实 QUIC TLS 握手 + TCP/UDP 回显。
#
# 拓扑（全部 127.0.0.1，动态端口）：
#   本机 CA → 服务端证书（SAN localhost/127.0.0.1）+ 客户端证书（clientAuth）
#           + 另一套 CA/客户端证书（用于「错误 CA」负向）
#   python TCP+UDP echo           ← 目标端回显
#   mihomo tuic listener          ← client-auth-type: require-and-verify
#   mihomo tuic listener + ech-key ← mTLS + ECH 叠加
#   mihomo tuic listener（不要求客户端证书）← 默认路径对照
#   mihomo hysteria2 listener     ← 要求客户端证书
#   mihomo hysteria2 listener（不要求）← 对照
#
# 覆盖：
#   TUIC：带证书正向（certificate/private-key 文件路径）TCP/UDP 32/1200/8192B；
#         PEM 内联正向；mTLS+ECH 组合（断言 ECH_ACCEPTED=1）；
#         不带证书 / 错误 CA 证书 → 有界握手失败；
#         只给 certificate / 只给 private-key / 路径不可读 / 加密私钥 → 立即明确拒绝；
#         服务端不要求客户端证书时，不配证书正常连（默认路径回归）。
#   Hysteria2：带证书正向 + 不带证书负向 + 不要求时的对照。
#
# 依赖：build/servers/mihomo/mihomo、swiftc、clang++、python3、openssl。
# 缺依赖明确非 0 退出。可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/quic-mtls-selftest"
FW="$SELFTEST_TRANSPORT_FW/SDPTransport.framework"
FWDIR="$SELFTEST_TRANSPORT_FW"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
BIN="$D/quic-mtls-probe"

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

wait_for_log() {
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 300); do
        if grep -Eq "$pattern" "$file" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：$label"
    cat "$file" 2>/dev/null || true
    exit 1
}

run_probe() {
    local label="$1"; shift
    local pattern="$1"; shift
    local log="$D/probe-$(echo "$label" | tr ' /' '__').log"
    echo ""
    echo "--- $label ---"
    if ! env QMTLS_LABEL="$label" "$@" "$BIN" > "$log" 2>&1; then
        cat "$log"
        fail "$label"
    fi
    cat "$log"
    if [ -n "$pattern" ] && ! grep -Fq "$pattern" "$log"; then
        fail "$label：输出里没有「$pattern」"
    fi
    echo "PASS $label"
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"
[ -f "$FW/SDPTransport" ] || fail "缺少 SDPTransport：$FW"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
"$OPENSSL" version | grep -q "OpenSSL 1\.1\.1\|OpenSSL 3\." \
    || fail "需要 OpenSSL 1.1.1+（当前：$("$OPENSSL" version)）"

WORK="$D/work"
rm -rf "$WORK"
mkdir -p "$WORK"

# 端口：每个 listener 一个 QUIC UDP 端口；echo 一个 TCP+UDP 端口。
TUIC_MTLS_PORT=$(free_port)
TUIC_MTLS_ECH_PORT=$(free_port)
TUIC_PLAIN_PORT=$(free_port)
HY2_MTLS_PORT=$(free_port)
HY2_PLAIN_PORT=$(free_port)
ECHO_PORT=$(free_port)

# ── 证书：CA / 服务端 / 客户端 / 错误 CA 客户端 / 加密私钥 ────────────
info "生成本机 CA + 服务端证书 + 客户端证书（mTLS）"
C="$WORK/certs"
mkdir -p "$C"
gen_ca() {
    local dir="$1"
    mkdir -p "$dir"
    "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -keyout "$dir/ca.key" -out "$dir/ca.pem" -days 2 \
        -subj "/CN=quic-mtls-test-ca" >/dev/null 2>&1
}

gen_leaf() {
    # gen_leaf <dir> <name> <cn> <extfile-content> <ca-dir>
    local dir="$1" name="$2" cn="$3" ext="$4" ca="$5"
    "$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$dir/$name.key" -out "$dir/$name.csr" \
        -subj "/CN=$cn" >/dev/null 2>&1
    printf '%s\n' "$ext" > "$dir/$name.ext"
    "$OPENSSL" x509 -req -in "$dir/$name.csr" \
        -CA "$ca/ca.pem" -CAkey "$ca/ca.key" -CAcreateserial \
        -out "$dir/$name.pem" -days 2 -extfile "$dir/$name.ext" \
        >/dev/null 2>&1
    rm -f "$dir/$name.csr" "$dir/$name.ext"
}

gen_ca "$C/good"
gen_ca "$C/bad"
gen_leaf "$C/good" server localhost \
    "subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth" "$C/good"
gen_leaf "$C/good" client mtls-client \
    "extendedKeyUsage=clientAuth" "$C/good"
gen_leaf "$C/bad" client-wrong mtls-client-wrong \
    "extendedKeyUsage=clientAuth" "$C/bad"

# 加密私钥：PEM 头是 ENCRYPTED PRIVATE KEY（客户端必须明确拒绝）。
"$OPENSSL" pkcs8 -topk8 -in "$C/good/client.key" \
    -out "$C/good/client-encrypted.key" -passout pass:test-password \
    >/dev/null 2>&1
grep -q "BEGIN ENCRYPTED PRIVATE KEY" "$C/good/client-encrypted.key" \
    || fail "加密私钥生成失败"
# 客户端证书链文件（leaf + CA），验证 PEM 多证书链解析。
cat "$C/good/client.pem" "$C/good/ca.pem" > "$C/good/client-chain.pem"

# ── echo 服务端（TCP + UDP 同端口）───────────────────────────────────
info "启动 TCP/UDP 回显服务（127.0.0.1:${ECHO_PORT}）"
cat > "$WORK/echo.py" <<'PY'
import socket, threading, sys
port = int(sys.argv[1])
def tcp():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=pump, args=(c,), daemon=True).start()
def pump(c):
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    finally:
        c.close()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    while True:
        d, a = s.recvfrom(65535)
        s.sendto(d, a)
threading.Thread(target=tcp, daemon=True).start()
threading.Thread(target=udp, daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
PY
"$PY" "$WORK/echo.py" "$ECHO_PORT" > "$WORK/echo.log" 2>&1 &
PIDS+=($!)
wait_for_log "$WORK/echo.log" "ready" "echo"

# ── ECH keypair（mTLS+ECH 组合用）──────────────────────────────────
info "生成 ECH keypair（mihomo generate ech-keypair）"
mkdir -p "$WORK/ech-tuic"
"$MIHOMO" generate ech-keypair tuic-mtls-public.example \
    > "$WORK/ech-tuic/keypair.txt" 2>&1 \
    || fail "mihomo generate ech-keypair 失败"
(
    cd "$WORK/ech-tuic"
    "$PY" - <<'PYKEY'
import pathlib, re
text = pathlib.Path("keypair.txt").read_text()
cfg = re.search(r'^Config: (.*)$', text, re.M)
if cfg is None:
    raise SystemExit("ech-keypair 输出里没有 Config")
key = text.split("Key: ", 1)[1].rstrip() + "\n"
pathlib.Path("config.b64").write_text(cfg.group(1).strip())
pathlib.Path("ech.pem").write_text(key)
PYKEY
)
TUIC_ECH_CONFIG=$(cat "$WORK/ech-tuic/config.b64")

# ── mihomo：mTLS / mTLS+ECH / 不要求客户端证书 三组 listener ─────────
info "启动 mihomo TUIC/Hysteria2 inbound（client-auth-type: require-and-verify）"
TUIC_UUID="11111111-2222-3333-4444-555555555555"
TUIC_PASSWORD="testpass"
HY2_USER="selftest"
HY2_PASSWORD="mtlspass"
HY2_AUTH="$HY2_PASSWORD"

indent_pem() { sed 's/^/      /' "$1"; }

CONFIG="$WORK/mihomo.yaml"
{
    cat <<EOF
mode: direct
log-level: debug

listeners:
  - name: tuic-mtls
    type: tuic
    listen: 127.0.0.1
    port: $TUIC_MTLS_PORT
    users:
      "$TUIC_UUID": "$TUIC_PASSWORD"
    certificate: $C/good/server.pem
    private-key: $C/good/server.key
    client-auth-type: require-and-verify
    client-auth-cert: $C/good/ca.pem
    alpn: [h3]

  - name: tuic-mtls-ech
    type: tuic
    listen: 127.0.0.1
    port: $TUIC_MTLS_ECH_PORT
    users:
      "$TUIC_UUID": "$TUIC_PASSWORD"
    certificate: $C/good/server.pem
    private-key: $C/good/server.key
    client-auth-type: require-and-verify
    client-auth-cert: $C/good/ca.pem
    ech-key: |
$(indent_pem "$WORK/ech-tuic/ech.pem")
    alpn: [h3]

  - name: tuic-plain
    type: tuic
    listen: 127.0.0.1
    port: $TUIC_PLAIN_PORT
    users:
      "$TUIC_UUID": "$TUIC_PASSWORD"
    certificate: $C/good/server.pem
    private-key: $C/good/server.key
    alpn: [h3]

  - name: hy2-mtls
    type: hysteria2
    listen: 127.0.0.1
    port: $HY2_MTLS_PORT
    users:
      "$HY2_USER": "$HY2_PASSWORD"
    certificate: $C/good/server.pem
    private-key: $C/good/server.key
    client-auth-type: require-and-verify
    client-auth-cert: $C/good/ca.pem
    alpn: [h3]

  - name: hy2-plain
    type: hysteria2
    listen: 127.0.0.1
    port: $HY2_PLAIN_PORT
    users:
      "$HY2_USER": "$HY2_PASSWORD"
    certificate: $C/good/server.pem
    private-key: $C/good/server.key
    alpn: [h3]
EOF
} > "$CONFIG"

"$MIHOMO" -d "$WORK" -f "$CONFIG" > "$WORK/mihomo.log" 2>&1 &
MIHOMO_PID=$!
PIDS+=($!)
wait_for_log "$WORK/mihomo.log" "Tuic\[tuic-mtls\] proxy listening at" "mihomo tuic-mtls"
wait_for_log "$WORK/mihomo.log" "Tuic\[tuic-mtls-ech\] proxy listening at" "mihomo tuic-mtls-ech"
wait_for_log "$WORK/mihomo.log" "Tuic\[tuic-plain\] proxy listening at" "mihomo tuic-plain"
wait_for_log "$WORK/mihomo.log" "Hysteria2\[hy2-mtls\] proxy listening at" "mihomo hy2-mtls"
wait_for_log "$WORK/mihomo.log" "Hysteria2\[hy2-plain\] proxy listening at" "mihomo hy2-plain"
echo "  mihomo 五个 listener 就绪"

# ── 编译探针（生产拨号器 + SwiftQUIC + QUICTLSBridge）────────────────
info "编译 QUIC mTLS 探针"
FW_HEADERS="$FW/Headers"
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
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW_HEADERS" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o" \
    || fail "QUICTLSBridge.mm 编译失败"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW_HEADERS" \
    -c ne/Proxy/Hysteria/HysteriaQUICC.mm -o "$D/HysteriaQUICC.o" \
    || fail "HysteriaQUICC.mm 编译失败"

cat > "$D/bridge.h" <<'EOF'
#import "QUICTLSBridge.h"
#import "HysteriaQUICC.h"
EOF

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
    static func unsupportedTLSModifier(_ config: [String: String],
                                       type: String) -> String? {
        for key in ["client-fingerprint", "fingerprint"] {
            let value = (config[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            return "\(type) 尚未实现 \(key)（不能静默忽略）"
        }
        return nil
    }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
EOF

retry_build xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" -I "$FW_HEADERS" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/TUICDialer.swift \
    ne/Proxy/Hysteria/Hysteria2Dialer.swift ne/Proxy/Hysteria/Hysteria2H3.swift \
    ne/Proxy/Hysteria/Hysteria2SwiftClient.swift ne/Proxy/Hysteria/Hysteria2Realm.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    Tools/QUICMTLSSelfTest/main.swift \
    "$D/QUICTLSBridge.o" "$D/HysteriaQUICC.o" \
    -F "$FWDIR" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$BIN" \
    || fail "QUIC mTLS 探针编译失败"

# ── TUIC 正向：mTLS（certificate/private-key 文件路径）────────────────
info "TUIC 正向：带客户端证书（文件路径）"
run_probe "TUIC mTLS 正向（路径，TCP/UDP 32/1200/8192B）" "" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=path \
    QMTLS_CERT_PATH="$C/good/client.pem" QMTLS_KEY_PATH="$C/good/client.key" \
    QMTLS_EXPECT=success QMTLS_EXPECT_ECH=0 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

# ── TUIC 正向：PEM 内联（证书链 leaf+CA 一并内联）────────────────────
info "TUIC 正向：证书/私钥以 PEM 内联传入（含证书链）"
run_probe "TUIC mTLS 正向（PEM 内联 + 证书链）" "" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=inline \
    QMTLS_CERT_INLINE="$(cat "$C/good/client-chain.pem")" \
    QMTLS_KEY_INLINE="$(cat "$C/good/client.key")" \
    QMTLS_EXPECT=success QMTLS_EXPECT_ECH=0 \
    QMTLS_TCP_SIZES=32,1200 QMTLS_UDP_SIZES=32,1200 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

# ── TUIC 正向：mTLS + ECH ───────────────────────────────────────────
info "TUIC 正向：mTLS + ECH 叠加（同一 SSL 对象）"
run_probe "TUIC mTLS+ECH 正向（ECH_ACCEPTED=1）" "ECH_ACCEPTED=1" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_ECH_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=path \
    QMTLS_CERT_PATH="$C/good/client.pem" QMTLS_KEY_PATH="$C/good/client.key" \
    QMTLS_ECH_CONFIG="$TUIC_ECH_CONFIG" \
    QMTLS_EXPECT=success QMTLS_EXPECT_ECH=1 \
    QMTLS_TCP_SIZES=32,1200 QMTLS_UDP_SIZES=32,1200 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

# ── 对照：服务端不要求客户端证书，客户端不配证书 ─────────────────────
info "TUIC 对照：服务端不要求客户端证书，客户端不配证书正常连"
run_probe "TUIC 默认路径对照（不开 mTLS）" "" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_PLAIN_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=none QMTLS_EXPECT=success QMTLS_EXPECT_ECH=0 \
    QMTLS_TCP_SIZES=32,1200 QMTLS_UDP_SIZES=32,1200 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

# ── TUIC 负向：不带证书 / 错误 CA ───────────────────────────────────
info "TUIC 负向：服务端要求客户端证书但客户端不带"
run_probe "TUIC 无客户端证书（有界失败）" "PASS" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=none QMTLS_EXPECT=fail-handshake \
    QMTLS_FAIL_MATCH="${MTLS_FAIL_MATCH:-客户端证书}" QMTLS_MAX_SECONDS=5 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"

info "TUIC 负向：客户端证书由错误 CA 签发（服务端校验失败）"
run_probe "TUIC 错误 CA 客户端证书（有界失败）" "PASS" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=path \
    QMTLS_CERT_PATH="$C/bad/client-wrong.pem" \
    QMTLS_KEY_PATH="$C/bad/client-wrong.key" \
    QMTLS_EXPECT=fail-handshake \
    QMTLS_FAIL_MATCH="${MTLS_FAIL_MATCH:-客户端证书}" QMTLS_MAX_SECONDS=5 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"

# ── TUIC 配置错误：立即明确拒绝 ─────────────────────────────────────
info "TUIC 配置错误：证书只给一半 / 路径不可读 / 加密私钥"
run_probe "TUIC 只给 certificate 拒绝" "PASS" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=cert-only QMTLS_CERT_PATH="$C/good/client.pem" \
    QMTLS_EXPECT=fail-config QMTLS_FAIL_MATCH="必须成对配置" \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"
run_probe "TUIC 只给 private-key 拒绝" "PASS" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=key-only QMTLS_KEY_PATH="$C/good/client.key" \
    QMTLS_EXPECT=fail-config QMTLS_FAIL_MATCH="必须成对配置" \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"
run_probe "TUIC 证书路径不可读拒绝" "PASS" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=missing-path QMTLS_KEY_PATH="$C/good/client.key" \
    QMTLS_EXPECT=fail-config QMTLS_FAIL_MATCH="不是可读文件" \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"
run_probe "TUIC 加密私钥拒绝" "PASS" \
    QMTLS_MODE=tuic QMTLS_PORT="$TUIC_MTLS_PORT" QMTLS_UUID="$TUIC_UUID" \
    QMTLS_PASSWORD="$TUIC_PASSWORD" QMTLS_SNI=localhost \
    QMTLS_CERT_VARIANT=encrypted-key \
    QMTLS_CERT_PATH="$C/good/client.pem" \
    QMTLS_ENCRYPTED_KEY_PATH="$C/good/client-encrypted.key" \
    QMTLS_EXPECT=fail-config QMTLS_FAIL_MATCH="加密私钥" \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"

# ── Hysteria2：正向 / 负向 / 对照 ───────────────────────────────────
# 注意：hysteria2 协议单条 UDP 上限是 4096B（sing-quic protocol.MaxUDPSize），
# 所以 Hysteria2 的 UDP 用例覆盖 32/1200/4096；8192 由下面单独的「明确拒绝」用例覆盖。
info "Hysteria2 正向：带客户端证书（文件路径，TCP 32/1200/8192B + UDP 32/1200/4096B）"
run_probe "Hysteria2 mTLS 正向（路径，TCP 32/1200/8192B + UDP 32/1200/4096B）" "" \
    QMTLS_MODE=hy2 QMTLS_PORT="$HY2_MTLS_PORT" QMTLS_AUTH="$HY2_AUTH" \
    QMTLS_SNI=localhost QMTLS_CERT_VARIANT=path \
    QMTLS_CERT_PATH="$C/good/client.pem" QMTLS_KEY_PATH="$C/good/client.key" \
    QMTLS_EXPECT=success QMTLS_UDP_SIZES=32,1200,4096 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

info "Hysteria2 负向：UDP 超过协议上限 4096B 明确拒绝（不静默超时）"
run_probe "Hysteria2 UDP 8192B 超协议上限明确拒绝" "4096" \
    QMTLS_MODE=hy2 QMTLS_PORT="$HY2_MTLS_PORT" QMTLS_AUTH="$HY2_AUTH" \
    QMTLS_SNI=localhost QMTLS_CERT_VARIANT=path \
    QMTLS_CERT_PATH="$C/good/client.pem" QMTLS_KEY_PATH="$C/good/client.key" \
    QMTLS_EXPECT=success QMTLS_TCP_SIZES= QMTLS_UDP_SIZES=8192 \
    QMTLS_UDP_EXPECT_ERROR=1 QMTLS_EXPECT_ECH=0 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

info "Hysteria2 负向：服务端要求客户端证书但客户端不带"
run_probe "Hysteria2 无客户端证书（有界失败）" "PASS" \
    QMTLS_MODE=hy2 QMTLS_PORT="$HY2_MTLS_PORT" QMTLS_AUTH="$HY2_AUTH" \
    QMTLS_SNI=localhost QMTLS_CERT_VARIANT=none QMTLS_EXPECT=fail-handshake \
    QMTLS_FAIL_MATCH="${MTLS_FAIL_MATCH:-客户端证书}" QMTLS_MAX_SECONDS=5 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT"

info "Hysteria2 对照：服务端不要求客户端证书，客户端不配证书正常连"
run_probe "Hysteria2 默认路径对照（不开 mTLS）" "" \
    QMTLS_MODE=hy2 QMTLS_PORT="$HY2_PLAIN_PORT" QMTLS_AUTH="$HY2_AUTH" \
    QMTLS_SNI=localhost QMTLS_CERT_VARIANT=none QMTLS_EXPECT=success \
    QMTLS_TCP_SIZES=32,1200 QMTLS_UDP_SIZES=32,1200 \
    QMTLS_SERVER=127.0.0.1 QMTLS_TCP_PORT="$ECHO_PORT" QMTLS_UDP_PORT="$ECHO_PORT"

# ── 服务端状态与日志证据 ────────────────────────────────────────────
info "服务端状态"
kill -0 "$MIHOMO_PID" 2>/dev/null || fail "mihomo 进程中途退出"
if grep -E "listen err|failed to" "$WORK/mihomo.log" >/dev/null 2>&1; then
    echo "  mihomo 日志里的错误："
    grep -E "listen err|failed to" "$WORK/mihomo.log" | tail -20
    fail "mihomo 日志有 listener 错误"
fi
echo "  mihomo 进程存活，五个 listener 均无监听错误"
echo "  客户端证书相关服务端日志（关键行）："
grep -iE "certificate|handshake|tls" "$WORK/mihomo.log" | tail -10 || true

echo ""
echo "=================================================="
echo "PASS QUIC mTLS 自检（TUIC + Hysteria2，真实 mihomo client-auth）"
echo "=================================================="
