#!/bin/bash
# QUIC ECH 自检：mihomo TUIC / Hysteria2 inbound + `ech-key`（真实 ECH 服务端）
# ↔ 本仓库原生客户端（QUICTLSBridge 的 BoringSSL ECH 客户端）。
#
# 拓扑（全部 127.0.0.1，动态端口）：
#   python TCP+UDP echo               ← 目标端回显
#   mihomo tuic inbound + ech-key     ← TUIC ECH 服务端（自签证书）
#   mihomo tuic inbound（无 ech-key） ← 负向：服务端不支持 ECH
#   mihomo hysteria2 inbound + ech-key
#
# 覆盖：
#   TUIC 正向：ech-opts.config ↔ ech-key，TCP 32/1200B + UDP 回显，
#              生产路径日志断言 ECH_ACCEPTED=1；
#   TUIC 对照：同一 ECH 服务端不开 ECH 能连（排除失败来自 ECH 之外）；
#   TUIC 负向：错误 ECHConfigList、服务端未配 ech-key → 明确失败
#              （ECH_REJECTED）且有界；配置错误（缺 config / query-server-name /
#              非法 base64 / quic-stack=network）→ 立即明确失败；
#   Hysteria2 正向 + 对照 + 错误 ECHConfigList 负向。
#
# ECH keypair 用 mihomo 自己生成：
#   mihomo generate ech-keypair <public_name>
#   输出 Config = base64(ECHConfigList)（客户端 ech-opts.config）；
#        Key    = PEM ECH KEYS（服务端 inbound 的 ech-key）。
#   两者是同一次 X25519 生成的配对。
#
# 依赖：build/servers/mihomo/mihomo、swiftc、clang++、python3、openssl。
# 缺依赖明确非 0 退出，不假 PASS。可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/quic-ech-selftest"
FW="$SELFTEST_TRANSPORT_FW/SDPTransport.framework"
FWDIR="$SELFTEST_TRANSPORT_FW"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
BIN="$D/quic-ech-probe"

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
    # run_probe <label> <expect-match> env assignments...
    local label="$1"; shift
    local pattern="$1"; shift
    local log="$D/probe-$(echo "$label" | tr ' /' '__').log"
    echo ""
    echo "--- $label ---"
    if ! env QECH_LABEL="$label" "$@" "$BIN" > "$log" 2>&1; then
        cat "$log"
        fail "$label"
    fi
    cat "$log"
    if [ -n "$pattern" ] && ! grep -Fq "$pattern" "$log"; then
        fail "${label}：输出里没有「${pattern}」"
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

WORK="$D/work"
rm -rf "$WORK"
mkdir -p "$WORK"
C="$WORK/certs"
mkdir -p "$C"

# 端口：每个 listener 一个 QUIC UDP 端口；echo 一个 TCP+UDP 端口。
TUIC_ECH_PORT=$(free_port)
TUIC_NOECH_PORT=$(free_port)
HY2_ECH_PORT=$(free_port)
ECHO_PORT=$(free_port)
[ "$TUIC_ECH_PORT" != "$TUIC_NOECH_PORT" ] || fail "端口冲突，重跑"

# ── 证书 + ECH keypair ───────────────────────────────────────────────
info "生成自签证书与 ECH keypair（mihomo generate ech-keypair）"
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$C/key.pem" -out "$C/cert.pem" -days 2 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1

make_keypair() {
    # make_keypair <dir> <public_name>：输出 <dir>/config.b64 与 <dir>/ech.pem
    local dir="$1" public_name="$2"
    mkdir -p "$dir"
    "$MIHOMO" generate ech-keypair "$public_name" > "$dir/keypair.txt" 2>&1 \
        || fail "mihomo generate ech-keypair 失败：$public_name"
    (
        cd "$dir"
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
    [ -s "$dir/config.b64" ] || fail "ECHConfigList 为空：$dir"
    [ -s "$dir/ech.pem" ] || fail "ECH key PEM 为空：$dir"
}

TUIC_ECH="$WORK/tuic-ech"
HY2_ECH="$WORK/hy2-ech"
WRONG="$WORK/wrong"
make_keypair "$TUIC_ECH" "tuic-public.example"
make_keypair "$HY2_ECH" "hy2-public.example"
# 错误 config：合法 base64/结构，但 X25519 私钥不匹配服务端的 ech-key。
make_keypair "$WRONG" "wrong-public.example"

TUIC_ECH_CONFIG=$(cat "$TUIC_ECH/config.b64")
HY2_ECH_CONFIG=$(cat "$HY2_ECH/config.b64")
WRONG_CONFIG=$(cat "$WRONG/config.b64")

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

# ── mihomo：TUIC / Hysteria2（带/不带 ech-key）───────────────────────
info "启动 mihomo TUIC/Hysteria2 inbound（含 ech-key）"
TUIC_UUID="11111111-2222-3333-4444-555555555555"
TUIC_PASSWORD="testpass"
HY2_USER="selftest"
HY2_PASSWORD="echpass"
# mihomo(sing) 的 hysteria2 认证只用 password 作 key（不含 user:）。
HY2_AUTH="$HY2_PASSWORD"

indent_pem() {
    sed 's/^/      /' "$1"
}

CONFIG="$WORK/mihomo.yaml"
{
    cat <<EOF
mode: direct
log-level: debug

listeners:
  - name: tuic-ech
    type: tuic
    listen: 127.0.0.1
    port: $TUIC_ECH_PORT
    users:
      "$TUIC_UUID": "$TUIC_PASSWORD"
    certificate: $C/cert.pem
    private-key: $C/key.pem
    ech-key: |
$(indent_pem "$TUIC_ECH/ech.pem")
    alpn: [h3]

  - name: tuic-noech
    type: tuic
    listen: 127.0.0.1
    port: $TUIC_NOECH_PORT
    users:
      "$TUIC_UUID": "$TUIC_PASSWORD"
    certificate: $C/cert.pem
    private-key: $C/key.pem
    alpn: [h3]

  - name: hy2-ech
    type: hysteria2
    listen: 127.0.0.1
    port: $HY2_ECH_PORT
    users:
      "$HY2_USER": "$HY2_PASSWORD"
    certificate: $C/cert.pem
    private-key: $C/key.pem
    ech-key: |
$(indent_pem "$HY2_ECH/ech.pem")
    alpn: [h3]
EOF
} > "$CONFIG"

"$MIHOMO" -d "$WORK" -f "$CONFIG" > "$WORK/mihomo.log" 2>&1 &
MIHOMO_PID=$!
PIDS+=($!)
wait_for_log "$WORK/mihomo.log" "Tuic\[tuic-ech\] proxy listening at" "mihomo tuic-ech"
wait_for_log "$WORK/mihomo.log" "Tuic\[tuic-noech\] proxy listening at" "mihomo tuic-noech"
wait_for_log "$WORK/mihomo.log" "Hysteria2\[hy2-ech\] proxy listening at" "mihomo hy2-ech"
echo "  mihomo 三个 listener 就绪"

# ── 编译探针（生产拨号器 + SwiftQUIC + QUICTLSBridge）────────────────
info "编译 QUIC ECH 探针"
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
    Tools/QUICECHSelfTest/main.swift \
    "$D/QUICTLSBridge.o" "$D/HysteriaQUICC.o" \
    -F "$FWDIR" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$BIN" \
    || fail "QUIC ECH 探针编译失败"

# ── TUIC：正向 ECH ──────────────────────────────────────────────────
info "TUIC 正向：ech-opts.config ↔ mihomo ech-key"
run_probe "TUIC ECH 正向（TCP 32/1200B + UDP）" "ECH_ACCEPTED=1" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift QECH_SIZES=32,1200 \
    QECH_ECH_VARIANT=config QECH_ECH_CONFIG="$TUIC_ECH_CONFIG" \
    QECH_EXPECT=success QECH_EXPECT_ECH=1 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost \
    QECH_TCP_PORT="$ECHO_PORT" QECH_UDP_PORT="$ECHO_PORT"

# ── TUIC：对照（同服务端，客户端不开 ECH）────────────────────────────
info "TUIC 对照：服务端支持 ECH，但客户端不开 ECH 仍能连"
run_probe "TUIC 对照（客户端不开 ECH）" "" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift QECH_SIZES=32 \
    QECH_ECH_VARIANT=none QECH_EXPECT=success QECH_EXPECT_ECH=0 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost \
    QECH_TCP_PORT="$ECHO_PORT" QECH_UDP_PORT="$ECHO_PORT"

# ── TUIC：负向（错误 ECHConfigList）──────────────────────────────────
info "TUIC 负向：错误 ECHConfigList（X25519 不匹配）必须明确失败"
run_probe "TUIC ECH 错误 config（有界失败）" "PASS" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift \
    QECH_ECH_VARIANT=config QECH_ECH_CONFIG="$WRONG_CONFIG" \
    QECH_EXPECT=fail-handshake QECH_FAIL_MATCH=ECH_REJECTED QECH_MAX_SECONDS=10 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"

# ── TUIC：负向（服务端未配 ech-key）+ 对照 ──────────────────────────
info "TUIC 负向：服务端未配 ech-key，客户端开 ECH 必须明确失败"
run_probe "TUIC ECH 打到无 ech-key 服务端（有界失败）" "ECH_REJECTED" \
    QECH_MODE=tuic QECH_PORT="$TUIC_NOECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift \
    QECH_ECH_VARIANT=config QECH_ECH_CONFIG="$TUIC_ECH_CONFIG" \
    QECH_EXPECT=fail-handshake QECH_FAIL_MATCH=ECH_REJECTED QECH_MAX_SECONDS=10 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"

info "TUIC 对照：同一无 ech-key 服务端不开 ECH 能连（证明失败来自 ECH）"
run_probe "TUIC 无 ech-key 服务端对照（不开 ECH）" "" \
    QECH_MODE=tuic QECH_PORT="$TUIC_NOECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift QECH_SIZES=32 \
    QECH_ECH_VARIANT=none QECH_EXPECT=success QECH_EXPECT_ECH=0 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost \
    QECH_TCP_PORT="$ECHO_PORT" QECH_UDP_PORT="$ECHO_PORT"

# ── TUIC：配置错误立即失败 ──────────────────────────────────────────
info "TUIC 配置错误：quic-stack=network + ECH 明确拒绝"
run_probe "TUIC network 栈 + ECH 拒绝" "PASS" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=network \
    QECH_ECH_VARIANT=config QECH_ECH_CONFIG="$TUIC_ECH_CONFIG" \
    QECH_EXPECT=fail-config QECH_FAIL_MATCH="quic-stack=network" \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"

info "TUIC 配置错误：enable=true 缺 config / query-server-name / 非法 base64"
run_probe "TUIC ECH 缺 config 拒绝" "PASS" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift \
    QECH_ECH_VARIANT=no-config QECH_EXPECT=fail-config \
    QECH_FAIL_MATCH="需要 ech-opts.config" \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"
run_probe "TUIC ECH query-server-name 拒绝" "PASS" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift \
    QECH_ECH_VARIANT=query-server-name QECH_ECH_CONFIG="$TUIC_ECH_CONFIG" \
    QECH_EXPECT=fail-config QECH_FAIL_MATCH="query-server-name" \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"
run_probe "TUIC ECH 非法 base64 拒绝" "PASS" \
    QECH_MODE=tuic QECH_PORT="$TUIC_ECH_PORT" QECH_UUID="$TUIC_UUID" \
    QECH_PASSWORD="$TUIC_PASSWORD" QECH_STACK=swift \
    QECH_ECH_VARIANT=bad-base64 QECH_EXPECT=fail-config \
    QECH_FAIL_MATCH="不是合法 base64" \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"

# ── Hysteria2：正向 / 对照 / 负向 ────────────────────────────────────
info "Hysteria2 正向：ech-opts.config ↔ mihomo ech-key"
run_probe "Hysteria2 ECH 正向（TCP 32/1200B + UDP）" "ECH_ACCEPTED=1" \
    QECH_MODE=hy2 QECH_PORT="$HY2_ECH_PORT" QECH_AUTH="$HY2_AUTH" \
    QECH_SIZES=32,1200 \
    QECH_ECH_VARIANT=config QECH_ECH_CONFIG="$HY2_ECH_CONFIG" \
    QECH_EXPECT=success QECH_EXPECT_ECH=1 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost \
    QECH_TCP_PORT="$ECHO_PORT" QECH_UDP_PORT="$ECHO_PORT"

info "Hysteria2 对照：同一 ECH 服务端不开 ECH 能连"
run_probe "Hysteria2 对照（客户端不开 ECH）" "" \
    QECH_MODE=hy2 QECH_PORT="$HY2_ECH_PORT" QECH_AUTH="$HY2_AUTH" \
    QECH_SIZES=32 QECH_ECH_VARIANT=none QECH_EXPECT=success QECH_EXPECT_ECH=0 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost \
    QECH_TCP_PORT="$ECHO_PORT" QECH_UDP_PORT="$ECHO_PORT"

info "Hysteria2 负向：错误 ECHConfigList 必须明确失败"
run_probe "Hysteria2 ECH 错误 config（有界失败）" "ECH_REJECTED" \
    QECH_MODE=hy2 QECH_PORT="$HY2_ECH_PORT" QECH_AUTH="$HY2_AUTH" \
    QECH_ECH_VARIANT=config QECH_ECH_CONFIG="$WRONG_CONFIG" \
    QECH_EXPECT=fail-handshake QECH_FAIL_MATCH=ECH_REJECTED QECH_MAX_SECONDS=10 \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"

info "Hysteria2 配置错误：enable=true 缺 config 立即拒绝"
run_probe "Hysteria2 ECH 缺 config 拒绝" "PASS" \
    QECH_MODE=hy2 QECH_PORT="$HY2_ECH_PORT" QECH_AUTH="$HY2_AUTH" \
    QECH_ECH_VARIANT=no-config QECH_EXPECT=fail-config \
    QECH_FAIL_MATCH="需要 ech-opts.config" \
    QECH_SERVER=127.0.0.1 QECH_SNI=localhost QECH_TCP_PORT="$ECHO_PORT"

# ── 服务端状态 ─────────────────────────────────────────────────────
info "服务端状态"
kill -0 "$MIHOMO_PID" 2>/dev/null || fail "mihomo 进程中途退出"
if grep -E "listen err|failed to" "$WORK/mihomo.log" >/dev/null 2>&1; then
    echo "  mihomo 日志里的错误："
    grep -E "listen err|failed to" "$WORK/mihomo.log" | tail -20
    fail "mihomo 日志有 listener 错误"
fi
echo "  mihomo 进程存活，三个 listener 均无监听错误"

echo ""
echo "=================================================="
echo "PASS QUIC ECH 自检（TUIC + Hysteria2，真实 mihomo ech-key）"
echo "=================================================="
