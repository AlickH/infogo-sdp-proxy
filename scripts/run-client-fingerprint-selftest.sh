#!/bin/bash
# 通用 `client-fingerprint: chrome`（Chrome 形态 ClientHello）自检。
#
# 客户端全部是生产代码：TrojanDialer / VLESSDialer（普通 TLS 链路）→
# RealityTLS.mm 里 opt-in 的通用 Chrome 指纹路径（自建 Chrome 120 形态
# ClientHello，含 ECH GREASE / BoringSSL padding，握手后仍是普通 TLS 记录层）。
#
# 三类断言：
#   1. ClientHello 原始字节对比（抓包 vs uTLS 参考）：
#      - 用 Python 服务端抓我们线上发出的 ClientHello（Trojan 与 VLESS 各一份）；
#      - 用 Tools/ClientFingerprintReference（mihomo v1.19.34 实际依赖的
#        metacubex/utls 渲染器）生成两个参考：
#        a) canonical：uTLS HelloChrome_120 规格但不打乱扩展顺序、ECH GREASE
#           payload 长度固定，用于逐字段 + 归一化后逐字节对比；
#        b) stock：原样 HelloChrome_120（随机打乱扩展、随机 ECH payload），
#           用于断言扩展集合/内容一致（打乱顺序是 Chrome 106+ 的既定行为）；
#      - 逐项检查 cipher suites / 扩展顺序 / supported_groups / sigalgs /
#        ALPN / supported_versions / psk_modes / compress_certificate / ALPS /
#        ECH GREASE / padding / SNI / JA3，随机字段列在允许差异里；
#      - VLESS 默认路径（无 client-fingerprint）抓包断言仍是系统 TLS：
#        没有 ECH GREASE / GREASE cipher，与 Chrome 指纹记录不同。
#   2. 真实 mihomo v1.19.34 inbound（TLS 1.3）握手 + 逐字节回显：
#      - Trojan：tcp 64/1200/8192/65536B + ws；
#      - VLESS：tcp/ws 各 64/1200/8192/65536B；
#      - 负向：skip-cert-verify=false 时自签证书必须明确失败（两种协议）。
#   3. 注册期拒绝矩阵（supports()/connect 错误文案）：firefox/safari/未知指纹、
#      与 ShadowTLS/Restls/JLS/mTLS/ECH/pinning/QUIC/网络选项/gRPC 连接池组合、
#      REALITY（已自带 Chrome 形态，仍接受）等；VLESS 另有 mKCP/xhttp/xmux/
#      vision/链式拒绝；REALITY 的既有 Chrome 语义保持接受。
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

info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
command -v "$GO" >/dev/null 2>&1 || fail "缺少 go"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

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
info "编译客户端指纹探针（生产 TrojanDialer/VLESSDialer + RealityTLS.mm 自建 TLS）"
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
# 两个探针共用同一份生产源码清单：Trojan 是既有 46 项断言基线，VLESS 是
# 本轮新增的普通 TLS 接线（分两个 @main 编译，互不影响）。
CF_SOURCES=(
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift
    "$D/ProbeStub.swift"
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/WebSocket.swift
    ne/Proxy/Core/Blake3.swift ne/Proxy/Core/AESECB.swift ne/Proxy/VMess/VMessCrypto.swift
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift
    ne/Proxy/KCPTun/*.swift
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift
    ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift
    ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift
    ne/Proxy/Core/TLSMirror.swift
    ne/Proxy/Core/MKCP.swift
    ne/Proxy/Core/Mekya.swift
    ne/Proxy/SSRDialer.swift
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift
    ne/Proxy/Trojan/TrojanUDPFrame.swift ne/Proxy/Trojan/TrojanUDPTransport.swift
    ne/Proxy/Core/Restls.swift
    ne/Proxy/Trojan/TrojanDialer.swift ne/Proxy/Reality/RealityVision.swift
    "$D/RealityTLS.o" "$D/QUICTLSBridge.o"
)
swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${CF_SOURCES[@]}" Tools/ClientFingerprintSelfTest.swift \
    -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
    -o "$D/probe" || fail "客户端指纹探针编译失败"
swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${CF_SOURCES[@]}" Tools/VLESSClientFingerprintSelfTest.swift \
    -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
    -o "$D/probe-vless" || fail "VLESS 客户端指纹探针编译失败"
PROBE="$D/probe"
VPROBE="$D/probe-vless"

# ── 3) ClientHello 抓包 + 与 uTLS 参考逐字段对比 ─────────────────────
info "抓取线上 ClientHello 原始字节（Python 服务端只收不回）"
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
# 抓一次 ClientHello：设置 CAP_PORT / CAP_PID，日志见 capture-<label>.log。
capture_port() { # label
    local label="$1"
    CAP_PORT="$(free_port)"
    "$PY" "$D/capture_server.py" "$CAP_PORT" "$2" > "$D/capture-$label.log" 2>&1 &
    CAP_PID=$!
    PIDS+=("$CAP_PID")
    wait_for_log "$D/capture-$label.log" READY "ClientHello 抓包服务端（${label}）"
}
wait_capture() { # outfile label
    for _ in $(seq 1 100); do [ -s "$1" ] && return 0; sleep 0.05; done
    fail "没有抓到 ClientHello 原始字节（$2）"
}

info "Trojan：抓 Chrome 指纹 ClientHello"
capture_port "trojan" "$CAP_HEX"
CF_SNI=example.com "$PROBE" hello "$CAP_PORT" || fail "Trojan 抓包用例失败"
wait_capture "$CAP_HEX" "trojan"
kill "$CAP_PID" 2>/dev/null || true
echo "  抓到 $(($(wc -c < "$CAP_HEX") / 2)) 字节 TLS 记录"

info "与 uTLS 参考逐字段对比（JA3 / 扩展顺序 / 扩展内容 / 归一化逐字节）"
"$PY" Tools/client_fingerprint_compare.py \
    --ours "$CAP_HEX" --reference "$D/reference.json" \
    --sni example.com --report "$D/clienthello-compare.log" \
    || fail "Trojan ClientHello 与 uTLS 参考对比失败"

info "VLESS：抓 Chrome 指纹 ClientHello（生产 VLESSDialer 普通 TLS 链路）"
V_CAP_HEX="$D/ours-clienthello-vless.hex"
rm -f "$V_CAP_HEX"
capture_port "vless" "$V_CAP_HEX"
"$VPROBE" hello "$CAP_PORT" || fail "VLESS 抓包用例失败"
wait_capture "$V_CAP_HEX" "vless"
kill "$CAP_PID" 2>/dev/null || true
echo "  抓到 $(($(wc -c < "$V_CAP_HEX") / 2)) 字节 TLS 记录"

info "VLESS ClientHello 与 uTLS 参考逐字段对比"
"$PY" Tools/client_fingerprint_compare.py \
    --ours "$V_CAP_HEX" --reference "$D/reference.json" \
    --sni example.com --report "$D/clienthello-compare.log" \
    || fail "VLESS ClientHello 与 uTLS 参考对比失败"

info "VLESS 默认路径（无 client-fingerprint）回归：仍是系统 TLS，不是 Chrome 指纹"
DEF_CAP_HEX="$D/ours-clienthello-vless-default.hex"
rm -f "$DEF_CAP_HEX"
capture_port "vless-default" "$DEF_CAP_HEX"
"$VPROBE" hello-default "$CAP_PORT" || fail "VLESS 默认路径抓包用例失败"
wait_capture "$DEF_CAP_HEX" "vless-default"
kill "$CAP_PID" 2>/dev/null || true
"$PY" - "$V_CAP_HEX" "$DEF_CAP_HEX" <<'PYDEFAULT' \
    || fail "VLESS 默认路径 ClientHello 不是预期的系统 TLS 形态"
import sys

def parse(path):
    raw = bytes.fromhex("".join(open(path).read().split()))
    assert raw[0] == 0x16, "不是 TLS handshake 记录"
    payload = raw[5:]
    assert payload[0] == 0x01, "不是 ClientHello"
    body = payload[4:]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    cs_len = int.from_bytes(body[pos:pos + 2], "big")
    ciphers = [int.from_bytes(body[pos + 2 + i:pos + 4 + i], "big")
               for i in range(0, cs_len, 2)]
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    ext_total = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    end = pos + ext_total
    exts = []
    while pos < end:
        t = int.from_bytes(body[pos:pos + 2], "big")
        ln = int.from_bytes(body[pos + 2:pos + 4], "big")
        exts.append(t)
        pos += 4 + ln
    return len(raw), ciphers, exts

def is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)

chrome_len, chrome_ciphers, chrome_exts = parse(sys.argv[1])
def_len, def_ciphers, def_exts = parse(sys.argv[2])
assert 0xFE0D in chrome_exts, "Chrome 指纹 ClientHello 应带 ECH GREASE 扩展"
assert any(is_grease(c) for c in chrome_ciphers), "Chrome 指纹应带 GREASE cipher"
# 系统 TLS（Network.framework）也会发 GREASE，但没有 Chrome 指纹的两条特征扩展
# （ECH GREASE 0xfe0d / ALPS 0x4469），cipher 列表与扩展集合也不同。
assert 0xFE0D not in def_exts, "无 client-fingerprint 时不应出现 ECH GREASE（说明没走自建引擎）"
assert 0x4469 not in def_exts, "系统 TLS 不应带 ALPS 扩展"
assert set(def_exts) != set(chrome_exts), "默认路径与 Chrome 指纹的扩展集合应不同"
assert def_ciphers != chrome_ciphers, "默认路径与 Chrome 指纹的 cipher 列表应不同"
print("  chrome: %d 字节/%d 扩展；default(system TLS): %d 字节/%d 扩展"
      % (chrome_len, len(chrome_exts), def_len, len(def_exts)))
print("  PASS 默认路径不是 Chrome 指纹（逐字节不变的系统 TLS 路径）")
PYDEFAULT

# ── 4) 真实 mihomo inbound E2E ──────────────────────────────────────
info "启动真实 mihomo trojan/vless inbound（TLS 1.3 自签证书）"
# mihomo 只允许从 home 目录（或 SAFE_PATHS）读证书，证书直接放在 mihomo-home 下。
mkdir -p "$D/mihomo-home"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout "$D/mihomo-home/tls.key" -out "$D/mihomo-home/tls.crt" -days 1 \
    -subj "/CN=example.com" -addext "subjectAltName=DNS:example.com" \
    >/dev/null 2>&1 || fail "自签证书生成失败"

ECHO_PORT="$(free_port)"
TROJAN_PORT="$(free_port)"
TROJAN_WS_PORT="$(free_port)"
VLESS_PORT="$(free_port)"
VLESS_WS_PORT="$(free_port)"
VLESS_UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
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
  - name: vless-chrome
    type: vless
    listen: 127.0.0.1
    port: $VLESS_PORT
    users:
      - username: test
        uuid: $VLESS_UUID
    certificate: $D/mihomo-home/tls.crt
    private-key: $D/mihomo-home/tls.key
  - name: vless-chrome-ws
    type: vless
    listen: 127.0.0.1
    port: $VLESS_WS_PORT
    users:
      - username: test
        uuid: $VLESS_UUID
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
wait_for_log "$D/mihomo.log" "proxy listening at: 127.0.0.1:$VLESS_PORT" "mihomo vless inbound"
wait_for_log "$D/mihomo.log" "proxy listening at: 127.0.0.1:$VLESS_WS_PORT" "mihomo vless ws inbound"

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

info "真实握手 + 回显（64/1200/8192/65536B，VLESS over TLS 1.3，tcp 与 ws）"
for size in 64 1200 8192 65536; do
    CF_SERVER=127.0.0.1 CF_SNI=example.com CF_UUID="$VLESS_UUID" \
        "$VPROBE" echo "$VLESS_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=chrome vless/tcp ${size}B 回显失败"
    CF_SERVER=127.0.0.1 CF_SNI=example.com CF_UUID="$VLESS_UUID" \
        CF_NETWORK=ws CF_WS_PATH=/ws \
        "$VPROBE" echo "$VLESS_WS_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=chrome vless/ws ${size}B 回显失败"
done

info "Firefox 120：抓 ClientHello + 与 uTLS HelloFirefox_120 结构对比"
FF_HEX="$D/ours-firefox.hex"
rm -f "$FF_HEX"
capture_port "firefox" "$FF_HEX"
CF_FINGERPRINT=firefox-120 CF_SNI=example.com "$PROBE" hello "$CAP_PORT" \
    || fail "Firefox 120 抓包用例失败"
wait_capture "$FF_HEX" "firefox"
kill "$CAP_PID" 2>/dev/null || true
# 参考的 ECH payload 长度必须与线上抓到的样本一致，归一化逐字节比较才有意义。
FF_TAG=$("$PY" Tools/firefox_fingerprint_compare.py --ours "$FF_HEX" \
    --print-payload-before-tag)
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --firefox example.com "$FF_TAG") \
    > "$D/firefox-reference.json" || fail "Firefox uTLS 参考生成失败"
"$PY" Tools/firefox_fingerprint_compare.py --ours "$FF_HEX" \
    --reference "$D/firefox-reference.json" \
    || fail "Firefox 120 ClientHello 与 uTLS 参考不一致"

info "Safari 16：抓 ClientHello + 与 uTLS HelloSafari_16_0 结构对比"
SF_HEX="$D/ours-safari.hex"
rm -f "$SF_HEX"
capture_port "safari" "$SF_HEX"
CF_FINGERPRINT=safari-16 CF_SNI=example.com "$PROBE" hello "$CAP_PORT" \
    || fail "Safari 16 抓包用例失败"
wait_capture "$SF_HEX" "safari"
kill "$CAP_PID" 2>/dev/null || true
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --safari example.com) \
    > "$D/safari-reference.json" || fail "Safari uTLS 参考生成失败"
"$PY" Tools/safari_fingerprint_compare.py "$SF_HEX" "$D/safari-reference.json" \
    || fail "Safari 16 ClientHello 与 uTLS 参考不一致"

info "Firefox 120 指纹：真实握手 + 回显（Trojan / VLESS，tcp/ws）"
for size in 64 1200 8192 65536; do
    CF_FINGERPRINT=firefox-120 CF_SERVER=127.0.0.1 CF_SNI=example.com         CF_PASSWORD=testpass \
        "$PROBE" echo "$TROJAN_PORT" "$ECHO_PORT" "$size" \
        || { echo "--- mihomo log"; tail -20 "$D/mihomo.log"; fail "client-fingerprint=firefox-120 trojan/tcp ${size}B 回显失败"; }
done
CF_FINGERPRINT=firefox-120 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_PASSWORD=testpass CF_NETWORK=ws CF_WS_PATH=/ws \
    "$PROBE" echo "$TROJAN_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=firefox-120 trojan/ws 1200B 回显失败"
CF_FINGERPRINT=firefox-120 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" \
    "$VPROBE" echo "$VLESS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=firefox-120 vless/tcp 1200B 回显失败"
CF_FINGERPRINT=firefox-120 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" CF_NETWORK=ws CF_WS_PATH=/ws \
    "$VPROBE" echo "$VLESS_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=firefox-120 vless/ws 1200B 回显失败"

info "Chrome 133（PQ）：抓 ClientHello + 与 uTLS HelloChrome_133 对比"
C133_HEX="$D/ours-chrome133.hex"
rm -f "$C133_HEX"
capture_port "chrome133" "$C133_HEX"
CF_FINGERPRINT=chrome-133 CF_SNI=example.com "$PROBE" hello "$CAP_PORT" \
    || fail "Chrome 133 抓包用例失败"
wait_capture "$C133_HEX" "chrome133"
kill "$CAP_PID" 2>/dev/null || true
C133_TAG=$("$PY" Tools/firefox_fingerprint_compare.py --ours "$C133_HEX" \
    --print-payload-before-tag)
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --chrome133 example.com "$C133_TAG") \
    > "$D/chrome133-reference.json" || fail "Chrome 133 uTLS 参考生成失败"
"$PY" Tools/chrome133_fingerprint_compare.py "$C133_HEX" \
    "$D/chrome133-reference.json" \
    || fail "Chrome 133 ClientHello 与 uTLS 参考不一致"

info "Safari 16 指纹：真实握手 + 回显（Trojan / VLESS，tcp/ws）"
for size in 64 1200 8192 65536; do
    CF_FINGERPRINT=safari-16 CF_SERVER=127.0.0.1 CF_SNI=example.com \
        CF_PASSWORD=testpass \
        "$PROBE" echo "$TROJAN_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=safari-16 trojan/tcp ${size}B 回显失败"
done
CF_FINGERPRINT=safari-16 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_PASSWORD=testpass CF_NETWORK=ws CF_WS_PATH=/ws \
    "$PROBE" echo "$TROJAN_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=safari-16 trojan/ws 1200B 回显失败"
CF_FINGERPRINT=safari-16 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" \
    "$VPROBE" echo "$VLESS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=safari-16 vless/tcp 1200B 回显失败"
CF_FINGERPRINT=safari-16 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" CF_NETWORK=ws CF_WS_PATH=/ws \
    "$VPROBE" echo "$VLESS_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=safari-16 vless/ws 1200B 回显失败"

info "Firefox 148（PQ）：抓 ClientHello + 与 uTLS HelloFirefox_148 对比"
FF148_HEX="$D/ours-firefox148.hex"
rm -f "$FF148_HEX"
capture_port "firefox148" "$FF148_HEX"
CF_FINGERPRINT=firefox-148 CF_SNI=example.com "$PROBE" hello "$CAP_PORT" \
    || fail "Firefox 148 抓包用例失败"
wait_capture "$FF148_HEX" "firefox148"
kill "$CAP_PID" 2>/dev/null || true
FF148_TAG=$("$PY" Tools/firefox_fingerprint_compare.py --ours "$FF148_HEX" \
    --print-payload-before-tag)
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --firefox148 example.com "$FF148_TAG") \
    > "$D/firefox148-reference.json" || fail "Firefox 148 uTLS 参考生成失败"
"$PY" Tools/firefox148_fingerprint_compare.py "$FF148_HEX" \
    "$D/firefox148-reference.json" \
    || fail "Firefox 148 ClientHello 与 uTLS 参考不一致"

info "Chrome 133（PQ）指纹：真实握手 + 回显（Trojan / VLESS，tcp/ws）"
for size in 64 1200 8192 65536; do
    CF_FINGERPRINT=chrome-133 CF_SERVER=127.0.0.1 CF_SNI=example.com \
        CF_PASSWORD=testpass \
        "$PROBE" echo "$TROJAN_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=chrome-133 trojan/tcp ${size}B 回显失败"
done
CF_FINGERPRINT=chrome-133 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_PASSWORD=testpass CF_NETWORK=ws CF_WS_PATH=/ws \
    "$PROBE" echo "$TROJAN_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=chrome-133 trojan/ws 1200B 回显失败"
CF_FINGERPRINT=chrome-133 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" \
    "$VPROBE" echo "$VLESS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=chrome-133 vless/tcp 1200B 回显失败"

info "Safari 26（PQ）：抓 ClientHello + 与 uTLS HelloSafari_26_3 对比"
S26_HEX="$D/ours-safari26.hex"
rm -f "$S26_HEX"
capture_port "safari26" "$S26_HEX"
CF_FINGERPRINT=safari-26 CF_SNI=example.com "$PROBE" hello "$CAP_PORT" \
    || fail "Safari 26 抓包用例失败"
wait_capture "$S26_HEX" "safari26"
kill "$CAP_PID" 2>/dev/null || true
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --safari26 example.com) \
    > "$D/safari26-reference.json" || fail "Safari 26 uTLS 参考生成失败"
"$PY" Tools/safari_fingerprint_compare.py "$S26_HEX" \
    "$D/safari26-reference.json" \
    || fail "Safari 26 ClientHello 与 uTLS 参考不一致"

info "Firefox 148（PQ）指纹：真实握手 + 回显（Trojan / VLESS，tcp/ws）"
for size in 64 1200 8192 65536; do
    CF_FINGERPRINT=firefox-148 CF_SERVER=127.0.0.1 CF_SNI=example.com \
        CF_PASSWORD=testpass \
        "$PROBE" echo "$TROJAN_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=firefox-148 trojan/tcp ${size}B 回显失败"
done
CF_FINGERPRINT=firefox-148 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_PASSWORD=testpass CF_NETWORK=ws CF_WS_PATH=/ws \
    "$PROBE" echo "$TROJAN_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=firefox-148 trojan/ws 1200B 回显失败"
CF_FINGERPRINT=firefox-148 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" \
    "$VPROBE" echo "$VLESS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=firefox-148 vless/tcp 1200B 回显失败"

info "Safari 26（PQ）指纹：真实握手 + 回显（Trojan / VLESS，tcp/ws）"
for size in 64 1200 8192 65536; do
    CF_FINGERPRINT=safari-26 CF_SERVER=127.0.0.1 CF_SNI=example.com \
        CF_PASSWORD=testpass \
        "$PROBE" echo "$TROJAN_PORT" "$ECHO_PORT" "$size" \
        || fail "client-fingerprint=safari-26 trojan/tcp ${size}B 回显失败"
done
CF_FINGERPRINT=safari-26 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_PASSWORD=testpass CF_NETWORK=ws CF_WS_PATH=/ws \
    "$PROBE" echo "$TROJAN_WS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=safari-26 trojan/ws 1200B 回显失败"
CF_FINGERPRINT=safari-26 CF_SERVER=127.0.0.1 CF_SNI=example.com \
    CF_UUID="$VLESS_UUID" \
    "$VPROBE" echo "$VLESS_PORT" "$ECHO_PORT" 1200 \
    || fail "client-fingerprint=safari-26 vless/tcp 1200B 回显失败"

info "负向：skip-cert-verify=false 时自签证书必须明确失败"
CF_SERVER=127.0.0.1 CF_SNI=example.com CF_PASSWORD=testpass CF_SKIP_VERIFY=0 \
    "$PROBE" expect-fail "$TROJAN_PORT" "$ECHO_PORT" "证书" \
    || fail "Trojan 自签证书未被拒绝"
CF_SERVER=127.0.0.1 CF_SNI=example.com CF_UUID="$VLESS_UUID" CF_SKIP_VERIFY=0 \
    "$VPROBE" expect-fail "$VLESS_PORT" "$ECHO_PORT" "证书" \
    || fail "VLESS 自签证书未被拒绝"

# ── 5) 注册期拒绝矩阵 ───────────────────────────────────────────────
info "Trojan 注册期矩阵（supports：支持 / 明确拒绝）"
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

info "VLESS 注册期矩阵（supports：支持 / 明确拒绝）"
run_vless_supports() { # expected label json
    local expected="$1" label="$2" json="$3"
    local out
    out=$("$VPROBE" supports-json "$expected" "$json") || {
        echo "$out"
        fail "VLESS supports 矩阵用例失败：$label"
    }
    echo "  $(echo "$out" | grep -m1 '^PASS' | sed 's/^PASS //')"
}

# 支持：普通 TLS 链路的五种 network（外层 TLS 后走同一套 TransportLayer）。
run_vless_supports yes "vless chrome + tcp" '{}'
run_vless_supports yes "vless chrome + ws" '{"config":{"network":"ws"}}'
run_vless_supports yes "vless chrome + grpc" '{"config":{"network":"grpc"}}'
run_vless_supports yes "vless chrome + h2" '{"config":{"network":"h2"}}'
run_vless_supports yes "vless chrome + httpupgrade" '{"config":{"network":"httpupgrade"}}'
run_vless_supports yes "vless chrome + 自定义 alpn" '{"config":{"alpn":"h2"}}'
run_vless_supports yes "vless chrome + skip-cert-verify" '{"config":{"skip-cert-verify":"true"}}'
# mux.cool / smux 是外层多路复用，与 TLS 指纹正交（连接仍是 VLESS cmd=mux）。
run_vless_supports yes "vless chrome + mux.cool" '{"config":{"mux":"true"}}'
# REALITY 本来就用同一份自建引擎的 Chrome 形态（既有语义，不重复接线）。
run_vless_supports yes "vless chrome + REALITY（既有语义）" \
    "{\"maps\":{\"reality-opts\":{\"public-key\":\"$REALITY_KEY\",\"short-id\":\"\"}}}"
# 无 client-fingerprint 的默认路径（回归：注册期行为不变）。
run_vless_supports yes "vless 默认 tcp（无指纹）" '{"fingerprint":""}'

# 拒绝：只支持 chrome。
run_vless_supports no "vless firefox" '{"fingerprint":"firefox"}'
run_vless_supports no "vless safari" '{"fingerprint":"safari"}'
run_vless_supports no "vless ios" '{"fingerprint":"ios"}'
run_vless_supports no "vless unknown" '{"fingerprint":"netscape"}'
# 拒绝：指纹是 TLS ClientHello 的形态，没有 TLS 就没有指纹。
run_vless_supports no "vless 无 tls" '{"config":{"tls":"false"}}'
# 拒绝：各自取代外层 TLS 的安全模式。
run_vless_supports no "vless ShadowTLS" \
    '{"maps":{"shadow-tls-opts":{"host":"example.com","password":"p","version":"3"}}}'
run_vless_supports no "vless Restls" \
    '{"maps":{"restls-opts":{"password":"p","version-hint":"tls13"}}}'
run_vless_supports no "vless JLS" \
    '{"maps":{"jls-opts":{"username":"u","password":"p"}}}'
# 拒绝：BoringTLS 的 ClientHello 修饰器。
run_vless_supports no "vless pinning" \
    '{"config":{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
run_vless_supports no "vless ECH" '{"maps":{"ech-opts":{"enable":"true","config":"AAAA"}}}'
# 拒绝：Chrome 指纹是 TCP 上的 TLS 1.3 ClientHello / 或建连不走自建引擎。
run_vless_supports no "vless mKCP" '{"config":{"network":"kcp"}}'
run_vless_supports no "vless xhttp" \
    '{"config":{"network":"xhttp","xhttp-mode":"stream-one"}}'
run_vless_supports no "vless vision" '{"config":{"flow":"xtls-rprx-vision"}}'
run_vless_supports no "vless gRPC 连接池" \
    '{"config":{"network":"grpc"},"maps":{"grpc-opts":{"grpc-service-name":"GunService","max-connections":"2"}}}'

info "VLESS 运行时负向（connect 明确失败，不静默退回系统 TLS）"
run_vless_fail() { # needle label json [network]
    local needle="$1" label="$2" json="$3" network="${4:-tcp}"
    local out
    out=$(CF_NETWORK="$network" "$VPROBE" \
        expect-fail-json 1 1 "$needle" "$json") || {
        echo "$out"
        fail "VLESS 运行时负向失败：$label"
    }
    echo "  $(echo "$out" | grep -m1 '^PASS' | sed 's/^PASS //')"
}
run_vless_fail "未实现" "firefox" '{"fingerprint":"firefox"}'
run_vless_fail "未实现" "未知指纹" '{"fingerprint":"netscape"}'
run_vless_fail "互斥" "ShadowTLS 组合" \
    '{"maps":{"shadow-tls-opts":{"host":"example.com","password":"p","version":"3"}}}'
run_vless_fail "mTLS/ECH" "ECH 组合" \
    '{"maps":{"ech-opts":{"enable":"true","config":"AAAA"}}}'
run_vless_fail "tls: true" "无 TLS" '{"config":{"tls":"false"}}'
run_vless_fail "xhttp" "xhttp 组合" '{"config":{"network":"xhttp"}}'
run_vless_fail "mKCP" "mKCP 组合" '{"config":{"network":"kcp"}}'
run_vless_fail "vision" "vision 组合" '{"config":{"flow":"xtls-rprx-vision"}}'
run_vless_fail "gRPC 连接池" "gRPC 连接池组合" \
    '{"config":{"network":"grpc"},"maps":{"grpc-opts":{"grpc-service-name":"GunService","max-connections":"2"}}}'
run_vless_fail "ALPN" "ws + alpn=h2" '{"config":{"alpn":"h2"}}' ws
"$VPROBE" chain-check || fail "VLESS 链式拨号未被明确拒绝"

echo ""
echo "PASS client-fingerprint=chrome 全部自检通过（Trojan + VLESS）"
echo "  报告：$D/clienthello-compare.log"
