#!/bin/bash
# VLESS vision + UDP 自检（本机 Xray-core 作 REALITY 服务端）。
#
# 背景（Xray 26.3.27 源码结论）：
#   - VLESS inbound 对 flow=xtls-rprx-vision 且 command=UDP 的请求直接拒绝
#     （"xtls-rprx-vision doesn't support UDP"）；
#   - 但 outbound 会把 flow=vision 的 UDP 目标改写成 cmd=Mux、目标
#     v1.mux.cool:666，body 用 XUDP 包格式（proxy/vless/outbound/outbound.go）。
#     所以 vision 下的 UDP = XUDP over mux.cool（不是独立 UDP 帧格式）。
#   - flow 还支持 xtls-rprx-vision-udp443：线上 addons 仍是
#     xtls-rprx-vision，只是客户端放行 UDP/443（QUIC）。
#
# 组成：
#   - 服务端：build/xray VLESS + REALITY，两个 client：flow=xtls-rprx-vision
#     与无 flow；Tools/RealityServer 提供 dest（REALITY fallback）与 TCP echo；
#     本机 Python UDP echo 作为 UDP 目标。
#   - 客户端：Tools/VLESSMuxSelfTest（与 App 同一份 ne/Proxy/VLESS 源码）：
#       custom（TCP echo 回归）/ udp（UDP + UDPFlow 回程）/ udp-reject / reject。
#
# 覆盖：
#   1) vision + TCP 1MB 回显（确认 vision 主路径没被 UDP 改动破坏）
#   2) vision + UDP 32/1200/8192B（XUDP over mux.cool）+ UDPFlow 回程包
#   3) flow=xtls-rprx-vision-udp443 的 UDP 回显（线上 addons 仍是 vision）
#   4) 负向：vision 默认拒绝 UDP/443；vision + ws 明确报错
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/vless-vision-udp"
mkdir -p "$WORK"

PY="${PYTHON:-python3}"
XRAY="${XRAY:-$ROOT/build/xray}"
REALITY_SERVER="${REALITY_SERVER:-$ROOT/build/reality-server}"
[ -x "$XRAY" ] || { echo "缺少 xray：$XRAY" >&2; exit 1; }
[ -x "$REALITY_SERVER" ] || { echo "缺少 reality-server：$REALITY_SERVER" >&2; exit 1; }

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
    -framework Network -framework Security -lc++ -o "$WORK/vless-vision-udp-selftest"
PROBE="$WORK/vless-vision-udp-selftest"

echo "==> 目标回显 tcp/udp"
REALITY_PORT=$(free_port)
DEST_PORT=$(free_port)
ECHO_PORT=$(free_port)
UDP_ECHO_PORT=$(free_port)
"$REALITY_SERVER" -mode dest -addr "127.0.0.1:$DEST_PORT" > "$WORK/dest.log" 2>&1 &
PIDS="$PIDS $!"
"$REALITY_SERVER" -mode echo -addr "127.0.0.1:$ECHO_PORT" > "$WORK/echo.log" 2>&1 &
PIDS="$PIDS $!"
"$PY" - "$UDP_ECHO_PORT" > "$WORK/udp-echo.log" 2>&1 <<'PYECHO' &
import socket, sys
port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
print("READY", flush=True)
while True:
    data, addr = sock.recvfrom(65536)
    sock.sendto(data, addr)
PYECHO
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q READY "$WORK/udp-echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$WORK/udp-echo.log" || { echo "UDP echo 启动失败"; cat "$WORK/udp-echo.log"; exit 1; }

echo "==> REALITY 服务端（Xray VLESS + REALITY，flow=xtls-rprx-vision client）"
UUID_VISION=$("$XRAY" uuid)
UUID_PLAIN=$("$XRAY" uuid)
KEYS=$("$XRAY" x25519)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/Password \(PublicKey\)/{print $2}')
SHORT_ID=$("$PY" -c 'import secrets; print(secrets.token_hex(8))')
cat > "$WORK/xray-vision.json" <<JSON
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": $REALITY_PORT,
    "protocol": "vless",
    "settings": {
      "clients": [
        {"id": "$UUID_VISION", "flow": "xtls-rprx-vision"},
        {"id": "$UUID_PLAIN"}
      ],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "show": false,
        "dest": "127.0.0.1:$DEST_PORT",
        "serverNames": ["www.apple.com"],
        "privateKey": "$PRIVATE_KEY",
        "shortIds": ["$SHORT_ID"],
        "maxTimeDiff": 0
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
"$XRAY" run -c "$WORK/xray-vision.json" > "$WORK/xray.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 200); do
    grep -q "started" "$WORK/xray.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "started" "$WORK/xray.log" || { echo "xray 启动失败"; cat "$WORK/xray.log"; exit 1; }

export VLESS_SELFTEST_REALITY_PUBKEY="$PUBLIC_KEY"
export VLESS_SELFTEST_REALITY_SHORTID="$SHORT_ID"
export VLESS_SELFTEST_SNI="www.apple.com"

FAIL=0
pass() { echo "PASS $*"; }
record_fail() { echo "FAIL $*"; FAIL=1; }

VISION_JSON='{"config":{"tls":"true","flow":"xtls-rprx-vision","sni":"www.apple.com"}}'
VISION_UDP443_JSON='{"config":{"tls":"true","flow":"xtls-rprx-vision-udp443","sni":"www.apple.com"}}'

echo ""
echo "=== 1) vision + TCP 1MB 回显（主路径回归）==="
if "$PROBE" custom "$REALITY_PORT" "$UUID_VISION" 127.0.0.1 "$ECHO_PORT" \
        1048576 "$VISION_JSON" 2>&1; then
    pass "vision TCP 1MB 回显一致"
else
    record_fail "vision TCP 1MB 回显失败"
fi

echo ""
echo "=== 2) vision + UDP（XUDP over mux.cool）==="
if "$PROBE" udp "$REALITY_PORT" "$UUID_VISION" 127.0.0.1 "$UDP_ECHO_PORT" \
        "$VISION_JSON" 2>&1; then
    pass "vision UDP 32/1200/8192B 回显 + UDPFlow 回程包正确"
else
    record_fail "vision UDP 回显失败"
fi

echo ""
echo "=== 3) flow=xtls-rprx-vision-udp443 的 UDP（线上 addons 仍是 vision）==="
if "$PROBE" udp "$REALITY_PORT" "$UUID_VISION" 127.0.0.1 "$UDP_ECHO_PORT" \
        "$VISION_UDP443_JSON" 2>&1; then
    pass "xtls-rprx-vision-udp443 UDP 回显一致"
else
    record_fail "xtls-rprx-vision-udp443 UDP 回显失败"
fi

echo ""
echo "=== 4) 负向 ==="
# vision 默认拒绝 UDP/443（Xray 语义；不静默降级）
if "$PROBE" udp-reject "$REALITY_PORT" "$UUID_VISION" 127.0.0.1 443 \
        "$VISION_JSON" "vision 默认拒绝 UDP/443" 2>&1; then
    pass "vision 默认拒绝 UDP/443"
else
    record_fail "vision 没有拒绝 UDP/443"
fi
# vision + ws：flow 只对裸 tcp 有效，connect 必须明确报错
if "$PROBE" reject "$REALITY_PORT" "$UUID_VISION" 127.0.0.1 "$ECHO_PORT" \
        ws /visionws xtls-rprx-vision-udp443 - "只对裸 tcp 有效" 2>&1; then
    pass "vision(-udp443) + ws 明确拒绝"
else
    record_fail "vision(-udp443) + ws 没有被拒绝"
fi
# supports() 接受 -udp443 变体（env 里有 reality-opts，裸 tcp + vision 合法）
if "$PROBE" supports tcp xtls-rprx-vision-udp443 yes 2>&1; then
    pass "supports(tcp + xtls-rprx-vision-udp443) = true"
else
    record_fail "supports(tcp + xtls-rprx-vision-udp443) 失败"
fi

if [ "$FAIL" -ne 0 ]; then
    echo ""
    echo "FAIL VLESS vision UDP 自检"
    exit 1
fi
echo ""
echo "PASS VLESS vision UDP（TCP 回归 + UDP/32/1200/8192 + UDPFlow + -udp443 + 负向）"
