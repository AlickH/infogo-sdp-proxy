#!/bin/bash
# TUIC v5 自检：本地 sing-box TUIC 服务端（native UDP）+ 127.0.0.1 TCP/UDP echo。
#
# 两种 QUIC 栈各跑一轮：
#   swift   —— SwiftQUIC（默认，独立 SNI）
#   network —— Network.framework 的 QUIC（旧路径，quic-stack=network）
# 需要 SING_BOX_BIN 指向 sing-box 1.13+（默认 /tmp/sing-box）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box：SING_BOX_BIN=/path/to/sing-box $0"; exit 2
fi
ROOT="$PWD"
D="$ROOT/build/tuic-selftest"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
if [ ! -f "$FW/SDPTransport" ]; then
    echo "缺少 SDPTransport：$FW" >&2
    exit 1
fi
mkdir -p "$D"

WORK="$(mktemp -d)"
UUID="$(uuidgen | tr 'A-Z' 'a-z')"
cleanup() {
    [ -n "${SB_PID:-}" ] && kill "$SB_PID" 2>/dev/null || true
    [ -n "${ECHO_PID:-}" ] && kill "$ECHO_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" \
    -out "$WORK/tls.crt" -days 1 -subj "/CN=www.bing.com" >/dev/null 2>&1
cat > "$WORK/server.json" <<JSON
{
  "log": {"level": "warn"},
  "inbounds": [{
    "type": "tuic", "tag": "tuic-in", "listen": "127.0.0.1", "listen_port": 14520,
    "users": [{"uuid": "$UUID", "password": "testpass"}],
    "tls": {"enabled": true, "certificate_path": "$WORK/tls.crt", "key_path": "$WORK/tls.key", "alpn": ["h3"]}
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
cat > "$WORK/echo.py" <<'PY'
import socket, threading
def tcp():
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("127.0.0.1",19999)); s.listen(16)
    while True:
        c,_=s.accept()
        threading.Thread(target=lambda c=c: pump(c),daemon=True).start()
def pump(c):
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            c.sendall(d)
    finally: c.close()
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",19999))
    while True:
        d,a=s.recvfrom(65535); s.sendto(d,a)
threading.Thread(target=tcp,daemon=True).start()
threading.Thread(target=udp,daemon=True).start()
print("ready",flush=True)
threading.Event().wait()
PY
python3 "$WORK/echo.py" > "$WORK/echo.log" 2>&1 & ECHO_PID=$!
"$SING_BOX_BIN" run -c "$WORK/server.json" > "$WORK/sing-box.log" 2>&1 & SB_PID=$!
for _ in $(seq 1 50); do
    grep -q "started" "$WORK/sing-box.log" 2>/dev/null && break
    sleep 0.1
done

# ── 编译探针（SwiftQUIC + 两种 TUIC 栈 + 测试主程序）────────────────────
echo "==> 编译 TUIC 探针"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
printf '#import "QUICTLSBridge.h"\n' > "$D/bridge.h"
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
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" ne/Proxy/TUICDialer.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    Tools/TUICUDPSelfTest.swift \
    "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$D/probe"

for stack in swift network; do
    TUIC_TEST_UUID="$UUID" TUIC_TEST_STACK="$stack" \
    FLAME_SWIFT_QUIC_QLOG="$D/qlog-$stack.jsonl" \
        "$D/probe"
done
echo "PASS TUIC（swift + network）"
