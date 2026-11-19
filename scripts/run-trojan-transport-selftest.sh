#!/bin/bash
# Trojan 传输层自检：tcp / ws / grpc / h2 / httpupgrade / quic，真实 sing-box 服务端 + 本机 TCP echo。
# 需要 SING_BOX_BIN 指向 sing-box 1.13+（默认 /tmp/sing-box）。
set -euo pipefail
cd "$(dirname "$0")/.."
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box：SING_BOX_BIN=/path/to/sing-box $0"; exit 2
fi
WORK="$(mktemp -d)"
D="$PWD/build/trojan-transport-selftest"
mkdir -p "$D" "$WORK"
SB_PID=""
ECHO_PID=""
cleanup() {
    [ -n "$SB_PID" ] && kill "$SB_PID" 2>/dev/null || true
    [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" \
    -out "$WORK/tls.crt" -days 1 -subj "/CN=example.com" >/dev/null 2>&1

ECHO_PORT="$(python3 - <<'PYPORT'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
)"
cat > "$WORK/echo.py" <<PY
import socket, threading
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",$ECHO_PORT)); s.listen(16)
print("ready",flush=True)
while True:
    c,_=s.accept()
    def relay(c=c):
        while True:
            d=c.recv(65536)
            if not d: break
            c.sendall(d)
        c.close()
    threading.Thread(target=relay,daemon=True).start()
PY
python3 "$WORK/echo.py" > "$WORK/echo.log" 2>&1 & ECHO_PID=$!
for _ in $(seq 1 50); do grep -q ready "$WORK/echo.log" 2>/dev/null && break; sleep 0.05; done

echo "==> 编译 Trojan 传输探针"
FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -I ne/Proxy/Reality -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -I ne/Proxy/Reality -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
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
    -I ne/Proxy/Reality -I ne/Proxy/SwiftQUIC -F "$FW" \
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
    Tools/TrojanTransportSelfTest.swift \
    -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
    -o "$D/probe"

run_case() {
    local network="$1" port="$2" transport="$3" alpn="$4"
    local extra_env="$5"
    cat > "$WORK/server.json" <<JSON
{
  "log": {"level": "warn"},
  "inbounds": [{
    "type": "trojan", "tag": "trojan-in", "listen": "127.0.0.1", "listen_port": $port,
    "users": [{"password": "testpass"}],
    "tls": {"enabled": true, "certificate_path": "$WORK/tls.crt",
            "key_path": "$WORK/tls.key", "alpn": [$alpn]},
    "transport": $transport
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
    [ -n "$SB_PID" ] && kill "$SB_PID" 2>/dev/null || true
    sleep 0.2
    "$SING_BOX_BIN" run -c "$WORK/server.json" > "$WORK/sing-box.log" 2>&1 & SB_PID=$!
    for _ in $(seq 1 100); do
        grep -q "started" "$WORK/sing-box.log" 2>/dev/null && break
        if ! kill -0 "$SB_PID" 2>/dev/null; then
            echo "sing-box 启动失败："; cat "$WORK/sing-box.log"; exit 1
        fi
        sleep 0.05
    done
    echo "==> trojan network=$network (port $port)"
    env TROJAN_NETWORK="$network" TROJAN_PORT="$port" TROJAN_TARGET_PORT="$ECHO_PORT" \
        $extra_env "$D/probe"
}

run_case tcp  14430 '{}' '"h2"' ''
run_case ws   14431 '{"type":"ws","path":"/ws"}' '"h2"' 'TROJAN_WS_PATH=/ws'
run_case grpc 14432 '{"type":"grpc","service_name":"GunService"}' '"h2"' 'TROJAN_GRPC_SERVICE=GunService'
run_case h2   14433 '{"type":"http","path":"/h2test","host":["example.com"]}' '"h2"' 'TROJAN_H2_PATH=/h2test TROJAN_H2_HOST=example.com'
run_case httpupgrade 14435 '{"type":"httpupgrade","path":"/tup","host":"example.com"}' '"http/1.1"' 'TROJAN_WS_PATH=/tup'
run_case quic 14434 '{"type":"quic"}' '"h3"' ''
echo "PASS trojan tcp/ws/grpc/h2/httpupgrade/quic 全部回显一致"
