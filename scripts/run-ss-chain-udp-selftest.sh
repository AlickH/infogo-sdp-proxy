#!/bin/bash
# SS 链式 UDP 自检：sing-box shadowsocks 服务端（UOT v2）+ 裸 TCP base + UDP echo。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/ss-chain-udp"
mkdir -p "$D"
WORK="$(mktemp -d)"
SB_PID=""
ECHO_PID=""
cleanup() {
  [ -n "$SB_PID" ] && kill "$SB_PID" >/dev/null 2>&1 || true
  [ -n "$ECHO_PID" ] && kill "$ECHO_PID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
[ -x "$SING_BOX_BIN" ] || { echo "需要 sing-box：SING_BOX_BIN=... $0"; exit 2; }

# UDP echo
python3 - "$WORK/echo.port" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PY
ECHO_PID=$!
for _ in $(seq 1 100); do [ -s "$WORK/echo.port" ] && break; sleep 0.05; done
ECHO_PORT=$(cat "$WORK/echo.port")
SS_PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')

cat > "$WORK/ss.json" <<JSON
{"log":{"level":"info"},"inbounds":[{"type":"shadowsocks",
 "listen":"127.0.0.1","listen_port":$SS_PORT,
 "method":"aes-128-gcm","password":"testpass"}],
 "outbounds":[{"type":"direct"}]}
JSON
"$SING_BOX_BIN" run -c "$WORK/ss.json" > "$WORK/ss.log" 2>&1 &
SB_PID=$!
for _ in $(seq 1 100); do
  grep -q "tcp server started" "$WORK/ss.log" 2>/dev/null && break
  sleep 0.05
done
grep -q "tcp server started" "$WORK/ss.log" || { echo "❌ sing-box 未就绪"; cat "$WORK/ss.log"; exit 1; }
echo "  sing-box SS 127.0.0.1:$SS_PORT  UDP echo 127.0.0.1:$ECHO_PORT"

FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I ne/Proxy/Reality \
  -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
  -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o" >/dev/null
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I ne/Proxy/SwiftQUIC \
  -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
  -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o" >/dev/null

cp build/trojan-chain-udp/ProbeStub.swift "$D/ProbeStub.swift" 2>/dev/null || cat > "$D/ProbeStub.swift" <<'STUB'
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
STUB

swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED \
  -import-objc-header Tools/RealitySelfTest/bridge.h \
  -I ne/Proxy/Reality -I ne/Proxy/SwiftQUIC -F "$FW" \
  ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
  ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
  ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift "$D/ProbeStub.swift" \
  ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/WebSocket.swift \
  ne/Proxy/Core/Blake3.swift ne/Proxy/Core/AESECB.swift ne/Proxy/VMess/VMessCrypto.swift \
  ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
  Vendor/SpotierCore/EasyTierWire/ETKCP.swift ne/Proxy/KCPTun/*.swift \
  ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
  ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
  ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift \
  ne/Proxy/Core/TLSMirror.swift ne/Proxy/Core/MKCP.swift ne/Proxy/Core/Mekya.swift \
  ne/Proxy/SSRDialer.swift ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
  ne/Proxy/Trojan/TrojanUDPFrame.swift ne/Proxy/Trojan/TrojanUDPTransport.swift \
  ne/Proxy/Core/Restls.swift ne/Proxy/Trojan/TrojanDialer.swift ne/Proxy/Reality/RealityVision.swift \
  "$D/RealityTLS.o" "$D/QUICTLSBridge.o" Tools/SSChainUDPTest.swift \
  -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
  -o "$D/probe" || { echo "❌ 编译失败"; exit 1; }

"$D/probe" "$SS_PORT" "$ECHO_PORT" testpass || { echo "==> sing-box 日志"; tail -20 "$WORK/ss.log"; exit 1; }
