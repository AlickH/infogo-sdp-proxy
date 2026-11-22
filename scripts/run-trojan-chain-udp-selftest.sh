#!/bin/bash
# Trojan 链式 UDP 自检：Python TLS Trojan UDP echo 服务端 + 裸 TCP base。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/trojan-chain-udp"
mkdir -p "$D"
WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" \
  -out "$WORK/tls.crt" -days 1 -subj "/CN=example.com" >/dev/null 2>&1

cat > "$WORK/server.py" <<'PY'
import hashlib, socket, ssl, struct, sys, threading, traceback
cert, key = sys.argv[1], sys.argv[2]
password = b"testpass"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0)); srv.listen(16)
print("READY", srv.getsockname()[1], flush=True)

def exact(c, n):
    out = b""
    while len(out) < n:
        chunk = c.recv(n - len(out))
        if not chunk: raise EOFError
        out += chunk
    return out

def handle(c):
    c = ctx.wrap_socket(c, server_side=True)
    line = b""
    while not line.endswith(b"\r\n"):
        line += exact(c, 1)
    if line != hashlib.sha224(password).hexdigest().encode() + b"\r\n":
        raise ValueError("bad password")
    if exact(c, 1) != b"\x03":
        raise ValueError("not udp associate")
    atyp = exact(c, 1)[0]
    if atyp == 1: exact(c, 4)
    elif atyp == 3: exact(c, exact(c, 1)[0])
    elif atyp == 4: exact(c, 16)
    exact(c, 2)
    exact(c, 2)  # CRLF
    while True:
        header = b""
        atyp = exact(c, 1)[0]; header += bytes([atyp])
        if atyp == 1: header += exact(c, 4)
        elif atyp == 3:
            n = exact(c, 1); header += n + exact(c, n[0])
        elif atyp == 4: header += exact(c, 16)
        header += exact(c, 2)
        length = struct.unpack(">H", exact(c, 2))[0]
        exact(c, 2)
        payload = exact(c, length)
        c.sendall(header + struct.pack(">H", len(payload)) + b"\r\n" + payload)

while True:
    client, _ = srv.accept()
    def run(c=client):
        try: handle(c)
        except Exception as e: print("conn:", e, "\n" + traceback.format_exc(), flush=True)
        finally:
            try: c.close()
            except OSError: pass
    threading.Thread(target=run, daemon=True).start()
PY
python3 "$WORK/server.py" "$WORK/tls.crt" "$WORK/tls.key" > "$WORK/server.log" 2>&1 &
SERVER_PID=$!
PORT=""
for _ in $(seq 1 100); do
  if grep -q "^READY " "$WORK/server.log" 2>/dev/null; then
    PORT=$(grep '^READY ' "$WORK/server.log" | head -1 | awk '{print $2}')
    break
  fi
  sleep 0.05
done
[ -n "$PORT" ] || { echo "❌ 服务端未就绪"; cat "$WORK/server.log"; exit 1; }
echo "  Trojan TLS 127.0.0.1:$PORT"

FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I ne/Proxy/Reality \
  -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
  -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o" >/dev/null
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I ne/Proxy/SwiftQUIC \
  -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
  -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o" >/dev/null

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
  "$D/RealityTLS.o" "$D/QUICTLSBridge.o" Tools/TrojanChainUDPTest.swift \
  -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
  -o "$D/probe" || { echo "❌ 编译失败"; exit 1; }

"$D/probe" "$PORT" 53 || { echo "==> 服务端日志"; cat "$WORK/server.log"; exit 1; }
