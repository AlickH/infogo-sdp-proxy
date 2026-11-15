#!/bin/bash
# TUIC v5 UDP 自检：本地 sing-box TUIC 服务端（native UDP）+ 127.0.0.1 UDP echo。
# 需要 SING_BOX_BIN 指向 sing-box 1.13+（默认 /tmp/sing-box）。
set -euo pipefail
cd "$(dirname "$0")/.."
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box：SING_BOX_BIN=/path/to/sing-box $0"; exit 2
fi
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
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",19999))
print("ready",flush=True)
while True:
    d,a=s.recvfrom(65535); s.sendto(d,a)
PY
python3 "$WORK/echo.py" > "$WORK/echo.log" 2>&1 & ECHO_PID=$!
"$SING_BOX_BIN" run -c "$WORK/server.json" > "$WORK/sing-box.log" 2>&1 & SB_PID=$!
for _ in $(seq 1 50); do
    grep -q "started" "$WORK/sing-box.log" 2>/dev/null && break
    sleep 0.1
done
mkdir -p build
# 只编译 TUIC 依赖的文件：Dialer.swift 的注册表会把全部拨号器拉进编译，
# 那些文件又依赖 App 侧类型（RuleStore/Tunnel），自检不需要它们。
cat > build/ProbeStub.swift <<'EOF'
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
swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/ProxyStream.swift ne/Proxy/ProxyTransport.swift \
    ne/Merged/Diag.swift ne/Merged/UDPFlow.swift \
    build/ProbeStub.swift ne/Proxy/TUICDialer.swift \
    Tools/TUICUDPSelfTest.swift \
    -framework Network -framework Security \
    -o build/tuic-udp-selftest
TUIC_TEST_UUID="$UUID" ./build/tuic-udp-selftest
