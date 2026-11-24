#!/bin/bash
# SS2022 多用户（SIP023 EIH）自检：AES-GCM 多用户 EIH + ChaCha20 多 PSK 负向拒绝。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/ss2022-eih-selftest"
mkdir -p "$D"

METHOD="${SS2022_METHOD:-2022-blake3-aes-256-gcm}"
KEY_BYTES=32
if [ "$METHOD" = "2022-blake3-aes-128-gcm" ]; then KEY_BYTES=16; fi

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

PORT="$(free_port)"
PSKS="$(python3 - "$KEY_BYTES" <<'PY'
import base64, os, sys
n = int(sys.argv[1])
print(":".join(base64.b64encode(os.urandom(n)).decode() for _ in range(3)))
PY
)"

SERVER_PID=""
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 启动 SS2022 参考服务端（${METHOD}，2 层身份头 + 1 个用户）"
python3 scripts/ss2022_eih_reference_server.py "$PORT" "$METHOD" "$PSKS" > "$D/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
    grep -q "ready" "$D/server.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "ready" "$D/server.log" || { echo "参考服务端启动失败"; cat "$D/server.log"; exit 1; }

echo "==> 编译 SS2022 EIH 探针"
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
swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED -D RESTLS_JLS_DISABLED \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Tools/SS2022MultiUserSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

SS2022_PSKS="$PSKS" SS2022_PORT="$PORT" SS2022_METHOD="$METHOD" "$D/probe"

# 负向：2022-blake3-chacha20-poly1305 不支持 SIP023 EIH，多 PSK 必须明确拒绝（ErrNoEIH）。
if SS2022_PSKS="$PSKS" SS2022_PORT="$PORT" SS2022_METHOD="2022-blake3-chacha20-poly1305" "$D/probe" >/dev/null 2>&1; then
    echo "FAIL 2022-blake3-chacha20-poly1305 多 PSK 未被拒绝"
    exit 1
fi
echo "PASS 2022-blake3-chacha20-poly1305 多 PSK 明确拒绝（ErrNoEIH）"
