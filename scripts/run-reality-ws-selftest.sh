#!/bin/bash
# VLESS REALITY + WebSocket 自检（不启动 VPN）。
#
# 为什么用 sing-box 而不是 xray：本机 Xray-core 26.3.27 的 REALITY 只支持
# RAW / XHTTP / gRPC（`infra/conf/transport_internet.go`: "REALITY only supports
# RAW, XHTTP and gRPC for now."），`network: ws` + `security: reality` 的 inbound
# 直接拒绝启动。sing-box 把 REALITY 当成 TLS 层、可以叠 ws 传输，所以 REALITY 的
# ws 组合用 sing-box 1.14.4 服务端验证；gRPC 组合由
# scripts/run-vless-mux-selftest.sh 用 xray 服务端验证。
#
# 组成：
#   - 服务端：本机 sing-box（**仅测试对端**，不链接进 App），VLESS inbound，
#     `transport: ws` + `tls.reality`。
#   - REALITY 的 fallback dest：Tools/RealityServer -mode dest（普通 TLS 1.3 HTTPS）。
#   - 目标：本机 Python TCP echo。
#   - 客户端：ne/Proxy 下与 App 同一份源码（VLESSDialer + REALITY 自写 TLS +
#     WebSocket 传输），编译成命令行自检程序。
#
# 覆盖：REALITY 自写 TLS 握手 + VLESS + ws 升级 + 64KB 回显；ALPN 按 network
#       请求 http/1.1。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/reality-ws"
mkdir -p "$WORK"

SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box 1.13+：SING_BOX_BIN=/path/to/sing-box $0" >&2
    echo "（REALITY + ws 的服务端；xray 26.x 的 REALITY 不支持 ws）" >&2
    exit 2
fi

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
}

REALITY_SERVER="${REALITY_SERVER:-$ROOT/build/reality-server}"
echo "==> 编译 REALITY 测试组件（仅测试对端）"
(cd Tools/RealityServer && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" GOSUMDB=off \
    go build -o "$REALITY_SERVER" .)

WS_PORT=$(free_port)
DEST_PORT=$(free_port)
ECHO_PORT=$(free_port)
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
SHORT_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')

PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

echo "==> 目标回显：tcp:$ECHO_PORT"
python3 - "$ECHO_PORT" > "$WORK/echo-tcp.log" 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(64)
print("READY", flush=True)
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    client, _ = srv.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PY
PIDS="$PIDS $!"

"$REALITY_SERVER" -mode dest -addr "127.0.0.1:$DEST_PORT" \
    > "$WORK/reality-dest.log" 2>&1 &
PIDS="$PIDS $!"

KEYS=$("$SING_BOX_BIN" generate reality-keypair)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/PublicKey/{print $2}')

cat > "$WORK/sing-box.json" <<JSON
{
  "log": {"level": "debug"},
  "inbounds": [{
    "type": "vless",
    "tag": "vless-ws-reality",
    "listen": "127.0.0.1",
    "listen_port": $WS_PORT,
    "users": [{"uuid": "$UUID"}],
    "tls": {
      "enabled": true,
      "server_name": "www.apple.com",
      "reality": {
        "enabled": true,
        "handshake": {"server": "127.0.0.1", "server_port": $DEST_PORT},
        "private_key": "$PRIVATE_KEY",
        "short_id": ["$SHORT_ID"]
      }
    },
    "transport": {"type": "ws", "path": "/vlessws"}
  }],
  "outbounds": [{"type": "direct"}]
}
JSON

echo "==> 启动 sing-box 服务端（vless ws + reality :${WS_PORT}）"
"$SING_BOX_BIN" run -c "$WORK/sing-box.json" > "$WORK/sing-box.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q "started" "$WORK/sing-box.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "started" "$WORK/sing-box.log" || {
    echo "sing-box 启动失败"; cat "$WORK/sing-box.log"; exit 1
}

echo "==> 编译原生客户端自检程序（与 App 同一份源码）"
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
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Reality/RealityVision.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift ne/Proxy/Core/GRPCTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    "$WORK/ProbeStub.swift" "$WORK/RealityTLS.o" "$WORK/QUICTLSBridge.o" \
    Tools/VLESSMuxSelfTest/main.swift \
    -F "$(dirname "$FW")" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ -o "$WORK/vless-ws-selftest"

echo ""
echo "--- REALITY + ws 节点由原生实现接管（supports）---"
VLESS_SELFTEST_REALITY_PUBKEY="$PUBLIC_KEY" \
VLESS_SELFTEST_REALITY_SHORTID="$SHORT_ID" \
VLESS_SELFTEST_SNI="www.apple.com" \
    "$WORK/vless-ws-selftest" supports ws - yes

echo ""
echo "--- REALITY + ws：64KB 回显 ---"
rm -f "$WORK/client.log"
VLESS_SELFTEST_REALITY_PUBKEY="$PUBLIC_KEY" \
VLESS_SELFTEST_REALITY_SHORTID="$SHORT_ID" \
VLESS_SELFTEST_SNI="www.apple.com" \
FLAME_REALITY_LOG="$WORK/client.log" \
    "$WORK/vless-ws-selftest" plain "$WS_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    ws 65536 /vlessws 2>> "$WORK/client.log"
# REALITY 的 ALPN 由服务端决定，而 sing-box 与 xray 的 REALITY 服务端都不选
# ALPN（EncryptedExtensions 里为空）。客户端按 network 请求 http/1.1、空值照常
# 继续——这条断言同时说明「协商不到」不会把连接挡掉。
grep -q "EncryptedExtensions alpn=$" "$WORK/client.log" || {
    echo "FAIL 服务端意外返回了 ALPN"; grep "alpn=" "$WORK/client.log" || true; exit 1
}
echo "PASS REALITY 握手完成（服务端未返回 ALPN，ws 传输照常工作）"

echo ""
echo "=== 全部通过 ==="
