#!/bin/bash
# VLESS h2 / httpupgrade 传输自检：真实 sing-box 服务端 + 本机 TCP echo。
#
# mihomo vless inbound 只有 ws/grpc/xhttp，真实可用的 h2/httpupgrade 服务端是
# sing-box 的 v2ray transport（http=HTTP/2，httpupgrade=HTTPUpgrade）。客户端走
# 生产 VLESSDialer（network: h2 / httpupgrade），TLS 用自签证书 + skip-verify。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
[ -x "$SING_BOX_BIN" ] || { echo "需要 sing-box：SING_BOX_BIN=/path/to/sing-box $0" >&2; exit 2; }
D="$ROOT/build/vless-h2-httpupgrade"
WORK="$(mktemp -d)"
mkdir -p "$D"
cleanup() { [ -n "${SB_PID:-}" ] && kill "$SB_PID" 2>/dev/null || true
            [ -n "${ECHO_PID:-}" ] && kill "$ECHO_PID" 2>/dev/null || true
            rm -rf "$WORK"; }
trap cleanup EXIT

PY="${PYTHON:-python3}"
free_port() { "$PY" - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" \
    -out "$WORK/tls.crt" -days 1 -subj "/CN=www.bing.com" >/dev/null 2>&1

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
                         maps: [String: [String: String]] = [:]) -> Bool { true }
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
echo "==> 编译 VLESS 传输探针"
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
    -framework Network -framework Security -lc++ -o "$D/probe"

ECHO_PORT=$(free_port)
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket, sys, threading
port=int(sys.argv[1])
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",port)); s.listen(32)
print("ready",flush=True)
def h(c):
    try:
        while True:
            d=c.recv(65536)
            if not d: break
            c.sendall(d)
    except OSError: pass
    finally: c.close()
while True:
    c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
PYECHO
ECHO_PID=$!
for _ in $(seq 1 100); do grep -q ready "$D/echo.log" 2>/dev/null && break; sleep 0.05; done

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
run_case() { # label network port transport_json path alpn
    local label="$1" network="$2" port="$3" transport="$4" path="$5" alpn="$6"
    cat > "$D/$label.json" <<JSON
{
  "log": {"level": "warn"},
  "inbounds": [{
    "type": "vless", "tag": "vless-in", "listen": "127.0.0.1", "listen_port": $port,
    "users": [{"uuid": "$UUID"}],
    "tls": {"enabled": true, "certificate_path": "$WORK/tls.crt",
            "key_path": "$WORK/tls.key", "alpn": [$alpn]},
    "transport": $transport
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
    [ -n "${SB_PID:-}" ] && kill "$SB_PID" 2>/dev/null || true
    sleep 0.2
    "$SING_BOX_BIN" run -c "$D/$label.json" > "$D/$label.log" 2>&1 & SB_PID=$!
    for _ in $(seq 1 100); do
        grep -q "started" "$D/$label.log" 2>/dev/null && break
        kill -0 "$SB_PID" 2>/dev/null || { echo "sing-box 启动失败（$label）："; cat "$D/$label.log"; exit 1; }
        sleep 0.05
    done
    echo "==> vless network=$network path=$path"
    for size in 1200 8192 65536; do
        "$D/probe" plain "$port" "$UUID" 127.0.0.1 "$ECHO_PORT" "$network-tls" "$size" "$path"
    done
}

run_case h2 h2 "$(free_port)" '{"type":"http","host":["www.bing.com"],"path":"/h2test"}' /h2test '"h2"'
run_case hu httpupgrade "$(free_port)" '{"type":"httpupgrade","host":"www.bing.com","path":"/up"}' /up '"http/1.1"'

echo "==> 负向：h2 错误 path 必须明确失败"
NEG_PORT=$(free_port)
kill "${SB_PID:-0}" 2>/dev/null || true; sleep 0.2
cat > "$D/neg.json" <<JSON
{
  "log": {"level": "warn"},
  "inbounds": [{
    "type": "vless", "tag": "vless-in", "listen": "127.0.0.1", "listen_port": $NEG_PORT,
    "users": [{"uuid": "$UUID"}],
    "tls": {"enabled": true, "certificate_path": "$WORK/tls.crt",
            "key_path": "$WORK/tls.key", "alpn": ["h2"]},
    "transport": {"type":"http","host":["www.bing.com"],"path":"/h2test"}
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
"$SING_BOX_BIN" run -c "$D/neg.json" > "$D/neg.log" 2>&1 & SB_PID=$!
for _ in $(seq 1 100); do grep -q "started" "$D/neg.log" 2>/dev/null && break; sleep 0.05; done
if "$D/probe" plain "$NEG_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" h2-tls 1200 /wrong-path > "$D/neg-probe.log" 2>&1; then
    echo "FAIL 错误 path 竟然成功"; cat "$D/neg-probe.log"; exit 1
fi
grep -q "FAIL" "$D/neg-probe.log" || { echo "FAIL 负向未明确报错"; cat "$D/neg-probe.log"; exit 1; }
echo "PASS h2 错误 path 明确失败（$(grep -m1 FAIL "$D/neg-probe.log" | head -c 100)）"

echo
echo "PASS VLESS h2 / httpupgrade 传输（真实 sing-box 服务端；1200/8192/65536B + 错误 path 负向）"
