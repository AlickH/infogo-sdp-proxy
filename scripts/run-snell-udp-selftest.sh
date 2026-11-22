#!/bin/bash
# Snell UDP-over-TCP（CommandUDP）自检：真实 open-snell 服务端 + 本机 UDP echo。
#
#   v3     build/servers/open-snell-server（icpz/open-snell）
#   v4/v5  build/servers/opensnell-server（missuo/opensnell）
#
# 服务端用同一条 TCP 连接上的 AEAD 记录承载每个 UDP 数据报；客户端按
# Snell 自己的地址格式（不是 SOCKS5）打包。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/snell-udp-selftest"
mkdir -p "$D"

OPEN_SNELL_SERVER="${OPEN_SNELL_SERVER:-$ROOT/build/servers/open-snell-server}"
OPENSNELL_SERVER="${OPENSNELL_SERVER:-$ROOT/build/servers/opensnell-server}"
PSK="testpass"

free_tcp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
free_udp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

UDP_PORT="$(free_udp_port)"
cat > "$D/udp_echo.py" <<PY
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(("127.0.0.1",$UDP_PORT))
print("ready",flush=True)
while True:
    d,a=s.recvfrom(65535)
    s.sendto(d,a)
PY
python3 "$D/udp_echo.py" > "$D/udp_echo.log" 2>&1 &
ECHO_PID=$!
SERVER_PID=""
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 100); do grep -q ready "$D/udp_echo.log" 2>/dev/null && break; sleep 0.05; done

echo "==> 编译 Snell UDP 探针"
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

// Snell 的 ShadowTLS 分支只需要类型存在；本自检不配置 ShadowTLS。
final class ShadowTLSStream {
    static func connect(host: String, port: UInt16, sni: String,
                        password: String, version: Int, skipVerify: Bool,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.transport("snell-udp 自检不支持 ShadowTLS")))
    }
}
EOF
swiftc -O -swift-version 5 -parse-as-library -D RESTLS_JLS_DISABLED \
    ne/Proxy/Core/ProxyStream.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" ne/Proxy/Snell/SnellCrypto.swift ne/Proxy/Snell/SnellDialer.swift \
    Tools/SnellUDPSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

run_versions() {
    local label="$1" server="$2" versions="$3"
    local port config log
    port=$(free_tcp_port)
    config="$D/$label.conf"
    log="$D/$label.log"
    cat > "$config" <<EOF
[snell-server]
listen = 127.0.0.1:$port
psk = $PSK
obfs = off
EOF
    [ -x "$server" ] || { echo "缺少服务端：$server" >&2; exit 1; }
    "$server" -c "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 200); do
        grep -q "snell server listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q "snell server listening" "$log" || { echo "服务端启动失败"; cat "$log"; exit 1; }
    for version in $versions; do
        echo "==> snell v${version} UDP（${label} server=${port}）"
        timeout 30 env SNELL_PORT="$port" SNELL_PSK="$PSK" SNELL_VERSION="$version" \
            SNELL_UDP_TARGET_PORT="$UDP_PORT" "$D/probe"
    done
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

run_versions "v3"    "$OPEN_SNELL_SERVER" "3"
run_versions "v4-v5" "$OPENSNELL_SERVER"  "4 5"
echo "PASS snell UDP-over-TCP（v3/v4/v5）"
