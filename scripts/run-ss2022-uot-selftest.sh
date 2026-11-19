#!/bin/bash
# SS2022 + `udp-over-tcp`（sing-box UOT）自检：
#   真实 sing-box shadowsocks inbound（2022-blake3-aes-128-gcm，只开 TCP）承载
#   UOT v2 / v1，本机 UDP echo 回程逐字节一致。
#   - 正向：IPv4 与域名目标，32/1200/8192B；
#   - 负向：对端不是 SS2022 服务端（普通 TCP echo）与「SS2022 UOT 服务端 +
#     错误 PSK」都必须明确失败，不能静默退化成经典 UDP；
#   - supports()：SS2022+UOT v1/v2 放行，非法版本/PSK 明确拒绝。
#
# 依赖 sing-box 1.14+（默认 /tmp/sing-box，可用 SING_BOX_BIN 覆盖）。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
D="$ROOT/build/ss2022-uot"
mkdir -p "$D"

if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box 1.14+：SING_BOX_BIN=/path/to/sing-box $0" >&2
    echo "（默认路径 ${SING_BOX_BIN} 不存在或不可执行）" >&2
    exit 2
fi
METHOD="2022-blake3-aes-128-gcm"
PSK="$(python3 - <<'PY'
import base64, os
print(base64.b64encode(os.urandom(16)).decode())
PY
)"

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

# UDP echo 同时监听 IPv4 与 IPv6 loopback：域名目标 "localhost" 由服务端解析，
# 可能落到 ::1 或 127.0.0.1 任一地址。
free_dual_udp_port() {
    python3 - <<'PY'
import socket
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.bind(("127.0.0.1", 0))
port = s4.getsockname()[1]
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
try:
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(("::1", port))
except OSError:
    s4.close(); s6.close(); raise SystemExit("no dual-stack udp port")
s4.close(); s6.close()
print(port)
PY
}

SS_PORT="$(free_port)"
ECHO_PORT="$(free_dual_udp_port)"
WRONG_PSK_PORT="$(free_port)"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

wait_log() { # file marker timeout
    local file="$1" marker="$2" limit="${3:-300}"
    for _ in $(seq 1 "$limit"); do
        grep -q "$marker" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "等待 $file 出现 '$marker' 超时" >&2
    cat "$file" >&2 2>/dev/null || true
    return 1
}

echo "==> 启动本机 UDP echo（127.0.0.1 与 ::1，端口 ${ECHO_PORT}；同端口 TCP echo 作负向端点）"
python3 - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PY' &
import socket, sys, threading, time
port = int(sys.argv[1])
socks = []
def mk(family, addr):
    s = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(addr)
    socks.append(s)
mk(socket.AF_INET, ("127.0.0.1", port))
mk(socket.AF_INET6, ("::1", port))
def udp_loop(s):
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(data, addr)
for s in socks:
    threading.Thread(target=udp_loop, args=(s,), daemon=True).start()
def tcp_loop(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()
def tcp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=tcp_loop, args=(conn,), daemon=True).start()
threading.Thread(target=tcp_server, daemon=True).start()
print("ready", flush=True)
while True:
    time.sleep(3600)
PY
PIDS+=("$!")
wait_log "$D/echo.log" ready 100 || { echo "UDP echo 启动失败" >&2; exit 1; }

echo "==> 启动 sing-box shadowsocks 2022 inbound（${METHOD}，TCP + UOT，端口 ${SS_PORT}）"
# 只开 TCP：UOT 走 SS 加密的 TCP 流，服务端没有 UDP listener，因此正向用例
# 不可能被经典 SS UDP 路径「碰巧跑通」。
cat > "$D/sing-box.json" <<JSON
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "shadowsocks",
    "tag": "ss2022-uot-in",
    "listen": "127.0.0.1",
    "listen_port": $SS_PORT,
    "method": "$METHOD",
    "password": "$PSK",
    "network": "tcp"
  }, {
    "type": "shadowsocks",
    "tag": "ss2022-uot-wrong-psk",
    "listen": "127.0.0.1",
    "listen_port": $WRONG_PSK_PORT,
    "method": "$METHOD",
    "password": "$PSK",
    "network": "tcp"
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
"$SING_BOX_BIN" check -c "$D/sing-box.json"
"$SING_BOX_BIN" run -c "$D/sing-box.json" > "$D/sing-box.log" 2>&1 &
PIDS+=("$!")
wait_log "$D/sing-box.log" "started" 300 || { echo "sing-box 启动失败" >&2; exit 1; }
grep -q "inbound/shadowsocks\[ss2022-uot-in\]: tcp server started" "$D/sing-box.log" \
    || { echo "sing-box shadowsocks tcp server 未启动" >&2; cat "$D/sing-box.log" >&2; exit 1; }
grep -q "inbound/shadowsocks\[ss2022-uot-wrong-psk\]: tcp server started" "$D/sing-box.log" \
    || { echo "sing-box 负向 shadowsocks server 未启动" >&2; cat "$D/sing-box.log" >&2; exit 1; }

echo "==> 编译 SS2022 UOT 探针"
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
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    Tools/ShadowsocksUOTSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

echo "==> 运行 SS2022 UOT E2E（tcp-only server=${SS_PORT}，echo=${ECHO_PORT}，wrong-psk=${WRONG_PSK_PORT}）"
env SS_UOT_2022_PORT="$SS_PORT" SS_UOT_2022_METHOD="$METHOD" \
    SS_UOT_2022_PSK="$PSK" SS_UOT_2022_NEGATIVE_PORT="$ECHO_PORT" \
    SS_UOT_2022_WRONG_PSK_PORT="$WRONG_PSK_PORT" \
    SS_UOT_ECHO_PORT="$ECHO_PORT" SS_UOT_VERSIONS="2,1" \
    "$D/probe"

echo "PASS SS2022 + udp-over-tcp（sing-box UOT v2/v1，IPv4/域名，32/1200/8192B）"
