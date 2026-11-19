#!/bin/bash
# mieru UDP 自检：mihomo mieru inbound（TCP 传输）+ 本机 UDP/TCP echo。
#
# 客户端走 SOCKS5 UDP ASSOCIATE，会话内用 packet-over-stream 帧
# （0x00 + u16 len + SOCKS5 UDP 头 + payload + 0xff）保持数据报边界。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/mieru-udp-selftest"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
USER_NAME="mieru-self"
PASSWORD="mieru-self-pass"

mkdir -p "$D/mihomo-home"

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

[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }

echo "==> 编译 mieru UDP 探针"
swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/Core/ProxyStream.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDP/SDPDialer.swift ne/Proxy/Sudoku/SudokuDialer.swift ne/Proxy/Sudoku/SudokuTunnel.swift ne/Proxy/Sudoku/SudokuMultiplex.swift \
    ne/Proxy/Sudoku/SudokuUDP.swift \
    ne/Proxy/Sudoku/SudokuEd25519.swift ne/Proxy/Mieru/MieruDialer.swift ne/Proxy/Mieru/MieruLowEntropy.swift \
    ne/Proxy/Mieru/MieruTrafficPattern.swift \
    ne/Proxy/Mieru/MieruUDPTransport.swift ne/Proxy/Mieru/MieruPacketUnderlay.swift \
    Tools/MieruUDPSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

UDP_PORT="$(free_udp_port)"
TCP_PORT="$(free_tcp_port)"
cat > "$D/echo.py" <<PY
import socket, threading
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("127.0.0.1", $UDP_PORT))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("127.0.0.1", $TCP_PORT))
t.listen(32)
print("ready", flush=True)
def udp_loop():
    while True:
        d, a = u.recvfrom(65535)
        u.sendto(d, a)
def handle(c):
    try:
        while True:
            data = c.recv(65536)
            if not data: break
            c.sendall(data)
    except OSError:
        pass
    finally:
        c.close()
def tcp_loop():
    while True:
        c, _ = t.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
threading.Thread(target=udp_loop, daemon=True).start()
threading.Thread(target=tcp_loop, daemon=True).start()
import time
while True: time.sleep(3600)
PY
python3 "$D/echo.py" > "$D/echo.log" 2>&1 &
ECHO_PID=$!
SERVER_PID=""
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 100); do grep -q ready "$D/echo.log" 2>/dev/null && break; sleep 0.05; done

run_phase() {
    local label="$1" server_pattern="$2" client_pattern="$3"
    local port config log
    port="$(free_tcp_port)"
    config="$D/$label.yaml"
    log="$D/$label.log"
    cat > "$config" <<EOF
log-level: info
mode: rule
listeners:
  - name: mieru-in
    type: mieru
    listen: 127.0.0.1
    port: $port
    transport: TCP
    users:
      $USER_NAME: "$PASSWORD"
$([ -n "$server_pattern" ] && echo "    traffic-pattern: \"$server_pattern\"")
rules:
  - MATCH,DIRECT
EOF
    "$MIHOMO" -d "$D/mihomo-home" -f "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 300); do
        grep -q "Mieru\[mieru-in\] proxy listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q "Mieru\[mieru-in\] proxy listening" "$log" 2>/dev/null; then
        echo "mihomo / mieru 服务端启动失败（$label）" >&2
        cat "$log" >&2
        exit 1
    fi
    echo "==> mieru ${label}（server=$port udp=$UDP_PORT tcp=${TCP_PORT}）"
    MIERU_PORT="$port" MIERU_UDP_TARGET_PORT="$UDP_PORT" \
    MIERU_TCP_TARGET_PORT="$TCP_PORT" MIERU_USER="$USER_NAME" MIERU_PASS="$PASSWORD" \
    MIERU_TRAFFIC_PATTERN="$client_pattern" "$D/probe"
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

echo "==> mieru low-entropy 逐字节向量"
python3 scripts/mieru_low_entropy_reference.py > "$D/le-vectors.txt"
MIERU_LE_VECTORS="$D/le-vectors.txt" "$D/probe"

# 服务端/客户端用不同的 low-entropy mode 与 rotation，验证方向独立、metadata 解码。
run_phase "plain" "" ""
run_phase "le-32-48-rot3" "MgQIARAA" "MgQIAxAD"
run_phase "le-56-32-rotleft1" "MgQIBBAA" "MgQIARAQ"
run_phase "le-40-56-rot240" "MgQIAhAA" "MgUIBBDwAQ=="
run_phase "padding-le" "KgUIQBCAATIECAMQAw==" "KgUIQBCAATIECAMQAw=="
run_phase "padding-plain" "KgUIQBCAAQ==" "KgUIQBCAAQ=="

echo "PASS mieru UDP + TCP 回归（plain 与 low-entropy）"
