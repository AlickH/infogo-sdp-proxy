#!/bin/bash
# Sudoku UoT（UDP over Sudoku tunnel）自检：
# 真实 mihomo sudoku inbound（type: sudoku）+ 本机 UDP echo。
#
# 覆盖：
#   - UoT 会话协商（KIP StartUoT）与数据报帧（SOCKS5 地址 + u16 长度）；
#   - IPv4 目标（127.0.0.1）与域名目标（sudoku-echo.test，服务端 hosts 映射）；
#   - 32 / 1200 / 8192B 逐字节回程 + 回包地址/端口 + 连续两帧边界；
#   - 裸 TCP、legacy/stream/poll/ws HTTP 伪装以及纯数独下行变体；
#   - multiplex=on 时 UoT 仍走独立会话，不塞进只支持 TCP 的 mux 流；
#   - close 后 receive/send 明确报关闭；supports() 拒绝的配置不会悄悄给出
#     UDP 承载。
#
# 依赖 build/servers/mihomo/mihomo；可用 MIHOMO=... 指定别的二进制。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/sudoku-udp-selftest"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
KEY="sudoku-udp-selftest-key-0001"
DOMAIN="sudoku-echo.test"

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

echo "==> 编译 Sudoku UoT 探针"
swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/Core/ProxyStream.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDP/SDPDialer.swift ne/Proxy/Sudoku/SudokuDialer.swift ne/Proxy/Sudoku/SudokuTunnel.swift ne/Proxy/Sudoku/SudokuMultiplex.swift \
    ne/Proxy/Sudoku/SudokuUDP.swift \
    ne/Proxy/Sudoku/SudokuEd25519.swift \
    ne/Proxy/Mieru/MieruDialer.swift ne/Proxy/Mieru/MieruLowEntropy.swift ne/Proxy/Mieru/MieruTrafficPattern.swift \
    ne/Proxy/Mieru/MieruUDPTransport.swift ne/Proxy/Mieru/MieruPacketUnderlay.swift \
    Tools/SudokuSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

ECHO_PORT="$(free_udp_port)"
cat > "$D/udp_echo.py" <<PY
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", $ECHO_PORT))
print("ready", flush=True)
while True:
    d, a = s.recvfrom(65535)
    s.sendto(d, a)
PY
python3 "$D/udp_echo.py" > "$D/udp_echo.log" 2>&1 &
ECHO_PID=$!
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    if [ -n "$ECHO_PID" ]; then kill "$ECHO_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT
for _ in $(seq 1 100); do grep -q ready "$D/udp_echo.log" 2>/dev/null && break; sleep 0.05; done

run_mode() {
    local label="$1" mode="$2" pure="$3" port="$4" mux="${5:-0}"
    local config="$D/$label.yaml" log="$D/$label.log"
    local mask_block
    if [ "$mode" = "none" ]; then
        mask_block="    httpmask:
      disable: true"
    else
        mask_block="    httpmask:
      mode: $mode"
    fi
    # sudoku-echo.test 由 mihomo 的 hosts 静态映射到 127.0.0.1：域名目标
    # 要真的走服务端解析，而不是客户端先解析成 IP。
    cat > "$config" <<EOF
log-level: debug
mode: rule
hosts:
  $DOMAIN: 127.0.0.1
listeners:
  - name: sudoku-in
    type: sudoku
    listen: 127.0.0.1
    port: $port
    key: "$KEY"
    aead-method: chacha20-poly1305
    padding-min: 2
    padding-max: 7
    table-type: prefer_entropy
    enable-pure-downlink: $([ "$pure" = "1" ] && echo true || echo false)
$mask_block
rules:
  - MATCH,DIRECT
EOF
    "$MIHOMO" -d "$D/mihomo-home" -f "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 300); do
        grep -q "Sudoku\[sudoku-in\] inbound listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q "Sudoku\[sudoku-in\] inbound listening" "$log" 2>/dev/null; then
        echo "mihomo 启动失败（${label}）" >&2
        cat "$log" >&2
        exit 1
    fi
    echo "==> sudoku UDP ${label}（mode=$mode pure=$pure port=${port} echo=${ECHO_PORT}）"
    SUDOKU_PORT="$port" SUDOKU_KEY="$KEY" SUDOKU_UDP=1 \
    SUDOKU_UDP_TARGET_PORT="$ECHO_PORT" SUDOKU_UDP_DOMAIN="$DOMAIN" \
    SUDOKU_MODE="$mode" SUDOKU_PURE="$pure" SUDOKU_MUX="$mux" \
        "$D/probe"
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

run_mode "raw" "none" 0 "$(free_tcp_port)"
run_mode "legacy" "legacy" 0 "$(free_tcp_port)"
run_mode "stream" "stream" 0 "$(free_tcp_port)"
run_mode "poll" "poll" 0 "$(free_tcp_port)"
run_mode "ws" "ws" 0 "$(free_tcp_port)"
run_mode "raw-pure" "none" 1 "$(free_tcp_port)"
# multiplex=on 只影响 TCP 逻辑流复用；UoT 按协议仍新建独立会话，不能被
# 静默塞进 mux 流（mux 只有 TCP Open）。
run_mode "stream-mux" "stream" 0 "$(free_tcp_port)" 1

echo "PASS sudoku UoT：raw/legacy/stream/poll/ws + 纯数独下行 + multiplex=on，" \
     "IPv4/域名目标 32/1200/8192B 回程一致，回包地址正确，帧边界保持"
