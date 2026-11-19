#!/bin/bash
# mieru UDP 传输（transport: UDP，官方 PacketUnderlay wire）端到端自检。
#
# 真实链路：本仓库 MieruDialer(transport=UDP) → mihomo mieru inbound
# （transport: UDP）→ 本机 TCP/UDP echo。覆盖：
#   - TCP 回显 64/1200/8192/65536B（与 transport=TCP 对照）
#   - SOCKS5 UDP ASSOCIATE 32/1200B（同一 transport 下承载 UDP）
#   - 稳定性：长连接 100×64B + 1MB
#   - MTU 1280/1400/1500、traffic-pattern padding
#   - 端口范围（mihomo port 范围 + 客户端 port-range）
#   - 丢包/乱序：本机 UDP 故障注入代理（Tools/mieru_udp_impair.py），
#     要求数据完整且丢包阶段确实发生重传
#   - 错误配置：非法 transport/mtu/UDP+lowEntropy/port-range 明确拒绝；
#     跨 transport、端口不通快速失败
#
# 依赖缺失以非 0 退出；端口全部动态分配，可重复执行。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/mieru-udp-underlay-selftest"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
USER_NAME="mieru-udp-self"
PASSWORD="mieru-udp-self-pass"
# 纯 padding 的 traffic-pattern（padding{maxMiddle=64,maxEnd=128}）。
PADDING_PATTERN="KgUIQBCAAQ=="
SERVER_PID=""
IMPAIR_PID=""
ECHO_PID=""

require() {
    command -v "$1" >/dev/null 2>&1 || { echo "缺少依赖：$1" >&2; exit 1; }
}
require python3
require swiftc
[ -x "$MIHOMO" ] || { echo "缺少 mihomo 可执行文件：$MIHOMO" >&2; exit 1; }

mkdir -p "$D/mihomo-home"

free_udp_port() {
    python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'
}
free_tcp_port() {
    python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()'
}
free_range_start() {
    # 找一段连续 10 个可绑定的 UDP 端口作为 mihomo inbound port 范围。
    python3 - <<'PY'
import socket
for attempt in range(200):
    base = 20000 + (attempt * 10) % 30000
    socks = []
    try:
        for offset in range(10):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", base + offset))
            socks.append(s)
        print(base)
        break
    except OSError:
        continue
    finally:
        for s in socks:
            s.close()
else:
    raise SystemExit("找不到连续 10 个空闲 UDP 端口")
PY
}

cleanup() {
    [ -n "$IMPAIR_PID" ] && kill "$IMPAIR_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 构建探针
# ---------------------------------------------------------------------------
echo "==> 编译 mieru UDP underlay 探针"
swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/Core/ProxyStream.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDP/SDPDialer.swift ne/Proxy/Sudoku/SudokuDialer.swift ne/Proxy/Sudoku/SudokuTunnel.swift ne/Proxy/Sudoku/SudokuMultiplex.swift \
    ne/Proxy/Sudoku/SudokuUDP.swift ne/Proxy/Sudoku/SudokuEd25519.swift \
    ne/Proxy/Mieru/MieruDialer.swift ne/Proxy/Mieru/MieruLowEntropy.swift \
    ne/Proxy/Mieru/MieruTrafficPattern.swift ne/Proxy/Mieru/MieruUDPTransport.swift \
    ne/Proxy/Mieru/MieruPacketUnderlay.swift \
    Tools/MieruUDPUnderlaySelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/underlay-probe"

# ---------------------------------------------------------------------------
# echo 服务端（TCP + UDP）
# ---------------------------------------------------------------------------
TCP_ECHO_PORT="$(free_tcp_port)"
UDP_ECHO_PORT="$(free_udp_port)"
cat > "$D/echo.py" <<PY
import socket, threading, time
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("127.0.0.1", $UDP_ECHO_PORT))
t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("127.0.0.1", $TCP_ECHO_PORT))
t.listen(64)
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
while True: time.sleep(3600)
PY
python3 "$D/echo.py" > "$D/echo.log" 2>&1 &
ECHO_PID=$!
for _ in $(seq 1 100); do grep -q ready "$D/echo.log" 2>/dev/null && break; sleep 0.05; done
grep -q ready "$D/echo.log" || { echo "echo 服务端启动失败" >&2; cat "$D/echo.log" >&2; exit 1; }

# ---------------------------------------------------------------------------
# mihomo mieru inbound
# ---------------------------------------------------------------------------
SERVER_PORT=""
SERVER_LABEL=""
start_server() {
    local label="$1" transport="$2" port_spec="$3" pattern="${4:-}"
    SERVER_LABEL="$label"
    SERVER_PORT="$port_spec"
    local config="$D/$label.yaml" log="$D/$label.log"
    cat > "$config" <<EOF
log-level: debug
mode: rule
listeners:
  - name: mieru-in
    type: mieru
    listen: 127.0.0.1
    port: $port_spec
    transport: $transport
    users:
      $USER_NAME: "$PASSWORD"
$([ -n "$pattern" ] && echo "    traffic-pattern: \"$pattern\"")
rules:
  - MATCH,DIRECT
EOF
    "$MIHOMO" -d "$D/mihomo-home" -f "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 400); do
        grep -q "Mieru\[mieru-in\] proxy listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q "Mieru\[mieru-in\] proxy listening" "$log" 2>/dev/null; then
        echo "mihomo mieru inbound 启动失败（$label transport=$transport port=$port_spec）" >&2
        cat "$log" >&2
        exit 1
    fi
    echo "==> mihomo mieru inbound [$label] transport=$transport port=$port_spec"
}
stop_server() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

probe() {
    local phase="$1" transport="$2"
    shift 2
    env MIERU_PHASE="$phase" MIERU_TRANSPORT="$transport" \
        MIERU_USER="$USER_NAME" MIERU_PASS="$PASSWORD" \
        MIERU_TCP_TARGET_PORT="$TCP_ECHO_PORT" MIERU_UDP_TARGET_PORT="$UDP_ECHO_PORT" \
        MIERU_TIMEOUT="${MIERU_TIMEOUT:-10}" "$@" "$D/underlay-probe"
}

# 端口范围场景：server 用范围，客户端用 MIERU_PORT_RANGE。
probe_range() {
    local phase="$1" transport="$2"
    shift 2
    env MIERU_PHASE="$phase" MIERU_TRANSPORT="$transport" \
        MIERU_USER="$USER_NAME" MIERU_PASS="$PASSWORD" \
        MIERU_TCP_TARGET_PORT="$TCP_ECHO_PORT" MIERU_UDP_TARGET_PORT="$UDP_ECHO_PORT" \
        MIERU_TIMEOUT="${MIERU_TIMEOUT:-10}" "$@" "$D/underlay-probe"
}

# ---------------------------------------------------------------------------
# 1) transport=TCP 对照（同一套探针，确认 UDP 改动未破坏 TCP 承载）
# ---------------------------------------------------------------------------
TCP_PORT="$(free_tcp_port)"
start_server tcp-control TCP "$TCP_PORT"
probe matrix TCP MIERU_PORT="$TCP_PORT"
probe dialer TCP MIERU_PORT="$TCP_PORT"
probe stability TCP MIERU_PORT="$TCP_PORT"
# 跨 transport 错误场景：客户端 UDP → 服务端 TCP，必须快速失败。
probe expect-fail UDP MIERU_PORT="$TCP_PORT" MIERU_TIMEOUT=4
stop_server

# ---------------------------------------------------------------------------
# 2) transport=UDP 主场景
# ---------------------------------------------------------------------------
UDP_PORT="$(free_udp_port)"
start_server udp-main UDP "$UDP_PORT"
probe matrix UDP MIERU_PORT="$UDP_PORT"
# 生产路径：MieruDialer.connect（transport=UDP）→ MieruProxyStream。
probe dialer UDP MIERU_PORT="$UDP_PORT"
# 可重复性：同一服务端上重跑一轮 matrix。
probe matrix UDP MIERU_PORT="$UDP_PORT"
probe stability UDP MIERU_PORT="$UDP_PORT"
# 空闲保活：跨过服务端 60s idle session 清理周期后仍可收发。
probe idle UDP MIERU_PORT="$UDP_PORT" MIERU_IDLE_SECONDS=65 MIERU_TIMEOUT=15
probe errors UDP MIERU_PORT="$UDP_PORT"
# MTU 变体（客户端 MTU；服务端默认 1400，读取缓冲 1500）。
probe matrix UDP MIERU_PORT="$UDP_PORT" MIERU_MTU=1280
probe matrix UDP MIERU_PORT="$UDP_PORT" MIERU_MTU=1500
# 跨 transport 错误场景：客户端 TCP → 服务端 UDP，必须快速失败。
probe expect-fail TCP MIERU_PORT="$UDP_PORT" MIERU_TIMEOUT=4
stop_server

# ---------------------------------------------------------------------------
# 3) traffic-pattern padding（服务端/客户端都开启，验证填充收发与解码）
# ---------------------------------------------------------------------------
UDP_PAD_PORT="$(free_udp_port)"
start_server udp-padding UDP "$UDP_PAD_PORT" "$PADDING_PATTERN"
probe matrix UDP MIERU_PORT="$UDP_PAD_PORT" MIERU_TRAFFIC_PATTERN="$PADDING_PATTERN"
probe stability UDP MIERU_PORT="$UDP_PAD_PORT" MIERU_TRAFFIC_PATTERN="$PADDING_PATTERN"
stop_server

# ---------------------------------------------------------------------------
# 4) 端口范围（mihomo inbound port 范围 + 客户端 port-range）
# ---------------------------------------------------------------------------
RANGE_BASE="$(free_range_start)"
RANGE_SPEC="$RANGE_BASE-$((RANGE_BASE + 9))"
start_server udp-port-range UDP "$RANGE_SPEC"
probe_range port-range UDP MIERU_PORT_RANGE="$RANGE_SPEC"
stop_server

# ---------------------------------------------------------------------------
# 5) 丢包 / 乱序（本机 UDP 故障注入代理）
# ---------------------------------------------------------------------------
IMPAIR_PORT="$(free_udp_port)"
start_server udp-impaired UDP "$IMPAIR_PORT"
PROXY_PORT="$(free_udp_port)"
echo "==> 启动丢包代理 loss=0.15 listen=$PROXY_PORT → server=$IMPAIR_PORT"
python3 Tools/mieru_udp_impair.py --listen-port "$PROXY_PORT" --server-port "$IMPAIR_PORT" \
    --loss 0.15 --stats-file "$D/impair-loss-stats.json" > "$D/impair-loss.log" 2>&1 &
IMPAIR_PID=$!
for _ in $(seq 1 100); do grep -q ready "$D/impair-loss.log" 2>/dev/null && break; sleep 0.05; done
grep -q ready "$D/impair-loss.log" || { echo "丢包代理启动失败" >&2; cat "$D/impair-loss.log" >&2; exit 1; }
probe loss UDP MIERU_PORT="$PROXY_PORT" MIERU_TIMEOUT=20
kill -TERM "$IMPAIR_PID" 2>/dev/null || true
wait "$IMPAIR_PID" 2>/dev/null || true
IMPAIR_PID=""
python3 - "$D/impair-loss-stats.json" <<'PY'
import json, sys
stats = json.load(open(sys.argv[1], encoding="utf-8"))
if stats.get("dropped", 0) <= 0:
    raise SystemExit("丢包代理没有丢任何包（故障注入未生效）")
print(f"==> 丢包代理统计 dropped={stats['dropped']} forwarded={stats['forwarded']}")
PY

PROXY_PORT="$(free_udp_port)"
echo "==> 启动乱序代理 delay=60ms every=3 listen=$PROXY_PORT → server=$IMPAIR_PORT"
python3 Tools/mieru_udp_impair.py --listen-port "$PROXY_PORT" --server-port "$IMPAIR_PORT" \
    --delay-ms 60 --delay-every 3 --stats-file "$D/impair-reorder-stats.json" \
    > "$D/impair-reorder.log" 2>&1 &
IMPAIR_PID=$!
for _ in $(seq 1 100); do grep -q ready "$D/impair-reorder.log" 2>/dev/null && break; sleep 0.05; done
grep -q ready "$D/impair-reorder.log" || { echo "乱序代理启动失败" >&2; cat "$D/impair-reorder.log" >&2; exit 1; }
probe reorder UDP MIERU_PORT="$PROXY_PORT" MIERU_TIMEOUT=15
kill -TERM "$IMPAIR_PID" 2>/dev/null || true
wait "$IMPAIR_PID" 2>/dev/null || true
IMPAIR_PID=""
python3 - "$D/impair-reorder-stats.json" <<'PY'
import json, sys
stats = json.load(open(sys.argv[1], encoding="utf-8"))
if stats.get("delayed", 0) <= 0:
    raise SystemExit("乱序代理没有延迟任何包（故障注入未生效）")
print(f"==> 乱序代理统计 delayed={stats['delayed']}")
PY
stop_server

echo "PASS mieru UDP 传输（PacketUnderlay）全套端到端自检"
