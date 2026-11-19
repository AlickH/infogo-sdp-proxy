#!/bin/bash
# ShadowQuic UDP 两种承载的真实 E2E：服务端是真实 mihomo shadowquic inbound
# （build/servers/mihomo/mihomo），客户端是生产代码 ShadowQUICDialer，
# 目标是本机 UDP echo。参考协议实现：mihomo v1.19.34 transport/shadowquic。
#
# 覆盖：
#   1. DATAGRAM（CommandAssociateDatagram 0x03，mihomo 默认模式）：
#      32B/1200B 双向逐字节 + 连续两条不同尺寸保持消息边界；
#      超过协商 max_datagram_frame_size（上限+1、8192B）必须明确报错；
#      同一连接 1000 个混合尺寸报文的稳定性（DATAGRAM 不可靠：统计丢包/乱序，
#      逐条内容必须逐字节一致，丢包率阈值 2%）；
#   2. 协商上限收紧（mihomo listener max-datagram-frame-size: 1200）：
#      客户端按对端 transport parameter 计算上限，1200B 必须明确拒绝；
#   3. udp-over-stream（CommandAssociateStream 0x04）：
#      32B/1200B/8192B 双向逐字节；1000 个混合尺寸（单向流可靠：0 丢包、0 乱序）；
#   4. 负向：服务端未启用 DATAGRAM（quic 层没有 max_datagram_frame_size，
#      等价 MaxDatagramFrameSize=0）时，客户端必须立即明确失败、不挂死。
#      注：mihomo listener 把 max-datagram-frame-size: 0 归一成 1400，无法表达
#      「关闭 DATAGRAM」，所以负向用仓库自带 Tools/ShadowQUICServer（未开
#      EnableDatagrams 的最小 JLS+QUIC 服务端）。
#
# 判定 DATAGRAM 真的走了 0x03：探针 QUICSTATS 的 datagrams_sent/received > 0；
# udp-over-stream 轮次则必须为 0。协议依据见 ShadowQUICUDPTransport.swift 注释。
#
# 依赖：swiftc、clang++、python3、go、build/servers/mihomo/mihomo。
# 端口全部动态分配，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/shadowquic-datagram-selftest"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
mkdir -p "$D"

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
PIDS=()
trap cleanup EXIT

free_udp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
free_tcp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

# 带超时跑命令（负向场景必须证明「不挂死」）。
run_timeout() { # seconds cmd...
    local seconds="$1"; shift
    "$@" &
    local pid=$!
    local ticks=$((seconds * 10))
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        sleep 0.1
        i=$((i + 1))
        if [ "$i" -ge "$ticks" ]; then
            kill -9 "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            return 124
        fi
    done
    wait "$pid"
}

command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v go >/dev/null 2>&1 || fail "缺少 go"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

QUIC_PORT=$(free_udp_port)
SMALL_FRAME_PORT=$(free_udp_port)
UDP_ECHO_PORT=$(free_udp_port)
GO_QUIC_PORT=$(free_udp_port)
GO_TCP_ECHO_PORT=$(free_tcp_port)
RELAY_UPSTREAM_PORT=9

info "编译 ShadowQuic 自检探针（生产代码 + SwiftQUIC）"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
cat > "$D/bridge.h" <<'H'
#import "QUICTLSBridge.h"
H
swiftc -O -swift-version 5 -parse-as-library \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    Tools/SudokuSelfTestSupport.swift \
    ne/Proxy/SDP/SDPDialer.swift ne/Proxy/Sudoku/SudokuDialer.swift ne/Proxy/Sudoku/SudokuTunnel.swift ne/Proxy/Sudoku/SudokuMultiplex.swift \
    ne/Proxy/Sudoku/SudokuUDP.swift \
    ne/Proxy/Sudoku/SudokuEd25519.swift ne/Proxy/Mieru/MieruDialer.swift ne/Proxy/Mieru/MieruLowEntropy.swift \
    ne/Proxy/Mieru/MieruTrafficPattern.swift ne/Proxy/Mieru/MieruUDPTransport.swift ne/Proxy/Mieru/MieruPacketUnderlay.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift ne/Proxy/SwiftQUIC/QUICJLSHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    ne/Proxy/ShadowQUIC/ShadowQUICClient.swift ne/Proxy/ShadowQUIC/ShadowQUICDialer.swift \
    ne/Proxy/ShadowQUIC/ShadowQUICUDPTransport.swift \
    Tools/ShadowQUICDatagramTest.swift "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"
BIN="$D/probe"

info "编译最小 JLS 服务端（负向：未启用 DATAGRAM）"
(cd Tools/ShadowQUICServer && go build -o "$D/server" .)

# ── 本机 UDP echo ─────────────────────────────────────────────────────
python3 - "$UDP_ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
print("READY", flush=True)
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PYECHO
PIDS+=($!)
for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || fail "UDP echo 启动失败"

# ── mihomo shadowquic inbound（两个 listener：默认 1400 帧 / 收紧 1200 帧）──
HOME_DIR="$D/mihomo-home"
rm -rf "$HOME_DIR"; mkdir -p "$HOME_DIR"
CONFIG="$HOME_DIR/config.yaml"
cat > "$CONFIG" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: shadowquic-datagram
    type: shadowquic
    port: $QUIC_PORT
    listen: 127.0.0.1
    users:
      - username: alice
        password: s3cret
    jls-upstream:
      addr: 127.0.0.1:$RELAY_UPSTREAM_PORT
    max-datagram-frame-size: 1400
  - name: shadowquic-small-frame
    type: shadowquic
    port: $SMALL_FRAME_PORT
    listen: 127.0.0.1
    users:
      - username: alice
        password: s3cret
    jls-upstream:
      addr: 127.0.0.1:$RELAY_UPSTREAM_PORT
    max-datagram-frame-size: 1200
rules:
  - MATCH,DIRECT
YAML

info "启动 mihomo shadowquic inbound dgram=${QUIC_PORT} small-frame=${SMALL_FRAME_PORT}（udp echo=${UDP_ECHO_PORT}）"
"$MIHOMO" -d "$HOME_DIR" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
MIHOMO_PID=$!
PIDS+=("$MIHOMO_PID")
for port in "$QUIC_PORT" "$SMALL_FRAME_PORT"; do
    found=0
    for _ in $(seq 1 300); do
        if grep -q "proxy listening at: 127.0.0.1:$port" "$D/mihomo.log" 2>/dev/null; then
            found=1; break
        fi
        sleep 0.05
    done
    [ "$found" -eq 1 ] || { cat "$D/mihomo.log"; fail "mihomo 监听 127.0.0.1:$port 未启动"; }
done
grep -q "ShadowQuic\[shadowquic-datagram\]" "$D/mihomo.log" || fail "mihomo 没有启动 shadowquic listener"

run_probe() { # log-name env...
    local name="$1"; shift
    info "probe ${name}"
    env "$@" SQ_PORT="$QUIC_PORT" SQ_UDP_TARGET_PORT="$UDP_ECHO_PORT" \
        SQ_USER=alice SQ_PASS=s3cret "$BIN" | tee "$D/$name.log"
    grep -q "PASS shadowquic" "$D/$name.log" || fail "probe ${name} 未 PASS"
}

# ── 1. DATAGRAM 默认 listener ────────────────────────────────────────
run_probe "datagram" \
    SQ_SIZES="32,1200" SQ_BOUNDARY=1 SQ_FAIL_SIZE="8192" SQ_MULTI=3 \
    SQ_BULK_COUNT=1000 SQ_BULK_MAX=1200
grep -q "mode=datagram" "$D/datagram.log" || fail "DATAGRAM 轮次没有进入 datagram 模式"
awk '/datagrams_sent=/{ if ($0 !~ /datagrams_sent=0 /) ok=1 } END { exit ok?0:1 }' \
    "$D/datagram.log" || fail "DATAGRAM 轮次 QUIC 层没有发出任何 DATAGRAM 帧（协议路径不对）"
awk '/datagrams_received=/{ if ($0 !~ /datagrams_received=0 /) ok=1 } END { exit ok?0:1 }' \
    "$D/datagram.log" || fail "DATAGRAM 轮次 QUIC 层没有收到任何 DATAGRAM 帧"
BULK_LINE=$(grep "^BULK " "$D/datagram.log" || true)
[ -n "$BULK_LINE" ] || fail "DATAGRAM 稳定性统计缺失"
python3 - "$BULK_LINE" <<'PY'
import re, sys
line = sys.argv[1]
m = re.search(r"count=(\d+) received=(\d+) lost=(\d+)", line)
count, received, lost = map(int, m.groups())
rate = lost / count
print("DATAGRAM 稳定性：发送 %d 收到 %d 丢 %d（%.2f%%），逐条内容逐字节校验通过" % (count, received, lost, rate*100))
if rate > 0.02:
    sys.exit("FAIL DATAGRAM 丢包率 %.2f%% 超过 2%%" % (rate*100))
if received < count * 0.98:
    sys.exit("FAIL DATAGRAM 收到数量不足")
PY

# ── 2. 协商上限收紧到 1200 的 listener ───────────────────────────────
info "probe datagram-small-frame"
env SQ_SIZES="32,900" SQ_MAX_FRAME=1400 SQ_BOUNDARY=1 SQ_FAIL_SIZE="1200,8192" \
    SQ_PORT="$SMALL_FRAME_PORT" SQ_UDP_TARGET_PORT="$UDP_ECHO_PORT" \
    SQ_USER=alice SQ_PASS=s3cret "$BIN" | tee "$D/datagram-small-frame.log"
grep -q "PASS shadowquic datagram" "$D/datagram-small-frame.log" \
    || fail "small-frame DATAGRAM 轮次未 PASS"
grep -q "negotiated_max_frame_payload=1191" "$D/datagram-small-frame.log" \
    || fail "small-frame listener 的协商上限不是 1191B（max_datagram_frame_size=1200 减帧开销）"
grep -q "PASS reject size=1200B" "$D/datagram-small-frame.log" \
    || fail "1200B 超过收紧后的协商上限却没有明确拒绝"

# ── 3. udp-over-stream ──────────────────────────────────────────────
run_probe "udp-over-stream" \
    SQ_OVER_STREAM=1 SQ_SIZES="32,1200,8192" SQ_MULTI=3 \
    SQ_BULK_COUNT=1000 SQ_BULK_MAX=8192
grep -q "mode=udp-over-stream" "$D/udp-over-stream.log" || fail "stream 轮次模式标记错误"
awk '/datagrams_sent=/{ if ($0 ~ /datagrams_sent=0 /) ok=1 } END { exit ok?0:1 }' \
    "$D/udp-over-stream.log" || fail "udp-over-stream 轮次不应发送 DATAGRAM 帧"
BULK_LINE=$(grep "^BULK " "$D/udp-over-stream.log" || true)
[ -n "$BULK_LINE" ] || fail "udp-over-stream 稳定性统计缺失"
grep -q "lost=0" "$D/udp-over-stream.log" || fail "udp-over-stream 有丢包（单向流必须可靠）"

# ── 4. 负向：服务端未启用 DATAGRAM ──────────────────────────────────
info "启动未启用 DATAGRAM 的最小 JLS 服务端 quic=$GO_QUIC_PORT"
# 负向只验证 QUIC 层没有 DATAGRAM（握手后 client 应明确失败），
# 不需要它自己的 UDP echo（UDP echo 端口已被 Python echo 占用）。
"$D/server" -addr "127.0.0.1:$GO_QUIC_PORT" -echo "127.0.0.1:$GO_TCP_ECHO_PORT" \
    -user alice -pass s3cret \
    > "$D/go-server.log" 2>&1 &
GO_PID=$!
PIDS+=("$GO_PID")
for _ in $(seq 1 200); do
    grep -q READY "$D/go-server.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/go-server.log" || { cat "$D/go-server.log"; fail "最小服务端启动失败"; }

info "probe negative-datagram（必须立即失败，不允许挂死）"
NEG_EXIT=0
run_timeout 20 env SQ_EXPECT_NIL=1 SQ_DIAG=1 SQ_PORT="$GO_QUIC_PORT" \
    SQ_UDP_TARGET_PORT="$UDP_ECHO_PORT" SQ_USER=alice SQ_PASS=s3cret \
    "$BIN" > "$D/negative-datagram.log" 2>&1 || NEG_EXIT=$?
[ "$NEG_EXIT" -ne 124 ] || fail "服务端未启用 DATAGRAM 时客户端挂死（20s 超时）"
if [ "$NEG_EXIT" -ne 2 ]; then
    cat "$D/negative-datagram.log"
    fail "服务端未启用 DATAGRAM 时期望明确拒绝（退出码 2），实际 $NEG_EXIT"
fi
grep -q "EXPECTED_REJECT" "$D/negative-datagram.log" || fail "负向场景没有明确拒绝输出"
grep -q "max_datagram_frame_size=0" "$D/negative-datagram.log" \
    || fail "负向场景没有指出 max_datagram_frame_size=0"
cat "$D/negative-datagram.log"

# ── 服务端侧断言 ────────────────────────────────────────────────────
UDP_LINES=$(grep -c "\[UDP\]" "$D/mihomo.log" || true)
[ "$UDP_LINES" -gt 0 ] || { tail -30 "$D/mihomo.log"; fail "mihomo 日志没有 UDP 转发记录"; }
grep -qi "panic\|fatal error" "$D/mihomo.log" && fail "mihomo 日志出现 panic/fatal"
kill -0 "$MIHOMO_PID" 2>/dev/null || fail "mihomo 进程已退出"

echo ""
echo "mihomo UDP 转发样本："
grep "\[UDP\]" "$D/mihomo.log" | head -3
echo "各轮 QUICSTATS："
grep -h "QUICSTATS" "$D"/*.log | sed 's/^/  /'
echo ""
echo "PASS shadowquic DATAGRAM（32/1200B + 边界 + 拒绝 8192B + 1000 报文）+"
echo "     udp-over-stream（32/1200/8192B + 1000 报文）+ 无 DATAGRAM 负向 + mihomo 真实 E2E"
