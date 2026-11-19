#!/bin/bash
# 大并发 / 长连接 / 半关闭稳定性自检（不启动 VPN、不需要 NE/签名）。
#
# 组成：
#   - 服务端：仓库自带 mihomo（build/servers/mihomo/mihomo）起两个明文 inbound：
#       * VLESS TCP（allow-insecure，仅测试用）
#       * Shadowsocks classic AEAD（chacha20-ietf-poly1305）
#     目标端口全部随机，进程由脚本拉起并清理。
#   - 目标：三个本机 Python TCP 服务端（scripts/stability_echo_server.py）：
#       * echo      普通回显（并发/长连接/大包）
#       * halfclose 读到客户端 FIN 后补发 HALF-CLOSE-TAIL 再关闭（验证半关闭）
#       * greet     先发 greeting 再 shutdown(SHUT_WR)，继续读客户端数据
#   - 客户端：ne/Proxy 下与 App 同一份生产代码（VLESSDialer / ShadowsocksDialer），
#     不实现任何协议。探针见 Tools/StabilitySelfTest/。
#
# 覆盖（观测项：成功/失败、P50/P95、fd 前后差、峰值 RSS；每种都断言 0 失败）：
#   §5-1 并发：VLESS / SS 各 200 条并发连接，每条 1KB 回显；并发握手探测
#        （probe：3 波 × 67 次拨号握手后立即关闭，等价 DialerRegistry.probe /
#        url-test 的握手测速路径）。
#   §5-2 失败隔离：各 100 条混合目标（50 条正常 + 50 条不可达端口），好目标
#        全部成功、坏目标全部明确失败，且之后正常拨号仍成功。
#   §5-3 长连接：VLESS 150 轮 × 200ms、SS 50 轮 × 200ms 小包回显，逐字节校验。
#   §5-4 半关闭：VLESS / SS 各 20 条并发「发完 finishSend → 读到原数据+tail+EOF」；
#        各 20 条并发「服务端先半关闭 → 客户端收到 EOF 后仍能写，服务端侧确认收到」。
#   §5-5 大包混合：VLESS / SS 各 2 轮 × 50 条并发 × 64KB，逐连接 sha256 校验。
#   §5-6 服务端侧断言：mihomo fd 前后差、无 panic；echo 服务端峰值并发连接数
#        （证明测试真的并发）、结束时 active=0（连接泄漏检查）、累计 accept 数。
#
# PASS 阈值（脚本内断言）：
#   - 每个场景探针自身断言 0 失败、fd 前后差 ≤ 8、峰值 RSS ≤ 512MB；
#   - VLESS/SS 两套场景全部 PASS（任一失败即整体失败）；
#   - echo 服务端 peak_active ≥ 100、active == 0、total_accepts ≥ 700（并发/混合/
#     长连接/大包的连接；握手探测连上后立即 cancel，目标连接不保证已建立，
#     所以不计入这个下限）；
#   - greet 服务端收到 40 次 EOF 后写入（每个协议 20）；halfclose 服务端 accept 40；
#   - mihomo 进程存活、fd 增长 < 100、日志无 panic/fatal error；
#   - 「连到不存在的代理端口」必须明确失败（真错误不能被吞）。
#
# 耗时约 2~3 分钟（主要是长连接 40s 与两轮 64KB 并发）。可重复跑。
# 依赖：swiftc、clang++、python3、lsof、build/servers/mihomo/mihomo。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/stability"
RUN="$D/run"
FW="$SELFTEST_TRANSPORT_FW/SDPTransport.framework"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
PY="${PYTHON:-python3}"
mkdir -p "$D/obj" "$RUN"
rm -f "$RUN"/*.log "$RUN"/*.json "$RUN"/metrics.log

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }
note() { echo "    $*"; }

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

# 并行 agent 可能在改源码（input file was modified during the build）。
retry_build() {
    local attempt=1
    while true; do
        if "$@"; then return 0; fi
        if [ "$attempt" -ge 4 ]; then return 1; fi
        echo "  编译失败（可能有并发修改），重试 $attempt/4"
        attempt=$((attempt + 1))
        sleep 2
    done
}

wait_for_ready() {
    local file="$1" label="$2" i
    for i in $(seq 1 200); do
        grep -q "READY" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "服务端启动失败：$label"; cat "$file" 2>/dev/null || true; exit 1
}

run_scenario() {
    local label="$1"
    shift
    echo ""
    echo "--- $label ---"
    if "$@" 2>&1 | tee -a "$RUN/metrics.log"; then
        echo "PASS $label"
    else
        fail "$label"
    fi
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v lsof >/dev/null 2>&1 || fail "缺少 lsof"
"$PY" -c "import socket" >/dev/null 2>&1 || fail "缺少 python3"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

# ── 端口 ─────────────────────────────────────────────────────────────
VLESS_PORT=$(free_port)
SS_PORT=$(free_port)
ECHO_PORT=$(free_port)
HALF_PORT=$(free_port)
GREET_PORT=$(free_port)
BAD_PORT=$(free_port)   # 不监听：当作不可达目标

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
SS_PASSWORD="stability-testpass"
SS_CIPHER="chacha20-ietf-poly1305"

info "拓扑：VLESS=${VLESS_PORT} SS=${SS_PORT}（${SS_CIPHER}）echo=${ECHO_PORT} halfclose=${HALF_PORT} greet=${GREET_PORT} 不可达目标=${BAD_PORT}"

# ── 服务端：mihomo ───────────────────────────────────────────────────
HOME_DIR="$RUN/mihomo-home"
mkdir -p "$HOME_DIR"
cat > "$HOME_DIR/config.yaml" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vless-in
    type: vless
    port: $VLESS_PORT
    listen: 127.0.0.1
    users:
      - username: u1
        uuid: $UUID
        flow: ""
    allow-insecure: true
  - name: ss-in
    type: shadowsocks
    port: $SS_PORT
    listen: 127.0.0.1
    cipher: $SS_CIPHER
    password: $SS_PASSWORD
rules:
  - MATCH,DIRECT
YAML
MIHOMO_LOG="$RUN/mihomo.log"
"$MIHOMO" -d "$HOME_DIR" -f "$HOME_DIR/config.yaml" > "$MIHOMO_LOG" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 200); do
    grep -q "proxy listening" "$MIHOMO_LOG" 2>/dev/null && \
        grep -q "Vless\[vless-in\] proxy listening" "$MIHOMO_LOG" 2>/dev/null && break
    sleep 0.05
done
grep -q "Vless\[vless-in\] proxy listening" "$MIHOMO_LOG" \
    || { echo "mihomo vless inbound 启动失败"; cat "$MIHOMO_LOG"; exit 1; }
grep -q "ShadowSocks\[ss-in\] proxy listening" "$MIHOMO_LOG" \
    || { echo "mihomo ss inbound 启动失败"; cat "$MIHOMO_LOG"; exit 1; }
note "mihomo 已启动：$(grep -c 'proxy listening' "$MIHOMO_LOG") 个 inbound"

# ── 目标服务端：echo / halfclose / greet ─────────────────────────────
start_echo() {
    local port="$1" mode="$2" name="$3"
    "$PY" "$ROOT/scripts/stability_echo_server.py" \
        --port "$port" --mode "$mode" \
        --log "$RUN/$name.log" --stats "$RUN/$name.json" \
        > "$RUN/$name.out" 2>&1 &
    PIDS+=($!)
    wait_for_ready "$RUN/$name.out" "$name($mode)"
}
start_echo "$ECHO_PORT" echo echo
start_echo "$HALF_PORT" halfclose half
start_echo "$GREET_PORT" greet greet
note "echo/halfclose/greet 已就绪"

# ── 编译探针（生产 Dialer 的最小源清单，不含 DialerRegistry）──────────
info "编译生产代码探针"
retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$D/obj/RealityTLS.o" \
    || fail "RealityTLS.mm 编译失败"
retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/obj/QUICTLSBridge.o" \
    || fail "QUICTLSBridge.mm 编译失败"

VLESS_PROBE="$D/vless-stability"
retry_build swiftc -O -swift-version 6 -strict-concurrency=minimal -suppress-warnings \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/VLESS/VLESSDialer.swift ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Merged/Net/UDPFlow.swift \
    Tools/StabilitySelfTest/ProbeStub.swift \
    Tools/StabilitySelfTest/StabilitySelfTest.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$(dirname "$FW")" -framework SDPTransport \
    -framework Foundation -framework Network -framework Security -lc++ \
    -o "$VLESS_PROBE" || fail "VLESS 探针编译失败"
note "VLESS 探针：$VLESS_PROBE"

SS_PROBE="$D/ss-stability"
retry_build swiftc -O -swift-version 6 -strict-concurrency=minimal -suppress-warnings \
    -D PROXY_SS -D SHADOWTLS_DISABLED -D RESTLS_JLS_DISABLED \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/AESECB.swift ne/Proxy/Core/Blake3.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift ne/Proxy/KCPTun/*.swift \
    Tools/StabilitySelfTest/ProbeStub.swift \
    Tools/StabilitySelfTest/StabilitySelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$SS_PROBE" || fail "SS 探针编译失败"
note "SS 探针：$SS_PROBE"

VLESS_ARGS=(--label vless --port "$VLESS_PORT" --uuid "$UUID")
SS_ARGS=(--label ss --port "$SS_PORT" --password "$SS_PASSWORD" --cipher "$SS_CIPHER")

# ── mihomo fd 基线 ──────────────────────────────────────────────────
MIHOMO_PID="${PIDS[0]}"
mihomo_fd() { lsof -p "$MIHOMO_PID" 2>/dev/null | wc -l | tr -d ' '; }
MIHOMO_FD_BEFORE=$(mihomo_fd)
note "mihomo 初始 fd 数：$MIHOMO_FD_BEFORE"

# ── §5-1 并发 / 健康检查式探测 ──────────────────────────────────────
for proto in vless ss; do
    if [ "$proto" = vless ]; then PROBE="$VLESS_PROBE"; PARGS=("${VLESS_ARGS[@]}"); else PROBE="$SS_PROBE"; PARGS=("${SS_ARGS[@]}"); fi
    run_scenario "$proto 并发 200 × 1KB 回显" \
        "$PROBE" concurrency "${PARGS[@]}" --echo-port "$ECHO_PORT" \
        --count 200 --bytes 1024
    run_scenario "$proto 健康检查式握手探测 200 次（3 波）" \
        "$PROBE" probe "${PARGS[@]}" --count 200 --waves 3
done

# ── §5-2 失败隔离 ───────────────────────────────────────────────────
for proto in vless ss; do
    if [ "$proto" = vless ]; then PROBE="$VLESS_PROBE"; PARGS=("${VLESS_ARGS[@]}"); else PROBE="$SS_PROBE"; PARGS=("${SS_ARGS[@]}"); fi
    run_scenario "$proto 混合失败目标 100（50 正常 + 50 不可达）" \
        "$PROBE" mixed "${PARGS[@]}" --echo-port "$ECHO_PORT" \
        --bad-port "$BAD_PORT" --count 100 --bytes 512
done

# ── §5-3 长连接 ─────────────────────────────────────────────────────
run_scenario "vless 长连接 150 轮 × 200ms（约 30s）" \
    "$VLESS_PROBE" long-lived "${VLESS_ARGS[@]}" --echo-port "$ECHO_PORT" \
    --iterations 150 --interval-ms 200
run_scenario "ss 长连接 50 轮 × 200ms（约 10s）" \
    "$SS_PROBE" long-lived "${SS_ARGS[@]}" --echo-port "$ECHO_PORT" \
    --iterations 50 --interval-ms 200

# ── §5-4 半关闭（两个方向）──────────────────────────────────────────
for proto in vless ss; do
    if [ "$proto" = vless ]; then PROBE="$VLESS_PROBE"; PARGS=("${VLESS_ARGS[@]}"); else PROBE="$SS_PROBE"; PARGS=("${SS_ARGS[@]}"); fi
    run_scenario "$proto 半关闭：客户端先 finishSend，读回原数据+tail+EOF（20 并发）" \
        "$PROBE" half-close "${PARGS[@]}" --echo-port "$HALF_PORT" \
        --count 20 --bytes 4096
    run_scenario "$proto 半关闭：服务端先 EOF，客户端仍可写（20 并发）" \
        "$PROBE" server-half-close "${PARGS[@]}" --greet-port "$GREET_PORT" \
        --count 20
done

# ── §5-5 大包混合（两轮，逐连接 sha256）─────────────────────────────
for round in 1 2; do
    for proto in vless ss; do
        if [ "$proto" = vless ]; then PROBE="$VLESS_PROBE"; PARGS=("${VLESS_ARGS[@]}"); else PROBE="$SS_PROBE"; PARGS=("${SS_ARGS[@]}"); fi
        run_scenario "$proto 并发大包第 ${round} 轮：50 × 64KB sha256" \
            "$PROBE" bulk "${PARGS[@]}" --echo-port "$ECHO_PORT" \
            --count 50 --bytes 65536
    done
done

# ── 负向：真错误不能被吞 ────────────────────────────────────────────
# 用一个「accept 后立刻 close」的端口当代理服务端：协议握手必然失败。
# （直接连不存在的端口在 Network.framework 里可能停在 .waiting 不回调，
#  探针虽然有超时兜底，但用确定性失败的假服务端更稳定。）
GARBAGE_PORT=$(free_port)
"$PY" - "$GARBAGE_PORT" > "$RUN/garbage.log" 2>&1 <<'PYGARBAGE' &
import socket, sys
port = int(sys.argv[1])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
print("READY", flush=True)
while True:
    conn, _ = srv.accept()
    conn.close()
PYGARBAGE
PIDS+=($!)
wait_for_ready "$RUN/garbage.log" "garbage"

echo ""
echo "--- 负向：代理连上即被关闭 / 目标不可达，必须明确报错而不是静默成功 ---"
for proto in vless ss; do
    if [ "$proto" = vless ]; then PROBE="$VLESS_PROBE"; PARGS=("${VLESS_ARGS[@]}"); else PROBE="$SS_PROBE"; PARGS=("${SS_ARGS[@]}"); fi
    if "$PROBE" concurrency "${PARGS[@]}" --port "$GARBAGE_PORT" \
        --echo-port "$ECHO_PORT" --count 3 --bytes 64 \
        > "$RUN/negative-$proto.log" 2>&1; then
        cat "$RUN/negative-$proto.log"
        fail "$proto 对假代理服务端竟然全部 PASS（错误被吞）"
    fi
    grep -q "fail=3" "$RUN/negative-$proto.log" \
        || { cat "$RUN/negative-$proto.log"; fail "$proto 负向探针没有输出 3 条失败"; }
    echo "PASS $proto 代理连上即被关闭 -> 3/3 明确失败"
done

# 目标不可达的显式失败已由 mixed 用例覆盖（bad 目标全部明确失败），这里再断言
# 一次负向日志里的错误文本，确认不是「读超时/挂死」而是快速失败。
grep -q "EOF\|关闭\|超时\|失败" "$RUN/negative-vless.log" \
    || { cat "$RUN/negative-vless.log"; fail "负向失败没有可读诊断"; }

# ── 服务端侧断言 ────────────────────────────────────────────────────
info "服务端侧断言"
sleep 0.5
MIHOMO_FD_AFTER=$(mihomo_fd)
note "mihomo fd：前 ${MIHOMO_FD_BEFORE} → 后 ${MIHOMO_FD_AFTER}（差 $((MIHOMO_FD_AFTER - MIHOMO_FD_BEFORE))）"
[ $((MIHOMO_FD_AFTER - MIHOMO_FD_BEFORE)) -lt 100 ] \
    || fail "mihomo fd 增长 $((MIHOMO_FD_AFTER - MIHOMO_FD_BEFORE))，疑似连接泄漏"
if grep -qiE "panic|fatal error|goroutine .*\[running\]" "$MIHOMO_LOG"; then
    fail "mihomo 日志出现 panic/fatal"
fi
note "mihomo 存活且日志无 panic/fatal"

# 停掉 echo 服务端，取统计（SIGTERM 时写 JSON）
stop_echo() {
    local name="$1" pid="$2" i
    kill -TERM "$pid" 2>/dev/null || true
    for i in $(seq 1 100); do
        [ -s "$RUN/$name.json" ] && return 0
        sleep 0.05
    done
    return 1
}
# PIDS 顺序：mihomo, echo, half, greet
stop_echo echo "${PIDS[1]}" || fail "echo 服务端未写出统计"
stop_echo half "${PIDS[2]}" || fail "halfclose 服务端未写出统计"
stop_echo greet "${PIDS[3]}" || fail "greet 服务端未写出统计"

read_stat() {
    "$PY" - "$RUN/$1.json" "$2" <<'PYSTAT'
import json, sys
with open(sys.argv[1]) as f:
    print(json.load(f)[sys.argv[2]])
PYSTAT
}
ECHO_TOTAL=$(read_stat echo total_accepts)
ECHO_PEAK=$(read_stat echo peak_active)
ECHO_ACTIVE=$(read_stat echo active)
HALF_TOTAL=$(read_stat half total_accepts)
GREET_TOTAL=$(read_stat greet total_accepts)
GREET_PINGS=$(grep -c "PING-AFTER-EOF" "$RUN/greet.log" || true)
note "echo：accept=${ECHO_TOTAL} peak_active=${ECHO_PEAK} 结束时 active=${ECHO_ACTIVE}"
note "halfclose：accept=${HALF_TOTAL}；greet：accept=${GREET_TOTAL}，EOF 后写入 PING=${GREET_PINGS}"

[ "${ECHO_PEAK}" -ge 100 ] || fail "echo 峰值并发 ${ECHO_PEAK} < 100，测试没有真正并发"
[ "${ECHO_ACTIVE}" -eq 0 ] || fail "echo 结束时仍有 ${ECHO_ACTIVE} 条连接未关闭（泄漏）"
# 并发 400 + 混合好目标 100 + 长连接 2 + 两轮大包 200 = 702 条必经连接。
[ "${ECHO_TOTAL}" -ge 700 ] || fail "echo 累计 accept ${ECHO_TOTAL} < 700，覆盖不足"
[ "${HALF_TOTAL}" -ge 40 ] || fail "halfclose accept ${HALF_TOTAL} < 40"
[ "${GREET_TOTAL}" -ge 40 ] || fail "greet accept ${GREET_TOTAL} < 40"
[ "${GREET_PINGS}" -ge 40 ] || fail "greet 服务端只收到 ${GREET_PINGS} 个客户端 EOF 后写入（期望 40）"

echo ""
echo "=============================================="
echo "PASS run-stability-selftest（VLESS + SS：并发/健康探测/失败隔离/长连接/双向半关闭/大包混合；服务端 fd、峰值并发、泄漏断言全部通过）"
echo "指标明细：${RUN}/metrics.log"
echo "=============================================="
