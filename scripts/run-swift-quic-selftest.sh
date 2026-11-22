#!/bin/bash
# SwiftQUIC 自检：本机 aioquic 回显服务端，真实 QUIC 1-RTT 握手 +
# 双向流 1KB/64KB + DATAGRAM 回显 + NewReno/Brutal 吞吐对比。
# 可选 LOSS=1 通过 UDP 丢包代理验证重传与 Brutal 固定速率。
#
#   QUIC_PYTHON=/path/to/python3（需装 aioquic，默认 python3）
#   LOSS=1 DROP=0.05 DELAY=5 ./scripts/run-swift-quic-selftest.sh
#   BENCH_BYTES=1048576 BRUTAL_TX=50000000 ./scripts/run-swift-quic-selftest.sh
#
# 不启动 VPN。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/swift-quic-selftest"
mkdir -p "$D"
PY="${QUIC_PYTHON:-python3}"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"

if ! "$PY" -c 'import aioquic' 2>/dev/null; then
    echo "缺少 aioquic：$PY -m pip install aioquic（或设置 QUIC_PYTHON）" >&2
    exit 2
fi
if [ ! -f "$FW/SDPTransport" ]; then
    echo "缺少 SDPTransport：$FW" >&2
    exit 1
fi

free_udp_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

if [ ! -f "$D/cert.pem" ] || [ ! -f "$D/key.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$D/key.pem" -out "$D/cert.pem" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi

echo "==> 编译 SwiftQUIC 探针"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"

cat > "$D/bridge.h" <<'H'
#import "QUICTLSBridge.h"
H

xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift \
    ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
    ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift \
    ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift \
    ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift \
    ne/Proxy/SwiftQUIC/QUICStream.swift \
    Tools/SwiftQUICSelfTest.swift \
    "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport \
    -framework Foundation -framework Network -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$D/probe"

SERVER_PID=""
PROXY_PID=""
REJECT_PID=""
KEYUPDATE_PID=""
MIGRATION_PID=""
DENY_PID=""
cleanup() {
    [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null || true
    [ -n "$REJECT_PID" ] && kill "$REJECT_PID" 2>/dev/null || true
    [ -n "$KEYUPDATE_PID" ] && kill "$KEYUPDATE_PID" 2>/dev/null || true
    [ -n "$MIGRATION_PID" ] && kill "$MIGRATION_PID" 2>/dev/null || true
    [ -n "$DENY_PID" ] && kill "$DENY_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

SERVER_PORT=$(free_udp_port)
RETRY_ARGS=""
if [ "${RETRY:-0}" = "1" ]; then RETRY_ARGS="--retry"; fi
"$PY" Tools/SwiftQUICEchoServer/echo_server.py \
    --host 127.0.0.1 --port "$SERVER_PORT" \
    --cert "$D/cert.pem" --key "$D/key.pem" --qlog "$D/server-qlog.json" $RETRY_ARGS \
    > "$D/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
    grep -q READY "$D/server.log" 2>/dev/null && break
    sleep 0.05
done
if ! grep -q READY "$D/server.log" 2>/dev/null; then
    echo "aioquic 服务端启动失败"; cat "$D/server.log"; exit 1
fi

TEST_PORT="$SERVER_PORT"
if [ "${LOSS:-0}" = "1" ]; then
    PROXY_PORT=$(free_udp_port)
    "$PY" Tools/SwiftQUICEchoServer/udp_loss_proxy.py \
        --listen "127.0.0.1:$PROXY_PORT" \
        --server "127.0.0.1:$SERVER_PORT" \
        --drop "${DROP:-0.05}" --delay "${DELAY:-2}" \
        > "$D/proxy.log" 2>&1 &
    PROXY_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$D/proxy.log" 2>/dev/null && break
        sleep 0.05
    done
    TEST_PORT="$PROXY_PORT"
    echo "==> 丢包注入：drop=${DROP:-0.05} delay=${DELAY:-2}ms"
fi

QLOG="$D/qlog.jsonl"
rm -f "$QLOG"
# DATAGRAM 不可靠，丢包注入下默认跳过逐字节回显断言。
DATAGRAM_DEFAULT=1
if [ "${LOSS:-0}" = "1" ]; then DATAGRAM_DEFAULT=0; fi
echo "==> 连接 127.0.0.1:$TEST_PORT"
QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$TEST_PORT" \
QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
QUIC_TEST_DATAGRAM="${DATAGRAM:-$DATAGRAM_DEFAULT}" \
QUIC_QLOG="$QLOG" \
    "$D/probe"

if ! grep -q "SNI localhost" "$D/server.log"; then
    echo "FAIL 服务端没有看到 SNI localhost（客户端未发送 serverName）"
    grep "SNI " "$D/server.log" || true
    exit 1
fi
echo "PASS SNI 线上观测: $(grep "SNI " "$D/server.log" | head -1)"

if [ -f "$QLOG" ]; then
    "$PY" - "$QLOG" <<'PY'
import json, sys
counts = {}
metrics = {}
with open(sys.argv[1]) as f:
    for line in f:
        try: e = json.loads(line)
        except Exception: continue
        counts[e.get("name", "?")] = counts.get(e.get("name", "?"), 0) + 1
        if e.get("name") == "recovery:metrics_updated":
            metrics = e.get("data", {})
print("QLOG events:", dict(sorted(counts.items())))
if metrics:
    print("QLOG last metrics: srtt=%.1fms cwnd=%s inflight=%s" % (
        metrics.get("smoothed_rtt", 0), metrics.get("congestion_window"),
        metrics.get("bytes_in_flight")))
PY
fi

# 拥塞控制对比：同一 aioquic 服务端、同一载荷，先 NewReno 再 Brutal。
# Brutal 默认 20 Mbit/s（2.39 MiB/s）固定速率，明显低于本机回环的
# NewReno 吞吐，并接近配置速率。
BENCH_BYTES="${BENCH_BYTES:-2097152}"
BRUTAL_TX="${BRUTAL_TX:-20000000}"
# 从 qlog 计算「客户端实际发送流数据的速率」。应用层吞吐在丢包下会被
# 对端（aioquic NewReno）的恢复速度拖慢，不能用来判断 Brutal 的固定速率。
analyze_send_rate() {
    local cc="$1"
    local target_bps="$2"
    "$PY" - "$D/qlog-bench-$cc.jsonl" "$cc" "$target_bps" <<'PY'
import json, sys
qlog, cc, target_bps = sys.argv[1], sys.argv[2], float(sys.argv[3])
target = target_bps / 8  # 字节/秒
first = last = None
stream_bytes = 0
for line in open(qlog):
    event = json.loads(line)
    if event.get("name") != "transport:packet_sent":
        continue
    size = 0
    for frame in event["data"].get("frames", []):
        if frame.startswith("stream("):
            size += int(frame[7:-1].split(",")[2])
    if size:
        if first is None:
            first = event["time"]
        last = event["time"]
        stream_bytes += size
duration = (last - first) / 1000 if first is not None else 0
rate = stream_bytes / duration if duration > 0 else 0
print("SENDRATE cc=%s stream_bytes=%d duration=%.3fs rate=%.2fMiB/s target=%.2fMiB/s" % (
    cc, stream_bytes, duration, rate / 1048576, target / 1048576))
if cc == "brutal" and target > 0 and duration > 0:
    if rate < 0.7 * target:
        raise SystemExit("FAIL Brutal 发送速率 %.2fMiB/s 低于固定速率的 70%%" % (rate / 1048576))
    if rate > 1.6 * target:
        raise SystemExit("FAIL Brutal 发送速率 %.2fMiB/s 超过固定速率的 1.6 倍" % (rate / 1048576))
PY
}
run_bench() {
    local name="$1"
    local target_bps="$2"
    shift 2
    local qlog="$D/qlog-bench-$name.jsonl"
    rm -f "$qlog"
    echo "==> 吞吐基准 cc=$name"
    env "$@" \
        QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$TEST_PORT" \
        QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
        QUIC_TEST_BENCH=1 QUIC_TEST_BENCH_BYTES="$BENCH_BYTES" \
        QUIC_QLOG="$qlog" \
        "$D/probe"
    analyze_send_rate "$name" "$target_bps"
}

if [ "${BENCH:-1}" != "1" ]; then
    :
elif [ "${LOSS:-0}" = "1" ]; then
    # 丢包注入下只验证 Brutal：发送速率应保持固定，且必须确实出现丢包。
    BENCH_BYTES="${LOSS_BENCH_BYTES:-1048576}"
    run_bench brutal "$BRUTAL_TX" \
        QUIC_TEST_CC=brutal QUIC_TEST_TX_RATE="$BRUTAL_TX" \
        QUIC_TEST_REQUIRE_LOSS=1
else
    run_bench newreno 0 QUIC_TEST_CC=newreno
    run_bench brutal "$BRUTAL_TX" QUIC_TEST_CC=brutal QUIC_TEST_TX_RATE="$BRUTAL_TX"

    echo "==> 吞吐基准 cc=bbr"
    BBR_QLOG="$D/qlog-bench-bbr.jsonl"
    rm -f "$BBR_QLOG"
    QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$TEST_PORT" \
        QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
        QUIC_TEST_BENCH=1 QUIC_TEST_BENCH_BYTES="$BENCH_BYTES" \
        QUIC_TEST_CC=bbr QUIC_QLOG="$BBR_QLOG" \
        "$D/probe"
    "$PY" - "$BBR_QLOG" <<'PY'
import json, sys
first = last = None
stream_bytes = 0
for line in open(sys.argv[1]):
    event = json.loads(line)
    if event.get("name") != "transport:packet_sent":
        continue
    size = sum(int(f[7:-1].split(",")[2]) for f in event["data"].get("frames", [])
               if f.startswith("stream("))
    if size:
        if first is None:
            first = event["time"]
        last = event["time"]
        stream_bytes += size
if first is None or last is None or last <= first:
    raise SystemExit("FAIL BBR 没有发送数据")
duration = (last - first) / 1000  # qlog time 是 Unix 毫秒
rate = stream_bytes / duration if duration > 0 else 0
print("  BBR 发送速率 %.2f MiB/s" % (rate / 1048576))
if rate < 5 * 1048576:
    raise SystemExit("FAIL BBR 发送速率低于 5MiB/s")
PY
fi
# 0-RTT / 会话恢复：accept 用主服务端（会签发 ticket），reject 另起一个
# 恢复会话但拒绝 0-RTT 的服务端。
if [ "${EARLY:-1}" = "1" ]; then
    run_early() {
        local mode="$1"
        local test_port="$2"
        local cache_dir="$D/session-cache-$mode"
        rm -rf "$cache_dir"
        echo "==> 0-RTT $mode"
        QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$test_port" \
        QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
        QUIC_TEST_EARLY="$mode" QUIC_TEST_EARLY_CACHE_DIR="$cache_dir" \
            "$D/probe"
    }
    run_early accept "$TEST_PORT"

    REJECT_PORT=$(free_udp_port)
    "$PY" Tools/SwiftQUICEchoServer/echo_server.py \
        --host 127.0.0.1 --port "$REJECT_PORT" \
        --cert "$D/cert.pem" --key "$D/key.pem" --reject-early-data \
        > "$D/server-reject.log" 2>&1 &
    REJECT_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$D/server-reject.log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q READY "$D/server-reject.log" 2>/dev/null; then
        echo "aioquic reject 服务端启动失败"; cat "$D/server-reject.log"; exit 1
    fi
    run_early reject "$REJECT_PORT"
fi

# Key Update：服务端在回显 32 KB 后主动发起一次，客户端再主动发起一次。
if [ "${KEYUPDATE:-1}" = "1" ]; then
    KU_PORT=$(free_udp_port)
    "$PY" Tools/SwiftQUICEchoServer/echo_server.py \
        --host 127.0.0.1 --port "$KU_PORT" \
        --cert "$D/cert.pem" --key "$D/key.pem" \
        --key-update-after-bytes 32768 \
        > "$D/server-keyupdate.log" 2>&1 &
    KEYUPDATE_PID=$!
    for _ in $(seq 1 100); do
        grep -q READY "$D/server-keyupdate.log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q READY "$D/server-keyupdate.log" 2>/dev/null; then
        echo "aioquic key update 服务端启动失败"; cat "$D/server-keyupdate.log"; exit 1
    fi
    echo "==> Key Update"
    QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$KU_PORT" \
    QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
    QUIC_TEST_KEYUPDATE=1 \
        "$D/probe"
    grep -q "KEYUPDATE requested" "$D/server-keyupdate.log" || {
        echo "服务端没有发起 Key Update"; cat "$D/server-keyupdate.log"; exit 1
    }
fi

# 连接迁移：换一个新的本地源端口，PATH_CHALLENGE 验证后切换并用新 CID；
# 另一个服务端设置 disable_active_migration，客户端必须拒绝迁移。
start_test_server() {
    local log="$1"
    shift
    "$PY" Tools/SwiftQUICEchoServer/echo_server.py \
        --host 127.0.0.1 --port "$1" \
        --cert "$D/cert.pem" --key "$D/key.pem" "${@:2}" \
        > "$log" 2>&1 &
    echo $!
}
if [ "${MIGRATION:-1}" = "1" ]; then
    MIG_PORT=$(free_udp_port)
    MIGRATION_PID=$(start_test_server "$D/server-migration.log" "$MIG_PORT")
    for _ in $(seq 1 100); do
        grep -q READY "$D/server-migration.log" 2>/dev/null && break
        sleep 0.05
    done
    echo "==> 连接迁移"
    QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$MIG_PORT" \
    QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
    QUIC_TEST_MIGRATION=allow \
        "$D/probe"
    grep -q "MIGRATION new client path" "$D/server-migration.log" || {
        echo "服务端没有观察到新路径"; cat "$D/server-migration.log"; exit 1
    }

    DENY_PORT=$(free_udp_port)
    DENY_PID=$(start_test_server "$D/server-deny-migration.log" "$DENY_PORT" \
        --disable-migration)
    for _ in $(seq 1 100); do
        grep -q READY "$D/server-deny-migration.log" 2>/dev/null && break
        sleep 0.05
    done
    echo "==> disable_active_migration"
    QUIC_TEST_HOST=127.0.0.1 QUIC_TEST_PORT="$DENY_PORT" \
    QUIC_TEST_ALPN="${ALPN:-echo}" QUIC_TEST_SNI="${SNI:-localhost}" \
    QUIC_TEST_MIGRATION=deny \
        "$D/probe"
fi
echo "==> OK"
