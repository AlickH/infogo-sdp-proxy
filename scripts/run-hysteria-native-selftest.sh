#!/bin/bash
# Hysteria2 / Hysteria v1 原生客户端自检（真实服务端，不启动 VPN）。
#
# 覆盖：
#   hy2 plain / salamander / gecko / gecko+端口跳跃：TCP 小包 + 1MB 回显、
#   UDP 回显，跳跃后同一 QUIC 连接再拨一次；
#   hy1：认证/速率协商、TCP 小包 + 1MB、UDP（DATAGRAM）；XPlus（obfs
#   密码）、wechat / wechat+obfs 头、端口跳跃（8s 一跳、跳后同连接再拨）、
#   faketcp 明确报错。
#
# 服务端二进制：
#   HYSTERIA2=/path/to/hysteria2     默认 build/servers/hysteria2
#   HYSTERIA_V1=/path/to/hysteria    默认 build/servers/hysteria-v1
# 缺失 v1 时脚本会从 build/servers/hysteria-v1-src 编译（需要 Go 1.20 工具链）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/hysteria-selftest"
mkdir -p "$D"

HYSTERIA2="${HYSTERIA2:-$ROOT/build/servers/hysteria2}"
HYSTERIA_V1="${HYSTERIA_V1:-$ROOT/build/servers/hysteria-v1}"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"

if [ ! -x "$HYSTERIA2" ]; then
    echo "缺少 hysteria2 服务端：${HYSTERIA2}（可设 HYSTERIA2=...）" >&2
    exit 1
fi
if [ ! -f "$FW/SDPTransport" ]; then
    echo "缺少 SDPTransport：$FW" >&2
    exit 1
fi

free_udp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

free_udp_range() {
    python3 - "$1" <<'PY'
import socket, sys
count = int(sys.argv[1])
# 让出服务端端口附近，避免冲突。
for base in range(20000, 45000, count):
    socks = []
    ok = True
    for offset in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", base + offset))
            socks.append(s)
        except OSError:
            ok = False
            s.close()
            break
    for s in socks:
        s.close()
    if ok:
        print(base)
        break
PY
}

if [ ! -f "$D/cert.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$D/key.pem" -out "$D/cert.pem" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi

# ── 编译探针（C 层 + Swift 拨号器 + 测试主程序）────────────────────────
echo "==> 编译 Hysteria 原生探针"
FW_HEADERS="$FW/Headers"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW_HEADERS" \
    -c ne/Proxy/Hysteria/HysteriaQUICC.mm -o "$D/HysteriaQUICC.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW_HEADERS" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"

cat > "$D/bridge.h" <<'EOF'
#import "HysteriaQUICC.h"
#import "QUICTLSBridge.h"
EOF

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
    static func unsupportedTLSModifier(_ config: [String: String],
                                       type: String) -> String? {
        for key in ["client-fingerprint", "fingerprint"] {
            let value = (config[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            return "\(type) 尚未实现 \(key)（不能静默忽略）"
        }
        return nil
    }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
EOF

xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" -I "$FW_HEADERS" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Hysteria/Hysteria2Dialer.swift ne/Proxy/Hysteria/Hysteria1Dialer.swift \
    ne/Proxy/Hysteria/Hysteria2H3.swift ne/Proxy/Hysteria/Hysteria2SwiftClient.swift \
    ne/Proxy/Hysteria/Hysteria2Realm.swift \
    ne/Proxy/Hysteria/Hysteria1SwiftClient.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    Tools/NativeSelfTestSupport.swift Tools/HysteriaNativeSelfTest.swift \
    "$D/HysteriaQUICC.o" "$D/QUICTLSBridge.o" \
    -F "$FWDIR" -framework SDPTransport -framework Foundation \
    -framework Network -framework CryptoKit -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$D/probe"

SERVER_PID=""
RELAY_PID=""
cleanup() {
    [ -n "$RELAY_PID" ] && kill "$RELAY_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

wait_for_log() {
    local file="$1" needle="$2"
    for _ in $(seq 1 300); do
        grep -q "$needle" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "服务端启动失败（等不到 $needle）"; cat "$file"; return 1
}

analyze_hy2_send_rate() {
    local label="$1"
    local qlog="$D/qlog-hy2-$label.jsonl"
    [ -f "$qlog" ] || return 0
    python3 - "$qlog" "$label" <<'PY'
import json, sys
qlog, label = sys.argv[1], sys.argv[2]
times = []
stream_bytes = 0
metrics = {}
for line in open(qlog):
    event = json.loads(line)
    if event.get("name") == "transport:packet_sent":
        size = 0
        for frame in event["data"].get("frames", []):
            if frame.startswith("stream("):
                size += int(frame[7:-1].split(",")[2])
        if size:
            times.append(event["time"])
            stream_bytes += size
    if event.get("name") == "recovery:metrics_updated":
        metrics = event["data"]
# 端口跳跃测试里两次 1MB 上传之间会刻意等待 12s，按「活跃发送时间」
# （相邻包间隔 < 0.5s 的窗口）算速率，避免把空闲算进去。
active = 0.0
for before, after in zip(times, times[1:]):
    gap = (after - before) / 1000
    if gap < 0.5:
        active += gap
duration = active
rate = stream_bytes / duration / 1048576 if duration > 0 else 0
target = 20_000_000 / 8 / 1048576  # 测试统一配 up=20 Mbps
print("SENDRATE hy2 %s stream_bytes=%d duration=%.3fs rate=%.2fMiB/s "
      "target=%.2fMiB/s cc=%s pacing=%.2fMiB/s" % (
          label, stream_bytes, duration, rate, target,
          metrics.get("cc"), (metrics.get("pacing_rate") or 0) / 1048576))
if label.endswith("ngtcp2") or "newreno" in label:
    sys.exit(0)
if metrics.get("cc") != "brutal":
    raise SystemExit("FAIL %s 没有使用 Brutal（cc=%s）" % (label, metrics.get("cc")))
if abs((metrics.get("pacing_rate") or 0) - 2_500_000) > 1000:
    raise SystemExit("FAIL %s pacing_rate=%s，期望 2500000 B/s" % (
        label, metrics.get("pacing_rate")))
if duration > 0 and (rate < 0.7 * target or rate > 1.6 * target):
    raise SystemExit("FAIL %s SENDRATE %.2fMiB/s 偏离固定速率 %.2fMiB/s" % (
        label, rate, target))
PY
}

run_hy2() {
    local label="$1" obfs="$2" obfs_password="$3" geo_min="$4" geo_max="$5"
    local ports="$6" hop="$7" hold="$8"
    local stack="${9:-swift}"
    local up="${10-${HY2_UP:-20 Mbps}}"
    local server_port
    server_port=$(free_udp_port)
    local config="$D/hy2-$label.yaml"
    local log="$D/hy2-$label.log"

    {
        echo "listen: 127.0.0.1:$server_port"
        echo "tls:"
        echo "  cert: $D/cert.pem"
        echo "  key: $D/key.pem"
        if [ -n "$obfs" ]; then
            echo "obfs:"
            echo "  type: $obfs"
            echo "  $obfs:"
            echo "    password: $obfs_password"
            if [ "$obfs" = "gecko" ]; then
                [ "$geo_min" != "0" ] && echo "    min-packet-size: $geo_min"
                [ "$geo_max" != "0" ] && echo "    max-packet-size: $geo_max"
            fi
        fi
        echo "auth:"
        echo "  type: password"
        echo "  password: hy2-selftest"
        # 配上下行带宽，让服务端用 Brutal 发送；客户端下行按
        # Hysteria-CC-RX 声明 100 Mbps，上行是 BBR v2（Brutal 发送端未实现）。
        echo "bandwidth:"
        echo "  up: 100 mbps"
        echo "  down: 100 mbps"
    } > "$config"

    "$HYSTERIA2" server -c "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    wait_for_log "$log" "server up and running"

    local probe_port="$server_port"
    local relay_base=""
    if [ -n "$ports" ]; then
        relay_base=$(free_udp_range 3)
        if [ -z "$relay_base" ]; then echo "找不到端口跳跃端口段"; exit 1; fi
        ports="$relay_base-$((relay_base + 2))"
        python3 Tools/Hy2PortRelay/udp_port_relay.py \
            --listen-ports "$ports" --target "127.0.0.1:$server_port" \
            > "$D/relay-$label.log" 2>&1 &
        RELAY_PID=$!
        wait_for_log "$D/relay-$label.log" "READY"
    fi

    echo "==> hy2 $label stack=$stack server=$server_port${ports:+ hops=$ports}"
    rm -f "$D/qlog-hy2-$label.jsonl"
    HQ_DEBUG=${HQ_DEBUG:-} \
    FLAME_SWIFT_QUIC_QLOG="$D/qlog-hy2-$label.jsonl" \
    HY_KIND=hy2 HY_SERVER=127.0.0.1 HY_PORT="$probe_port" \
    HY_AUTH=hy2-selftest HY_SNI=localhost HY_INSECURE=1 \
    HY_OBFS="$obfs" HY_OBFS_PASSWORD="$obfs_password" \
    HY_PORTS="$ports" HY_HOP="$hop" HY_HOLD="$hold" \
    HY_DOWN="100 Mbps" HY_UP="$up" HY_QUIC_STACK="$stack" \
        "$D/probe"

    grep -E "client connected|authentication" "$log" | tail -3 || true
    analyze_hy2_send_rate "$label"

    if [ -n "$RELAY_PID" ]; then
        kill "$RELAY_PID" 2>/dev/null || true
        wait "$RELAY_PID" 2>/dev/null || true
    fi
    RELAY_PID=""
    kill "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
    sleep 0.2
}

if [ "${HY_SKIP_HY2:-0}" != "1" ]; then
    run_hy2 "plain" "" "" 0 0 "" 0 0
    run_hy2 "plain-newreno" "" "" 0 0 "" 0 0 "swift" ""
    run_hy2 "salamander" "salamander" "sal-selftest" 0 0 "" 0 0
    run_hy2 "gecko" "gecko" "gecko-selftest" 512 1200 "" 0 0
    run_hy2 "gecko-hop" "gecko" "gecko-selftest" 512 1200 "x" 5 12
fi

# ── Hysteria v1 ──────────────────────────────────────────────────────────
if [ ! -x "$HYSTERIA_V1" ]; then
    SRC="$ROOT/build/servers/hysteria-v1-src"
    if [ ! -d "$SRC" ]; then
        echo "缺少 hysteria v1 源码；跳过 v1（可设 HYSTERIA_V1=...）" >&2
        exit 0
    fi
    echo "==> 编译 hysteria v1 服务端（Go 1.20 工具链）"
    # 不要设 GOSUMDB=off：Go 1.20 工具链本身要从模块代理下载并校验，
    # 关掉校验数据库会让工具链下载直接失败。源码模块已有 go.sum。
    ( cd "$SRC/app/cmd" && GOWORK=off GOTOOLCHAIN=go1.20.14 \
        go build -o "$HYSTERIA_V1" . )
fi

# run_hy1 <label> <protocol> <obfs 密码> <是否端口跳跃> <hop 秒> <hold 秒> [fast-open]
run_hy1() {
    local label="$1" protocol="$2" obfs="$3" hopping="$4" hop="$5" hold="$6"
    local fastopen="${7:-}"
    local server_port
    server_port=$(free_udp_port)
    local config="$D/hy1-$label.json"
    local log="$D/hy1-$label.log"

    {
        echo "{"
        echo "  \"listen\": \"127.0.0.1:$server_port\","
        echo "  \"protocol\": \"$protocol\","
        [ -n "$obfs" ] && echo "  \"obfs\": \"$obfs\","
        echo "  \"cert\": \"$D/cert.pem\","
        echo "  \"key\": \"$D/key.pem\","
        echo "  \"up_mbps\": 100,"
        echo "  \"down_mbps\": 100,"
        echo "  \"auth\": { \"mode\": \"password\", \"config\": { \"password\": \"hy1-selftest\" } }"
        echo "}"
    } > "$config"

    "$HYSTERIA_V1" server -c "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    wait_for_log "$log" "Server up and running"

    local ports=""
    if [ "$hopping" = "1" ]; then
        local relay_base
        relay_base=$(free_udp_range 3)
        if [ -z "$relay_base" ]; then echo "找不到端口跳跃端口段"; exit 1; fi
        ports="$relay_base-$((relay_base + 2))"
        python3 Tools/Hy2PortRelay/udp_port_relay.py \
            --listen-ports "$ports" --target "127.0.0.1:$server_port" \
            --per-port-upstream > "$D/relay-$label.log" 2>&1 &
        RELAY_PID=$!
        wait_for_log "$D/relay-$label.log" "READY"
    fi

    echo "==> hy1 $label protocol=$protocol obfs=${obfs:-none} server=$server_port${ports:+ hops=$ports}"
    HQ_DEBUG=${HQ_DEBUG:-} \
    HY_KIND=hy1 HY_SERVER=127.0.0.1 HY_PORT="$server_port" \
    HY_AUTH=hy1-selftest HY_SNI=localhost HY_INSECURE=1 \
    HY1_UP="100 Mbps" HY1_DOWN="100 Mbps" \
    HY1_PROTOCOL="$protocol" HY_OBFS="$obfs" HY1_FAST_OPEN="$fastopen" \
    HY_PORTS="$ports" HY_HOP="$hop" HY_HOLD="$hold" \
        "$D/probe"

    grep -E "Client connected|Authentication" "$log" | tail -2 || true

    if [ -n "$RELAY_PID" ]; then
        kill "$RELAY_PID" 2>/dev/null || true
        wait "$RELAY_PID" 2>/dev/null || true
    fi
    RELAY_PID=""
    kill "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
    sleep 0.2
}

# plain 不配 obfs；XPlus（obfs 密码）与 wechat 头是两套独立的混淆，可以叠加。
run_hy1 "plain" "udp" "" 0 0 0
# fast-open：请求写完就返回，首个 receive 再消费 serverResponse。
run_hy1 "plain-fastopen" "udp" "" 0 0 0 "1"
run_hy1 "xplus" "udp" "xplus" 0 0 0
run_hy1 "wechat" "wechat" "" 0 0 0
run_hy1 "wechat-xplus" "wechat" "wechat-xplus" 0 0 0
# 端口跳跃：官方 v1 默认 hop-interval=10s、最小 8s；这里 8s 一跳。
# 跳跃后再用同一条 QUIC 连接拨一次，验证迁移后仍可用。
run_hy1 "hop-xplus" "udp" "xplus" 1 8 10

# faketcp：官方 macOS 构建不存在该传输，必须明确报错（不启服务端）。
echo "==> hy1 faketcp 应明确报错"
HQ_DEBUG=${HQ_DEBUG:-} \
HY_KIND=hy1 HY_SERVER=127.0.0.1 HY_PORT=1 HY_AUTH=hy1-selftest \
HY1_PROTOCOL=faketcp HY_EXPECT_ERROR="faketcp" \
    "$D/probe"

echo "PASS Hysteria（hy2 plain/salamander/gecko/gecko-hop + hy1 plain/plain-fastopen/xplus/wechat/wechat+xplus/hop-xplus/faketcp-error）"
