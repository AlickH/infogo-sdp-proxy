#!/bin/bash
# WireGuard 数据面吞吐基准（本机回环）。
#
# 量的是「生产 WGEngine 的 Swift 投递 → Go 加解密/队列 → Swift 读回」这条
# 桥接 + WG 路径：客户端是 ne/Proxy/WireGuard/WGEngine.swift 的生产代码，
# 服务端是 Tools/wg-selftest-server（独立 Go 程序，内存 tun + UDP 回显）。
#
# 注意边界：这里没有 NEPacketTunnelFlow、没有分类器、不经系统路由，所以
# 数字只用于同一台机器上的 A/B，不代表产品端到端吞吐。
#
# 用法：
#   ./scripts/run-wg-bench.sh                # 默认 64B×20000 + 1200B×5000
#   ./scripts/run-wg-bench.sh 3              # 每组重复 3 次取中位数（人工看）
#   WG_BENCH_CASES='64:20000,1200:5000' ./scripts/run-wg-bench.sh
#   WG_SKIP_BUILD=1 ./scripts/run-wg-bench.sh
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/wg-bench"
mkdir -p "$D"
SERVER="$D/wg-bench-server"
PROBE="$D/wg-bench-probe"
WORK="$D/work"
mkdir -p "$WORK"
FW="$ROOT/Vendor/Tsbridge.xcframework/macos-arm64_x86_64"
[ -f "$FW/Tsbridge.framework/Tsbridge" ] || { echo "error: 缺 $FW/Tsbridge.framework（先跑 scripts/build-tsbridge.sh）"; exit 1; }

CASES="${WG_BENCH_CASES:-64:20000,1200:5000}"
# 每批投递多少个包（1 = 单包 API），以及 in-flight 窗口。
BATCH="${WG_BENCH_BATCH:-1}"
WINDOW="${WG_BENCH_WINDOW:-64}"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${PIDS[@]:-}"; do wait "$pid" 2>/dev/null || true; done
    pkill -f "wg-bench-server -config $WORK" 2>/dev/null || true
}
trap cleanup EXIT

pick_ports() {
    python3 - "$1" <<'PY'
import socket, sys
ports, socks = [], []
for _ in range(int(sys.argv[1])):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1]); socks.append(s)
print(" ".join(map(str, ports)))
PY
}

if [ "${WG_SKIP_BUILD:-0}" != "1" ]; then
    echo "==> 编译 WG 服务端（Go）"
    ( cd "$ROOT/Tools/wg-selftest-server" && GOPROXY=off GOFLAGS=-mod=mod go build -o "$SERVER" . ) \
        || { echo "error: 编译 wg-selftest-server 失败"; exit 1; }
    echo "==> 编译生产 WGEngine 基准探针（Swift）"
    xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
        "$ROOT/ne/Merged/Core/Diag.swift" \
        "$ROOT/ne/Merged/Core/EngineProtocol.swift" \
        "$ROOT/ne/Merged/Core/LatencyStore.swift" \
        "$ROOT/ne/Proxy/WireGuard/WGEngine.swift" \
        "$ROOT/ne/Proxy/WireGuard/WGProbe.swift" \
        "$ROOT/ne/Merged/Net/SourceRewriter.swift" \
        "$ROOT/Tools/WGWireguardSelfTest.swift" \
        -framework NetworkExtension -framework Foundation \
        -F "$FW" -framework Tsbridge \
        -o "$PROBE" 2>"$D/swiftc.log" \
        || { echo "error: 编译基准探针失败："; tail -20 "$D/swiftc.log"; exit 1; }
fi
[ -x "$SERVER" ] && [ -x "$PROBE" ] || { echo "error: 缺编译产物"; exit 1; }

if [ "${1:-}" = "--hotpath" ]; then
    python3 - "$WORK" "${WG_HOTPATH_COUNT:-200000}" "${WG_HOTPATH_SIZE:-64}" <<'PY'
import json, sys
work, count, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
json.dump({"count": count, "size": size}, open(work + "/hotpath.json", "w"), indent=1)
PY
    OUT=$("$PROBE" hotpath "$WORK/hotpath.json" 2>&1)
    CODE=$?
    echo "$OUT" | grep -E '^(INFO|RESULT_JSON) '
    exit $CODE
fi

read -r S_PORT E_PORT < <(pick_ports 2)
"$SERVER" -genkey >"$WORK/client-key.json"
"$SERVER" -genkey >"$WORK/server-key.json"
python3 - "$WORK" "$S_PORT" "$E_PORT" "$CASES" "$BATCH" "$WINDOW" <<'PY'
import json, sys
work, port, echo, cases = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
batch, window = int(sys.argv[5]), int(sys.argv[6])
c = json.load(open(work + "/client-key.json"))
s = json.load(open(work + "/server-key.json"))
json.dump({"impl": "standard", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "echo_port": echo, "status_file": work + "/server-status.json",
           "packet_log": work + "/server-packets.log", "run_seconds": 600},
          open(work + "/server.json", "w"), indent=1)
json.dump({"name": "bench", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": "127.0.0.1:%d" % port,
           "peerPublicKey": s["public_key"], "mtu": 1420, "persistentKeepalive": 25},
          open(work + "/client.json", "w"), indent=1)
spec_cases = []
for item in cases.split(","):
    size, count = item.split(":")
    spec_cases.append({"size": int(size), "count": int(count), "timeout_ms": 30000,
                       "batch": batch, "window": window})
json.dump({"name": "bench", "dst": "10.66.0.7", "dst_port": echo,
           "ready_timeout_ms": 5000, "cases": spec_cases},
          open(work + "/bench.json", "w"), indent=1)
PY

"$SERVER" -config "$WORK/server.json" >"$WORK/server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
    [ -s "$WORK/server-status.json" ] && break
    sleep 0.05
done
[ -s "$WORK/server-status.json" ] || { echo "error: 服务端未就绪"; tail -5 "$WORK/server.log"; exit 1; }

echo "==> 基准：cases=$CASES batch=$BATCH window=$WINDOW"
OUT=$("$PROBE" bench "$WORK/client.json" "$WORK/bench.json" 2>"$WORK/probe.err")
CODE=$?
echo "$OUT" | grep -E '^(INFO|FAIL) '
echo "$OUT" | grep '^RESULT_JSON ' | tee "$D/result.json"
echo "证据/日志：$WORK"
exit $CODE
