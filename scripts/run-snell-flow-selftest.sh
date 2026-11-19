#!/bin/bash
# Snell 大流量 / 半关闭 / obfs 回归：真实 mihomo snell inbound（v1-v6，v6 unshaped；v1-v5 × simple-obfs http/tls）+ 本机 TCP echo。
#
# 与 run-snell-native-selftest.sh 的区别：那边是「小包 + 1MB 顺序回显」；
# 这里专门压大流量（默认 8MB，可与 64KB 组合）并验证半关闭：
#   客户端并发发完 → finishSend → 服务端把回显发完再关闭 → 客户端收到全部字节
#   且看到 EOF，证明大流量下没有死锁、尾部数据没丢、半关闭语义正确。
#
# 依赖 build/servers/mihomo/mihomo；可用 MIHOMO=... 指定别的二进制。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/snell-flow"
mkdir -p "$D/mihomo-home"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }
FLOW_BYTES="${SNELL_FLOW_BYTES:-8388608}"
HALFCLOSE_BYTES="${SNELL_HALFCLOSE_BYTES:-65536}"

echo "==> 编译 Snell 探针"
cat > "$D/bridge.h" <<'EOF'
#import "HysteriaQUICC.h"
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
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
EOF
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal -D SHADOWTLS_DISABLED -D RESTLS_JLS_DISABLED \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Snell/SnellCrypto.swift ne/Proxy/Snell/SnellDialer.swift \
    Tools/NativeSelfTestSupport.swift Tools/SnellNativeSelfTest.swift \
    -framework Foundation -framework Network -framework CryptoKit -framework Security \
    -o "$D/probe"

free_tcp_port() {
    python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

PSK="snell-flow-psk-0123456789"
VERSIONS="${SNELL_VERSIONS:-1 2 3 4 5 6}"

SERVER_PID=""
cleanup() {
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
}
trap cleanup EXIT

run_version() {
    local version="$1"
    local port config log mode modeArg
    port=$(free_tcp_port)
    config="$D/v$version.yaml"
    log="$D/mihomo-v$version.log"
    mode=""
    modeArg=""
    if [ "$version" = "6" ]; then
        mode="unshaped"
        modeArg="    mode: unshaped"
    fi
    cat > "$config" <<EOF
log-level: info
mode: rule
listeners:
  - name: snell-v$version
    type: snell
    listen: 127.0.0.1
    port: $port
    psk: $PSK
    version: $version
$modeArg
rules:
  - MATCH,DIRECT
EOF
    echo "==> 启动 mihomo snell v$version inbound :$port"
    "$MIHOMO" -d "$D/mihomo-home" -f "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 300); do
        grep -q "Snell\[snell-v$version\] inbound listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q "Snell\[snell-v$version\] inbound listening" "$log" \
        || { echo "mihomo v$version 启动失败"; cat "$log"; exit 1; }

    echo "==> v$version 大流量 + 半关闭（$FLOW_BYTES 字节）"
    SNELL_PORT="$port" SNELL_PSK="$PSK" SNELL_VERSION="$version" SNELL_MODE="$mode" \
        SNELL_FLOW_SIZE="$FLOW_BYTES" "$D/probe"
    echo "==> v$version 小载荷 + 半关闭（$HALFCLOSE_BYTES 字节）"
    SNELL_PORT="$port" SNELL_PSK="$PSK" SNELL_VERSION="$version" SNELL_MODE="$mode" \
        SNELL_FLOW_SIZE="$HALFCLOSE_BYTES" "$D/probe"

    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

for version in $VERSIONS; do
    run_version "$version"
done

# ── simple-obfs / modes 覆盖 ──────────────────────────────────────────
# Snell v1–v5 支持 simple-obfs（http / tls）；v6 用 PSK 派生流量整形替代 obfs，
# 只支持 mode=unshaped（mihomo 还有 default/unsafe-raw，本实现明确拒绝）。
# 这里对 v1–v5 × {http, tls} 各跑一次 64KB 回显，再做一次 obfs 不匹配负向。
run_obfs() {
    local version="$1" obfs="$2" port="$3"
    local config="$D/obfs-v$version-$obfs.yaml" log="$D/obfs-v$version-$obfs.log"
    cat > "$config" <<EOF
log-level: info
mode: rule
listeners:
  - name: snell-obfs
    type: snell
    listen: 127.0.0.1
    port: $port
    psk: $PSK
    version: $version
    obfs-opts:
      mode: $obfs
      host: bing.com
rules:
  - MATCH,DIRECT
EOF
    "$MIHOMO" -d "$D/mihomo-home" -f "$config" > "$log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 1 300); do
        grep -q "Snell\[snell-obfs\] inbound listening" "$log" 2>/dev/null && break
        sleep 0.05
    done
    grep -q "Snell\[snell-obfs\] inbound listening" "$log" \
        || { echo "mihomo v$version obfs=$obfs 启动失败"; cat "$log"; exit 1; }
    echo "==> snell v$version obfs=${obfs}（64KB 回显）"
    SNELL_PORT="$port" SNELL_PSK="$PSK" SNELL_VERSION="$version" \
        SNELL_OBFS="$obfs" SNELL_OBFS_HOST=bing.com \
        SNELL_FLOW_SIZE=65536 "$D/probe"
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

for version in 1 2 3 4 5; do
    for obfs in http tls; do
        run_obfs "$version" "$obfs" "$(free_tcp_port)"
    done
done

# 负向：服务端 obfs=tls、客户端按 http 连，必须明确失败（不能静默直通）。
NEG_PORT="$(free_tcp_port)"
NEG_CONFIG="$D/obfs-negative.yaml"
cat > "$NEG_CONFIG" <<EOF
log-level: info
mode: rule
listeners:
  - name: snell-obfs
    type: snell
    listen: 127.0.0.1
    port: $NEG_PORT
    psk: $PSK
    version: 4
    obfs-opts:
      mode: tls
      host: bing.com
rules:
  - MATCH,DIRECT
EOF
"$MIHOMO" -d "$D/mihomo-home" -f "$NEG_CONFIG" > "$D/obfs-negative.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 300); do
    grep -q "Snell\[snell-obfs\] inbound listening" "$D/obfs-negative.log" 2>/dev/null && break
    sleep 0.05
done
if SNELL_PORT="$NEG_PORT" SNELL_PSK="$PSK" SNELL_VERSION=4 SNELL_OBFS=http \
    SNELL_OBFS_HOST=bing.com SNELL_FLOW_SIZE=65536 "$D/probe" > "$D/obfs-negative-probe.log" 2>&1; then
    echo "FAIL snell obfs 不匹配竟然打通了"; cat "$D/obfs-negative-probe.log"; exit 1
fi
grep -q "FAIL" "$D/obfs-negative-probe.log" \
    || { echo "FAIL snell obfs 负向没有明确报错"; cat "$D/obfs-negative-probe.log"; exit 1; }
echo "PASS snell obfs 不匹配明确失败"
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

echo
echo "PASS Snell 大流量/半关闭回归（v$VERSIONS × $FLOW_BYTES + $HALFCLOSE_BYTES 字节，mihomo snell inbound）"
echo "PASS Snell obfs（v1–v5 × http/tls 64KB 回显 + 不匹配负向）+ v6 unshaped"
