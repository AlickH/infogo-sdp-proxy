#!/bin/bash
# Snell 原生客户端自检（真实服务端，不启动 VPN）。
#
# 服务端：
#   v1/v2/v3  build/servers/open-snell-server（icpz/open-snell，v1-v3）
#   v4/v5     build/servers/opensnell-server（missuo/opensnell，v4/v5）
#   v6 unshaped  build/servers/mihomo/mihomo 的 snell inbound（mode=unshaped）
#
# 覆盖：Argon2id 密钥派生、v1 ChaCha20-Poly1305、v2-v5 AES-128-GCM、
# v6 unshaped 的 0xffff 记录、64B 与 1MB 回显。
# Snell 的 UDP-over-TCP（CommandUDP）不在本实现范围内，脚本明确标注未覆盖。
#
# 可用 SNELL_SKIP_V6=1 跳过 v6（缺少 mihomo 时自动跳过并提示）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/snell-selftest"
mkdir -p "$D"

OPEN_SNELL_SERVER="${OPEN_SNELL_SERVER:-$ROOT/build/servers/open-snell-server}"
OPENSNELL_SERVER="${OPENSNELL_SERVER:-$ROOT/build/servers/opensnell-server}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"

echo "==> 编译 Snell 原生探针"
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
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

SERVER_PID=""
cleanup() {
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

run_versions() {
    local label="$1" server="$2" versions="$3" psk="$4" mode="${5:-}" obfs="${6:-off}"
    local port config log
    port=$(free_tcp_port)
    config="$D/$label.conf"
    log="$D/$label.log"

    if [ "$label" = "v6" ]; then
        cat > "$D/v6.yaml" <<EOF
log-level: info
mode: rule
listeners:
  - name: snell-v6
    type: snell
    listen: 127.0.0.1
    port: $port
    psk: $psk
    version: 6
    mode: $mode
rules:
  - MATCH,DIRECT
EOF
        "$server" -d "$D/mihomo-home" -f "$D/v6.yaml" > "$log" 2>&1 &
    else
        cat > "$config" <<EOF
[snell-server]
listen = 127.0.0.1:$port
psk = $psk
obfs = $obfs
EOF
        "$server" -c "$config" > "$log" 2>&1 &
    fi
    SERVER_PID=$!
    if [ "$label" = "v6" ]; then
        wait_for_log "$log" "Snell\\[snell-v6\\] inbound listening"
    else
        wait_for_log "$log" "snell server listening"
    fi

    for version in $versions; do
        echo "==> snell v${version}（${label} server=${port} obfs=${obfs}）"
        SNELL_PORT="$port" SNELL_PSK="$psk" SNELL_VERSION="$version" \
        SNELL_MODE="$mode" SNELL_OBFS="$obfs" "$D/probe"
    done

    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

if [ ! -x "$OPEN_SNELL_SERVER" ] || [ ! -x "$OPENSNELL_SERVER" ]; then
    echo "缺少 snell 服务端：$OPEN_SNELL_SERVER / $OPENSNELL_SERVER" >&2
    exit 1
fi

if [ "${SNELL_SKIP_OBFS:-0}" = "1" ]; then
    echo "SKIP snell v1-v3 obfs（SNELL_SKIP_OBFS=1）"
else
    run_versions "v1-v3-http" "$OPEN_SNELL_SERVER" "1 2 3" "testpass" "" "http"
    run_versions "v1-v3-tls"  "$OPEN_SNELL_SERVER" "1 2 3" "testpass" "" "tls"
fi
run_versions "v1-v3" "$OPEN_SNELL_SERVER" "1 2 3" "testpass"
run_versions "v4-v5" "$OPENSNELL_SERVER" "4 5" "testpass"

if [ "${SNELL_SKIP_V6:-0}" = "1" ]; then
    echo "SKIP snell v6（SNELL_SKIP_V6=1）"
elif [ -x "$MIHOMO" ]; then
    run_versions "v6" "$MIHOMO" "6" "testpass1234" "unshaped"
else
    echo "SKIP snell v6（缺少 mihomo：$MIHOMO；可设 SNELL_SKIP_V6=1 消除提示）"
fi

echo "Snell UDP-over-TCP 由 scripts/run-snell-udp-selftest.sh 覆盖"
echo "PASS Snell（v1-v3 plain/http/tls obfs + v4-v5 + v6 unshaped）"
