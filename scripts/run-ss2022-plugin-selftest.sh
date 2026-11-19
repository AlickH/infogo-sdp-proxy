#!/bin/bash
# SS2022（2022-blake3-*）+ simple-obfs / v2ray-plugin 自检。
#
# 真实服务端：
#   - simple-obfs：mihomo shadowsocks inbound 内置的 simple-obfs 服务端
#     （simple-obfs: {enable: true, mode: http|tls}）；
#   - v2ray-plugin：官方 shadowsocks/v2ray-plugin v1.5.0 服务端（SIP003 插件，
#     websocket；mux 服务端是 v2ray-core 的 v1.mux.cool，mux=1 时按 mux 帧解析）。
#   - SS 后端统一是 mihomo 的 2022-blake3-aes-128-gcm inbound。
#
# 覆盖：obfs http / obfs tls / v2ray ws+mux / v2ray ws（mux=false）四条叠加拿
# 2022 的正向路径，各跑 64/1200/8192B 回显；负向（错误密码、插件与端口错配、
# 无插件连插件端口、obfs 模式错配）必须明确失败。
#
# 依赖：mihomo（默认 build/servers/mihomo/mihomo）、go（编译 v2ray-plugin 用；
# 可用 V2RAY_PLUGIN_BIN 指定已有二进制）、python3。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/ss2022-plugin"
mkdir -p "$D/bin" "$D/mihomo-home"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 2; }

PY=python3
"$PY" - <<'PY' || { echo "需要 python3" >&2; exit 2; }
import socket
PY

V2RAY_PLUGIN="${V2RAY_PLUGIN_BIN:-$D/bin/v2ray-plugin}"
if [ ! -x "$V2RAY_PLUGIN" ]; then
    command -v go >/dev/null || { echo "缺少 v2ray-plugin 且没有 go 可编译：V2RAY_PLUGIN_BIN=/path/to/v2ray-plugin $0" >&2; exit 2; }
    echo "==> 编译 v2ray-plugin v1.5.0（websocket + v1.mux.cool 服务端）"
    if ! GOBIN="$D/bin" go install github.com/shadowsocks/v2ray-plugin@v1.5.0; then
        echo "v2ray-plugin 编译失败（无网络时可用 V2RAY_PLUGIN_BIN 指定已有二进制）" >&2
        exit 2
    fi
fi

free_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
}

free_dual_udp_port() {
    "$PY" - <<'PY'
import socket
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.bind(("127.0.0.1", 0))
port = s4.getsockname()[1]
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
try:
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(("::1", port))
except OSError:
    s4.close(); s6.close(); raise SystemExit("no dual-stack udp port")
s4.close(); s6.close()
print(port)
PY
}

ECHO_PORT="$(free_dual_udp_port)"
SS_OBFS_HTTP_PORT="$(free_port)"
SS_OBFS_TLS_PORT="$(free_port)"
SS_PLAIN_PORT="$(free_port)"
SS_PLAIN2_PORT="$(free_port)"
V2P_MUX_PORT="$(free_port)"
V2P_PLAIN_PORT="$(free_port)"

PSK="$("$PY" - <<'PY'
import base64, os
print(base64.b64encode(os.urandom(16)).decode())
PY
)"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

wait_log() { # file marker timeout
    local file="$1" marker="$2" limit="${3:-300}"
    for _ in $(seq 1 "$limit"); do
        grep -q "$marker" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "等待 $file 出现 '$marker' 超时" >&2
    cat "$file" >&2 2>/dev/null || true
    return 1
}

echo "==> 启动本机 TCP echo（127.0.0.1:${ECHO_PORT}）"
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
print("READY", flush=True)
def h(c):
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
PY
PIDS+=("$!")
wait_log "$D/echo.log" READY 100 || { echo "echo 启动失败" >&2; exit 1; }

echo "==> 启动 mihomo 2022 inbound（obfs http / obfs tls / plain ×2）"
cat > "$D/mihomo.yaml" <<EOF
log-level: info
mode: rule
listeners:
  - name: ss2022-obfs-http
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_OBFS_HTTP_PORT
    cipher: 2022-blake3-aes-128-gcm
    password: "$PSK"
    udp: false
    simple-obfs:
      enable: true
      mode: http
  - name: ss2022-obfs-tls
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_OBFS_TLS_PORT
    cipher: 2022-blake3-aes-128-gcm
    password: "$PSK"
    udp: false
    simple-obfs:
      enable: true
      mode: tls
  - name: ss2022-plain
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_PLAIN_PORT
    cipher: 2022-blake3-aes-128-gcm
    password: "$PSK"
    udp: false
  - name: ss2022-plain2
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_PLAIN2_PORT
    cipher: 2022-blake3-aes-128-gcm
    password: "$PSK"
    udp: false
rules:
  - MATCH,DIRECT
EOF
"$MIHOMO" -d "$D/mihomo-home" -f "$D/mihomo.yaml" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
wait_log "$D/mihomo.log" "proxy listening" 300 || { echo "mihomo 启动失败" >&2; exit 1; }
[ "$(grep -c "proxy listening" "$D/mihomo.log")" -ge 4 ] \
    || { echo "mihomo 只启动了部分 inbound" >&2; cat "$D/mihomo.log" >&2; exit 1; }

echo "==> 启动 v2ray-plugin 服务端（mux 默认 :$V2P_MUX_PORT / mux=0 :${V2P_PLAIN_PORT}）"
"$V2RAY_PLUGIN" -server \
    -localAddr 127.0.0.1 -localPort "$V2P_MUX_PORT" \
    -remoteAddr 127.0.0.1 -remotePort "$SS_PLAIN2_PORT" \
    -path / -host bing.com > "$D/v2ray-mux.log" 2>&1 &
PIDS+=("$!")
"$V2RAY_PLUGIN" -server -mux 0 \
    -localAddr 127.0.0.1 -localPort "$V2P_PLAIN_PORT" \
    -remoteAddr 127.0.0.1 -remotePort "$SS_PLAIN_PORT" \
    -path / -host bing.com > "$D/v2ray-plain.log" 2>&1 &
PIDS+=("$!")
wait_log "$D/v2ray-mux.log" "started" 200 || { echo "v2ray-plugin(mux) 启动失败" >&2; exit 1; }
wait_log "$D/v2ray-plain.log" "started" 200 || { echo "v2ray-plugin(mux=0) 启动失败" >&2; exit 1; }

echo "==> 编译 SS2022 插件探针"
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
swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED -D RESTLS_JLS_DISABLED \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    Tools/SS2022PluginSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

PROBE="$D/probe"
run_case() { # label env...
    local label="$1"; shift
    echo "--- $label"
    env "$@" SIZES="${SIZES:-64,1200,8192}" CASE="$label" "$PROBE"
}

expect_fail() { # label env...
    local label="$1"; shift
    local out="$D/negative.log" rc=0
    env "$@" CASE="$label" EXPECT_FAIL=1 ECHO_PORT="$ECHO_PORT" "$PROBE" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：探针判定不符合（预期明确失败）"
        cat "$out"
        exit 1
    fi
    if ! grep -q "明确失败" "$out"; then
        echo "FAIL ${label}：没有给出明确的失败原因"
        cat "$out"
        exit 1
    fi
    echo "PASS ${label}（$(grep -o '明确失败.*' "$out" | head -1 | head -c 160)）"
}

COMMON=(SS_HOST=127.0.0.1 SS_CIPHER=2022-blake3-aes-128-gcm SS_PASSWORD="$PSK"
        ECHO_PORT="$ECHO_PORT")

echo "==> 1. simple-obfs http + SS2022"
run_case "obfs-http" "${COMMON[@]}" SS_PORT="$SS_OBFS_HTTP_PORT" \
    SS_PLUGIN=obfs OBFS_MODE=http OBFS_HOST=bing.com

echo "==> 2. simple-obfs tls + SS2022"
run_case "obfs-tls" "${COMMON[@]}" SS_PORT="$SS_OBFS_TLS_PORT" \
    SS_PLUGIN=obfs OBFS_MODE=tls OBFS_HOST=bing.com

echo "==> 3. v2ray-plugin websocket + mux + SS2022"
run_case "v2ray-mux" "${COMMON[@]}" SS_PORT="$V2P_MUX_PORT" \
    SS_PLUGIN=v2ray-plugin V2_MODE=websocket V2_HOST=bing.com V2_PATH=/ V2_MUX=true

echo "==> 4. v2ray-plugin websocket（mux=false）+ SS2022"
run_case "v2ray-no-mux" "${COMMON[@]}" SS_PORT="$V2P_PLAIN_PORT" \
    SS_PLUGIN=v2ray-plugin V2_MODE=websocket V2_HOST=bing.com V2_PATH=/ V2_MUX=false

echo "==> 负向：以下组合必须明确失败"
expect_fail "wrong-password-obfs" "${COMMON[@]}" SS_PORT="$SS_OBFS_HTTP_PORT" \
    SS_PASSWORD="AAAAAAAAAAAAAAAAAAAAAA==" SS_PLUGIN=obfs OBFS_MODE=http OBFS_HOST=bing.com
expect_fail "wrong-password-v2ray" "${COMMON[@]}" SS_PORT="$V2P_MUX_PORT" \
    SS_PASSWORD="AAAAAAAAAAAAAAAAAAAAAA==" SS_PLUGIN=v2ray-plugin V2_MODE=websocket \
    V2_HOST=bing.com V2_PATH=/ V2_MUX=true
expect_fail "obfs-mode-mismatch" "${COMMON[@]}" SS_PORT="$SS_OBFS_TLS_PORT" \
    SS_PLUGIN=obfs OBFS_MODE=http OBFS_HOST=bing.com
expect_fail "v2ray-to-plain-server" "${COMMON[@]}" SS_PORT="$SS_PLAIN_PORT" \
    SS_PLUGIN=v2ray-plugin V2_MODE=websocket V2_HOST=bing.com V2_PATH=/ V2_MUX=true
expect_fail "v2ray-to-obfs-server" "${COMMON[@]}" SS_PORT="$SS_OBFS_HTTP_PORT" \
    SS_PLUGIN=v2ray-plugin V2_MODE=websocket V2_HOST=bing.com V2_PATH=/ V2_MUX=true

echo
echo "PASS SS2022 + simple-obfs(http/tls) / v2ray-plugin(ws+mux) 叠加（64/1200/8192B 回显 + 负向）"
