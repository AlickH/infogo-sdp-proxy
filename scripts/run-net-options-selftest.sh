#!/bin/bash
# 节点级网络选项（mihomo BasicOption：interface-name / tfo / mptcp /
# routing-mark / ip-version）的真实端到端自检。
#
# 组成：
#   1. 参数级断言（probe --unit）：解析、拒绝清单、ip-version 族解析、
#      NWParameters.requiredInterface 真的被设置、各协议 supports() 结论；
#   2. 真实 E2E：本机 mihomo inbound（socks5 IPv4/IPv6、http、trojan TLS）
#      + 本机 TCP echo（127.0.0.1 / ::1 / 主网卡 IPv4），64 与 1200 字节回显；
#      DIRECT 出口直连同一 echo；
#   3. 负向：不存在的网卡、存在但不在当前路径的网卡、族冲突、非法/不支持
#      取值，全部按「明确报错」断言；
#   4. 默认（不配置任何选项）路径回归：DIRECT / socks5 / http / trojan
#      全部走一遍。
#
# 依赖：build/servers/mihomo/mihomo（仓库内），python3，openssl。
# 可重复跑；端口全部动态分配。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/net-options"
mkdir -p "$D"
PY="${PYTHON:-python3}"
MIHOMO="${MIHOMO_BIN:-$ROOT/build/servers/mihomo/mihomo}"
PROBE="$D/net-options-selftest"

if [ ! -x "$MIHOMO" ]; then
    echo "需要 mihomo：MIHOMO_BIN=/path/to/mihomo $0（仓库内默认 build/servers/mihomo/mihomo）"
    exit 2
fi

# ── 编译探针（真实生产源码，不链接 NE/hev）────────────────────────────
echo "==> 编译网络选项自检探针"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -I ne/Proxy/Reality -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -I ne/Proxy/Reality -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
# 说明：这里显式列出源码，与 run-trojan-transport-selftest.sh 的
# TrojanDialer 依赖一致（TrojanDialer 的 ws/grpc/h2 传输层会牵出这些文件）；
# 额外加入 DirectEgress / SOCKS5Dialer / HTTPProxyDialer 与本探针。
swiftc -swift-version 5 -O -suppress-warnings -parse-as-library \
    -D SHADOWTLS_DISABLED \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    -I ne/Proxy/Reality -I ne/Proxy -I ne/Proxy/SwiftQUIC -F "$FW" \
    ne/Merged/Core/EngineProtocol.swift \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Merged/Core/Diag.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/Blake3.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VMess/VMessCrypto.swift ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift ne/Proxy/SSRDialer.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Trojan/TrojanDialer.swift ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/HTTPProxyDialer.swift ne/Proxy/SOCKS5Dialer.swift \
    ne/Merged/Net/DirectEgress.swift \
    "$D/RealityTLS.o" "$D/QUICTLSBridge.o" Tools/NetOptionsSelfTest.swift \
    -framework SDPTransport -framework Network -framework NetworkExtension \
    -framework SystemConfiguration -framework Security -framework Foundation \
    -lc++ -o "$PROBE"

# ── 环境：主网卡自动探测 ──────────────────────────────────────────────
free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

# 主网卡：优先默认路由的接口；默认路由被隧道占用时取第一块有 IPv4 的 en*。
detect_primary_interface() {
    local default_if=""
    default_if="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')" || true
    case "$default_if" in
        en*) [ -n "$(ipconfig getifaddr "$default_if" 2>/dev/null || true)" ] && {
            echo "$default_if"; return 0; } ;;
    esac
    for iface in $(ifconfig -l | tr ' ' '\n' | grep '^en'); do
        if [ -n "$(ipconfig getifaddr "$iface" 2>/dev/null || true)" ]; then
            echo "$iface"; return 0
        fi
    done
    return 1
}

PRIMARY_IF="$(detect_primary_interface)" || {
    echo "FAIL 找不到主物理网卡（en* 且带 IPv4）"; exit 1; }
LAN_IP="$(ipconfig getifaddr "$PRIMARY_IF")"
echo "==> 主网卡 $PRIMARY_IF $LAN_IP"

# ── 本机 echo（IPv4 0.0.0.0 + IPv6 ::1）────────────────────────────────
ECHO4_PORT="$(free_port)"
ECHO6_PORT="$(free_port)"
cat > "$D/echo.py" <<'PYECHO'
import socket
import sys
import threading

v4_port = int(sys.argv[1])
v6_port = int(sys.argv[2])

def relay(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()

def serve(sock):
    while True:
        client, _ = sock.accept()
        threading.Thread(target=relay, args=(client,), daemon=True).start()

v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
v4.bind(("0.0.0.0", v4_port))
v4.listen(64)
threading.Thread(target=serve, args=(v4,), daemon=True).start()

v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
v6.bind(("::1", v6_port))
v6.listen(64)
threading.Thread(target=serve, args=(v6,), daemon=True).start()

print("READY", flush=True)
threading.Event().wait()
PYECHO
"$PY" "$D/echo.py" "$ECHO4_PORT" "$ECHO6_PORT" > "$D/echo.log" 2>&1 &
ECHO_PID=$!
for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || { echo "FAIL echo 启动失败"; cat "$D/echo.log"; exit 1; }
echo "==> echo IPv4 *:$ECHO4_PORT  IPv6 [::1]:$ECHO6_PORT"

# ── TLS 证书（trojan inbound）─────────────────────────────────────────
CERT="$D/cert.pem"; KEY="$D/key.pem"
if [ ! -f "$CERT" ] || [ ! -f "$KEY" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi

# ── mihomo：socks5(127.0.0.1 / ::1 / 主网卡) + http(主网卡) + trojan(主网卡 TLS)
SOCKS4_PORT="$(free_port)"
SOCKS6_PORT="$(free_port)"
SOCKS_LAN_PORT="$(free_port)"
HTTP_LAN_PORT="$(free_port)"
TROJAN_LAN_PORT="$(free_port)"

cat > "$D/mihomo.yaml" <<MIHOMO
log-level: warning
mode: direct
listeners:
  - name: socks4
    type: socks
    listen: 127.0.0.1
    port: $SOCKS4_PORT
    users:
      - username: test
        password: testpass
  - name: socks6
    type: socks
    listen: "::1"
    port: $SOCKS6_PORT
    users:
      - username: test
        password: testpass
  - name: socks_lan
    type: socks
    listen: $LAN_IP
    port: $SOCKS_LAN_PORT
    users:
      - username: test
        password: testpass
  - name: http_lan
    type: http
    listen: $LAN_IP
    port: $HTTP_LAN_PORT
    users:
      - username: test
        password: testpass
  - name: trojan_lan
    type: trojan
    listen: $LAN_IP
    port: $TROJAN_LAN_PORT
    users:
      - username: test
        password: testpass
    certificate: $CERT
    private-key: $KEY
rules:
  - MATCH,DIRECT
MIHOMO

MIHOMO_PID=""
cleanup() {
    [ -n "$MIHOMO_PID" ] && kill "$MIHOMO_PID" 2>/dev/null || true
    kill "$ECHO_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

"$MIHOMO" -d "$D" -f "$D/mihomo.yaml" > "$D/mihomo.log" 2>&1 &
MIHOMO_PID=$!
wait_port() {
    local host="$1" port="$2"
    for _ in $(seq 1 200); do
        "$PY" - "$host" "$port" <<'PYWAIT' && return 0
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.2)
    s.close()
except OSError:
    sys.exit(1)
PYWAIT
        if ! kill -0 "$MIHOMO_PID" 2>/dev/null; then
            echo "FAIL mihomo 退出："; cat "$D/mihomo.log"; exit 1
        fi
        sleep 0.05
    done
    echo "FAIL mihomo 端口未就绪 $host:$port"; cat "$D/mihomo.log"; exit 1
}
wait_port 127.0.0.1 "$SOCKS4_PORT"
wait_port ::1 "$SOCKS6_PORT"
wait_port "$LAN_IP" "$SOCKS_LAN_PORT"
wait_port "$LAN_IP" "$HTTP_LAN_PORT"
wait_port "$LAN_IP" "$TROJAN_LAN_PORT"
echo "==> mihomo 就绪：socks4=127.0.0.1:$SOCKS4_PORT socks6=[::1]:$SOCKS6_PORT" \
     "socks_lan=$LAN_IP:$SOCKS_LAN_PORT http_lan=$LAN_IP:$HTTP_LAN_PORT" \
     "trojan_lan=$LAN_IP:$TROJAN_LAN_PORT"

# ── 1. 参数级断言 ─────────────────────────────────────────────────────
echo
echo "==> 1. 参数级断言（解析 / 拒绝清单 / requiredInterface / supports）"
"$PROBE" --unit

# ── 2. E2E 场景 ───────────────────────────────────────────────────────
SOCKS_AUTH=(--config username=test --config password=testpass)
HTTP_AUTH=(--config username=test --config password=testpass)
TROJAN_AUTH=(--config password=testpass --skip-cert-verify)
DIRECT=(direct --target "$LAN_IP:$ECHO4_PORT")
TARGET4=(--target "$LAN_IP:$ECHO4_PORT")
TARGET6=(--target "[::1]:$ECHO6_PORT")

echo
echo "==> 2a. DIRECT 默认（不配置任何选项，主网卡自动探测）"
"$PROBE" "${DIRECT[@]}" --bytes 64
"$PROBE" "${DIRECT[@]}" --bytes 1200
"$PROBE" direct --target "127.0.0.1:$ECHO4_PORT" --bytes 1200

echo "==> 2b. DIRECT interface-name=主网卡（真实绑定 + 64/1200B）"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 --config interface-name="$PRIMARY_IF"
"$PROBE" direct "${TARGET4[@]}" --bytes 1200 --config interface-name="$PRIMARY_IF"
echo "==> 2c. DIRECT interface-name 负向（不存在 / 存在但不在当前路径）"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config interface-name=en4242 --expect-fail --expect-error "不存在"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config interface-name=lo0 --expect-fail --expect-error "不在当前网络路径"

echo "==> 2d. DIRECT ip-version 正负向（IPv4 / IPv6 / prefer / 族冲突）"
"$PROBE" direct "${TARGET4[@]}" --bytes 1200 --config ip-version=ipv4
"$PROBE" direct "${TARGET4[@]}" --bytes 64 --config ip-version=ipv4-prefer
"$PROBE" direct "${TARGET6[@]}" --bytes 1200 --config ip-version=ipv6
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config ip-version=ipv6 --expect-fail --expect-error "冲突"
"$PROBE" direct "${TARGET6[@]}" --bytes 64 \
    --config ip-version=ipv4 --expect-fail --expect-error "冲突"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config ip-version=ipv4only --expect-fail --expect-error "非法"
echo "==> 2e. DIRECT 组合：interface-name + ip-version"
"$PROBE" direct "${TARGET4[@]}" --bytes 1200 \
    --config interface-name="$PRIMARY_IF" --config ip-version=ipv4

echo "==> 2f. DIRECT tfo / mptcp / routing-mark 明确拒绝"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config tfo=true --expect-fail --expect-error "tfo=true 未实现"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config mptcp=true --expect-fail --expect-error "mptcp=true 未实现"
"$PROBE" direct "${TARGET4[@]}" --bytes 64 \
    --config routing-mark=123 --expect-fail --expect-error "不支持"

echo "==> 2g. SOCKS5（TCP 代理）默认 + interface-name + ip-version"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config interface-name="$PRIMARY_IF"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config ip-version=ipv4
echo "==> 2h. SOCKS5 负向（族冲突 / 网卡不存在 / 不在路径 / 非法选项）"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config ip-version=ipv6 \
    --expect-fail --expect-error "冲突"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config interface-name=en4242 \
    --expect-fail --expect-error "不存在"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config interface-name=lo0 \
    --expect-fail --expect-error "不在当前网络路径"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config tfo=true \
    --expect-fail --expect-error "tfo=true 未实现"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config mptcp=true \
    --expect-fail --expect-error "mptcp=true 未实现"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "$LAN_IP:$SOCKS_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config routing-mark=123 \
    --expect-fail --expect-error "不支持"

echo "==> 2i. SOCKS5 域名 + ip-version（localhost 解析族）"
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "localhost:$SOCKS4_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config ip-version=ipv4
"$PROBE" socks5 "${SOCKS_AUTH[@]}" --server "[::1]:$SOCKS6_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config ip-version=ipv6

echo "==> 2j. HTTP 代理（TCP）默认 + interface-name + ip-version"
"$PROBE" http "${HTTP_AUTH[@]}" --server "$LAN_IP:$HTTP_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64
"$PROBE" http "${HTTP_AUTH[@]}" --server "$LAN_IP:$HTTP_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200
"$PROBE" http "${HTTP_AUTH[@]}" --server "$LAN_IP:$HTTP_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config interface-name="$PRIMARY_IF"
"$PROBE" http "${HTTP_AUTH[@]}" --server "$LAN_IP:$HTTP_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config ip-version=ipv6 \
    --expect-fail --expect-error "冲突"

echo "==> 2k. Trojan（TLS 代理）默认 + interface-name + ip-version"
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config interface-name="$PRIMARY_IF"
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 1200 --config ip-version=ipv4
echo "==> 2l. Trojan 负向"
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config ip-version=ipv6 \
    --expect-fail --expect-error "冲突"
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config tfo=true \
    --expect-fail --expect-error "tfo=true 未实现"
"$PROBE" trojan "${TROJAN_AUTH[@]}" --server "$LAN_IP:$TROJAN_LAN_PORT" \
    "${TARGET4[@]}" --bytes 64 --config routing-mark=123 \
    --expect-fail --expect-error "不支持"

# ── 3. 平台证据（为什么 tfo / mptcp 是明确拒绝而不是静默忽略）───────────
echo
echo "==> 3. 平台证据"
echo "-- 本项目 entitlements 里的 Multipath Networking Entitlement："
if grep -q "com.apple.developer.networking.multipath" \
        ne/FlameNE.entitlements macapp/Flame.entitlements 2>/dev/null; then
    echo "   存在（与下面的实测结论不一致，请复查）"
else
    echo "   不存在 → NWParameters.multipathServiceType 不能真正启用 MPTCP"
fi
echo "-- sysctl：MPTCP / TFO 内核开关"
sysctl net.inet.mptcp.enable net.inet.tcp.fastopen 2>/dev/null || true
echo "-- netstat MPTCP 尝试计数（设置 multipathServiceType=.handover 的连接不会增加它）："
netstat -s 2>/dev/null | grep -i "MPTCP attempt" || true

echo
echo "PASS 网络选项 E2E（interface-name / ip-version 生效；tfo/mptcp/routing-mark 明确拒绝；默认路径回归）"
