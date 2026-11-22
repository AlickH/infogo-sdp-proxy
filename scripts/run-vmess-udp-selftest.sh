#!/bin/bash
# VMess UDP 自检：mihomo vmess inbound + 本机 UDP echo（不启动 VPN）。
#
# 组成：
#   - 服务端：仓库自带 mihomo（build/servers/mihomo/mihomo），两个 vmess
#     inbound（plain tcp / ws+grpc），用户同一个，alterId=8（AEAD 客户端也能用）。
#   - 目标：本机 Python UDP echo（127.0.0.1 与 ::1 同端口，域名目标解析到哪个
#     地址族都能回复）。
#   - 客户端：ne/Proxy 下与 App 同一份 VMessDialer，取 udpTransport 连发两条
#     数据报，逐字节比对回包并检查回包地址/端口。
#
# 覆盖：
#   1) CommandUDP（cmd=0x02，mihomo 默认的 vmess UDP 形态）：
#      tcp 与 ws 传输 × alterId=0 AEAD / alterId>0 旧认证 / cipher=none。
#   2) xudp（`xudp: true` → CommandMux cmd=0x03 + mux.cool XUDP 关联）：
#      同样的传输与认证组合。
#   3) 每种组合跑 IPv4 目标（127.0.0.1）与域名目标（localhost），
#      32 / 1200 / 8192B。
#   4) 旧认证握手向量回归（`--vector`）。
#
# TCP 回归（tcp/ws/grpc × alterId 0/8）由 scripts/run-vmess-selftest.sh 单独跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/vmess-udp"
mkdir -p "$D"

# JLS.swift（VMessDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
# 本探针不跑 JLS，但生产代码编译/链接需要这份桥与符号（与 run-jls-vmess 一致）。
FW="$SELFTEST_TRANSPORT_FW"
cat > "$D/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"


MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 1; }
PY="${PYTHON:-python3}"

free_tcp_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
free_udp_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

echo "==> 编译 VMess UDP 探针"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header "$D/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/SSRDialer.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/RestlsSelfTestStub.swift \
    Tools/VMessSelfTest/main.swift \
    "$D/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -framework CryptoKit \
    -Xlinker -rpath -Xlinker "$FW" -lc++ \
    -o "$D/vmess-udp-selftest"

echo "==> 旧认证握手向量（回归）"
"$D/vmess-udp-selftest" --vector
echo "==> supports() 接受/拒绝语义"
"$D/vmess-udp-selftest" --variants

UDP_PORT=$(free_udp_port)
"$PY" - "$UDP_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket
import sys

port = int(sys.argv[1])
socks = []
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s4.bind(("127.0.0.1", port))
socks.append(s4)
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(("::1", port))
    socks.append(s6)
except OSError:
    pass
print("READY", flush=True)

import select
while True:
    readable, _, _ = select.select(socks, [], [])
    for s in readable:
        data, addr = s.recvfrom(65535)
        s.sendto(data, addr)
PYECHO
ECHO_PID=$!
SERVER_PID=""
cleanup() {
    kill "$ECHO_PID" 2>/dev/null || true
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT
for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || { echo "UDP echo 启动失败"; cat "$D/echo.log"; exit 1; }

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
VMESS_PORT=$(free_tcp_port)
VMESS_WS_PORT=$(free_tcp_port)
HOME_DIR="$D/mihomo-home"
mkdir -p "$HOME_DIR"
CONFIG="$HOME_DIR/config.yaml"
cat > "$CONFIG" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vmess-tcp
    type: vmess
    port: $VMESS_PORT
    listen: 127.0.0.1
    users:
      - username: u1
        uuid: $UUID
        alterId: 8
  - name: vmess-ws
    type: vmess
    port: $VMESS_WS_PORT
    listen: 127.0.0.1
    ws-path: /vmessws
    grpc-service-name: vmessgun
    users:
      - username: u1
        uuid: $UUID
        alterId: 8
rules:
  - MATCH,DIRECT
YAML

echo "==> 启动 mihomo vmess inbound tcp:${VMESS_PORT} ws:${VMESS_WS_PORT}（UDP echo:${UDP_PORT}）"
"$MIHOMO" -d "$HOME_DIR" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 200); do
    grep -q "proxy listening" "$D/mihomo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "proxy listening" "$D/mihomo.log" \
    || { echo "mihomo 启动失败"; cat "$D/mihomo.log"; exit 1; }

# run_case <标签> <端口> <alterId> <cipher> <plain|xudp> [network] [transport]
run_case() {
    local label="$1" port="$2" alterId="$3" cipher="$4" mode="$5"
    local network="${6:-}" transport="${7:-}"
    echo "==> ${label}（mode=$mode network=${network:-tcp} alterId=${alterId} cipher=${cipher}）"
    local target
    for target in 127.0.0.1 localhost; do
        for size in 32 1200 8192; do
            "$D/vmess-udp-selftest" --udp 127.0.0.1 "$port" "$UUID" \
                "$alterId" "$cipher" "$target" "$UDP_PORT" "$size" "$mode" \
                "$network" "$transport"
        done
    done
}

# CommandUDP：mihomo 默认的 vmess UDP（请求头带目标，一个 flow 一条连接）。
run_case "CommandUDP AEAD"            "$VMESS_PORT"    0 auto              plain
run_case "CommandUDP 旧认证"          "$VMESS_PORT"    8 auto              plain
run_case "CommandUDP cipher=none"     "$VMESS_PORT"    8 none              plain
run_case "CommandUDP AEAD over ws"    "$VMESS_WS_PORT" 0 auto              plain ws /vmessws
run_case "CommandUDP 旧认证 over ws"  "$VMESS_WS_PORT" 8 auto              plain ws /vmessws

# xudp：CommandMux + mux.cool 的 XUDP 关联。
run_case "xudp AEAD"                  "$VMESS_PORT"    0 auto              xudp
run_case "xudp 旧认证"                "$VMESS_PORT"    8 auto              xudp
run_case "xudp cipher=none"           "$VMESS_PORT"    8 none              xudp
run_case "xudp AEAD over ws"          "$VMESS_WS_PORT" 0 auto              xudp ws /vmessws
run_case "xudp 旧认证 over ws"        "$VMESS_WS_PORT" 8 auto              xudp ws /vmessws

# 链式 UDP：裸 TCP base 到本节点服务器（tcp 传输）。
for mode in plain xudp; do
    for target in 127.0.0.1 localhost; do
        echo "==> 链式 UDP ${mode}（target=${target}）"
        VMESS_CHAIN=1 "$D/vmess-udp-selftest" --udp 127.0.0.1 "$VMESS_PORT" "$UUID" \
            0 auto "$target" "$UDP_PORT" 1200 "$mode" "" ""
    done
done

echo "PASS VMess UDP（CommandUDP + xudp × tcp/ws × AEAD/旧认证/none × IPv4/域名 × 32/1200/8192B；链式 UDP）"
