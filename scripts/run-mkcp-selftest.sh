#!/bin/bash
# mKCP 传输自检（VMess / VLESS 的 `network: kcp`）。
#
# 服务端（仅测试对端，不链接进 App）：
#   - build/servers/mihomo/mihomo 的 vmess inbound + `mkcp-config`：mihomo
#     v1.19.34 的 mKCP 只支持 vmess（vless inbound/outbound 都没有 mkcp），
#     所以 VMess 侧覆盖默认参数、seed、srtp header、MTU/TTI/congestion、
#     mKCP+TLS 与错误 seed/header/非 mKCP 对端负向。
#   - build/xray 的 VLESS inbound `network: kcp`：Xray 26.3 已移除 mKCP 的
#     seed/header（infra/conf/transport_internet.go 里 PrintRemovedFeatureError）。
#     注意 Xray 26.3 的明文 mKCP 默认**不再做空 seed 的 FNV-1a+XOR 混淆**，
#     旧 wire（v2ray/mihomo 客户端，包括本实现）需要用 finalmask
#     `mkcp-original` 恢复同一层混淆；脚本按此配置。VLESS 侧 E2E 因此只覆盖
#     明文 mKCP（无 seed/header，混淆层等价），seed/header 由 VMess 侧验证。
#
# 客户端：ne/Proxy 下与 App 同一份源码（VMessDialer / VLESSDialer /
# ne/Proxy/Core/MKCP.swift），编译成命令行自检程序。
#
# 覆盖：
#   1) 纯逻辑：段编解码、空 seed FNV-1a+XOR 混淆、AES-128-GCM seed 混淆、
#      header 类型、参数默认值与拒绝矩阵、supports() 接受/拒绝矩阵。
#   2) VMess + mKCP：64/1200/8192/65536B 回显逐字节一致（默认参数、
#      mtu=1200/tti=30/congestion=true/seed/srtp header、network=mkcp 别名、
#      平铺 mkcp-* 参数、mKCP+TLS、UDP over mKCP）。
#   3) 负向：错误 seed、header 不匹配、对端不是 mKCP（普通 TCP inbound）
#      必须在 ~8 秒内明确失败，不挂死。
#   4) VLESS + mKCP（Xray）：64/1200/8192/65536B、network=mkcp 别名、
#      mux over mKCP。
#   5) 稳定性：VMess / VLESS 各一条长连接「100 × 64B + 1MB」逐字节一致。
#
# 依赖：swiftc、python3、openssl、build/servers/mihomo/mihomo、build/xray。
# 缺依赖时明确非 0 退出。可用 MIHOMO=... / XRAY=... 覆盖二进制路径。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/mkcp"

mkdir -p "$WORK"

# JLS.swift（VLESS/Trojan 的 jls-opts）用 QUICTLSBridge 的 AES-256-GCM。
FW="$SELFTEST_TRANSPORT_FW"
cat > "$WORK/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$WORK/QUICTLSBridge.o"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
XRAY="${XRAY:-$ROOT/build/xray}"
PY="${PYTHON:-python3}"
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"

missing=0
for tool in "$PY" openssl swiftc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "缺少依赖：$tool" >&2
        missing=1
    fi
done
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; missing=1; }
[ -x "$XRAY" ] || { echo "缺少 Xray（VMess mKCP 之外 VLESS 侧的测试对端）：$XRAY" >&2; missing=1; }
if [ "$missing" -ne 0 ]; then
    echo "mKCP 自检缺少依赖，退出" >&2
    exit 1
fi

free_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

echo "==> 编译 mKCP 自检（真实 VMessDialer / VLESSDialer / MKCP）"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header "$WORK/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/SSRDialer.swift \
    ne/Proxy/VMess/VMessCrypto.swift ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/TransportLayer.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/MKCPSelfTest/main.swift \
    "$WORK/QUICTLSBridge.o" -F "$FW" -framework SDPTransport -framework Network -framework Security -framework Foundation \
    -Xlinker -rpath -Xlinker "$FW" -lc++ -o "$WORK/mkcp-selftest"
SELFTEST="$WORK/mkcp-selftest"

TCP_ECHO_PORT=$(free_port)
UDP_ECHO_PORT=$(free_port)
VMESS_KCP_PORT=$(free_port)
VMESS_SRTP_PORT=$(free_port)
VMESS_SEED_PORT=$(free_port)
VMESS_TLS_PORT=$(free_port)
VMESS_TCP_PORT=$(free_port)
VLESS_KCP_PORT=$(free_port)

cat > "$WORK/echo-tcp.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(64)
print("READY", flush=True)
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    client, _ = srv.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PY
"$PY" "$WORK/echo-tcp.py" "$TCP_ECHO_PORT" > "$WORK/echo-tcp.log" 2>&1 &
ECHO_TCP_PID=$!

cat > "$WORK/echo-udp.py" <<'PY'
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
print("READY", flush=True)
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PY
"$PY" "$WORK/echo-udp.py" "$UDP_ECHO_PORT" > "$WORK/echo-udp.log" 2>&1 &
ECHO_UDP_PID=$!

MIHOMO_PID=""
XRAY_PID=""
cleanup() {
    [ -n "$MIHOMO_PID" ] && kill "$MIHOMO_PID" 2>/dev/null || true
    [ -n "$XRAY_PID" ] && kill "$XRAY_PID" 2>/dev/null || true
    kill "$ECHO_TCP_PID" "$ECHO_UDP_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

wait_ready() {
    local log="$1" marker="$2"
    for _ in $(seq 1 200); do
        grep -q "$marker" "$log" 2>/dev/null && return 0
        sleep 0.05
    done
    return 1
}
wait_ready "$WORK/echo-tcp.log" READY || { echo "TCP echo 启动失败"; cat "$WORK/echo-tcp.log"; exit 1; }
wait_ready "$WORK/echo-udp.log" READY || { echo "UDP echo 启动失败"; cat "$WORK/echo-udp.log"; exit 1; }

# --- mihomo：多个 vmess inbound，各自不同 mkcp-config ---
# 证书必须放在 mihomo -d 的 home 目录下：mihomo 的 SAFE_PATHS 只允许读
# home 目录内的文件，放在 build/mkcp 会被拒绝。
MIHOMO_HOME="$WORK/mihomo-home"
mkdir -p "$MIHOMO_HOME"
echo "==> 生成服务端自签证书（仅 mKCP + TLS 用例）"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$MIHOMO_HOME/key.pem" -out "$MIHOMO_HOME/cert.pem" \
    -subj "/CN=mkcp.test" \
    -addext "subjectAltName=DNS:mkcp.test,IP:127.0.0.1" \
    > "$WORK/openssl.log" 2>&1 \
    || { echo "openssl 生成证书失败"; cat "$WORK/openssl.log"; exit 1; }
MIHOMO_CONFIG="$MIHOMO_HOME/config.yaml"
cat > "$MIHOMO_CONFIG" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vmess-mkcp-default
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_KCP_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    mkcp-config:
      enable: true
  - name: vmess-mkcp-srtp
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_SRTP_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    mkcp-config:
      enable: true
      mtu: 1200
      tti: 30
      congestion: true
      seed: mihomo-mkcp-interop
      header: srtp
  - name: vmess-mkcp-seed
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_SEED_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    mkcp-config:
      enable: true
      seed: only-seed
  - name: vmess-mkcp-tls
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_TLS_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
    mkcp-config:
      enable: true
  - name: vmess-tcp
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_TCP_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
rules:
  - MATCH,DIRECT
YAML
echo "==> 启动 mihomo：vmess mkcp inbound tcp(负向):$VMESS_TCP_PORT udp:$VMESS_KCP_PORT/srtp:$VMESS_SRTP_PORT/seed:$VMESS_SEED_PORT/tls:$VMESS_TLS_PORT"
"$MIHOMO" -d "$MIHOMO_HOME" -f "$MIHOMO_CONFIG" > "$WORK/mihomo.log" 2>&1 &
MIHOMO_PID=$!
for _ in $(seq 1 200); do
    [ "$(grep -c "proxy listening" "$WORK/mihomo.log" 2>/dev/null || true)" -ge 5 ] && break
    if ! kill -0 "$MIHOMO_PID" 2>/dev/null; then break; fi
    sleep 0.05
done
if [ "$(grep -c "proxy listening" "$WORK/mihomo.log" 2>/dev/null || true)" -lt 5 ]; then
    echo "mihomo 启动失败"; cat "$WORK/mihomo.log"; exit 1
fi

# --- Xray：VLESS inbound network=kcp ---
XRAY_CONFIG="$WORK/xray.json"
cat > "$XRAY_CONFIG" <<JSON
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": $VLESS_KCP_PORT,
      "protocol": "vless",
      "settings": {
        "clients": [ { "id": "$UUID" } ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "kcp",
        "security": "none",
        "finalmask": {
          "udp": [ { "type": "mkcp-original", "settings": {} } ]
        },
        "kcpSettings": {
          "mtu": 1350,
          "tti": 50,
          "uplinkCapacity": 5,
          "downlinkCapacity": 20,
          "congestion": false,
          "readBufferSize": 2,
          "writeBufferSize": 2
        }
      }
    }
  ],
  "outbounds": [ { "protocol": "freedom" } ]
}
JSON
echo "==> 启动 Xray：VLESS network=kcp udp:$VLESS_KCP_PORT"
"$XRAY" run -c "$XRAY_CONFIG" > "$WORK/xray.log" 2>&1 &
XRAY_PID=$!
for _ in $(seq 1 200); do
    grep -qi "started" "$WORK/xray.log" 2>/dev/null && break
    if ! kill -0 "$XRAY_PID" 2>/dev/null; then break; fi
    sleep 0.05
done
if ! kill -0 "$XRAY_PID" 2>/dev/null; then
    echo "Xray 启动失败"; cat "$WORK/xray.log"; exit 1
fi

PASS_COUNT=0
FAIL_COUNT=0
run_case() {
    local description="$1"
    shift
    local output
    if output=$("$@" 2>&1); then
        echo "$output"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "$output"
        echo "FAIL：$description"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# run_probe <description> <proto> <port> <bytes> [key=value...]
run_probe() {
    local description="$1" proto="$2" port="$3" bytes="$4"
    shift 4
    KCP_TARGET_HOST=127.0.0.1 KCP_TARGET_PORT="$TCP_ECHO_PORT" \
        run_case "$description" "$SELFTEST" probe "$proto" 127.0.0.1 "$port" \
        "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" "$bytes" "$@"
}

echo "==> 纯逻辑自检（段/混淆/参数/header/矩阵）"
run_case "unit" "$SELFTEST" unit
run_case "variants" "$SELFTEST" variants

echo "==> VMess + mKCP：默认参数（header none / 无 seed）"
for size in 64 1200 8192 65536; do
    run_probe "vmess default ${size}B" vmess "$VMESS_KCP_PORT" "$size"
done
echo "==> VMess + mKCP：mtu=1200 / tti=30 / congestion=true / seed / srtp"
for size in 64 1200 8192 65536; do
    run_probe "vmess srtp ${size}B" vmess "$VMESS_SRTP_PORT" "$size" \
        mtu=1200 tti=30 congestion=true seed=mihomo-mkcp-interop header=srtp
done
echo "==> VMess + mKCP：仅 seed（header none）"
run_probe "vmess seed 1200B" vmess "$VMESS_SEED_PORT" 1200 seed=only-seed
run_probe "vmess seed 65536B" vmess "$VMESS_SEED_PORT" 65536 seed=only-seed

echo "==> VMess + mKCP：network=mkcp 别名 / 平铺 mkcp-* 参数"
run_probe "vmess mkcp alias 1200B" vmess "$VMESS_KCP_PORT" 1200 network=mkcp
run_probe "vmess flat opts 1200B" vmess "$VMESS_KCP_PORT" 1200 flat=1 mtu=1350

echo "==> VMess + mKCP + TLS（系统 TLS over mKCP）"
run_probe "vmess mkcp tls 1200B" vmess "$VMESS_TLS_PORT" 1200 \
    tls=true sni=mkcp.test skip=1
run_probe "vmess mkcp tls 65536B" vmess "$VMESS_TLS_PORT" 65536 \
    tls=true sni=mkcp.test skip=1

echo "==> VMess UDP over mKCP（CommandUDP）"
for size in 32 1200; do
    KCP_TARGET_HOST=127.0.0.1 KCP_TARGET_PORT="$UDP_ECHO_PORT" \
        run_case "vmess udp over mkcp ${size}B" \
        "$SELFTEST" udp-vmess 127.0.0.1 "$VMESS_KCP_PORT" "$UUID" \
        127.0.0.1 "$UDP_ECHO_PORT" "$size"
done

echo "==> 负向：错误参数 / 非 mKCP 对端必须快速明确失败"
run_case "wrong seed 必须失败" "$SELFTEST" expect-fail vmess \
    127.0.0.1 "$VMESS_SEED_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" \
    seed=wrong-seed
run_case "header 不匹配必须失败" "$SELFTEST" expect-fail vmess \
    127.0.0.1 "$VMESS_KCP_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" \
    header=srtp
run_case "对端是普通 TCP inbound 必须失败" "$SELFTEST" expect-fail vmess \
    127.0.0.1 "$VMESS_TCP_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT"

echo "==> VLESS + mKCP（Xray network=kcp；上游已移除 seed/header，仅明文）"
for size in 64 1200 8192 65536; do
    run_probe "vless ${size}B" vless "$VLESS_KCP_PORT" "$size"
done
run_probe "vless mkcp alias 1200B" vless "$VLESS_KCP_PORT" 1200 network=mkcp
run_probe "vless mux over mkcp 1200B" vless "$VLESS_KCP_PORT" 1200 mux=true

echo "==> VLESS UDP（mux.cool XUDP）over mKCP"
for size in 32 1200; do
    run_case "vless xudp over mkcp ${size}B" \
        "$SELFTEST" udp-vless 127.0.0.1 "$VLESS_KCP_PORT" "$UUID" \
        127.0.0.1 "$UDP_ECHO_PORT" "$size"
done

echo "==> 稳定性：一条长连接 100 × 64B + 1MB 逐字节一致"
run_case "vmess stability" "$SELFTEST" stability vmess \
    127.0.0.1 "$VMESS_KCP_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" 100 64 1048576
run_case "vless stability" "$SELFTEST" stability vless \
    127.0.0.1 "$VLESS_KCP_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" 100 64 1048576

echo
echo "==================== mKCP 自检结果 ===================="
echo "PASS: $PASS_COUNT  FAIL: $FAIL_COUNT"
if [ "$FAIL_COUNT" -ne 0 ]; then
    echo "mKCP 自检失败" >&2
    exit 1
fi
echo "PASS mKCP 传输（VMess + VLESS，mihomo vmess mkcp inbound + Xray vless kcp inbound）"
