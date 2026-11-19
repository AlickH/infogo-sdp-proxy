#!/bin/bash
# Mekya 传输自检（VMess 的 `network: mekya`）。
#
# 服务端（仅测试对端，不链接进 App）：
#   build/servers/mihomo/mihomo 的 vmess inbound + `mekya-config`。mihomo
#   v1.19.34 的 Mekya 是「mKCP over HTTPS 会话」：TLS listener 之上跑
#   http.Server，客户端用 `X-Session-ID` 头 + 连续 POST 的请求/响应体交换
#   2 字节长度前缀的 mKCP 段（transport/mekya/{bundle,client,server}.go）。
#   本轮只覆盖 VMess（mihomo 的 mekya 只接在 vmess inbound/outbound 上）。
#
# 客户端：ne/Proxy 下与 App 同一份源码（VMessDialer / Mekya.swift /
# MKCP.swift），编译成命令行自检程序。
#
# 覆盖：
#   1) 纯逻辑：mekya-opts 参数默认值/完整解析/拒绝矩阵、bundle 长度语义
#      （段编解码复用 MKCP.swift，已在 run-mkcp-selftest.sh 覆盖）、
#      supports() 接受/拒绝矩阵（TLS/REALITY/ShadowTLS/pinning/mux/url）。
#   2) VMess + Mekya：64/1200/8192/65536B TCP 回显逐字节一致（默认参数、
#      全部 mekya-opts 覆盖 + kcp 参数矩阵、url 带 path）。
#   3) VMess + Mekya：服务端短写回窗口（max-write-duration-ms: 500 /
#      max-write-size / max-simultaneous-write-connection / packet-writing-buffer）
#      下的吞吐与响应轮换。
#   4) kcp seed / srtp header：与服务端一致时互通（两个 inbound）。
#   5) VMess UDP（CommandUDP，cmd=0x02）：32B / 1200B 两条数据报回显。
#   6) 稳定性：默认 inbound 一条长连接「100 × 64B + 1MB」逐字节一致；
#      短写回窗口 inbound 一条「64 × 64B + 65536B」。
#   7) 负向（都必须在超时界限内明确失败，不挂死）：
#      - 错误 kcp.seed / 错误 kcp.header：HTTP 200 但 mKCP 解不开 → 首包超时；
#      - 对端不是 mekya（普通 vmess TLS inbound）→ HTTP 层失败；
#      - skip-cert-verify=0 + 自签证书 → TLS 信任失败；
#      - 端口没人监听 → 连接失败。
#
# 依赖：swiftc、python3、openssl、build/servers/mihomo/mihomo。
# 缺依赖时明确非 0 退出。可用 MIHOMO=... 覆盖 mihomo 二进制路径。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/mekya"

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
if [ "$missing" -ne 0 ]; then
    echo "Mekya 自检缺少依赖，退出" >&2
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

echo "==> 编译 Mekya 自检（真实 VMessDialer / Mekya / MKCP）"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header "$WORK/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/MKCP.swift ne/Proxy/Core/Mekya.swift \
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
    Tools/MekyaSelfTest/main.swift \
    "$WORK/QUICTLSBridge.o" -F "$FW" -framework SDPTransport -framework Network -framework Security -framework Foundation \
    -Xlinker -rpath -Xlinker "$FW" -lc++ -o "$WORK/mekya-selftest"
SELFTEST="$WORK/mekya-selftest"

TCP_ECHO_PORT=$(free_port)
UDP_ECHO_PORT=$(free_port)
VMESS_MEKYA_PORT=$(free_port)
VMESS_MEKYA_PATH_PORT=$(free_port)
VMESS_MEKYA_TUNED_PORT=$(free_port)
VMESS_MEKYA_SEED_PORT=$(free_port)
VMESS_MEKYA_SRTP_PORT=$(free_port)
VMESS_TLS_PORT=$(free_port)
HTTPS_HTML_PORT=$(free_port)
CLOSED_PORT=$(free_port)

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
HTTPS_HTML_PID=""
cleanup() {
    [ -n "$MIHOMO_PID" ] && kill "$MIHOMO_PID" 2>/dev/null || true
    [ -n "$HTTPS_HTML_PID" ] && kill "$HTTPS_HTML_PID" 2>/dev/null || true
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

# 证书必须放在 mihomo -d 的 home 目录下：mihomo 的 SAFE_PATHS 只允许读
# home 目录内的文件。
MIHOMO_HOME="$WORK/mihomo-home"
rm -rf "$MIHOMO_HOME"
mkdir -p "$MIHOMO_HOME"
echo "==> 生成服务端自签证书"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "$MIHOMO_HOME/key.pem" -out "$MIHOMO_HOME/cert.pem" \
    -subj "/CN=mekya.test" \
    -addext "subjectAltName=DNS:mekya.test,IP:127.0.0.1" \
    > "$WORK/openssl.log" 2>&1 \
    || { echo "openssl 生成证书失败"; cat "$WORK/openssl.log"; exit 1; }

# 「不是 mekya 的 HTTPS 对端」：任何 POST 都回 200 + HTML。用来验证
# 「HTTP 200 但响应体不是 bundle 流」会被 bundle 长度上限快速判死，
# 而不是等 mKCP 首包超时。
"$PY" "$WORK/https-html.py" "$HTTPS_HTML_PORT" \
    "$MIHOMO_HOME/cert.pem" "$MIHOMO_HOME/key.pem" \
    > "$WORK/https-html.log" 2>&1 &
HTTPS_HTML_PID=$!
wait_ready "$WORK/https-html.log" READY \
    || { echo "HTTPS HTML 负向对端启动失败"; cat "$WORK/https-html.log"; exit 1; }

MIHOMO_CONFIG="$MIHOMO_HOME/config.yaml"
cat > "$MIHOMO_CONFIG" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vmess-mekya-default
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_MEKYA_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
    mekya-config:
      enable: true
      max-write-size: 10485760
      max-write-duration-ms: 5000
      max-simultaneous-write-connection: 128
      packet-writing-buffer: 65536
      kcp:
        mtu: 1350
        tti: 15
        uplink-capacity: 40
        downlink-capacity: 2000
        congestion: false
        write-buffer: 67108864
        read-buffer: 67108864
        seed: ""
        header: ""
  - name: vmess-mekya-path
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_MEKYA_PATH_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
    mekya-config:
      enable: true
      max-write-size: 10485760
      max-write-duration-ms: 5000
      kcp:
        tti: 20
  - name: vmess-mekya-tuned
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_MEKYA_TUNED_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
    mekya-config:
      enable: true
      max-write-size: 262144
      max-write-duration-ms: 500
      max-simultaneous-write-connection: 8
      packet-writing-buffer: 256
      kcp:
        mtu: 1350
        tti: 15
        uplink-capacity: 40
        downlink-capacity: 2000
  - name: vmess-mekya-seed
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_MEKYA_SEED_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
    mekya-config:
      enable: true
      max-write-size: 10485760
      max-write-duration-ms: 5000
      kcp:
        seed: mekya-interop-seed
  - name: vmess-mekya-srtp
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_MEKYA_SRTP_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
    mekya-config:
      enable: true
      max-write-size: 10485760
      max-write-duration-ms: 5000
      kcp:
        mtu: 1200
        tti: 15
        congestion: true
        seed: mekya-interop-seed
        header: srtp
  - name: vmess-tls
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_TLS_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: $MIHOMO_HOME/cert.pem
    private-key: $MIHOMO_HOME/key.pem
rules:
  - MATCH,DIRECT
YAML
LISTENER_COUNT=6
echo "==> 启动 mihomo：vmess mekya inbound default:$VMESS_MEKYA_PORT" \
    "path:$VMESS_MEKYA_PATH_PORT tuned:$VMESS_MEKYA_TUNED_PORT" \
    "seed:$VMESS_MEKYA_SEED_PORT srtp:$VMESS_MEKYA_SRTP_PORT" \
    "非 mekya TLS(负向):$VMESS_TLS_PORT"
"$MIHOMO" -d "$MIHOMO_HOME" -f "$MIHOMO_CONFIG" > "$WORK/mihomo.log" 2>&1 &
MIHOMO_PID=$!
for _ in $(seq 1 300); do
    [ "$(grep -c "proxy listening" "$WORK/mihomo.log" 2>/dev/null || true)" -ge "$LISTENER_COUNT" ] && break
    if ! kill -0 "$MIHOMO_PID" 2>/dev/null; then break; fi
    sleep 0.05
done
if [ "$(grep -c "proxy listening" "$WORK/mihomo.log" 2>/dev/null || true)" -lt "$LISTENER_COUNT" ]; then
    echo "mihomo 启动失败"; cat "$WORK/mihomo.log"; exit 1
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

# run_probe <description> <port> <bytes> [key=value...]
run_probe() {
    local description="$1" port="$2" bytes="$3"
    shift 3
    run_case "$description" "$SELFTEST" probe 127.0.0.1 "$port" "$UUID" \
        127.0.0.1 "$TCP_ECHO_PORT" "$bytes" tls=true skip=1 "$@"
}

# run_expect_fail <description> <port> [key=value...]
run_expect_fail() {
    local description="$1" port="$2"
    shift 2
    run_case "$description" "$SELFTEST" expect-fail 127.0.0.1 "$port" "$UUID" \
        127.0.0.1 "$TCP_ECHO_PORT" tls=true skip=1 "$@"
}

echo "==> 纯逻辑自检（参数/bundle/supports 矩阵）"
run_case "unit" "$SELFTEST" unit
run_case "variants" "$SELFTEST" variants

echo "==> VMess + Mekya：默认参数（TCP 回显）"
for size in 64 1200 8192 65536; do
    run_probe "vmess mekya default ${size}B" "$VMESS_MEKYA_PORT" "$size"
done

echo "==> VMess + Mekya：servername/sni（证书名字只影响校验策略，自签+skip 下仍应通）"
run_probe "vmess mekya sni 1200B" "$VMESS_MEKYA_PORT" 1200 sni=mekya.test

echo "==> VMess + Mekya：全部 mekya-opts + kcp 参数矩阵 + url 带 path"
for size in 1200 65536; do
    run_probe "vmess mekya matrix ${size}B" "$VMESS_MEKYA_PATH_PORT" "$size" \
        "url=https://127.0.0.1:$VMESS_MEKYA_PATH_PORT/mekya" \
        max-write-delay=0 max-request-size=0 polling-interval-initial=80 \
        h2-pool-size=4 max-write-size=10485760 max-write-duration-ms=5000 \
        max-simultaneous-write-connection=128 packet-writing-buffer=65536 \
        kcp.mtu=1200 kcp.tti=15 kcp.uplink-capacity=40 \
        kcp.downlink-capacity=2000 kcp.congestion=true \
        kcp.write-buffer=67108864 kcp.read-buffer=67108864
done

echo "==> VMess + Mekya：服务端短写回窗口（500ms / 256KB / 并发 8 / 写包缓冲 256）"
for size in 64 1200 8192 65536; do
    run_probe "vmess mekya tuned ${size}B" "$VMESS_MEKYA_TUNED_PORT" "$size"
done

echo "==> VMess + Mekya：kcp seed / srtp header"
run_probe "vmess mekya seed 1200B" "$VMESS_MEKYA_SEED_PORT" 1200 \
    kcp.seed=mekya-interop-seed
run_probe "vmess mekya seed 65536B" "$VMESS_MEKYA_SEED_PORT" 65536 \
    kcp.seed=mekya-interop-seed
for size in 64 1200 65536; do
    run_probe "vmess mekya seed+srtp ${size}B" "$VMESS_MEKYA_SRTP_PORT" "$size" \
        kcp.seed=mekya-interop-seed kcp.header=srtp kcp.mtu=1200 kcp.tti=15 \
        kcp.congestion=true
done

echo "==> VMess UDP over Mekya（CommandUDP）：32B / 1200B"
for size in 32 1200; do
    run_case "vmess mekya udp ${size}B" "$SELFTEST" udp 127.0.0.1 \
        "$VMESS_MEKYA_PORT" "$UUID" 127.0.0.1 "$UDP_ECHO_PORT" "$size" \
        tls=true skip=1
done
# xudp 走 CommandMux（cmd=0x03）+ mux.cool XUDP 关联，同样跑在 mekya 流上。
run_case "vmess mekya udp xudp 1200B" "$SELFTEST" udp 127.0.0.1 \
    "$VMESS_MEKYA_PORT" "$UUID" 127.0.0.1 "$UDP_ECHO_PORT" 1200 \
    tls=true skip=1 xudp=true

echo "==> 稳定性（同一长连接逐字节校验）"
run_case "stability default 100x64B+1MB" "$SELFTEST" stability 127.0.0.1 \
    "$VMESS_MEKYA_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" 100 64 1048576 \
    tls=true skip=1
run_case "stability tuned 64x64B+65536B" "$SELFTEST" stability 127.0.0.1 \
    "$VMESS_MEKYA_TUNED_PORT" "$UUID" 127.0.0.1 "$TCP_ECHO_PORT" 64 64 65536 \
    tls=true skip=1

echo "==> 并发连接（多条独立 VMess+mekya 会话，各自 65536B 回显）"
# 每条 VMess 连接 = 一个独立 Mekya 会话（独立 X-Session-ID + 独立 conv），
# 这里验证多会话在同一个 mihomo inbound 上互不串扰。
run_concurrent() {
    local description="$1" count="$2" bytes="$3"
    local pids=()
    for i in $(seq 1 "$count"); do
        "$SELFTEST" probe 127.0.0.1 "$VMESS_MEKYA_PORT" "$UUID" \
            127.0.0.1 "$TCP_ECHO_PORT" "$bytes" tls=true skip=1 \
            > "$WORK/concurrent-$i.log" 2>&1 &
        pids+=($!)
    done
    local failed=0
    for pid in "${pids[@]}"; do
        wait "$pid" || failed=$((failed + 1))
    done
    local ok=0
    for i in $(seq 1 "$count"); do
        grep -q "^PASS" "$WORK/concurrent-$i.log" 2>/dev/null && ok=$((ok + 1))
    done
    if [ "$failed" -ne 0 ] || [ "$ok" -ne "$count" ]; then
        echo "FAIL ${description}：$ok/$count 通过"
        for i in $(seq 1 "$count"); do
            tail -2 "$WORK/concurrent-$i.log" 2>/dev/null
        done
        return 1
    fi
    echo "PASS ${description}：$count/$count 并行连接逐字节一致"
}
run_case "concurrent 8x65536B" run_concurrent "8 条并发 mekya 会话" 8 65536

echo "==> 负向（明确失败，有超时界限）"
run_expect_fail "错误 kcp.seed（HTTP 通但 mKCP 解不开）" "$VMESS_MEKYA_PORT" \
    kcp.seed=wrong-seed
run_expect_fail "错误 kcp.header（srtp vs none）" "$VMESS_MEKYA_PORT" \
    kcp.header=srtp
run_expect_fail "对端不是 mekya（普通 vmess TLS inbound）" "$VMESS_TLS_PORT"
run_expect_fail "自签证书 + skip-cert-verify=0（TLS 信任失败）" "$VMESS_MEKYA_PORT" \
    skip=0
run_expect_fail "HTTP 200 但不是 mekya bundle（普通 HTTPS 网页对端）" "$HTTPS_HTML_PORT"
run_expect_fail "端口没人监听" "$CLOSED_PORT"

echo
echo "==> 结果：PASS=$PASS_COUNT FAIL=$FAIL_COUNT"
if [ "$FAIL_COUNT" -ne 0 ]; then
    echo "Mekya 自检失败" >&2
    exit 1
fi
echo "Mekya 自检全部通过"
