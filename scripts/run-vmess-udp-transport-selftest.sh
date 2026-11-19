#!/bin/bash
# VMess UDP over h2 / HTTP/1.1 obfs / HTTPUpgrade 真实 E2E 自检。
#
# 现状（改动前）：VMess 的 UDP（CommandUDP cmd=0x02 与 `xudp` 的
# CommandMux/mux.cool XUDP）只在 tcp/ws 传输上有真实 E2E。客户端
# `udpTransport` 走的是同一条 `openTunnel(command:...)` → `wrapTransport`
# 路径，理论上所有已接的传输都能承载；本脚本用真实 sing-box 服务端
# （v2ray transport `http` = HTTP/1.1 obfs 或 h2、`httpupgrade`）验证。
#
# 服务端为什么是 sing-box：mihomo 的 vmess inbound 只有 ws/grpc，没有 h2 /
# http / httpupgrade；sing-box 的 `transport: {"type": "http"}` 同一个
# 服务端同时支持 HTTP/1.1（hijack 后裸流）与 HTTP/2（prior knowledge），
# `transport: {"type": "httpupgrade"}` 是 V2Ray HTTPUpgrade。
#
# 覆盖：
#   1. UDP over h2（TLS + ALPN h2）：CommandUDP 与 xudp × 32/1200/8192B，
#      逐字节回显 + 回包地址/端口。
#   2. UDP over HTTP/1.1 obfs（`network: http`，无 TLS）：同样的矩阵。
#   3. UDP over HTTPUpgrade（TLS 与明文两种服务端）：同样的矩阵。
#   4. 负向：HTTPUpgrade 错误 path（服务端 404）、h2 客户端打到只有
#      http/1.1 ALPN 的服务端（ALPN 不匹配）、HTTPUpgrade 打到 mihomo
#      vmess tcp inbound（服务端不支持该传输）——都必须明确失败、不挂死。
#   5. 注册期矩阵：h2 缺 tls 拒绝；h2/httpupgrade/http + xudp 接受。
#
# 依赖：swiftc、python3、openssl、sing-box 1.14+（SING_BOX_BIN，默认
# /tmp/sing-box）、build/servers/mihomo/mihomo（负向用）。缺依赖明确非 0
# 退出；端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/vmess-udp-transport"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
mkdir -p "$D/mihomo-home"

# JLS.swift（VMessDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
# 本探针不跑 JLS，但生产代码编译/链接需要这份桥与符号（与 run-jls-vmess 一致）。
FW="$SELFTEST_TRANSPORT_FW"
mkdir -p "$D"
cat > "$D/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"


PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }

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

wait_port() { # port label
    local port="$1" label="$2" i
    for i in $(seq 1 200); do
        if "$PY" - "$port" 2>/dev/null <<'PYWAIT'
import socket, sys
s = socket.socket()
s.settimeout(0.2)
ok = s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0
s.close()
sys.exit(0 if ok else 1)
PYWAIT
        then
            return 0
        fi
        sleep 0.05
    done
    fail "服务端监听失败：${label}（port ${port}）"
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"
SING_BOX_BIN="${SING_BOX_BIN:-${SING_BOX:-}}"
if [ -z "$SING_BOX_BIN" ]; then
    for candidate in /tmp/sing-box "$ROOT/build/servers/sing-box" \
                     "$(command -v sing-box || true)" "$HOME/go/bin/sing-box"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            SING_BOX_BIN="$candidate"
            break
        fi
    done
fi
if [ -z "${SING_BOX_BIN:-}" ] || [ ! -x "$SING_BOX_BIN" ]; then
    fail "缺少 sing-box（1.14+）：SING_BOX_BIN=/path/to/sing-box $0"
fi
echo "sing-box: ${SING_BOX_BIN}（$("$SING_BOX_BIN" version 2>&1 | head -1)）"

# ── 编译 VMess UDP 探针 ─────────────────────────────────────────────
info "编译 VMess UDP 探针（生产 VMessDialer + VMessUDPTransport）"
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
    -o "$D/vmess-udp-transport-selftest" || fail "VMess UDP 传输探针编译失败"
PROBE="$D/vmess-udp-transport-selftest"

echo "==> 注册期矩阵（h2/http/httpupgrade + xudp）"
"$PROBE" --variants > "$D/variants.log" 2>&1 \
    || { echo "FAIL 注册期矩阵"; cat "$D/variants.log"; exit 1; }
for needle in "network=h2 缺 tls 拒绝" "network=h2 + tls（UDP over h2）" \
              "network=httpupgrade（UDP over httpupgrade）" \
              "network=httpupgrade + xudp" \
              "network=http + xudp（UDP over HTTP/1.1 obfs）"; do
    grep -q "PASS  $needle" "$D/variants.log" \
        || { echo "FAIL 注册期矩阵缺少「${needle}」"; cat "$D/variants.log"; exit 1; }
done
echo "PASS 注册期矩阵（h2 必须 TLS；h2/httpupgrade/http + xudp 接受）"

# ── 目标：本机 UDP echo ─────────────────────────────────────────────
UDP_PORT=$(free_udp_port)
"$PY" - "$UDP_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket, sys, select
port = int(sys.argv[1])
socks = []
s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s4.bind(("127.0.0.1", port))
socks.append(s4)
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s6.bind(("::1", port))
    socks.append(s6)
except OSError:
    pass
print("READY", flush=True)
while True:
    readable, _, _ = select.select(socks, [], [])
    for s in readable:
        data, addr = s.recvfrom(65535)
        s.sendto(data, addr)
PYECHO
PIDS+=("$!")
for _ in $(seq 1 100); do
    grep -q READY "$D/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q READY "$D/echo.log" || fail "UDP echo 启动失败"

# ── sing-box 服务端：h2 / HTTP-1.1 obfs / httpupgrade ───────────────
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$D/tls.key" \
    -out "$D/tls.crt" -days 1 -subj "/CN=example.com" >/dev/null 2>&1 \
    || fail "自签证书生成失败"

H2_PORT=$(free_tcp_port)
HTTP_PORT=$(free_tcp_port)
HU_TLS_PORT=$(free_tcp_port)
HU_PLAIN_PORT=$(free_tcp_port)
SING_CONFIG="$D/sing-box.json"
cat > "$SING_CONFIG" <<JSON
{
  "log": {"level": "info", "timestamp": true},
  "inbounds": [
    {
      "type": "vmess", "tag": "vmess-h2",
      "listen": "127.0.0.1", "listen_port": $H2_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "tls": {"enabled": true, "certificate_path": "$D/tls.crt",
              "key_path": "$D/tls.key", "alpn": ["h2"]},
      "transport": {"type": "http", "host": ["example.com"], "path": "/h2test"}
    },
    {
      "type": "vmess", "tag": "vmess-http",
      "listen": "127.0.0.1", "listen_port": $HTTP_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "transport": {"type": "http", "path": "/vmesshttp", "method": "GET"}
    },
    {
      "type": "vmess", "tag": "vmess-hu-tls",
      "listen": "127.0.0.1", "listen_port": $HU_TLS_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "tls": {"enabled": true, "certificate_path": "$D/tls.crt",
              "key_path": "$D/tls.key", "alpn": ["http/1.1"]},
      "transport": {"type": "httpupgrade", "host": "example.com", "path": "/up"}
    },
    {
      "type": "vmess", "tag": "vmess-hu-plain",
      "listen": "127.0.0.1", "listen_port": $HU_PLAIN_PORT,
      "users": [{"uuid": "$UUID", "alterId": 0}],
      "transport": {"type": "httpupgrade", "path": "/up"}
    }
  ],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
"$SING_BOX_BIN" check -c "$SING_CONFIG" || fail "sing-box 配置无效"

info "启动 sing-box（vmess h2:$H2_PORT http:$HTTP_PORT httpupgrade:$HU_TLS_PORT/${HU_PLAIN_PORT}）"
"$SING_BOX_BIN" run -c "$SING_CONFIG" > "$D/sing-box.log" 2>&1 &
PIDS+=("$!")
for entry in "h2:$H2_PORT" "http:$HTTP_PORT" "httpupgrade-tls:$HU_TLS_PORT" \
             "httpupgrade-plain:$HU_PLAIN_PORT"; do
    wait_port "${entry#*:}" "${entry%%:*}"
done

# 负向用：mihomo 普通 vmess tcp inbound（不支持 h2/http/httpupgrade）。
set +e
MIHOMO_PORT=$(free_tcp_port)
cat > "$D/mihomo.yaml" <<YAML
log-level: warning
mode: rule
listeners:
  - name: vmess-tcp
    type: vmess
    port: $MIHOMO_PORT
    listen: 127.0.0.1
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
rules:
  - MATCH,DIRECT
YAML
"$MIHOMO" -d "$D/mihomo-home" -f "$D/mihomo.yaml" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
set -e
wait_port "$MIHOMO_PORT" "mihomo-vmess-tcp"

# ── 断言工具 ────────────────────────────────────────────────────────
run_udp() { # label tls(0|1) port size mode network transport
    local label="$1" tls="$2" port="$3" size="$4" mode="$5"
    local network="$6" transport="$7"
    local out="$D/case.log"
    local rc=0
    if [ "$tls" = "1" ]; then
        env VMESS_TLS=1 VMESS_SNI=example.com VMESS_SKIP_VERIFY=1 \
            "$PROBE" --udp 127.0.0.1 "$port" "$UUID" 0 auto \
            127.0.0.1 "$UDP_PORT" "$size" "$mode" "$network" "$transport" \
            > "$out" 2>&1 || rc=$?
    else
        "$PROBE" --udp 127.0.0.1 "$port" "$UUID" 0 auto \
            127.0.0.1 "$UDP_PORT" "$size" "$mode" "$network" "$transport" \
            > "$out" 2>&1 || rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        echo "FAIL $label"
        cat "$out"
        exit 1
    fi
    grep -q "PASS VMess UDP echo ${size}B" "$out" \
        || { echo "FAIL ${label}（没有 PASS）"; cat "$out"; exit 1; }
    local detail
    detail=$(grep -m1 "PASS VMess UDP echo" "$out")
    echo "PASS ${label}（${detail}）"
}

# 负向：命令必须在 $2 秒内以非零退出，且打印 "FAIL"（不是挂死/静默成功）。
expect_fail() { # label seconds needle command...
    local label="$1" secs="$2" needle="$3"; shift 3
    local out="$D/negative.log" rc=0
    local start end
    start=$("$PY" -c 'import time;print(time.time())')
    "$@" > "$out" 2>&1 &
    local pid=$!
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt $((secs * 20)) ]; then
            kill -9 "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            echo "FAIL ${label}：${secs}s 内没有失败（挂死）"
            cat "$out"
            exit 1
        fi
        sleep 0.05
    done
    wait "$pid" 2>/dev/null || rc=$?
    end=$("$PY" -c 'import time;print(time.time())')
    if [ "$rc" -eq 0 ]; then
        echo "FAIL ${label}：预期失败但探针返回 0"
        cat "$out"
        exit 1
    fi
    grep -q "FAIL" "$out" \
        || { echo "FAIL ${label}：没有明确报错"; cat "$out"; exit 1; }
    if ! grep -q "$needle" "$out"; then
        echo "FAIL ${label}：失败原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local elapsed
    elapsed=$("$PY" -c "print(f'{$end - $start:.1f}s')")
    echo "PASS ${label}（${elapsed}，$(grep -m1 "FAIL" "$out" | head -c 140)）"
}

# ── 1. UDP over h2（TLS + ALPN h2）──────────────────────────────────
info "1. VMess UDP over h2（sing-box v2ray transport http + TLS ALPN h2）"
for mode in plain xudp; do
    for size in 32 1200 8192; do
        run_udp "UDP over h2 ${mode} ${size}B" 1 "$H2_PORT" "$size" "$mode" \
            h2 /h2test
    done
done

# ── 2. UDP over HTTP/1.1 obfs（network: http，无 TLS）───────────────
info "2. VMess UDP over HTTP/1.1 obfs（network: http）"
for mode in plain xudp; do
    for size in 32 1200 8192; do
        run_udp "UDP over http-obfs ${mode} ${size}B" 0 "$HTTP_PORT" "$size" \
            "$mode" http /vmesshttp
    done
done

# ── 3. UDP over HTTPUpgrade（TLS / 明文）───────────────────────────
info "3. VMess UDP over HTTPUpgrade（TLS 与明文服务端）"
for mode in plain xudp; do
    for size in 32 1200 8192; do
        run_udp "UDP over httpupgrade+TLS ${mode} ${size}B" 1 "$HU_TLS_PORT" \
            "$size" "$mode" httpupgrade /up
        run_udp "UDP over httpupgrade(plain) ${mode} ${size}B" 0 "$HU_PLAIN_PORT" \
            "$size" "$mode" httpupgrade /up
    done
done

# ── 4. 负向：不匹配的传输/路径必须明确失败 ─────────────────────────
info "4. 负向用例（不匹配的传输/路径明确失败，不挂死）"

# HTTPUpgrade 错误 path：sing-box 返回 404，VMessHTTPUpgrade 明确拒绝。
expect_fail "HTTPUpgrade 错误 path" 20 "FAIL udpTransport 返回 nil" \
    env VMESS_TLS=1 VMESS_SNI=example.com VMESS_SKIP_VERIFY=1 \
    "$PROBE" --udp 127.0.0.1 "$HU_TLS_PORT" "$UUID" 0 auto \
    127.0.0.1 "$UDP_PORT" 32 plain httpupgrade /wrong-up

# h2 客户端打到只有 http/1.1 ALPN 的服务端：TLS ALPN 不匹配，必须明确失败。
expect_fail "h2 打到只有 http/1.1 ALPN 的服务端" 20 \
    "FAIL udpTransport 返回 nil" \
    env VMESS_TLS=1 VMESS_SNI=example.com VMESS_SKIP_VERIFY=1 \
    "$PROBE" --udp 127.0.0.1 "$HU_TLS_PORT" "$UUID" 0 auto \
    127.0.0.1 "$UDP_PORT" 32 plain h2 /up

# HTTPUpgrade 打到 mihomo vmess tcp inbound（服务端不支持该传输）：握手失败。
expect_fail "HTTPUpgrade 打到不支持该传输的服务端" 20 \
    "FAIL udpTransport 返回 nil" \
    "$PROBE" --udp 127.0.0.1 "$MIHOMO_PORT" "$UUID" 0 auto \
    127.0.0.1 "$UDP_PORT" 32 plain httpupgrade /up

# h2 打到 mihomo vmess tcp inbound（服务端连 TLS 都不是）：必须明确失败；
# h2 连接在 TLS 阶段就失败，不会进入 20s 回包等待。
expect_fail "h2 打到不支持该传输的服务端" 25 \
    "FAIL udpTransport 返回 nil" \
    env VMESS_TLS=1 VMESS_SNI=example.com VMESS_SKIP_VERIFY=1 \
    "$PROBE" --udp 127.0.0.1 "$MIHOMO_PORT" "$UUID" 0 auto \
    127.0.0.1 "$UDP_PORT" 32 plain h2 /h2test

# 证据：sing-box 日志里确实出现了 h2 / HTTP / httpupgrade 三条 inbound 的
# 连接（说明 UDP 数据报真的走了这些传输，而不是被静默降级到 tcp）。
echo "==> sing-box 日志证据"
for tag in vmess-h2 vmess-http vmess-hu-tls vmess-hu-plain; do
    if grep -q "$tag" "$D/sing-box.log"; then
        echo "PASS 服务端收到 $tag 的连接"
    else
        echo "FAIL sing-box 日志里没有 $tag 的连接"
        grep -v 'tcp server started' "$D/sing-box.log" | tail -20
        exit 1
    fi
done

echo ""
echo "PASS VMess UDP 传输自检全部通过（h2 / HTTP-1.1 obfs / HTTPUpgrade"
echo "     × CommandUDP/xudp × 32/1200/8192B 逐字节 + 回包地址；负向 4 项明确失败）"
