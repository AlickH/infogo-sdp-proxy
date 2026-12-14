#!/bin/bash
# JLS 接线 VLESS / Trojan 真实 E2E 自检。
#
# 客户端全部是生产代码：VLESSDialer / TrojanDialer → JLSStream →
# RealityTLSStream（plain 模式 + 两个 JLS additive hook）→ 真实 mihomo
# vless/trojan inbound with `jls-config`。服务端是真实 mihomo
# （build/servers/mihomo/mihomo），伪装目标（jls-config.dest）是本机 Python
# TLS 1.3 站点（自签证书）。
#
# JLS 的认证在 TLS 握手层（ClientHello/ServerHello.random 用 AES-256-GCM
# username/password 派生值承载），所以「认证成功」的硬证据是：
#   - 客户端拿到能解开的 ServerHello.random 并完成 TLS/VLESS/Trojan 会话；
#   - 服务端**没有**把连接回落到 jls-config.dest（伪装站点日志里没有 ACCEPT）。
# 认证失败（密码错/SNI 错/对端不是 JLS）时 mihomo 会把连接中转给 dest，
# 所以负向用例同时断言客户端明确报「JLS 认证失败」且伪装站点确实收到回落连接。
#
# 覆盖：
#   1. 正向：vless/trojan inbound 各开 jls-config，tcp 64/1200/8192/65536B
#      逐字节回显；ws / grpc 传输层各 1200B（mihomo inbound 只支持
#      tcp/ws/grpc/xhttp，没有 h2/httpupgrade 传输，见报告说明）；默认 SNI
#      （jls-config 未配置 sni → 服务端用 dest 主机名）。
#   2. VLESS mux 叠在 JLS 外层上（mux 会话池经同一条 JLS 建连分支）。
#   3. Trojan UDP associate 复用同一条 JLS 流：UDP echo 32/1200/8192B。
#   4. 伪装目标证据：JLS 认证成功时零回落连接；认证失败时确实回落。
#   5. 负向：错误 JLS 密码（vless/trojan）、错误 SNI、服务端不是 JLS（普通
#      TLS listener）；ShadowTLS/Restls/REALITY/vision/xhttp/mKCP/mTLS·ECH/
#      quic/网络选项/gRPC 池组合在注册期明确拒绝（supports=false）。
#   6. 链式拨号：JLS 节点 connectOver 明确拒绝（supportsChaining=false）。
#   7. 普通 TLS vless/trojan 回归（不带 jls-opts 时默认路径不变）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、timeout、
# build/servers/mihomo/mihomo。缺依赖明确非 0 退出，不假 PASS；
# 端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/jls-wiring"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/jls-wiring-selftest"
mkdir -p "$D/obj" "$D/certs" "$D/mihomo-home"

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

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

# 并发开发时别的 agent 可能在编译窗口内改源码；重试即可。
retry_build() {
    local attempt=1
    while true; do
        if "$@"; then return 0; fi
        if [ "$attempt" -ge 3 ]; then return 1; fi
        echo "  编译失败（可能有并发修改），重试 $attempt/3"
        attempt=$((attempt + 1))
        sleep 1
    done
}

wait_for_log() { # file pattern label
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 400); do
        if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：$label"
    cat "$file" 2>/dev/null || true
    exit 1
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
"$PY" -c "import ssl" >/dev/null 2>&1 || fail "python3 没有 ssl 模块"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
command -v timeout >/dev/null 2>&1 || fail "缺少 timeout（负向用例的超时界限）"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

# ── 编译：生产代码 VLESS/Trojan + JLS + RealityTLS plain 模式 ───────
info "编译 JLS 接线自检探针（VLESSDialer + TrojanDialer + JLS.swift + RealityTLS.mm）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败"
cat > "$D/bridge.h" <<'BRIDGE'
#import <Foundation/Foundation.h>
#import "RealityTLS.h"
#import "QUICTLSBridge.h"
BRIDGE
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header "$D/bridge.h" \
    Tools/JLSWiringSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Trojan/TrojanDialer.swift \
    ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "JLS 接线自检探针编译失败"

# ── 本机服务：TCP echo / UDP echo / 伪装 TLS 1.3 站点 ────────────────
info "启动本机服务（TCP echo / UDP echo / JLS 伪装目标 TLS 站点）"
ECHO_PORT=$(free_port)
UDP_ECHO_PORT=$(free_port)
DEST_PORT=$(free_port)

"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
print("READY", flush=True)
def serve(c):
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PYECHO
PIDS+=("$!")

"$PY" - "$UDP_ECHO_PORT" > "$D/udp-echo.log" 2>&1 <<'PYUDP' &
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
print("READY", flush=True)
while True:
    d, a = s.recvfrom(65536)
    s.sendto(d, a)
PYUDP
PIDS+=("$!")

# 伪装目标：真实 TLS 1.3 站点。JLS 认证成功时 mihomo listener 完全不连它
# （所以正向用例断言日志里没有 ACCEPT）；认证失败时 mihomo 把连接中转给它
# （负向用例断言出现 ACCEPT）。
cat > "$D/tls_dest.py" <<'PYDEST'
import socket, ssl, sys, threading
port = int(sys.argv[1])
cert = sys.argv[2]
key = sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["http/1.1"])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(64)
print("READY", flush=True)
def serve(c):
    try:
        print("ACCEPT", flush=True)
        t = ctx.wrap_socket(c, server_side=True)
        print("HANDSHAKE_OK version=%s" % t.version(), flush=True)
        t.settimeout(10)
        total = 0
        while True:
            try:
                d = t.recv(65536)
            except Exception as e:
                print("RECV_ERROR %s" % type(e).__name__, flush=True)
                break
            if not d:
                break
            total += len(d)
            print("APP_BYTES %d" % len(d), flush=True)
        print("CLOSED total_app=%d" % total, flush=True)
        t.close()
    except Exception as e:
        print("TLS_ERROR %s: %s" % (type(e).__name__, e), flush=True)
        try:
            c.close()
        except OSError:
            pass
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PYDEST

# 自签证书：JLS 的伪装目标 + 普通 TLS listener 共用。伪装站点 CN 用
# mask.example.com，客户端用 --set sni=mask.example.com。
SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
    -out "$SELF_CERT" -days 30 -subj "/CN=mask.example.com" >/dev/null 2>&1 \
    || fail "自签证书生成失败"
# mTLS 负向用：客户端证书（与 JLS 组合必须被 supports=false 明确拒绝）。
CLIENT_CERT="$D/certs/client.pem"
CLIENT_KEY="$D/certs/client.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$CLIENT_KEY" \
    -out "$CLIENT_CERT" -days 30 -subj "/CN=client.example.com" >/dev/null 2>&1 \
    || fail "客户端证书生成失败"
# mihomo 的 SAFE_PATHS 只允许 home 目录下的证书路径。
cp "$SELF_CERT" "$D/mihomo-home/mask.pem"
cp "$SELF_KEY" "$D/mihomo-home/mask.key"

"$PY" "$D/tls_dest.py" "$DEST_PORT" "$SELF_CERT" "$SELF_KEY" \
    > "$D/tls-dest.log" 2>&1 &
PIDS+=("$!")

for log in "$D/echo.log" "$D/udp-echo.log" "$D/tls-dest.log"; do
    wait_for_log "$log" READY "本机服务 $log"
done

# ── mihomo inbound（vless/trojan × jls × tcp/ws/grpc + 普通 TLS 对照）──
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
TROJAN_PASSWORD="trojan-protocol-pass"
JLS_USER="jls-user"
JLS_PASSWORD="jls-protocol-pass"
SNI="mask.example.com"

VLESS_TCP_PORT=$(free_port)
VLESS_WS_PORT=$(free_port)
VLESS_GRPC_PORT=$(free_port)
VLESS_DEFAULT_SNI_PORT=$(free_port)
TROJAN_TCP_PORT=$(free_port)
TROJAN_WS_PORT=$(free_port)
TROJAN_GRPC_PORT=$(free_port)
VLESS_PLAIN_PORT=$(free_port)
TROJAN_PLAIN_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

jls_block() { # [sni]
    cat <<EOF
    jls-config:
      enable: true
      users:
        - username: $JLS_USER
          password: $JLS_PASSWORD
      dest: 127.0.0.1:$DEST_PORT
EOF
    if [ -n "${1:-}" ]; then
        cat <<EOF
      sni: $1
EOF
    fi
}

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vless-jls
    type: vless
    listen: 127.0.0.1
    port: $VLESS_TCP_PORT
    users:
      - username: u1
        uuid: $UUID
EOF
    jls_block "$SNI"
    cat <<EOF
  - name: vless-jls-ws
    type: vless
    listen: 127.0.0.1
    port: $VLESS_WS_PORT
    ws-path: /jls-vless
    users:
      - username: u1
        uuid: $UUID
EOF
    jls_block "$SNI"
    cat <<EOF
  - name: vless-jls-grpc
    type: vless
    listen: 127.0.0.1
    port: $VLESS_GRPC_PORT
    grpc-service-name: GunService
    users:
      - username: u1
        uuid: $UUID
EOF
    jls_block "$SNI"
    cat <<EOF
  - name: vless-jls-default-sni
    type: vless
    listen: 127.0.0.1
    port: $VLESS_DEFAULT_SNI_PORT
    users:
      - username: u1
        uuid: $UUID
EOF
    jls_block
    cat <<EOF
  - name: trojan-jls
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_TCP_PORT
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    jls_block "$SNI"
    cat <<EOF
  - name: trojan-jls-ws
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_WS_PORT
    ws-path: /jls-trojan
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    jls_block "$SNI"
    cat <<EOF
  - name: trojan-jls-grpc
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_GRPC_PORT
    grpc-service-name: GunService
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    jls_block "$SNI"
    cat <<EOF
  - name: vless-plain
    type: vless
    listen: 127.0.0.1
    port: $VLESS_PLAIN_PORT
    certificate: mask.pem
    private-key: mask.key
    users:
      - username: u1
        uuid: $UUID
  - name: trojan-plain
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_PLAIN_PORT
    certificate: mask.pem
    private-key: mask.key
    users:
      - username: u1
        password: $TROJAN_PASSWORD
rules:
  - MATCH,DIRECT
EOF
} > "$CONFIG"

info "启动 mihomo（vless/trojan × jls-config × tcp/ws/grpc + 普通 TLS 对照）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$VLESS_TCP_PORT" "$VLESS_WS_PORT" "$VLESS_GRPC_PORT" \
            "$VLESS_DEFAULT_SNI_PORT" \
            "$TROJAN_TCP_PORT" "$TROJAN_WS_PORT" "$TROJAN_GRPC_PORT" \
            "$VLESS_PLAIN_PORT" "$TROJAN_PLAIN_PORT"; do
    wait_for_log "$D/mihomo.log" "proxy listening at: 127.0.0.1:$port" \
        "mihomo listener $port"
done

# ── 断言工具 ────────────────────────────────────────────────────────
run_case() { # label command...
    local label="$1"; shift
    local out="$D/case.log"
    if ! "$@" > "$out" 2>&1; then
        echo "FAIL $label"
        cat "$out"
        exit 1
    fi
    local detail
    detail=$(grep -m1 '^PASS ' "$out" || true)
    echo "PASS ${label}（${detail}）"
}

# 探针的负向语义：exit 0 + "PASS 负向用例按预期失败" + 失败原因包含 needle。
expect_fail() { # label needle command...
    local label="$1" needle="$2"; shift 2
    local out="$D/negative.log" rc=0
    timeout 40 "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：预期明确失败，但探针判定未失败（rc=${rc}）"
        cat "$out"
        exit 1
    fi
    grep -q "PASS 负向用例按预期失败" "$out" \
        || { echo "FAIL ${label}：探针没有打印预期失败"; cat "$out"; exit 1; }
    if [ -n "$needle" ] && ! grep -q "$needle" "$out"; then
        echo "FAIL ${label}：失败原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local failureLine
    failureLine=$(grep -m1 "EXPECTED_FAILURE=" "$out" || true)
    echo "PASS ${label}（${failureLine:0:200}）"
}

# 注册期拒绝：supports=false 并打印具体原因（--expect-reject）。
expect_reject() { # label needle command...
    local label="$1" needle="$2"; shift 2
    local out="$D/reject.log" rc=0
    timeout 40 "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：退出码非 0"
        cat "$out"
        exit 1
    fi
    grep -q "EXPECTED_FAILURE=supports=false" "$out" \
        || { echo "FAIL ${label}：不是注册期拒绝"; cat "$out"; exit 1; }
    if ! grep -q "$needle" "$out"; then
        echo "FAIL ${label}：拒绝原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local failureLine
    failureLine=$(grep -m1 "EXPECTED_FAILURE=" "$out" || true)
    echo "PASS ${label}（${failureLine:0:200}）"
}

vless_jls_args() { # port [sizes] [extra...]
    local port="$1"; local sizes="$2"; shift 2
    "$BIN" vless --server 127.0.0.1 --port "$port" --uuid "$UUID" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set tls=true --set "sni=$SNI" --set skip-cert-verify=true \
        --sizes "$sizes" --timeout 15 \
        --map "jls-opts.username=$JLS_USER" \
        --map "jls-opts.password=$JLS_PASSWORD" "$@"
}

trojan_jls_args() { # port [sizes] [extra...]
    local port="$1"; local sizes="$2"; shift 2
    "$BIN" trojan --server 127.0.0.1 --port "$port" \
        --password "$TROJAN_PASSWORD" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set "sni=$SNI" --set skip-cert-verify=true \
        --sizes "$sizes" --timeout 15 \
        --map "jls-opts.username=$JLS_USER" \
        --map "jls-opts.password=$JLS_PASSWORD" "$@"
}

# 客户端 JLS 握手日志（证明线上确实做了 random 认证）。
export FLAME_JLS_LOG="$D/jls-client.log"
export FLAME_REALITY_LOG="$D/reality-client.log"

# ── 1. 正向：JLS over VLESS / Trojan tcp ────────────────────────────
info "1. JLS over VLESS / Trojan tcp（mihomo inbound jls-config 显式 SNI）"
: > "$D/tls-dest.log" 2>/dev/null || true
: > "$D/jls-client.log" 2>/dev/null || true
: > "$D/reality-client.log" 2>/dev/null || true
run_case "VLESS JLS tcp 64/1200/8192/65536B" \
    vless_jls_args "$VLESS_TCP_PORT" "64,1200,8192,65536"
run_case "Trojan JLS tcp 64/1200/8192/65536B" \
    trojan_jls_args "$TROJAN_TCP_PORT" "64,1200,8192,65536"

# 客户端证据：ClientHello random 是 JLS 派生值；ServerHello 认证通过。
for needle in "client hello authData=" "server hello auth=true" \
              "JLS ServerHello 认证通过"; do
    if ! grep -rq "$needle" "$D/jls-client.log" "$D/reality-client.log" 2>/dev/null; then
        echo "FAIL 客户端没有 JLS 认证证据：${needle}"
        cat "$D/jls-client.log" "$D/reality-client.log" 2>/dev/null || true
        exit 1
    fi
done
if ! grep -rq "handshake ready serverRandom=[0-9a-f]\{64\}" \
        "$D/jls-client.log" "$D/reality-client.log" 2>/dev/null; then
    echo "FAIL 客户端日志里没有 JLS 握手完成 + ServerHello.random 派生值"
    cat "$D/jls-client.log" "$D/reality-client.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 客户端 JLS 认证证据（ClientHello fakeRandom + ServerHello auth=true + 派生 random）"

# 服务端证据：认证成功时 mihomo 完全不连伪装目标。
sleep 0.5
if grep -q "ACCEPT" "$D/tls-dest.log" 2>/dev/null; then
    echo "FAIL JLS 认证成功后仍有连接被回落到伪装目标"
    cat "$D/tls-dest.log"
    exit 1
fi
echo "PASS 伪装目标证据（JLS 认证成功：零回落连接）"

# ── 2. JLS 之上的 ws / grpc 传输层 + 默认 SNI ──────────────────────
info "2. JLS over VLESS / Trojan + ws / grpc；默认 SNI"
run_case "VLESS JLS + ws 1200B" \
    vless_jls_args "$VLESS_WS_PORT" "1200" \
    --set network=ws --set ws-path=/jls-vless
run_case "Trojan JLS + ws 1200B" \
    trojan_jls_args "$TROJAN_WS_PORT" "1200" \
    --set network=ws --set ws-path=/jls-trojan
run_case "VLESS JLS + grpc 1200B" \
    vless_jls_args "$VLESS_GRPC_PORT" "1200" \
    --set network=grpc --set grpc-service-name=GunService
run_case "Trojan JLS + grpc 1200B" \
    trojan_jls_args "$TROJAN_GRPC_PORT" "1200" \
    --set network=grpc --set grpc-service-name=GunService

# jls-config 未配置 sni 时服务端默认用 dest 主机名（127.0.0.1）。客户端不配
# sni 时 ProxyTLS.serverName 为空（IP），JLS 分支回落成 server（127.0.0.1），
# 正好等于服务端默认值。
info "2b. JLS 默认 SNI（jls-config 未配置 sni → 服务端用 dest 主机名 127.0.0.1）"
run_case "VLESS JLS 默认 SNI 1200B" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_DEFAULT_SNI_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set skip-cert-verify=true \
    --sizes 1200 --timeout 15 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"

# mux 是 VLESS 请求头上的会话复用（内层），与 JLS 外层正交：这里验证
# 它确实复用同一条 JLS 底层流的建连路径。
info "2c. VLESS JLS + mux（mux 会话池经同一 JLS 建连分支）"
run_case "VLESS JLS + mux 1200B" \
    vless_jls_args "$VLESS_TCP_PORT" "1200" \
    --set mux=true --set mux-concurrency=2

# ── 3. Trojan UDP associate 复用 JLS 流 ─────────────────────────────
info "3. Trojan UDP associate over JLS（UDP echo 32/1200/8192B）"
"$BIN" trojan-udp --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$UDP_ECHO_PORT" --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 32,1200,8192 --timeout 15 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD" > "$D/udp-case.log" 2>&1 \
    || { echo "FAIL Trojan UDP over JLS"; cat "$D/udp-case.log"; exit 1; }
grep -q "PASS Trojan UDP associate over JLS" "$D/udp-case.log" \
    || { echo "FAIL Trojan UDP over JLS（没有 PASS）"; cat "$D/udp-case.log"; exit 1; }
echo "PASS Trojan UDP associate over JLS（32/1200/8192B）"

# ── 4. 负向：认证/对端错误 ─────────────────────────────────────────
info "4. 负向：错误 JLS 密码 / 错误 SNI / 服务端不是 JLS"

# 错误 JLS 密码：服务端按用户列表解不开 ClientHello.random，回落伪装站点；
# 客户端拿到目标站点的 ServerHello 后解不开，必须明确报 JLS 认证失败。
: > "$D/tls-dest.log" 2>/dev/null || true
expect_fail "VLESS 错误 JLS 密码" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$VLESS_TCP_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set type=vless --set tls=true --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 10 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=wrong-jls-pass"
expect_fail "Trojan 错误 JLS 密码" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --set type=trojan --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 10 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=wrong-jls-pass"
sleep 0.3
if ! grep -q "ACCEPT" "$D/tls-dest.log" 2>/dev/null; then
    echo "FAIL 错误 JLS 密码时服务端没有回落到伪装目标（说明认证竟然通过了？）"
    cat "$D/tls-dest.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 错误 JLS 密码回落证据（伪装目标收到 ACCEPT）"

# 错误 SNI：服务端 jls-config.sni 校验不通过，同样回落伪装站点。
: > "$D/tls-dest.log" 2>/dev/null || true
expect_fail "VLESS 错误 SNI" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$VLESS_TCP_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set type=vless --set tls=true --set "sni=wrong.example.com" \
    --set skip-cert-verify=true --sizes 1200 --timeout 10 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
sleep 0.3
if ! grep -q "ACCEPT" "$D/tls-dest.log" 2>/dev/null; then
    echo "FAIL 错误 SNI 时服务端没有回落到伪装目标"
    cat "$D/tls-dest.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 错误 SNI 回落证据（伪装目标收到 ACCEPT）"

# 服务端不是 JLS（普通 TLS listener）：TLS 能握手，但 ServerHello.random
# 解不开，必须明确失败、不挂死。
expect_fail "VLESS JLS 连普通 TLS 服务端" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set type=vless --set tls=true --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 10 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_fail "Trojan JLS 连普通 TLS 服务端" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$TROJAN_PLAIN_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --set type=trojan --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 10 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"

# ── 5. 负向：注册期拒绝矩阵（supports=false）────────────────────────
info "5. 负向：注册期拒绝矩阵（组合/参数）"
expect_reject "jls-opts 缺 username 明确拒绝" "需要 username" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_reject "jls-opts 缺 password 明确拒绝" "需要 password" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER"
expect_reject "vless 平铺 jls 明确拒绝" "未支持的修饰器 jls" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set jls=true --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_reject "VLESS jls + shadow-tls 互斥" "与 ShadowTLS 互斥" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD" \
    --map "shadow-tls-opts.host=mask.example.com" \
    --map "shadow-tls-opts.password=st-pass" --map "shadow-tls-opts.version=3"
expect_reject "VLESS jls + restls 互斥" "与 Restls 互斥" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD" \
    --map "restls-opts.password=restls-pass" \
    --map "restls-opts.version-hint=tls13"
expect_reject "VLESS jls + REALITY 互斥" "与 REALITY 互斥" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD" \
    --map "reality-opts.public-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" \
    --map "reality-opts.short-id=0123456789abcdef"
expect_reject "VLESS jls + vision 明确拒绝" "vision 需要真实 TLS 记录层" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --set flow=xtls-rprx-vision \
    --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_reject "VLESS jls + mTLS 明确拒绝" "mTLS" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --set-file "certificate=$CLIENT_CERT" --set-file "private-key=$CLIENT_KEY" \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_reject "Trojan jls + mTLS 明确拒绝" "mTLS" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --expect-reject --sizes 1200 \
    --set "sni=$SNI" \
    --set-file "certificate=$CLIENT_CERT" --set-file "private-key=$CLIENT_KEY" \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_reject "VLESS jls + xhttp 明确拒绝" "xhttp" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --set network=xhttp \
    --expect-reject --sizes 1200 \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"
expect_reject "Trojan jls + QUIC 互斥" "network=quic" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --expect-reject --sizes 1200 \
    --set "sni=$SNI" --set network=quic \
    --map "jls-opts.username=$JLS_USER" \
    --map "jls-opts.password=$JLS_PASSWORD"

# ── 6. supports()/链式拒绝矩阵（不联网）─────────────────────────────
info "6. supports() 矩阵 + 链式拒绝矩阵"
"$BIN" supports > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -q "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
echo "PASS supports 矩阵（vless/trojan × jls 接受/拒绝组合）"
"$BIN" chain --uuid "$UUID" > "$D/chain.log" 2>&1 \
    || { echo "FAIL 链式拒绝矩阵"; cat "$D/chain.log"; exit 1; }
grep -q "PASS 链式拒绝矩阵" "$D/chain.log" \
    || { echo "FAIL 链式拒绝矩阵（没有 PASS）"; cat "$D/chain.log"; exit 1; }
echo "PASS 链式拒绝矩阵（VLESS/Trojan + JLS connectOver 明确拒绝）"

# ── 7. 普通 TLS 回归（默认路径不变）─────────────────────────────────
info "7. 普通 TLS VLESS / Trojan 回归（不带 jls-opts）"
"$BIN" vless --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --set skip-cert-verify=true \
    --sizes 1200 --timeout 15 > "$D/plain-vless.log" 2>&1 \
    || { echo "FAIL 普通 TLS VLESS 回归"; cat "$D/plain-vless.log"; exit 1; }
grep -q "PASS vless over JLS" "$D/plain-vless.log" \
    || { echo "FAIL 普通 TLS VLESS 回归（没有 PASS）"; cat "$D/plain-vless.log"; exit 1; }
"$BIN" trojan --server 127.0.0.1 --port "$TROJAN_PLAIN_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --set "sni=$SNI" --set skip-cert-verify=true \
    --sizes 1200 --timeout 15 > "$D/plain-trojan.log" 2>&1 \
    || { echo "FAIL 普通 TLS Trojan 回归"; cat "$D/plain-trojan.log"; exit 1; }
grep -q "PASS trojan over JLS" "$D/plain-trojan.log" \
    || { echo "FAIL 普通 TLS Trojan 回归（没有 PASS）"; cat "$D/plain-trojan.log"; exit 1; }
echo "PASS 普通 TLS VLESS / Trojan 回归"

echo ""
echo "PASS JLS 接线自检全部通过（VLESS/Trojan × tcp/ws/grpc × 64/1200/8192/65536B + 默认 SNI + mux + Trojan UDP + 负向 + 链式拒绝 + 回归）"
