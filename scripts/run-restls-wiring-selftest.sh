#!/bin/bash
# Restls 接线 VLESS / Trojan 真实 E2E 自检。
#
# 客户端全部是生产代码：VLESSDialer / TrojanDialer → RestlsStream →
# RealityTLSStream（plain 模式 + 三个 Restls hook）→ 真实 mihomo vless/trojan
# inbound with `res-tls`。服务端是真实 mihomo（build/servers/mihomo/mihomo），
# 伪装目标（res-tls.dest）是本机 Python TLS 1.3 站点（自签证书 + skip-verify）。
#
# 覆盖：
#   1. 正向：vless/trojan inbound 各开 res-tls，tcp 64/1200/8192/65536B 逐字节
#      回显；ws / grpc 传输层各 1200B（mihomo inbound 只支持 tcp/ws/grpc/xhttp，
#      没有 h2/httpupgrade 传输，见报告说明）；自定义 restls-script。
#   2. Trojan UDP associate 复用同一条 Restls 流：UDP echo 32/1200/8192B。
#   3. 伪装目标证据：握手经目标站点完成 TLS 1.3、但应用数据没有被转发给目标
#      （只有 Restls 认证成功才会这样）。
#   4. 负向：错误 restls 密码（vless/trojan）、服务端不是 restls（普通 TLS
#      listener）；version-hint=tls12 / 与 shadow-tls / REALITY / vision /
#      mTLS / xhttp 组合在注册期明确拒绝（supports=false）。
#   5. 链式拨号：Restls 节点 connectOver 明确拒绝（supportsChaining=false）。
#   6. 普通 TLS vless/trojan 回归（不带 restls-opts 时默认路径不变）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/restls-wiring"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/restls-wiring-selftest"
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
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

# ── 编译：生产代码 VLESS/Trojan + Restls + RealityTLS plain 模式 ────
info "编译 Restls 接线自检探针（VLESSDialer + TrojanDialer + Restls.swift + RealityTLS.mm）"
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
    Tools/RestlsWiringSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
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
    -o "$BIN" || fail "Restls 接线自检探针编译失败"

# ── 本机服务：TCP echo / UDP echo / 伪装 TLS 1.3 站点 ────────────────
info "启动本机服务（TCP echo / UDP echo / Restls 伪装 TLS 站点）"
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

# 伪装目标：真实 TLS 1.3 站点（自签）。Restls 认证成功时 listener 只把握手
# 记录转发给它、应用数据留在 Restls 记录层，所以日志里应看到 HANDSHAKE_OK、
# 看不到 APP_BYTES（负向用例失败时才会出现 TLS_ERROR / APP_BYTES）。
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

# 自签证书：Restls 的伪装目标 + 普通 TLS listener 共用。伪装站点 CN 用
# mask.example.com，客户端用 --set sni=mask.example.com（skip-cert-verify=true）。
SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
    -out "$SELF_CERT" -days 30 -subj "/CN=mask.example.com" >/dev/null 2>&1 \
    || fail "自签证书生成失败"
# mTLS 负向用：客户端证书（组合必须被 supports=false 明确拒绝）。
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

# ── mihomo inbound（vless/trojan × restls × tcp/ws/grpc + 普通 TLS 对照）──
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
VLESS_RESTLS_PASSWORD="restls-vless-pass"
TROJAN_RESTLS_PASSWORD="restls-trojan-pass"
TROJAN_PASSWORD="trojan-protocol-pass"
CUSTOM_SCRIPT="120<1,200~50<2,300,400~100"
SNI="mask.example.com"

VLESS_TCP_PORT=$(free_port)
VLESS_WS_PORT=$(free_port)
VLESS_GRPC_PORT=$(free_port)
TROJAN_TCP_PORT=$(free_port)
TROJAN_WS_PORT=$(free_port)
TROJAN_GRPC_PORT=$(free_port)
VLESS_PLAIN_PORT=$(free_port)
TROJAN_PLAIN_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

restls_block() { # password
    cat <<EOF
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $1
EOF
}

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vless-restls
    type: vless
    listen: 127.0.0.1
    port: $VLESS_TCP_PORT
    users:
      - username: u1
        uuid: $UUID
EOF
    restls_block "$VLESS_RESTLS_PASSWORD"
    cat <<EOF
  - name: vless-restls-ws
    type: vless
    listen: 127.0.0.1
    port: $VLESS_WS_PORT
    ws-path: /restls-vless
    users:
      - username: u1
        uuid: $UUID
EOF
    restls_block "$VLESS_RESTLS_PASSWORD"
    cat <<EOF
  - name: vless-restls-grpc
    type: vless
    listen: 127.0.0.1
    port: $VLESS_GRPC_PORT
    grpc-service-name: GunService
    users:
      - username: u1
        uuid: $UUID
EOF
    restls_block "$VLESS_RESTLS_PASSWORD"
    cat <<EOF
  - name: trojan-restls
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_TCP_PORT
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    restls_block "$TROJAN_RESTLS_PASSWORD"
    cat <<EOF
  - name: trojan-restls-ws
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_WS_PORT
    ws-path: /restls-trojan
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    restls_block "$TROJAN_RESTLS_PASSWORD"
    cat <<EOF
  - name: trojan-restls-grpc
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_GRPC_PORT
    grpc-service-name: GunService
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    restls_block "$TROJAN_RESTLS_PASSWORD"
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

info "启动 mihomo（vless/trojan × res-tls × tcp/ws/grpc + 普通 TLS 对照）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$VLESS_TCP_PORT" "$VLESS_WS_PORT" "$VLESS_GRPC_PORT" \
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
    "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：预期明确失败，但探针判定未失败"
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
    "$@" > "$out" 2>&1 || rc=$?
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

vless_restls_args() { # port [sizes] [extra...]
    local port="$1"; local sizes="$2"; shift 2
    "$BIN" vless --server 127.0.0.1 --port "$port" --uuid "$UUID" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set tls=true --set "sni=$SNI" --set skip-cert-verify=true \
        --sizes "$sizes" --timeout 15 \
        --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
        --map "restls-opts.version-hint=tls13" "$@"
}

trojan_restls_args() { # port [sizes] [extra...]
    local port="$1"; local sizes="$2"; shift 2
    "$BIN" trojan --server 127.0.0.1 --port "$port" \
        --password "$TROJAN_PASSWORD" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set "sni=$SNI" --set skip-cert-verify=true \
        --sizes "$sizes" --timeout 15 \
        --map "restls-opts.password=$TROJAN_RESTLS_PASSWORD" \
        --map "restls-opts.version-hint=tls13" "$@"
}

# ── 1. 正向：Restls over VLESS / Trojan tcp ─────────────────────────
info "1. Restls over VLESS / Trojan tcp（mihomo inbound res-tls）"
: > "$D/tls-dest.log" 2>/dev/null || true
run_case "VLESS Restls tcp 64/1200/8192/65536B" \
    vless_restls_args "$VLESS_TCP_PORT" "64,1200,8192,65536"
run_case "Trojan Restls tcp 64/1200/8192/65536B" \
    trojan_restls_args "$TROJAN_TCP_PORT" "64,1200,8192,65536"

# 伪装站点证据：客户端确实和伪装目标完成了真 TLS 1.3 握手；Restls 认证
# 成功后 listener 接管，应用数据不再转发给目标（所以没有 APP_BYTES）。
sleep 0.5
if ! grep -q "HANDSHAKE_OK version=TLSv1.3" "$D/tls-dest.log"; then
    echo "FAIL 伪装目标没有完成 TLS 1.3 握手"
    cat "$D/tls-dest.log"
    exit 1
fi
if grep -q "APP_BYTES" "$D/tls-dest.log"; then
    echo "FAIL Restls 认证成功后仍有应用数据被转发给伪装目标"
    cat "$D/tls-dest.log"
    exit 1
fi
echo "PASS 伪装目标证据（TLS1.3 握手完成、无应用数据转发）"

# ── 2. Restls 之上的 ws / grpc 传输层 ───────────────────────────────
info "2. Restls over VLESS / Trojan + ws / grpc 传输层"
run_case "VLESS Restls + ws 1200B" \
    vless_restls_args "$VLESS_WS_PORT" "1200" \
    --set network=ws --set ws-path=/restls-vless
run_case "Trojan Restls + ws 1200B" \
    trojan_restls_args "$TROJAN_WS_PORT" "1200" \
    --set network=ws --set ws-path=/restls-trojan
run_case "VLESS Restls + grpc 1200B" \
    vless_restls_args "$VLESS_GRPC_PORT" "1200" \
    --set network=grpc --set grpc-service-name=GunService
run_case "Trojan Restls + grpc 1200B" \
    trojan_restls_args "$TROJAN_GRPC_PORT" "1200" \
    --set network=grpc --set grpc-service-name=GunService

# mux 是 VLESS 请求头上的会话复用（内层），与 Restls 外层正交：这里验证
# 它确实复用同一条 Restls 底层流的建连路径。
info "2b. VLESS Restls + mux（mux 会话池经同一 restls 建连分支）"
run_case "VLESS Restls + mux 1200B" \
    vless_restls_args "$VLESS_TCP_PORT" "1200" \
    --set mux=true --set mux-concurrency=2

# ── 3. 自定义 restls-script ─────────────────────────────────────────
info "3. 自定义 restls-script（~ 随机长度 + <n 命令）"
run_case "VLESS Restls 自定义脚本 1200B" \
    vless_restls_args "$VLESS_TCP_PORT" "1200" \
    --map "restls-opts.restls-script=$CUSTOM_SCRIPT"

# ── 4. Trojan UDP associate 复用 Restls 流 ──────────────────────────
info "4. Trojan UDP associate over Restls（UDP echo 32/1200/8192B）"
"$BIN" trojan-udp --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$UDP_ECHO_PORT" --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 32,1200,8192 --timeout 15 \
    --map "restls-opts.password=$TROJAN_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13" > "$D/udp-case.log" 2>&1 \
    || { echo "FAIL Trojan UDP over Restls"; cat "$D/udp-case.log"; exit 1; }
grep -q "PASS Trojan UDP associate over Restls" "$D/udp-case.log" \
    || { echo "FAIL Trojan UDP over Restls（没有 PASS）"; cat "$D/udp-case.log"; exit 1; }
echo "PASS Trojan UDP associate over Restls（32/1200/8192B）"

# ── 5. 负向：认证/对端错误 ─────────────────────────────────────────
info "5. 负向：错误 restls 密码 / 服务端不是 restls"
expect_fail "VLESS 错误 restls 密码" "" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$VLESS_TCP_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set type=vless --set tls=true --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 8 \
    --map "restls-opts.password=wrong-restls-pass" \
    --map "restls-opts.version-hint=tls13"
expect_fail "Trojan 错误 restls 密码" "" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --set type=trojan --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 8 \
    --map "restls-opts.password=wrong-restls-pass" \
    --map "restls-opts.version-hint=tls13"
# 服务端是普通 TLS listener（没有 res-tls）：Restls 握手产物会被真实 TLS
# 服务端当成普通 ClientHello，服务端记录没有被 mask → 客户端明确失败。
expect_fail "VLESS Restls 连普通 TLS 服务端" "" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set type=vless --set tls=true --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 8 \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13"
expect_fail "Trojan Restls 连普通 TLS 服务端" "" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$TROJAN_PLAIN_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --set type=trojan --set "sni=$SNI" \
    --set skip-cert-verify=true --sizes 1200 --timeout 8 \
    --map "restls-opts.password=$TROJAN_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13"

# ── 6. 负向：注册期拒绝矩阵（supports=false）────────────────────────
info "6. 负向：注册期拒绝矩阵（组合/参数）"
expect_reject "VLESS version-hint=tls12 明确拒绝" "tls12" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls12"
expect_reject "Trojan version-hint=tls12 明确拒绝" "tls12" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --expect-reject --sizes 1200 \
    --map "restls-opts.password=$TROJAN_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls12"
expect_reject "VLESS restls + shadow-tls 互斥" "与 ShadowTLS 互斥" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13" \
    --map "shadow-tls-opts.host=mask.example.com" \
    --map "shadow-tls-opts.password=st-pass" --map "shadow-tls-opts.version=3"
expect_reject "VLESS restls + REALITY 互斥" "与 REALITY 互斥" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13" \
    --map "reality-opts.public-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" \
    --map "reality-opts.short-id=0123456789abcdef"
expect_reject "VLESS restls + vision 明确拒绝" "vision 需要真实 TLS 记录层" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --set flow=xtls-rprx-vision \
    --expect-reject --sizes 1200 \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13"
expect_reject "VLESS restls + mTLS 明确拒绝" "mTLS" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --expect-reject --sizes 1200 \
    --set-file "certificate=$CLIENT_CERT" --set-file "private-key=$CLIENT_KEY" \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13"
expect_reject "Trojan restls + mTLS 明确拒绝" "mTLS" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_TCP_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --expect-reject --sizes 1200 \
    --set-file "certificate=$CLIENT_CERT" --set-file "private-key=$CLIENT_KEY" \
    --map "restls-opts.password=$TROJAN_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13"
expect_reject "VLESS restls + xhttp 明确拒绝" "xhttp" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_TCP_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --set network=xhttp \
    --expect-reject --sizes 1200 \
    --map "restls-opts.password=$VLESS_RESTLS_PASSWORD" \
    --map "restls-opts.version-hint=tls13"

# ── 7. supports()/链式拒绝矩阵（不联网）─────────────────────────────
info "7. supports() 矩阵 + 链式拒绝矩阵"
"$BIN" supports > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -q "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
echo "PASS supports 矩阵（vless/trojan × restls 接受/拒绝组合）"
"$BIN" chain --uuid "$UUID" > "$D/chain.log" 2>&1 \
    || { echo "FAIL 链式拒绝矩阵"; cat "$D/chain.log"; exit 1; }
grep -q "PASS 链式拒绝矩阵" "$D/chain.log" \
    || { echo "FAIL 链式拒绝矩阵（没有 PASS）"; cat "$D/chain.log"; exit 1; }
echo "PASS 链式拒绝矩阵（VLESS/Trojan + Restls connectOver 明确拒绝）"

# ── 8. 普通 TLS 回归（默认路径不变）─────────────────────────────────
info "8. 普通 TLS VLESS / Trojan 回归（不带 restls-opts）"
"$BIN" vless --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "sni=$SNI" --set skip-cert-verify=true \
    --sizes 1200 --timeout 15 > "$D/plain-vless.log" 2>&1 \
    || { echo "FAIL 普通 TLS VLESS 回归"; cat "$D/plain-vless.log"; exit 1; }
grep -q "PASS vless over Restls" "$D/plain-vless.log" \
    || { echo "FAIL 普通 TLS VLESS 回归（没有 PASS）"; cat "$D/plain-vless.log"; exit 1; }
"$BIN" trojan --server 127.0.0.1 --port "$TROJAN_PLAIN_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --set "sni=$SNI" --set skip-cert-verify=true \
    --sizes 1200 --timeout 15 > "$D/plain-trojan.log" 2>&1 \
    || { echo "FAIL 普通 TLS Trojan 回归"; cat "$D/plain-trojan.log"; exit 1; }
grep -q "PASS trojan over Restls" "$D/plain-trojan.log" \
    || { echo "FAIL 普通 TLS Trojan 回归（没有 PASS）"; cat "$D/plain-trojan.log"; exit 1; }
echo "PASS 普通 TLS VLESS / Trojan 回归"

echo ""
echo "PASS Restls 接线自检全部通过（VLESS/Trojan × tcp/ws/grpc × 64/1200/8192/65536B + Trojan UDP + 负向 + 链式拒绝 + 回归）"
