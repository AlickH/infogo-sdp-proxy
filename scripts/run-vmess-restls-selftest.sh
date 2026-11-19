#!/bin/bash
# VMess Restls（mihomo `restls-opts`）真实 E2E 自检。
#
# 客户端全部是生产代码：VMessDialer → RestlsStream → RealityTLSStream（plain
# 模式三个 Restls hook）→ 真实 mihomo vmess inbound with `res-tls`。服务端是
# 真实 mihomo（build/servers/mihomo/mihomo），伪装目标（res-tls.dest）是本机
# Python TLS 1.3 站点（自签证书，客户端 skip-cert-verify）。
#
# 覆盖：
#   1. 正向：res-tls vmess inbound + 本机 TCP echo，64/1200/8192/65536B 逐字节
#      回显；并用伪装站点日志证明「握手经目标站点完成、但应用数据没有被转发给
#      目标」（只有 Restls 认证成功才会这样）。
#   2. ws 传输 + Restls（mihomo vmess inbound 的 ws-path + res-tls）：1200/8192B。
#   3. 自定义 restls-script（含 `~` 随机长度 / `<n` 命令）正向回显。
#   4. UDP：CommandUDP 跑在 Restls 上（32/1200/8192B）。
#   5. 负向：错误 restls 密码、服务端不是 restls（普通 TLS ws inbound）、
#      伪装目标证书校验失败（skip-cert-verify=false）；version-hint=tls12 /
#      缺 version-hint / 与 shadow-tls / REALITY / pinning / mKCP / Mekya /
#      gRPC 连接池组合在注册期明确拒绝（supports=false）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/vmess-restls"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/vmess-restls-selftest"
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

# ── 编译：生产代码 VMess + Restls + RealityTLS plain 模式 ────────────
info "编译 VMess Restls 自检探针（VMessDialer + Restls.swift + RealityTLS.mm）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败（JLS.swift 的 AES-GCM 依赖）"
cat > "$D/bridge.h" <<'BRIDGE'
#import <Foundation/Foundation.h>
#import "RealityTLS.h"
#import "QUICTLSBridge.h"
BRIDGE
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -D VMESS_RESTLS_REAL \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header "$D/bridge.h" \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/SSRDialer.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    Tools/VMessSelfTest/main.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -framework CryptoKit \
    -lc++ -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "VMess Restls 自检探针编译失败"

# ── 本机服务：TCP echo / UDP echo / 伪装 TLS 站点 ────────────────────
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
# 看不到 APP_BYTES / TLS_ERROR（负向用例失败时才会出现 TLS_ERROR）。
cat > "$D/tls_dest.py" <<'PYDEST'
import socket, ssl, sys, threading
port = int(sys.argv[1])
cert = sys.argv[2]
key = sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.set_alpn_protocols(["h2", "http/1.1"])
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

# 自签证书（Restls 的伪装目标 + 普通 TLS ws listener 共用）。
SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
    -out "$SELF_CERT" -days 30 -subj "/CN=mask.example.com" >/dev/null 2>&1 \
    || fail "自签证书生成失败"
# mihomo 的 SAFE_PATHS 只允许 home 目录下的证书路径。
cp "$SELF_CERT" "$D/mihomo-home/mask.pem"
cp "$SELF_KEY" "$D/mihomo-home/mask.key"

"$PY" "$D/tls_dest.py" "$DEST_PORT" "$SELF_CERT" "$SELF_KEY" \
    > "$D/tls-dest.log" 2>&1 &
PIDS+=("$!")

for log in "$D/echo.log" "$D/udp-echo.log" "$D/tls-dest.log"; do
    wait_for_log "$log" READY "本机服务 $log"
done

# ── mihomo inbound ──────────────────────────────────────────────────
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
RESTLS_PASSWORD="restls-protocol-pass"
CUSTOM_SCRIPT="120<1,200~50<2,300,400~100"
RESTLS_TCP_PORT=$(free_port)
RESTLS_WS_PORT=$(free_port)
RESTLS_SCRIPT_PORT=$(free_port)
RESTLS_GRPC_PORT=$(free_port)
PLAIN_WS_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vmess-restls-tcp
    type: vmess
    listen: 127.0.0.1
    port: $RESTLS_TCP_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
  - name: vmess-restls-ws
    type: vmess
    listen: 127.0.0.1
    port: $RESTLS_WS_PORT
    ws-path: /vmessws
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
  - name: vmess-restls-script
    type: vmess
    listen: 127.0.0.1
    port: $RESTLS_SCRIPT_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
      restls-script: "$CUSTOM_SCRIPT"
  - name: vmess-restls-grpc
    type: vmess
    listen: 127.0.0.1
    port: $RESTLS_GRPC_PORT
    grpc-service-name: vmessgun
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
  - name: vmess-plain-ws
    type: vmess
    listen: 127.0.0.1
    port: $PLAIN_WS_PORT
    ws-path: /vmessws
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: mask.pem
    private-key: mask.key
EOF
} > "$CONFIG"

info "启动 mihomo（vmess res-tls tcp/ws/script/grpc + 普通 TLS ws）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$RESTLS_TCP_PORT" "$RESTLS_WS_PORT" "$RESTLS_SCRIPT_PORT" \
            "$RESTLS_GRPC_PORT" "$PLAIN_WS_PORT"; do
    wait_for_log "$D/mihomo.log" "proxy listening at: 127.0.0.1:$port" \
        "mihomo listener $port"
done

# ── 断言工具 ────────────────────────────────────────────────────────
# Restls 正向用例共用的环境：tls:true + sni + skip-cert-verify + restls-opts。
# 参数可以是要调用的 shell 函数（tcp_args）或可执行文件；放在子 shell 里导出
# 环境变量，调用结束后自动恢复。
restls_env() {
    local password="$RESTLS_PASSWORD"
    if [ "${1:-}" = "wrong-password" ]; then
        password="wrong-restls-pass"
        shift
    fi
    (
        export VMESS_TLS=1 VMESS_SNI=mask.example.com VMESS_SKIP_VERIFY=1
        export VMESS_RESTLS_PASSWORD="$password"
        if [ -n "${RESTLS_SCRIPT_VALUE:-}" ]; then
            export VMESS_RESTLS_SCRIPT="$RESTLS_SCRIPT_VALUE"
        fi
        "$@"
    )
}

run_case() { # label command...
    local label="$1"; shift
    local out="$D/case.log"
    if ! "$@" > "$out" 2>&1; then
        echo "FAIL $label"
        cat "$out"
        exit 1
    fi
    local detail
    detail=$(grep -m1 'PASS ' "$out" || true)
    echo "PASS ${label}（${detail:0:160}）"
}

# 探针的 expect-fail 子命令语义：连接/握手确实失败才 exit 0（并打印
# EXPECTED_FAILURE=<原因>）；打通了反而 exit 1。脚本据此断言失败原因。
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
    if ! grep -q "$needle" "$out"; then
        echo "FAIL ${label}：失败原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local failureLine
    failureLine=$(grep -m1 "EXPECTED_FAILURE=" "$out" || true)
    echo "PASS ${label}（${failureLine:0:180}）"
}

tcp_args() { # port [network] [transport]
    "$BIN" 127.0.0.1 "$1" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$2" "${@:3}"
}

# ── 1. 正向：Restls over VMess TCP 大包矩阵 ─────────────────────────
info "1. Restls over VMess TCP（mihomo vmess inbound + res-tls）"
: > "$D/tls-dest.log" 2>/dev/null || true
for size in 64 1200 8192 65536; do
    run_case "Restls VMess TCP ${size}B" \
        restls_env tcp_args "$RESTLS_TCP_PORT" "$size"
done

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

# ── 2. Restls over VMess WS ─────────────────────────────────────────
info "2. Restls over VMess WS（mihomo ws-path + res-tls）"
for size in 1200 8192; do
    run_case "Restls VMess WS ${size}B" \
        restls_env tcp_args "$RESTLS_WS_PORT" "$size" ws /vmessws
done

# ── 2b. Restls over VMess gRPC（mihomo grpc-service-name + res-tls）──
# 这条同时验证 Restls 的 ALPN 处理：grpc 的 Restls 握手对伪装目标说 h2，
# 之后 gun 的 HTTP/2 跑在 Restls 记录层上。
info "2b. Restls over VMess gRPC（grpc-service-name + res-tls）"
for size in 1200 8192; do
    run_case "Restls VMess gRPC ${size}B" \
        restls_env tcp_args "$RESTLS_GRPC_PORT" "$size" grpc vmessgun
done

# ── 3. 自定义 restls-script ────────────────────────────────────────
info "3. 自定义 restls-script（~ 随机长度 + <n 命令）"
RESTLS_SCRIPT_VALUE="$CUSTOM_SCRIPT"
run_case "Restls 自定义脚本 1200B" \
    restls_env tcp_args "$RESTLS_SCRIPT_PORT" 1200
RESTLS_SCRIPT_VALUE=""

# ── 4. UDP（CommandUDP over Restls）─────────────────────────────────
info "4. VMess CommandUDP over Restls（UDP echo）"
for size in 32 1200 8192; do
    run_case "Restls VMess UDP ${size}B" \
        restls_env "$BIN" --udp 127.0.0.1 "$RESTLS_TCP_PORT" "$UUID" \
        0 auto 127.0.0.1 "$UDP_ECHO_PORT" "$size" plain
done
run_case "Restls VMess xudp 1200B" \
    restls_env "$BIN" --udp 127.0.0.1 "$RESTLS_TCP_PORT" "$UUID" \
    0 auto 127.0.0.1 "$UDP_ECHO_PORT" 1200 xudp

# ── 5. 负向 ────────────────────────────────────────────────────────
info "5. 负向用例"

# 错误 restls 密码：listener 的客户端认证失败 → 回落成透明 relay，目标站点
# 收到的第一条服务端记录没有被 mask，客户端 TLS 解密失败。
expect_fail "错误 restls 密码" "外层 TLS 记录解密失败" \
    restls_env wrong-password "$BIN" --expect-fail \
    127.0.0.1 "$RESTLS_TCP_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT"

# 服务端不是 restls（普通 TLS ws listener）：TLS 能握手，但 Restls 记录对普通
# TLS 服务端无效，连接被断开；必须明确失败、不挂死。
expect_fail "服务端不是 restls（普通 TLS ws）" "外层 TLS 记录解密失败" \
    restls_env "$BIN" --expect-fail \
    127.0.0.1 "$PLAIN_WS_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" ws /vmessws

# 目标站点证书校验：skip-cert-verify=false 时自签伪装站点必须被拒绝。
expect_fail "伪装目标证书校验失败" "证书校验失败" \
    env VMESS_TLS=1 VMESS_SNI=mask.example.com \
        VMESS_RESTLS_PASSWORD="$RESTLS_PASSWORD" \
        "$BIN" --expect-fail \
        127.0.0.1 "$RESTLS_TCP_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT"

# version-hint=tls12 / 缺 version-hint 在注册期明确拒绝。
expect_fail "version-hint=tls12 明确拒绝" "tls12 未实现" \
    env VMESS_TLS=1 VMESS_SNI=mask.example.com VMESS_SKIP_VERIFY=1 \
        VMESS_RESTLS_PASSWORD="$RESTLS_PASSWORD" VMESS_RESTLS_VERSION=tls12 \
        "$BIN" --expect-fail \
        127.0.0.1 "$RESTLS_TCP_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT"

# 组合/参数矩阵（supports() 断言，不联网）：shadow-tls / REALITY / pinning /
# mKCP / Mekya / gRPC 连接池互斥，version-hint/脚本拒绝，ws/h2/http/
# httpupgrade 接受。
info "5b. supports() 矩阵（组合/参数拒绝）"
"$BIN" --variants > "$D/variants.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/variants.log"; exit 1; }
grep -q "restls + shadow-tls-opts 互斥" "$D/variants.log" \
    || { echo "FAIL supports 矩阵缺少 restls 互斥用例"; cat "$D/variants.log"; exit 1; }
echo "PASS supports 矩阵（restls 与 shadow-tls/REALITY/pinning/mKCP/Mekya/gRPC 池互斥）"

# ── 6. 普通 TLS VMess 回归（不带 restls-opts）───────────────────────
info "6. 普通 TLS VMess 回归（不带 restls-opts）"
env VMESS_TLS=1 VMESS_SNI=mask.example.com VMESS_SKIP_VERIFY=1 \
    "$BIN" 127.0.0.1 "$PLAIN_WS_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" 1200 ws /vmessws > "$D/plain-regression.log" 2>&1 \
    || { echo "FAIL 普通 TLS VMess 回归"; cat "$D/plain-regression.log"; exit 1; }
grep -q "PASS VMess echo 1200B" "$D/plain-regression.log" \
    || { echo "FAIL 普通 TLS VMess 回归没有 PASS"; cat "$D/plain-regression.log"; exit 1; }
echo "PASS 普通 TLS VMess 回归（ws，不带 restls-opts）"

echo ""
echo "PASS VMess Restls 自检全部通过（Restls over VMess TCP/WS/gRPC 64/1200/8192/65536B"
echo "     + 自定义脚本 + CommandUDP over Restls + 负向/互斥矩阵 + 普通 TLS 回归）"
