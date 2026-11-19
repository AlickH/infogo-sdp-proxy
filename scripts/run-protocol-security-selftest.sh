#!/bin/bash
# ShadowTLS v3 全协议接线 + VMess REALITY(tcp) 真实 E2E 自检。
#
# 对端全部是真实 mihomo inbound（build/servers/mihomo/mihomo）；客户端全部是
# 生产代码（VLESSDialer / VMessDialer / TrojanDialer / AnyTLSDialer +
# ProxyTransport/ShadowTLS/RealityTLS，见 Tools/TLSCoreSelfTest）。
#
# 覆盖：
#   1. ShadowTLS v3 取代 TLS：mihomo vless/vmess/trojan/anytls inbound 各开一个
#      shadow-tls 监听（handshake dest = 本机自签 Python TLS 站点），走真实
#      ShadowTLS v3 握手（session_id HMAC + 每记录 HMAC）后各跑 64/1200/8192B
#      TCP echo；
#   2. ShadowTLS 负向：错误密码必须失败；version=2 / 缺 version / 平铺
#      shadow-tls=true 在注册阶段明确拒绝；与 mTLS、REALITY 组合明确拒绝；
#   3. VMess REALITY：mihomo vmess inbound + reality-config（X25519 公密钥由
#      openssl 现场生成），REALITY 认证后跑 VMess（AEAD/旧认证、alterId 0/8），
#      64/1200/8192B 回显；UDP（CommandUDP 与 xudp）复用同一 openTunnel 路径；
#   4. VMess REALITY 负向：错误 public-key / 错误 short-id 必须失败；
#      REALITY+ws / REALITY+mTLS 在注册阶段明确拒绝；
#   5. REALITY 回归：VLESS REALITY tcp 与 Trojan REALITY tcp（mihomo
#      reality-config inbound）各跑 1200B 回显。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl 1.1.1+、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/密钥每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/protocol-security"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/protocol-security-selftest"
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

# 并发开发时别的 agent 可能在编译窗口内改源码（swiftc 直接报
# "input file ... was modified during the build"），重试即可。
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
    for i in $(seq 1 300); do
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
"$OPENSSL" version | grep -q "OpenSSL 1\.1\.1\|OpenSSL 3\." \
    || fail "需要 OpenSSL 1.1.1+（当前：$("$OPENSSL" version)）"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

# ── 编译：真实拨号器 + ShadowTLS + REALITY ──────────────────────────
info "编译协议安全自检探针（真实拨号器 + ShadowTLS/RealityTLS）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Core/BoringTLS.mm \
    -o "$D/obj/BoringTLS.o" || fail "BoringTLS.mm 编译失败"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败"
# JLS.swift（AnyTLSDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败"
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header Tools/TLSCoreSelfTest/bridge.h \
    Tools/TLSCoreSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/Trojan/TrojanDialer.swift \
    ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift \
    ne/Proxy/AnyTLS/AnyTLSDialer.swift \
    ne/Proxy/AnyTLS/AnyTLSPadding.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/HTTPProxyDialer.swift \
    ne/Merged/Core/Diag.swift \
    "$D/obj/BoringTLS.o" "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "协议安全自检探针编译失败"

# ── 需求：真实 TCP echo / UDP echo / ShadowTLS 掩蔽站点 / REALITY fallback dest ──
info "启动本机服务（TCP echo / UDP echo / TLS 掩蔽站点）"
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

# 自签证书：ShadowTLS 的 handshake dest 与 REALITY 的 fallback dest 共用。
SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
    -out "$SELF_CERT" -days 30 -subj "/CN=mask.example.com" >/dev/null 2>&1 \
    || fail "自签证书生成失败"

cat > "$D/tls_dest.py" <<'PYDEST'
import socket, ssl, sys, threading
port = int(sys.argv[1])
cert = sys.argv[2]
key = sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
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
        # ShadowTLS 握手完成后服务端把该连接当真实站点；REALITY 认证失败时
        # 也会回落到这里。读一次等 FIN 即可。
        t.settimeout(5)
        try:
            t.recv(65536)
        except Exception:
            pass
        t.close()
    except Exception:
        try:
            c.close()
        except OSError:
            pass
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PYDEST
"$PY" "$D/tls_dest.py" "$DEST_PORT" "$SELF_CERT" "$SELF_KEY" \
    > "$D/tls-dest.log" 2>&1 &
PIDS+=("$!")

for log in "$D/echo.log" "$D/udp-echo.log" "$D/tls-dest.log"; do
    wait_for_log "$log" READY "本机服务 $log"
done

# ── REALITY 的 X25519 密钥（openssl 现场生成，公钥给客户端）──────────
info "生成 REALITY X25519 公密钥对（openssl）"
"$OPENSSL" genpkey -algorithm X25519 -out "$D/certs/reality.pem" >/dev/null 2>&1 \
    || fail "X25519 私钥生成失败（需要 OpenSSL 1.1.1+）"
REALITY_PRIVATE=$("$OPENSSL" pkey -in "$D/certs/reality.pem" -outform DER \
    | tail -c 32 | "$OPENSSL" base64 -A | tr '+/' '-_' | tr -d '=')
REALITY_PUBLIC=$("$OPENSSL" pkey -in "$D/certs/reality.pem" -pubout -outform DER \
    | tail -c 32 | "$OPENSSL" base64 -A | tr '+/' '-_' | tr -d '=')
[ -n "$REALITY_PRIVATE" ] && [ -n "$REALITY_PUBLIC" ] \
    || fail "REALITY 密钥提取失败"
# 负向用：另一对公钥（和服务器私钥不匹配 → REALITY 认证失败）。
"$OPENSSL" genpkey -algorithm X25519 -out "$D/certs/reality-wrong.pem" >/dev/null 2>&1
REALITY_WRONG_PUBLIC=$("$OPENSSL" pkey -in "$D/certs/reality-wrong.pem" -pubout -outform DER \
    | tail -c 32 | "$OPENSSL" base64 -A | tr '+/' '-_' | tr -d '=')
SHORT_ID="$("$PY" -c 'import secrets; print(secrets.token_hex(4))')"
WRONG_SHORT_ID="$("$PY" -c 'import secrets; print(secrets.token_hex(4))')"
[ "$SHORT_ID" != "$WRONG_SHORT_ID" ] || fail "short-id 生成冲突"

# ── mihomo inbound ──────────────────────────────────────────────────
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
ST_PASSWORD="shadowtls-protocol-pass"
TROJAN_PASSWORD="trojan-protocol-pass"
ANYTLS_PASSWORD="anytls-protocol-pass"
MASK_HOST="mask.example.com"
REALITY_SERVER_NAME="reality.example.com"

VLESS_ST_PORT=$(free_port)
VMESS_ST_PORT=$(free_port)
TROJAN_ST_PORT=$(free_port)
ANYTLS_ST_PORT=$(free_port)
VLESS_ST_WS_PORT=$(free_port)
VMESS_REALITY_PORT=$(free_port)
VMESS_REALITY_LEGACY_PORT=$(free_port)
VLESS_REALITY_PORT=$(free_port)
TROJAN_REALITY_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

shadow_tls_block() {
    cat <<EOF
    shadow-tls:
      enable: true
      version: 3
      users:
        - name: st-user
          password: $ST_PASSWORD
      handshake:
        dest: 127.0.0.1:$DEST_PORT
EOF
}

reality_block() {
    cat <<EOF
    reality-config:
      dest: 127.0.0.1:$DEST_PORT
      private-key: $REALITY_PRIVATE
      short-id: ["$SHORT_ID"]
      server-names: ["$REALITY_SERVER_NAME"]
EOF
}

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vless-shadowtls
    type: vless
    listen: 127.0.0.1
    port: $VLESS_ST_PORT
    users:
      - username: u1
        uuid: $UUID
EOF
    shadow_tls_block
    cat <<EOF
  - name: vless-shadowtls-ws
    type: vless
    listen: 127.0.0.1
    port: $VLESS_ST_WS_PORT
    ws-path: /stvless
    users:
      - username: u1
        uuid: $UUID
EOF
    shadow_tls_block
    cat <<EOF
  - name: vmess-shadowtls
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_ST_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
EOF
    shadow_tls_block
    cat <<EOF
  - name: trojan-shadowtls
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_ST_PORT
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    shadow_tls_block
    cat <<EOF
  - name: anytls-shadowtls
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_ST_PORT
    users:
      u1: $ANYTLS_PASSWORD
EOF
    shadow_tls_block
    cat <<EOF
  - name: vmess-reality
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_REALITY_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
EOF
    reality_block
    cat <<EOF
  - name: vmess-reality-legacy
    type: vmess
    listen: 127.0.0.1
    port: $VMESS_REALITY_LEGACY_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 8
EOF
    reality_block
    cat <<EOF
  - name: vless-reality
    type: vless
    listen: 127.0.0.1
    port: $VLESS_REALITY_PORT
    users:
      - username: u1
        uuid: $UUID
EOF
    reality_block
    cat <<EOF
  - name: trojan-reality
    type: trojan
    listen: 127.0.0.1
    port: $TROJAN_REALITY_PORT
    users:
      - username: u1
        password: $TROJAN_PASSWORD
EOF
    reality_block
    cat <<EOF
rules:
  - MATCH,DIRECT
EOF
} > "$CONFIG"

info "启动 mihomo（5 个 ShadowTLS 监听 + 4 个 REALITY 监听）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
MIHOMO_PID=$!
PIDS+=("$MIHOMO_PID")
for port in "$VLESS_ST_PORT" "$VLESS_ST_WS_PORT" "$VMESS_ST_PORT" \
            "$TROJAN_ST_PORT" "$ANYTLS_ST_PORT" "$VMESS_REALITY_PORT" \
            "$VMESS_REALITY_LEGACY_PORT" "$VLESS_REALITY_PORT" "$TROJAN_REALITY_PORT"; do
    found=0
    for _ in $(seq 1 300); do
        if grep -q "proxy listening at: 127.0.0.1:$port" "$D/mihomo.log" 2>/dev/null; then
            found=1
            break
        fi
        sleep 0.05
    done
    [ "$found" -eq 1 ] || { cat "$D/mihomo.log"; fail "mihomo 监听 127.0.0.1:$port 未启动"; }
done

# ── 探针封装 ────────────────────────────────────────────────────────
run_stream_case() { # label size command...
    local label="$1" size="$2"
    shift 2
    local out="$D/case.log"
    if ! "$@" --bytes "$size" > "$out" 2>&1; then
        echo "FAIL $label ${size}B"
        cat "$out"
        exit 1
    fi
    grep -q "^PASS" "$out" || { echo "FAIL $label ${size}B（没有 PASS）"; cat "$out"; exit 1; }
    local detail
    detail=$(grep -o "ECHO_BYTES=[0-9]*" "$out" | head -1 || true)
    if [ -z "$detail" ]; then
        # 注意 pipefail：grep 在 head 提前退出时会拿到 SIGPIPE（141），
        # 先整行取出再截断，避免 set -e 把探针的输出判成脚本失败。
        detail=$(grep -m1 "UDP echo" "$out" || true)
        detail="${detail:0:120}"
    fi
    echo "PASS $label ${size}B（${detail}）"
}

run_stream_sizes() { # label command...
    local label="$1"
    shift
    for size in 64 1200 8192; do
        run_stream_case "$label" "$size" "$@"
    done
}

expect_fail() { # label needle command...
    local label="$1" needle="$2"
    shift 2
    local out="$D/negative.log" rc=0
    "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "FAIL ${label}：预期失败但打通了"
        cat "$out"
        exit 1
    fi
    if ! grep -q "$needle" "$out"; then
        echo "FAIL ${label}：失败原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local failureLine
    failureLine=$(grep -m1 "^FAIL" "$out" || true)
    echo "PASS ${label}（${failureLine:0:160}…）"
}

expect_reject() { # label command...（探针自己判 supports=false 并 exit 0）
    local label="$1"
    shift
    local out="$D/reject.log"
    if ! "$@" > "$out" 2>&1; then
        echo "FAIL ${label}：退出码非 0"
        cat "$out"
        exit 1
    fi
    grep -q "期望的注册拒绝" "$out" || { echo "FAIL ${label}：不是注册拒绝"; cat "$out"; exit 1; }
    echo "PASS ${label}（supports=false）"
}

# ── 1. ShadowTLS v3 全协议正向 ─────────────────────────────────────
info "1. ShadowTLS v3 全协议（vless/vmess/trojan/anytls，掩蔽站点 ${MASK_HOST}）"

VLESS_SHADOW_CMD=("$BIN" vless --server 127.0.0.1 --port "$VLESS_ST_PORT"
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT"
    --set tls=true --set "servername=$MASK_HOST"
    --map "shadow-tls-opts.host=$MASK_HOST"
    --map "shadow-tls-opts.password=$ST_PASSWORD"
    --map "shadow-tls-opts.version=3"
    --map "shadow-tls-opts.skip-cert-verify=true")
VMESS_SHADOW_CMD=("$BIN" vmess --server 127.0.0.1 --port "$VMESS_ST_PORT"
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT"
    --set tls=true --set "servername=$MASK_HOST"
    --map "shadow-tls-opts.host=$MASK_HOST"
    --map "shadow-tls-opts.password=$ST_PASSWORD"
    --map "shadow-tls-opts.version=3"
    --map "shadow-tls-opts.skip-cert-verify=true")
TROJAN_SHADOW_CMD=("$BIN" trojan --server 127.0.0.1 --port "$TROJAN_ST_PORT"
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 --target-port "$ECHO_PORT"
    --map "shadow-tls-opts.host=$MASK_HOST"
    --map "shadow-tls-opts.password=$ST_PASSWORD"
    --map "shadow-tls-opts.version=3"
    --map "shadow-tls-opts.skip-cert-verify=true")
ANYTLS_SHADOW_CMD=("$BIN" anytls --server 127.0.0.1 --port "$ANYTLS_ST_PORT"
    --password "$ANYTLS_PASSWORD" --target-host 127.0.0.1 --target-port "$ECHO_PORT"
    --map "shadow-tls-opts.host=$MASK_HOST"
    --map "shadow-tls-opts.password=$ST_PASSWORD"
    --map "shadow-tls-opts.version=3"
    --map "shadow-tls-opts.skip-cert-verify=true")

run_stream_sizes "VLESS + ShadowTLS v3" "${VLESS_SHADOW_CMD[@]}"
run_stream_sizes "VMess + ShadowTLS v3" "${VMESS_SHADOW_CMD[@]}"
run_stream_sizes "Trojan + ShadowTLS v3" "${TROJAN_SHADOW_CMD[@]}"
run_stream_sizes "AnyTLS + ShadowTLS v3" "${ANYTLS_SHADOW_CMD[@]}"

# ShadowTLS 之上继续套 ws 传输层：与普通 TLS 路径共用 TransportLayer，
# mihomo listener 同时开 shadow-tls 与 ws-path 验证这层组合真的通了。
info "1b. VLESS ShadowTLS + ws（ShadowTLS 流上继续套 TransportLayer）"
run_stream_case "VLESS + ShadowTLS + ws" 1200 \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_ST_WS_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set network=ws --set ws-path=/stvless \
    --map "shadow-tls-opts.host=$MASK_HOST" \
    --map "shadow-tls-opts.password=$ST_PASSWORD" \
    --map "shadow-tls-opts.version=3" \
    --map "shadow-tls-opts.skip-cert-verify=true"

# ── 2. ShadowTLS 负向 ──────────────────────────────────────────────
info "2. ShadowTLS v3 负向"
expect_fail "VLESS ShadowTLS 错误密码" "ShadowTLS" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_ST_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "servername=$MASK_HOST" \
    --map "shadow-tls-opts.host=$MASK_HOST" \
    --map "shadow-tls-opts.password=wrong-password" \
    --map "shadow-tls-opts.version=3" \
    --map "shadow-tls-opts.skip-cert-verify=true" --bytes 1200
expect_fail "VMess ShadowTLS 错误密码" "ShadowTLS" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_ST_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "servername=$MASK_HOST" \
    --map "shadow-tls-opts.host=$MASK_HOST" \
    --map "shadow-tls-opts.password=wrong-password" \
    --map "shadow-tls-opts.version=3" \
    --map "shadow-tls-opts.skip-cert-verify=true" --bytes 1200

expect_reject "VLESS ShadowTLS version=2（只支持 3）" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_ST_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --map "shadow-tls-opts.password=$ST_PASSWORD" \
    --map "shadow-tls-opts.version=2" --expect-fail "version" --bytes 1200
expect_reject "VMess ShadowTLS 缺 version" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_ST_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --map "shadow-tls-opts.password=$ST_PASSWORD" \
    --expect-fail "version" --bytes 1200
expect_reject "Trojan ShadowTLS version=2（只支持 3）" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_ST_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --map "shadow-tls-opts.password=$ST_PASSWORD" \
    --map "shadow-tls-opts.version=2" --expect-fail "version" --bytes 1200
expect_reject "AnyTLS ShadowTLS 平铺开关（要 shadow-tls-opts）" \
    "$BIN" anytls --server 127.0.0.1 --port "$ANYTLS_ST_PORT" \
    --password "$ANYTLS_PASSWORD" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set shadow-tls=true --expect-fail "shadow-tls" --bytes 1200
expect_reject "Trojan ShadowTLS + mTLS（组合明确拒绝）" \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_ST_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set certificate=dummy --set private-key=dummy \
    --map "shadow-tls-opts.password=$ST_PASSWORD" \
    --map "shadow-tls-opts.version=3" --expect-fail "mTLS" --bytes 1200
expect_reject "VLESS ShadowTLS + REALITY（组合明确拒绝）" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_ST_PORT" --uuid "$UUID" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --map "shadow-tls-opts.password=$ST_PASSWORD" \
    --map "shadow-tls-opts.version=3" \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID" \
    --expect-fail "互斥" --bytes 1200

# ── 3. VMess REALITY 正向（含 alterId/cipher 与 UDP 复用核对）─────────
info "3. VMess REALITY（mihomo vmess inbound + reality-config）"
VMESS_REALITY_CMD=("$BIN" vmess --server 127.0.0.1 --port "$VMESS_REALITY_PORT"
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT"
    --set tls=true --set "servername=$REALITY_SERVER_NAME"
    --map "reality-opts.public-key=$REALITY_PUBLIC"
    --map "reality-opts.short-id=$SHORT_ID")
run_stream_sizes "VMess REALITY tcp" "${VMESS_REALITY_CMD[@]}"

# alterId>0 的旧认证头 + 非默认 cipher 走同一个 openRealityTunnel。
run_stream_case "VMess REALITY tcp alterId=8/chacha20" 1200 \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_REALITY_LEGACY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "servername=$REALITY_SERVER_NAME" \
    --set alterId=8 --set cipher=chacha20-poly1305 \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID"

# UDP：CommandUDP 与 xudp 都走同一个 openTunnel（说明 REALITY 底层流可复用）。
info "3b. VMess REALITY UDP（CommandUDP / xudp，复用同一 openTunnel）"
run_stream_case "VMess REALITY UDP CommandUDP" 1200 \
    "$BIN" vmess-udp --server 127.0.0.1 --port "$VMESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$UDP_ECHO_PORT" \
    --set tls=true --set "servername=$REALITY_SERVER_NAME" \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID"
run_stream_case "VMess REALITY UDP xudp" 1200 \
    "$BIN" vmess-udp --server 127.0.0.1 --port "$VMESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$UDP_ECHO_PORT" \
    --set tls=true --set "servername=$REALITY_SERVER_NAME" --set xudp=true \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID"

# ── 4. VMess REALITY 负向 ──────────────────────────────────────────
info "4. VMess REALITY 负向"
expect_fail "VMess REALITY 错误 public-key" "REALITY" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "servername=$REALITY_SERVER_NAME" \
    --map "reality-opts.public-key=$REALITY_WRONG_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID" --bytes 1200
expect_fail "VMess REALITY 错误 short-id" "REALITY" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "servername=$REALITY_SERVER_NAME" \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$WRONG_SHORT_ID" --bytes 1200
expect_reject "VMess REALITY + ws（组合明确拒绝）" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set network=ws \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID" --expect-fail "REALITY" --bytes 1200
expect_reject "VMess REALITY + mTLS（组合明确拒绝）" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set certificate=dummy --set private-key=dummy \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID" --expect-fail "mTLS" --bytes 1200

# ── 5. REALITY 回归（VLESS / Trojan tcp）────────────────────────────
info "5. REALITY 回归（VLESS / Trojan + mihomo reality-config）"
run_stream_case "VLESS REALITY tcp" 1200 \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_REALITY_PORT" \
    --uuid "$UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
    --set tls=true --set "servername=$REALITY_SERVER_NAME" \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID"
run_stream_case "Trojan REALITY tcp" 1200 \
    "$BIN" trojan --server 127.0.0.1 --port "$TROJAN_REALITY_PORT" \
    --password "$TROJAN_PASSWORD" --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" \
    --map "reality-opts.server-name=$REALITY_SERVER_NAME" \
    --map "reality-opts.public-key=$REALITY_PUBLIC" \
    --map "reality-opts.short-id=$SHORT_ID"

echo ""
echo "PASS ShadowTLS v3 全协议（vless/vmess/trojan/anytls）+ VMess REALITY(tcp/UDP) + REALITY 回归"
