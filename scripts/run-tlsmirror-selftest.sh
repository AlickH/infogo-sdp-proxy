#!/bin/bash
# VMess TLSMirror（mihomo `tlsmirror-opts`）真实 E2E 自检。
#
# 客户端全部是生产代码：VMessDialer → TLSMirrorStream（BoringTLS 真 TLS 1.3
# 载体 + TLS record 镜像 + hidden AES-128-GCM 记录层）→ 真实 mihomo vmess
# inbound with `tlsmirror-config`。服务端是真实 mihomo
# （build/servers/mihomo/mihomo），载体目标（`tlsmirror-config.dest`）是本机
# Python TLS 1.3 站点（自签证书，客户端 skip-cert-verify / pinning）。
#
# 覆盖：
#   1. 正向：tlsmirror vmess inbound + 本机 TCP echo，64/1200/8192/65536B
#      逐字节回显；并用载体目标日志证明「TLS 握手经 dest 完成、hidden 应用数据
#      没有被转发给 dest」（只有 hidden 记录被服务端正确识别才会这样）。
#   2. 参数矩阵：transport-layer-padding / defer-instance-derived-write-time
#      在服务端与客户端同时启用后仍逐字节回显；载体证书 pinning（不 skip）
#      也走 tlsmirror。
#   3. ws 传输 + tlsmirror（mihomo vmess inbound 的 ws-path + tlsmirror）。
#   4. 负向：错误 primary-key、服务端不是 tlsmirror（普通 TLS ws inbound）、
#      载体目标只支持 TLS 1.2（明确要求 TLS 1.3 载体）、载体证书 pinning
#      不匹配；连接/握手必须在 25s 内明确失败，不挂死。
#   5. 注册期矩阵：tls:true 要求、primary-key 校验、未知字段、
#      explicit-nonce-ciphersuites / connection-enrolment /
#      sequence-watermarking-enabled / embedded-traffic-generator 明确拒绝、
#      与 REALITY/ShadowTLS/Restls 互斥、mKCP/Mekya/gRPC 连接池拒绝、
#      载体 mTLS/pinning 接受。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/证书/主密钥每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/tlsmirror"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/tlsmirror-selftest"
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
command -v timeout >/dev/null 2>&1 || fail "缺少 timeout"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

# ── 编译：生产代码 VMess + TLSMirror + BoringTLS 载体 + RealityTLS ────
info "编译 TLSMirror 自检探针（VMessDialer + TLSMirror.swift + BoringTLS.mm）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Core/BoringTLS.mm \
    -o "$D/obj/BoringTLS.o" || fail "BoringTLS.mm 编译失败"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败（VMess 的 Restls/ShadowTLS 依赖）"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败（JLS.swift 的 AES-GCM 依赖）"
cat > "$D/bridge.h" <<'BRIDGE'
#import <Foundation/Foundation.h>
#import "Proxy/Core/BoringTLS.h"
#import "Proxy/Reality/RealityTLS.h"
#import "QUICTLSBridge.h"
BRIDGE
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header "$D/bridge.h" \
    Tools/TLSMirrorSelfTest/main.swift \
    macapp/Core/Profile.swift \
    macapp/Core/ProfileYAML.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/SSRDialer.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    "$D/obj/RealityTLS.o" "$D/obj/BoringTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation \
    -framework CryptoKit -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "TLSMirror 自检探针编译失败"

# ── 本机服务：TCP echo / 载体目标 TLS 站点 ──────────────────────────
info "启动本机服务（TCP echo / 载体 TLS 1.3 目标 / 仅 TLS 1.2 目标）"
ECHO_PORT=$(free_port)
DEST_PORT=$(free_port)
DEST12_PORT=$(free_port)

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

# 载体目标：真实 TLS 站点（自签）。tlsmirror 服务端把握手记录转给它、hidden
# 应用数据留在 tlsmirror 层，所以日志里应看到 HANDSHAKE_OK、看不到 APP_BYTES
# （负向用例失败时才会出现 APP_BYTES / TLS_ERROR）。
cat > "$D/tls_dest.py" <<'PYDEST'
import socket, ssl, sys, threading
port = int(sys.argv[1])
cert = sys.argv[2]
key = sys.argv[3]
max_version = sys.argv[4] if len(sys.argv) > 4 else "1.3"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
if max_version == "1.2":
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
else:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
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
        while True:
            try:
                d = t.recv(65536)
            except Exception as e:
                print("RECV_ERROR %s" % type(e).__name__, flush=True)
                break
            if not d:
                break
            print("APP_BYTES %d" % len(d), flush=True)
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

# 自签证书（载体目标 + 普通 TLS ws listener 共用）。CN=localhost。
SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
    -out "$SELF_CERT" -days 30 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost" >/dev/null 2>&1 \
    || fail "自签证书生成失败"
# mihomo 的 SAFE_PATHS 只允许 home 目录下的证书路径。
cp "$SELF_CERT" "$D/mihomo-home/mask.pem"
cp "$SELF_KEY" "$D/mihomo-home/mask.key"
# 证书 DER 的 SHA-256（mihomo/本仓库 `fingerprint` pinning 语义）。
CERT_FINGERPRINT=$("$OPENSSL" x509 -in "$SELF_CERT" -outform DER \
    | "$PY" -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
WRONG_FINGERPRINT=$(printf '%064d' 0)

"$PY" "$D/tls_dest.py" "$DEST_PORT" "$SELF_CERT" "$SELF_KEY" 1.3 \
    > "$D/tls-dest.log" 2>&1 &
PIDS+=("$!")
"$PY" "$D/tls_dest.py" "$DEST12_PORT" "$SELF_CERT" "$SELF_KEY" 1.2 \
    > "$D/tls-dest12.log" 2>&1 &
PIDS+=("$!")

for log in "$D/echo.log" "$D/tls-dest.log" "$D/tls-dest12.log"; do
    wait_for_log "$log" READY "本机服务 $log"
done

# ── 主密钥（32 字节，base64；每次动态生成）────────────────────────────
gen_key() {
    "$PY" - <<'PYKEY'
import base64, os
print(base64.b64encode(os.urandom(32)).decode())
PYKEY
}
KEY1=$(gen_key)            # 基础 / ws / pinning / 负向
KEY2=$(gen_key)            # padding
KEY3=$(gen_key)            # defer
KEY4=$(gen_key)            # TLS 1.2 目标
WRONG_KEY=$(gen_key)       # 负向：错误主密钥

# ── mihomo inbound ──────────────────────────────────────────────────
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
WS_PATH="/tlsmirrorws"
PLAIN_WS_PATH="/plainws"
TM_PORT=$(free_port)
TM_PAD_PORT=$(free_port)
TM_DEFER_PORT=$(free_port)
TM_WS_PORT=$(free_port)
TM_TLS12_PORT=$(free_port)
PLAIN_WS_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: vmess-tlsmirror
    type: vmess
    listen: 127.0.0.1
    port: $TM_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    tlsmirror-config:
      primary-key: "$KEY1"
      dest: 127.0.0.1:$DEST_PORT
  - name: vmess-tlsmirror-padding
    type: vmess
    listen: 127.0.0.1
    port: $TM_PAD_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    tlsmirror-config:
      primary-key: "$KEY2"
      dest: 127.0.0.1:$DEST_PORT
      transport-layer-padding:
        enabled: true
  - name: vmess-tlsmirror-defer
    type: vmess
    listen: 127.0.0.1
    port: $TM_DEFER_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    tlsmirror-config:
      primary-key: "$KEY3"
      dest: 127.0.0.1:$DEST_PORT
      defer-instance-derived-write-time:
        base-nanoseconds: 50000000
        uniform-random-multiplier-nanoseconds: 20000000
  - name: vmess-tlsmirror-ws
    type: vmess
    listen: 127.0.0.1
    port: $TM_WS_PORT
    ws-path: $WS_PATH
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    tlsmirror-config:
      primary-key: "$KEY1"
      dest: 127.0.0.1:$DEST_PORT
  - name: vmess-tlsmirror-tls12
    type: vmess
    listen: 127.0.0.1
    port: $TM_TLS12_PORT
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    tlsmirror-config:
      primary-key: "$KEY4"
      dest: 127.0.0.1:$DEST12_PORT
  - name: vmess-plain-ws
    type: vmess
    listen: 127.0.0.1
    port: $PLAIN_WS_PORT
    ws-path: $PLAIN_WS_PATH
    users:
      - username: u1
        uuid: $UUID
        alterId: 0
    certificate: mask.pem
    private-key: mask.key
EOF
} > "$CONFIG"

info "启动 mihomo（tlsmirror tcp/padding/defer/ws/tls12 + 普通 TLS ws）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$TM_PORT" "$TM_PAD_PORT" "$TM_DEFER_PORT" "$TM_WS_PORT" \
            "$TM_TLS12_PORT" "$PLAIN_WS_PORT"; do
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
    detail=$(grep -m1 'PASS ' "$out" || true)
    echo "PASS ${label}（${detail:0:160}）"
}

# 探针的 --expect-fail 语义：连接/握手确实失败才 exit 0（并打印
# EXPECTED_FAILURE=<原因>）；打通了反而 exit 1。脚本据此断言失败原因。
expect_fail() { # label needle command...
    local label="$1" needle="$2"; shift 2
    local out="$D/negative.log" rc=0
    "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：预期明确失败，但探针判定未失败（rc=${rc}）"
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

# 基础正向环境：tls:true + sni + skip-verify + tlsmirror-opts(primary-key)。
tm_env() { # key command...
    local key="$1"; shift
    timeout 60 env VMESS_TLS=1 VMESS_SNI=localhost VMESS_SKIP_VERIFY=1 \
        VMESS_TLSMIRROR_KEY="$key" "$@"
}

tcp_args() { # port total [network] [transport]
    "$BIN" 127.0.0.1 "$1" "$UUID" 0 auto 127.0.0.1 "$ECHO_PORT" "$2" \
        "${3:-}" "${4:-}"
}

# ── 0. 注册期矩阵 / Profile YAML 解析 ───────────────────────────────
info "0. 注册期 supports() 接受/拒绝矩阵"
run_case "TLSMirror supports 矩阵" "$BIN" --variants

info "0b. Profile YAML → maps → TLSMirrorClientOptions（块式/行内/往返）"
run_case "TLSMirror Profile YAML 解析" env VMESS_TLSMIRROR_KEY="$KEY1" \
    "$BIN" --profile-check

# ── 1. 正向：TLSMirror over VMess TCP 大包矩阵 ─────────────────────
info "1. TLSMirror over VMess TCP（mihomo vmess inbound + tlsmirror-config）"
: > "$D/tls-dest.log" 2>/dev/null || true
for size in 64 1200 8192 65536; do
    run_case "TLSMirror VMess TCP ${size}B" \
        tm_env "$KEY1" "$BIN" 127.0.0.1 "$TM_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$size"
done

# 载体目标证据：客户端确实和 dest 完成了真 TLS 1.3 握手；hidden 应用数据被
# tlsmirror 服务端消费，不转发给 dest（所以没有 APP_BYTES）。
sleep 0.5
if ! grep -q "HANDSHAKE_OK version=TLSv1.3" "$D/tls-dest.log"; then
    echo "FAIL 载体目标没有完成 TLS 1.3 握手"
    cat "$D/tls-dest.log"
    exit 1
fi
if grep -q "APP_BYTES" "$D/tls-dest.log"; then
    echo "FAIL hidden 应用数据被转发给了载体目标"
    cat "$D/tls-dest.log"
    exit 1
fi
echo "PASS 载体目标证据（TLS1.3 握手完成、无 hidden 应用数据转发）"

# ── 2. 参数矩阵：padding / defer / pinning ─────────────────────────
info "2. transport-layer-padding（服务端 enabled + 客户端 enabled）"
: > "$D/tls-dest.log" 2>/dev/null || true
for size in 64 1200 8192 65536; do
    run_case "TLSMirror padding ${size}B" \
        timeout 60 env VMESS_TLS=1 VMESS_SNI=localhost VMESS_SKIP_VERIFY=1 \
        VMESS_TLSMIRROR_KEY="$KEY2" VMESS_TLSMIRROR_PADDING=1 \
        "$BIN" 127.0.0.1 "$TM_PAD_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$size"
done
sleep 0.3
grep -q "HANDSHAKE_OK version=TLSv1.3" "$D/tls-dest.log" \
    || { echo "FAIL padding 用例没有完成载体握手"; cat "$D/tls-dest.log"; exit 1; }

info "2b. defer-instance-derived-write-time（服务端 + 客户端都配置）"
for size in 1200 8192; do
    run_case "TLSMirror defer ${size}B" \
        timeout 60 env VMESS_TLS=1 VMESS_SNI=localhost VMESS_SKIP_VERIFY=1 \
        VMESS_TLSMIRROR_KEY="$KEY3" \
        VMESS_TLSMIRROR_DEFER_BASE_NS=50000000 \
        VMESS_TLSMIRROR_DEFER_UNIFORM_NS=20000000 \
        "$BIN" 127.0.0.1 "$TM_DEFER_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$size"
done

info "2c. 载体证书 pinning（不 skip-cert-verify，验证 BoringTLS 修饰器在载体上生效）"
run_case "TLSMirror 载体 pinning 64B" \
    timeout 60 env VMESS_TLS=1 VMESS_SNI=localhost \
    VMESS_FINGERPRINT="$CERT_FINGERPRINT" VMESS_TLSMIRROR_KEY="$KEY1" \
    "$BIN" 127.0.0.1 "$TM_PORT" "$UUID" 0 auto 127.0.0.1 "$ECHO_PORT" 64

# ── 3. TLSMirror over VMess WS ──────────────────────────────────────
info "3. TLSMirror over VMess WS（mihomo ws-path + tlsmirror-config）"
for size in 1200 8192; do
    run_case "TLSMirror VMess WS ${size}B" \
        tm_env "$KEY1" "$BIN" 127.0.0.1 "$TM_WS_PORT" "$UUID" 0 auto \
        127.0.0.1 "$ECHO_PORT" "$size" ws "$WS_PATH"
done

# ── 4. 负向 ─────────────────────────────────────────────────────────
info "4. 负向：错误 primary-key（服务端解不出 hidden 记录）"
expect_fail "错误 primary-key 明确失败" "对端在返回任何数据前关闭" \
    tm_env "$WRONG_KEY" "$BIN" --expect-fail 127.0.0.1 "$TM_PORT" "$UUID" \
    0 auto 127.0.0.1 "$ECHO_PORT"

info "4b. 负向：服务端没开 tlsmirror（普通 TLS ws inbound）"
expect_fail "普通 TLS 服务端明确失败" "握手时连接被关闭" \
    timeout 60 env VMESS_TLS=1 VMESS_SNI=localhost VMESS_SKIP_VERIFY=1 \
    VMESS_TLSMIRROR_KEY="$KEY1" \
    "$BIN" --expect-fail 127.0.0.1 "$PLAIN_WS_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" ws "$PLAIN_WS_PATH"

info "4c. 负向：载体目标只支持 TLS 1.2（要求 TLS 1.3 载体）"
expect_fail "TLS 1.2 载体明确拒绝" "TLS 1.3" \
    tm_env "$KEY4" "$BIN" --expect-fail 127.0.0.1 "$TM_TLS12_PORT" "$UUID" \
    0 auto 127.0.0.1 "$ECHO_PORT"

info "4d. 负向：载体证书 pinning 不匹配"
expect_fail "pin 不匹配明确失败" "证书" \
    timeout 60 env VMESS_TLS=1 VMESS_SNI=localhost \
    VMESS_FINGERPRINT="$WRONG_FINGERPRINT" VMESS_TLSMIRROR_KEY="$KEY1" \
    "$BIN" --expect-fail 127.0.0.1 "$TM_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT"

echo ""
echo "PASS TLSMirror 自检全部通过"
