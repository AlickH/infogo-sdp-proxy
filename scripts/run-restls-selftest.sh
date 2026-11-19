#!/bin/bash
# Restls 客户端（mihomo `restls-opts`）真实 E2E 自检。
#
# 客户端全部是生产代码：AnyTLSDialer → RestlsStream → RealityTLSStream（plain 模式
# 三个 Restls hook）→ 真实 mihomo anytls inbound with `res-tls`。服务端是真实
# mihomo（build/servers/mihomo/mihomo），伪装目标（res-tls.dest）是本机 Python
# TLS 1.3 站点（自签证书，客户端 skip-cert-verify）。
#
# 覆盖：
#   1. 正向：res-tls anytls inbound + 本机 TCP echo，64/1200/8192/65536B
#      逐字节回显；并用伪装站点日志证明「握手经目标站点完成、但应用数据没有
#      被转发给目标」（只有 Restls 认证成功才会这样）。
#   2. 自定义 restls-script（含 `~` 随机长度 / `<n` 命令）正向回显。
#   3. UDP：AnyTLS UOT 跑在 Restls 上（32/1200/8192B）。
#   4. 负向：错误 restls 密码、服务端不是 restls（普通 TLS anytls）、
#      目标站点证书校验失败（skip-cert-verify=false）；version-hint=tls12 /
#      缺 version-hint / 非法脚本 / 与 shadow-tls / mTLS / REALITY 组合
#      在注册期明确拒绝（supports=false）。
#   5. 普通 TLS AnyTLS 回归（restls 未配置时默认路径不变）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/restls"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/restls-selftest"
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

# ── 编译：生产代码 Restls + RealityTLS plain 模式 ───────────────────
info "编译 Restls 自检探针（AnyTLSDialer + Restls.swift + RealityTLS.mm）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败"
# JLS.swift（AnyTLSDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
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
    Tools/RestlsSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/AnyTLS/AnyTLSDialer.swift \
    ne/Proxy/AnyTLS/AnyTLSPadding.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "Restls 自检探针编译失败"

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

# 自签证书（ResTLS 的伪装目标 + 普通 TLS anytls listener 共用）。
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
ANYTLS_PASSWORD="anytls-protocol-pass"
RESTLS_PASSWORD="restls-protocol-pass"
CUSTOM_SCRIPT="120<1,200~50<2,300,400~100"
ANYTLS_RESTLS_PORT=$(free_port)
ANYTLS_SCRIPT_PORT=$(free_port)
ANYTLS_PLAIN_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: anytls-restls
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_RESTLS_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
  - name: anytls-restls-script
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_SCRIPT_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
      restls-script: "$CUSTOM_SCRIPT"
  - name: anytls-plain
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_PLAIN_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    certificate: mask.pem
    private-key: mask.key
EOF
} > "$CONFIG"

info "启动 mihomo（anytls + res-tls / res-tls+script / 普通 TLS）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$ANYTLS_RESTLS_PORT" "$ANYTLS_SCRIPT_PORT" "$ANYTLS_PLAIN_PORT"; do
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
    echo "PASS ${label}（${detail}）"
}

# 探针的 expect-fail 子命令语义：拨号/回显确实失败才 exit 0（并打印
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

restls_args() { # port [extra...]
    local port="$1"; shift
    "$BIN" anytls --server 127.0.0.1 --port "$port" \
        --password "$ANYTLS_PASSWORD" --restls-password "$RESTLS_PASSWORD" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" "$@"
}

# ── 1. 正向：Restls over AnyTLS 大包矩阵 ────────────────────────────
info "1. Restls over AnyTLS（mihomo anytls inbound + res-tls）"
: > "$D/tls-dest.log" 2>/dev/null || true
run_case "Restls AnyTLS 64/1200/8192/65536B" \
    restls_args "$ANYTLS_RESTLS_PORT" --sizes 64,1200,8192,65536 --timeout 12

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

# ── 2. 自定义 restls-script ────────────────────────────────────────
info "2. 自定义 restls-script（~ 随机长度 + <n 命令）"
run_case "Restls 自定义脚本 1200B" \
    restls_args "$ANYTLS_SCRIPT_PORT" --sizes 1200 \
    --restls-script "$CUSTOM_SCRIPT" --timeout 12

# ── 3. UDP（UOT over Restls）────────────────────────────────────────
info "3. AnyTLS UOT over Restls（UDP echo）"
"$BIN" udp --server 127.0.0.1 --port "$ANYTLS_RESTLS_PORT" \
    --password "$ANYTLS_PASSWORD" --restls-password "$RESTLS_PASSWORD" \
    --target-host 127.0.0.1 --target-port "$UDP_ECHO_PORT" \
    --sizes 32,1200,8192 --timeout 12 > "$D/udp-case.log" 2>&1 \
    || { echo "FAIL Restls UOT"; cat "$D/udp-case.log"; exit 1; }
grep -q "PASS Restls over AnyTLS UOT" "$D/udp-case.log" \
    || { echo "FAIL Restls UOT（没有 PASS）"; cat "$D/udp-case.log"; exit 1; }
echo "PASS Restls UOT（32/1200/8192B）"

# ── 4. 负向 ────────────────────────────────────────────────────────
info "4. 负向用例"

# 错误 restls 密码：listener 的客户端认证失败 → 回落成透明 relay，目标站点
# 收到的第一条服务端记录没有被 mask，客户端 TLS 解密失败。
expect_fail "错误 restls 密码" "外层 TLS 记录解密失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_RESTLS_PORT" \
    --password "$ANYTLS_PASSWORD" --restls-password "wrong-restls-pass" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" --timeout 8

# 服务端不是 restls（普通 TLS anytls listener）：TLS 能握手，但 Restls 记录
# 对普通 TLS 服务端无效，连接被断开；必须明确失败、不挂死。
expect_fail "服务端不是 restls（普通 TLS anytls）" "Restls" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_PLAIN_PORT" \
    --password "$ANYTLS_PASSWORD" --restls-password "$RESTLS_PASSWORD" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" --timeout 8

# 目标站点证书校验：skip-cert-verify=false 时自签伪装站点必须被拒绝。
expect_fail "伪装目标证书校验失败" "证书校验失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_RESTLS_PORT" \
    --password "$ANYTLS_PASSWORD" --restls-password "$RESTLS_PASSWORD" \
    --skip-cert-verify false \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" --timeout 8

# 注册期拒绝矩阵：version-hint=tls12 / 缺 version-hint / 非法脚本。
expect_fail "version-hint=tls12 明确拒绝" "tls12 未实现" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_RESTLS_PORT" \
    --password "$ANYTLS_PASSWORD" --restls-password "$RESTLS_PASSWORD" \
    --version-hint tls12 --target-host 127.0.0.1 --target-port "$ECHO_PORT"

# 组合与参数矩阵（supports() 断言，不联网）。
info "4b. supports() 矩阵（组合/参数拒绝）"
"$BIN" supports > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -q "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
echo "PASS supports 矩阵（shadow-tls/mTLS/REALITY 组合与 version-hint/脚本拒绝）"

# ── 5. 普通 TLS AnyTLS 回归（默认路径不变）──────────────────────────
info "5. 普通 TLS AnyTLS 回归（不带 restls-opts）"
"$BIN" anytls --server 127.0.0.1 --port "$ANYTLS_PLAIN_PORT" \
    --password "$ANYTLS_PASSWORD" --plain --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --sizes 1200 --timeout 12 > "$D/plain.log" 2>&1 \
    || { echo "FAIL 普通 TLS AnyTLS 回归"; cat "$D/plain.log"; exit 1; }
grep -q "PASS Restls over AnyTLS" "$D/plain.log" \
    || { echo "FAIL 普通 TLS AnyTLS 回归（没有 PASS）"; cat "$D/plain.log"; exit 1; }
echo "PASS 普通 TLS AnyTLS 回归"

echo ""
echo "PASS Restls 自检全部通过（Restls over AnyTLS 64/1200/8192/65536B + UOT + 负向 + 回归）"
