#!/bin/bash
# JLS 客户端（mihomo `jls-opts`）真实 E2E 自检。
#
# 客户端全部是生产代码：AnyTLSDialer → JLSStream → RealityTLSStream（plain 模式
# 两个 JLS additive hook）→ 真实 mihomo anytls inbound with `jls-config`。
# 服务端是真实 mihomo（build/servers/mihomo/mihomo），伪装目标（jls-config.dest）
# 是本机 Python TLS 1.3 站点（自签证书）。
#
# JLS 的认证在 TLS 握手层（ClientHello/ServerHello.random 用 AES-256-GCM
# username/password 派生值承载），所以「认证成功」的硬证据是：
#   - 客户端拿到能解开的 ServerHello.random 并完成 TLS/AnyTLS 会话；
#   - 服务端**没有**把连接回落到 jls-config.dest（伪装站点日志里没有 ACCEPT）。
# 认证失败（密码错/SNI 错/对端不是 JLS）时 mihomo 会把连接中转给 dest，
# 所以负向用例同时断言客户端明确报「JLS 认证失败」且伪装站点确实收到回落连接。
#
# 覆盖：
#   1. 正向：jls-config anytls inbound（显式 sni）+ 本机 TCP echo，
#      64/1200/8192/65536B 逐字节回显；伪装站点零连接证据。
#   2. 正向：jls-config 未配置 sni（默认用 dest 主机名）时的 SNI 校验路径。
#   3. UDP：AnyTLS UOT 跑在 JLS 上（32/1200/8192B）。
#   4. 负向：错误 JLS 密码、错误 SNI、对端不是 JLS（普通 TLS anytls）；
#      缺 username/password；与 shadow-tls / restls / mTLS / ECH / REALITY 组合。
#   5. 普通 TLS AnyTLS 回归（jls 未配置时默认路径不变）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/jls"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/jls-selftest"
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

# ── 编译：生产代码 JLS + RealityTLS plain 模式 ──────────────────────
info "编译 JLS 自检探针（AnyTLSDialer + JLS.swift + RealityTLS.mm）"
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
    Tools/JLSSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/AnyTLS/AnyTLSDialer.swift \
    ne/Proxy/AnyTLS/AnyTLSPadding.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "JLS 自检探针编译失败"

# ── 本机服务：TCP echo / UDP echo / 伪装 TLS 站点 ────────────────────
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

# 伪装目标：真实 TLS 1.3 站点（自签）。JLS 认证成功时 mihomo listener 完全不
# 连它（所以正向用例断言日志里没有 ACCEPT）；认证失败时 mihomo 把连接中转
# 给它（负向用例断言出现 ACCEPT）。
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

# 自签证书（JLS 的伪装目标 + 普通 TLS anytls listener 共用）。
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
JLS_USER="jls-user"
JLS_PASSWORD="jls-protocol-pass"
JLS_SNI="mask.example.com"
ANYTLS_JLS_PORT=$(free_port)
ANYTLS_JLS_DEFAULT_SNI_PORT=$(free_port)
ANYTLS_PLAIN_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: anytls-jls
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_JLS_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    jls-config:
      enable: true
      users:
        - username: $JLS_USER
          password: $JLS_PASSWORD
      dest: 127.0.0.1:$DEST_PORT
      sni: $JLS_SNI
  - name: anytls-jls-default-sni
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_JLS_DEFAULT_SNI_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    jls-config:
      enable: true
      users:
        - username: $JLS_USER
          password: $JLS_PASSWORD
      dest: 127.0.0.1:$DEST_PORT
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

info "启动 mihomo（anytls + jls-config / jls 默认 SNI / 普通 TLS）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$ANYTLS_JLS_PORT" "$ANYTLS_JLS_DEFAULT_SNI_PORT" "$ANYTLS_PLAIN_PORT"; do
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
    timeout 30 "$@" > "$out" 2>&1 || rc=$?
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
    echo "PASS ${label}（${failureLine:0:200}）"
}

jls_args() { # port [extra...]
    local port="$1"; shift
    "$BIN" anytls --server 127.0.0.1 --port "$port" \
        --password "$ANYTLS_PASSWORD" \
        --jls-username "$JLS_USER" --jls-password "$JLS_PASSWORD" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" "$@"
}

# 客户端 JLS 握手日志（证明线上确实做了 random 认证）。
export FLAME_JLS_LOG="$D/jls-client.log"
export FLAME_REALITY_LOG="$D/reality-client.log"

# ── 1. 正向：JLS over AnyTLS 大包矩阵 ───────────────────────────────
info "1. JLS over AnyTLS（mihomo anytls inbound + jls-config 显式 SNI）"
: > "$D/tls-dest.log" 2>/dev/null || true
: > "$D/jls-client.log" 2>/dev/null || true
run_case "JLS AnyTLS 64/1200/8192/65536B（SNI=${JLS_SNI}）" \
    jls_args "$ANYTLS_JLS_PORT" --sni "$JLS_SNI" \
    --sizes 64,1200,8192,65536 --timeout 12

# 客户端证据：ClientHello random 是 JLS 派生值；ServerHello 认证通过。
if ! grep -q "client hello authData=" "$D/jls-client.log"; then
    echo "FAIL 客户端没有打印 JLS ClientHello 认证日志"
    cat "$D/jls-client.log" 2>/dev/null || true
    exit 1
fi
if ! grep -q "server hello auth=true" "$D/jls-client.log"; then
    echo "FAIL 客户端没有记录 JLS ServerHello 认证通过"
    cat "$D/jls-client.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 客户端 JLS 认证日志（ClientHello fakeRandom + ServerHello auth=true）"

# 服务端证据：认证成功时 mihomo 完全不连伪装目标。
sleep 0.5
if grep -q "ACCEPT" "$D/tls-dest.log" 2>/dev/null; then
    echo "FAIL JLS 认证成功后仍有连接被回落到伪装目标"
    cat "$D/tls-dest.log"
    exit 1
fi
echo "PASS 伪装目标证据（JLS 认证成功：零回落连接）"

# 握手完成日志里的 ServerHello.random 是 JLS 派生值（不是普通 TLS 随机数），
# 证明客户端确实解出了服务端用 username/password 生成的认证值。
if ! grep -q "handshake ready serverRandom=[0-9a-f]\{64\}" "$D/jls-client.log"; then
    echo "FAIL 客户端日志里没有 JLS 握手完成 + ServerHello.random 派生值"
    cat "$D/jls-client.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 客户端证据（ServerHello.random 派生值 + 握手完成）"

# ── 2. 正向：服务端没配 sni 时的默认 SNI 校验 ──────────────────────
info "2. JLS 默认 SNI（jls-config 未配置 sni → 服务端用 dest 主机名 127.0.0.1）"
run_case "JLS AnyTLS 默认 SNI 1200B" \
    jls_args "$ANYTLS_JLS_DEFAULT_SNI_PORT" --sizes 1200 --timeout 12

# ── 3. UDP（UOT over JLS）──────────────────────────────────────────
info "3. AnyTLS UOT over JLS（UDP echo）"
"$BIN" udp --server 127.0.0.1 --port "$ANYTLS_JLS_PORT" \
    --password "$ANYTLS_PASSWORD" \
    --jls-username "$JLS_USER" --jls-password "$JLS_PASSWORD" \
    --sni "$JLS_SNI" \
    --target-host 127.0.0.1 --target-port "$UDP_ECHO_PORT" \
    --sizes 32,1200,8192 --timeout 12 > "$D/udp-case.log" 2>&1 \
    || { echo "FAIL JLS UOT"; cat "$D/udp-case.log"; exit 1; }
grep -q "PASS JLS over AnyTLS UOT" "$D/udp-case.log" \
    || { echo "FAIL JLS UOT（没有 PASS）"; cat "$D/udp-case.log"; exit 1; }
echo "PASS JLS UOT（32/1200/8192B）"

# ── 4. 负向 ────────────────────────────────────────────────────────
info "4. 负向用例"

# 错误 JLS 密码：服务端按用户列表解不开 ClientHello.random，回落伪装站点；
# 客户端拿到目标站点的 ServerHello 后解不开，必须明确报 JLS 认证失败。
: > "$D/tls-dest.log" 2>/dev/null || true
expect_fail "错误 JLS 密码" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_JLS_PORT" \
    --password "$ANYTLS_PASSWORD" --jls-username "$JLS_USER" \
    --jls-password "wrong-jls-pass" --sni "$JLS_SNI" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" --timeout 8
sleep 0.3
if ! grep -q "ACCEPT" "$D/tls-dest.log" 2>/dev/null; then
    echo "FAIL 错误 JLS 密码时服务端没有回落到伪装目标（说明认证竟然通过了？）"
    cat "$D/tls-dest.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 错误 JLS 密码回落证据（伪装目标收到 ACCEPT）"

# 错误 SNI：服务端 jls-config.sni 校验不通过，同样回落伪装站点。
: > "$D/tls-dest.log" 2>/dev/null || true
expect_fail "错误 SNI" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_JLS_PORT" \
    --password "$ANYTLS_PASSWORD" --jls-username "$JLS_USER" \
    --jls-password "$JLS_PASSWORD" --sni "wrong.example.com" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" --timeout 8
sleep 0.3
if ! grep -q "ACCEPT" "$D/tls-dest.log" 2>/dev/null; then
    echo "FAIL 错误 SNI 时服务端没有回落到伪装目标"
    cat "$D/tls-dest.log" 2>/dev/null || true
    exit 1
fi
echo "PASS 错误 SNI 回落证据（伪装目标收到 ACCEPT）"

# 服务端不是 JLS（普通 TLS anytls listener）：TLS 能握手，但 ServerHello.random
# 解不开，必须明确失败、不挂死。
expect_fail "服务端不是 JLS（普通 TLS anytls）" "JLS 认证失败" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_PLAIN_PORT" \
    --password "$ANYTLS_PASSWORD" --jls-username "$JLS_USER" \
    --jls-password "$JLS_PASSWORD" \
    --target-host 127.0.0.1 --target-port "$ECHO_PORT" --timeout 8

# 非法 jls-opts：缺 username / 缺 password 在注册期明确拒绝。
expect_fail "jls-opts 缺 username 明确拒绝" "需要 username" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_JLS_PORT" \
    --password "$ANYTLS_PASSWORD" --jls-password "$JLS_PASSWORD" \
    --sni "$JLS_SNI" --target-host 127.0.0.1 --target-port "$ECHO_PORT"
expect_fail "jls-opts 缺 password 明确拒绝" "需要 password" \
    "$BIN" expect-fail --server 127.0.0.1 --port "$ANYTLS_JLS_PORT" \
    --password "$ANYTLS_PASSWORD" --jls-username "$JLS_USER" \
    --sni "$JLS_SNI" --target-host 127.0.0.1 --target-port "$ECHO_PORT"

# 组合与参数矩阵（supports() 断言，不联网）。
info "4b. supports() 矩阵（组合/参数拒绝 + 链式）"
"$BIN" supports > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -q "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
echo "PASS supports 矩阵（shadow-tls/restls/mTLS/ECH/REALITY 组合、缺字段、链式拒绝）"

# ── 5. 普通 TLS AnyTLS 回归（默认路径不变）──────────────────────────
info "5. 普通 TLS AnyTLS 回归（不带 jls-opts）"
"$BIN" anytls --server 127.0.0.1 --port "$ANYTLS_PLAIN_PORT" \
    --password "$ANYTLS_PASSWORD" --plain --target-host 127.0.0.1 \
    --target-port "$ECHO_PORT" --sizes 1200 --timeout 12 > "$D/plain.log" 2>&1 \
    || { echo "FAIL 普通 TLS AnyTLS 回归"; cat "$D/plain.log"; exit 1; }
grep -q "PASS 普通 TLS over AnyTLS" "$D/plain.log" \
    || { echo "FAIL 普通 TLS AnyTLS 回归（没有 PASS）"; cat "$D/plain.log"; exit 1; }
echo "PASS 普通 TLS AnyTLS 回归"

echo ""
echo "PASS JLS 自检全部通过（JLS over AnyTLS 64/1200/8192/65536B + 默认 SNI + UOT + 负向 + 回归）"
