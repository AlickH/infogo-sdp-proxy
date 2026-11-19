#!/bin/bash
# SS / Snell 的 Restls・JLS obfs 真实 E2E 自检。
#
# 客户端全部是生产代码：
#   - ss：ShadowsocksDialer（plugin: restls/jls）→ RestlsStream/JLSStream
#         → RealityTLSStream（plain 模式）→ 真实 mihomo shadowsocks inbound
#         的 `res-tls` / `jls-config`；
#   - snell：SnellDialer（obfs-opts.mode: restls/jls）→ 同一套 Restls/JLS 流
#         → 真实 mihomo snell inbound 的 `res-tls` / `jls-config`。
# 伪装目标（res-tls/jls-config 的 dest）是本机 Python TLS 1.3 站点（自签证书）。
#
# 覆盖：
#   1. ss + restls：64/1200/8192/65536B 回显 + 伪装站点证据（TLS1.3 握手完成、
#      认证后应用数据不再转发给 dest）；ss + jls：同尺寸 + dest 零回落证据。
#   2. snell + restls / snell + jls：同尺寸回显（v4）。
#   3. UDP：ss 的 restls/jls 经典 UDP 明确拒绝、udp-over-tcp 仍受支持；
#      snell 的 UDP-over-TCP 跑在 restls/jls 上（64/1200/8192B）。
#   4. supports() 矩阵：缺字段/非法 version-hint/未实现字段（fingerprint、
#      client-fingerprint、jls 的 skip-cert-verify）/restls 与 shadow-tls 互斥/
#      restls 与 simple-obfs 冲突/平铺 obfs=restls/旧 restls-opts 写法/v6 规则。
#   5. 负向：错误 restls 密码、错误 jls 密码、错误 SNI、对端不是 restls/jls、
#      restls 伪装目标证书校验失败（skip-cert-verify=false）。
#   6. 默认路径回归：不带 obfs 的普通 ss / snell 仍能回显。
#
# ⚠ 已知上游缺陷（[!]，见 CHECKLIST）：mihomo snell inbound + res-tls 在
# 「连接建立后立即发请求 + 数据」时**偶发** snell AEAD 读失败，回
# CommandError(0x65, "Remote EOF")。根因已用记录级对比定位在 **mihomo 上游
# `tunnel/tunnel.go` 的 inbound Peek**（不是客户端、也不是本文件第 3 节的接线）：
#   解析完 snell 请求头后，tunnel 先 SetReadDeadline(now+200ms) 做 1 字节 Peek，
#   拨号完成后再 SetReadDeadline(now) 打断未完成的 peek；这个读会穿透 Snell v4
#   帧层与 Restls 记录层，被打断时已消费的「半个帧」无法回滚 → 下一次读把载荷
#   当帧头 → `cipher: message authentication failed` → 中继关连接 → 服务端在写出
#   响应前 Close → CommandError(Remote EOF)。
#   证据：mihomo Go 参考客户端在加一个 relay 增加时延后同样 6/10~17/20 失败、错误
#   逐字相同；我方客户端写出的每个 Restls 记录都被服务端逐条接受（readRestlsAppData
#   OK）、relay 独立解码 MAC/计数器全对 → 记录层无缺陷。详见
#   `scripts/run-snell-restls-default-script-stability.sh` 头部说明与该脚本
#   RESTLS_REF=go / RESTLS_TAP=1 的复现路径。
# 显式 restls-script（不带 `<1`）只是让竞态窗口变小、不是修复：本文件 E2E 仍用
# 显式脚本以保持 CI 稳定，默认脚本的可复现缺陷由
# `scripts/run-snell-restls-default-script-stability.sh` 单独观察（预期低概率失败，
# 不在这里假装通过）。上游修好后两处都应稳定。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、timeout、build/servers/mihomo/mihomo。
# 缺依赖明确非 0 退出，不假 PASS；端口/证书每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/ss-snell-tls-mods"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/probe"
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

# ── 编译：生产代码 SS/Snell + Restls/JLS + RealityTLS plain 模式 ──────
info "编译 SS/Snell Restls・JLS 自检探针"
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
# 自检只链接需要的协议层：ShadowTLS 不参与（SS/Snell 的 restls/jls 是独立层）。
cat > "$D/ProbeStub.swift" <<'STUB'
import Foundation
protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
    var supportsChaining: Bool { get }
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
}
extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
    var supportsChaining: Bool { false }
    func connectOver(base: ProxyStream, host: String, port: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        base.cancel()
        completion(.failure(DialerError.transport("self-test stub")))
    }
}
STUB
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal -D SHADOWTLS_DISABLED \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header "$D/bridge.h" \
    "$D/ProbeStub.swift" \
    Tools/SSSnelTLSModsSelfTest.swift Tools/NativeSelfTestSupport.swift \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift ne/Proxy/KCPTun/*.swift \
    ne/Proxy/Snell/SnellCrypto.swift ne/Proxy/Snell/SnellDialer.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -framework CryptoKit \
    -lc++ -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "SS/Snell Restls・JLS 自检探针编译失败"

# ── 本机服务：TCP echo / UDP echo / 伪装 TLS 站点 ────────────────────
info "启动本机服务（TCP echo / UDP echo / 伪装 TLS 站点）"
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

# 伪装目标：真实 TLS 1.3 站点（自签）。restls 认证成功时 listener 只把握手
# 记录转发给它、应用数据留在 Restls 记录层（所以看到 HANDSHAKE_OK、没有
# APP_BYTES）；JLS 认证成功时 listener 完全不连它（日志里没有 ACCEPT）。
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

# 自签证书（restls/jls 的伪装目标；mihomo 的 SAFE_PATHS 只允许 home 目录下的
# 证书路径，所以生成后复制进 mihomo-home）。
SELF_CERT="$D/certs/mask.pem"
SELF_KEY="$D/certs/mask.key"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$SELF_KEY" \
    -out "$SELF_CERT" -days 30 -subj "/CN=mask.example.com" >/dev/null 2>&1 \
    || fail "自签证书生成失败"

"$PY" "$D/tls_dest.py" "$DEST_PORT" "$SELF_CERT" "$SELF_KEY" \
    > "$D/tls-dest.log" 2>&1 &
PIDS+=("$!")

for log in "$D/echo.log" "$D/udp-echo.log" "$D/tls-dest.log"; do
    wait_for_log "$log" READY "本机服务 $log"
done

# ── mihomo inbound（ss/snell × res-tls/jls-config/plain）─────────────
SS_PASSWORD="ss-tls-mods-pass"
SNELL_PSK="snell-tls-mods-psk-0123456789"
RESTLS_PASSWORD="restls-protocol-pass"
# Snell over restls 用显式脚本（见文件头 [!] 说明）：不带 `<1` 写挂起。
SNELL_RESTLS_SCRIPT="600~100,600~100,600~100,600~100,600~100"
JLS_USER="jls-user"
JLS_PASSWORD="jls-protocol-pass"
SNI="mask.example.com"
SS_RESTLS_PORT=$(free_port)
SS_JLS_PORT=$(free_port)
SS_PLAIN_PORT=$(free_port)
SNELL_RESTLS_PORT=$(free_port)
SNELL_JLS_PORT=$(free_port)
SNELL_PLAIN_PORT=$(free_port)
CONFIG="$D/mihomo.yaml"

{
    cat <<EOF
log-level: info
mode: rule
ipv6: false
listeners:
  - name: ss-restls
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_RESTLS_PORT
    cipher: aes-128-gcm
    password: $SS_PASSWORD
    udp: false
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
  - name: ss-jls
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_JLS_PORT
    cipher: aes-128-gcm
    password: $SS_PASSWORD
    udp: false
    jls-config:
      enable: true
      users:
        - username: $JLS_USER
          password: $JLS_PASSWORD
      dest: 127.0.0.1:$DEST_PORT
      sni: $SNI
  - name: ss-plain
    type: shadowsocks
    listen: 127.0.0.1
    port: $SS_PLAIN_PORT
    cipher: aes-128-gcm
    password: $SS_PASSWORD
    udp: false
  - name: snell-restls
    type: snell
    listen: 127.0.0.1
    port: $SNELL_RESTLS_PORT
    psk: $SNELL_PSK
    version: 4
    res-tls:
      enable: true
      dest: 127.0.0.1:$DEST_PORT
      password: $RESTLS_PASSWORD
      # 与客户端一致：不带 <n 写挂起（见文件头 [!] 说明）。
      restls-script: "$SNELL_RESTLS_SCRIPT"
  - name: snell-jls
    type: snell
    listen: 127.0.0.1
    port: $SNELL_JLS_PORT
    psk: $SNELL_PSK
    version: 4
    jls-config:
      enable: true
      users:
        - username: $JLS_USER
          password: $JLS_PASSWORD
      dest: 127.0.0.1:$DEST_PORT
      sni: $SNI
  - name: snell-plain
    type: snell
    listen: 127.0.0.1
    port: $SNELL_PLAIN_PORT
    psk: $SNELL_PSK
    version: 4
rules:
  - MATCH,DIRECT
EOF
} > "$CONFIG"

info "启动 mihomo（ss/snell × res-tls / jls-config / plain）"
"$MIHOMO" -d "$D/mihomo-home" -f "$CONFIG" > "$D/mihomo.log" 2>&1 &
PIDS+=("$!")
for port in "$SS_RESTLS_PORT" "$SS_JLS_PORT" "$SS_PLAIN_PORT" \
            "$SNELL_RESTLS_PORT" "$SNELL_JLS_PORT" "$SNELL_PLAIN_PORT"; do
    wait_for_log "$D/mihomo.log" "127.0.0.1:$port" "mihomo listener $port"
done

# ── 断言工具 ────────────────────────────────────────────────────────
COMMON_ENV=(OBFS_HOST="$SNI" RESTLS_PASSWORD="$RESTLS_PASSWORD"
            JLS_USERNAME="$JLS_USER" JLS_PASSWORD="$JLS_PASSWORD")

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

# expect_fail 语义：探针必须明确失败（exit 0 且打印 EXPECTED_FAILURE=），
# 失败原因里含 needle；打通反而 exit 1。
expect_fail() { # label needle command...
    local label="$1" needle="$2"; shift 2
    local out="$D/negative.log" rc=0
    timeout 60 "$@" "$BIN" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：预期明确失败，但探针判定未失败（rc=$rc）"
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

# env 前缀以数组方式传给 env(1)：调用方用 "${args[@]}"。
# 这里用 shell 数组拼装：每个用例显式列出变量。
run_probe() { # label env...  —— 最后一个参数是探针路径
    local label="$1"; shift
    run_case "$label" env "$@" "$BIN"
}

# ── 1. SS + Restls / JLS ────────────────────────────────────────────
info "1. ss + restls（mihomo shadowsocks inbound + res-tls）"
: > "$D/tls-dest.log" 2>/dev/null || true
run_probe "ss restls 64/1200/8192/65536B" \
    "${COMMON_ENV[@]}" PROTO=ss MODE=restls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_RESTLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    SIZES=64,1200,8192,65536
sleep 0.5
grep -q "HANDSHAKE_OK version=TLSv1.3" "$D/tls-dest.log" \
    || { echo "FAIL restls 伪装目标没有完成 TLS 1.3 握手"; cat "$D/tls-dest.log"; exit 1; }
grep -q "APP_BYTES" "$D/tls-dest.log" \
    && { echo "FAIL restls 认证成功后仍有应用数据转发给伪装目标"; cat "$D/tls-dest.log"; exit 1; }
echo "PASS ss restls 伪装目标证据（TLS1.3 握手完成、无应用数据转发）"

info "2. ss + jls（mihomo shadowsocks inbound + jls-config）"
: > "$D/tls-dest.log" 2>/dev/null || true
run_probe "ss jls 64/1200/8192/65536B" \
    "${COMMON_ENV[@]}" PROTO=ss MODE=jls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_JLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    SIZES=64,1200,8192,65536
sleep 0.5
grep -q "ACCEPT" "$D/tls-dest.log" \
    && { echo "FAIL jls 认证成功后仍有连接被回落到伪装目标"; cat "$D/tls-dest.log"; exit 1; }
echo "PASS ss jls 伪装目标证据（认证成功：零回落连接）"

# ── 3. Snell + Restls / JLS ─────────────────────────────────────────
info "3. snell + restls / jls（mihomo snell inbound + res-tls/jls-config）"
: > "$D/tls-dest.log" 2>/dev/null || true
run_probe "snell restls 64/1200/8192/65536B" \
    "${COMMON_ENV[@]}" RESTLS_SCRIPT="$SNELL_RESTLS_SCRIPT" \
    PROTO=snell MODE=restls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_RESTLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    SIZES=64,1200,8192,65536
sleep 0.3
grep -q "HANDSHAKE_OK version=TLSv1.3" "$D/tls-dest.log" \
    || { echo "FAIL snell restls 伪装目标没有完成 TLS 1.3 握手"; cat "$D/tls-dest.log"; exit 1; }
echo "PASS snell restls 伪装目标证据（TLS1.3 握手完成）"

: > "$D/tls-dest.log" 2>/dev/null || true
run_probe "snell jls 64/1200/8192/65536B" \
    "${COMMON_ENV[@]}" PROTO=snell MODE=jls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_JLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    SIZES=64,1200,8192,65536
sleep 0.3
grep -q "ACCEPT" "$D/tls-dest.log" \
    && { echo "FAIL snell jls 认证成功后仍有连接被回落到伪装目标"; cat "$D/tls-dest.log"; exit 1; }
echo "PASS snell jls 伪装目标证据（认证成功：零回落连接）"

# ── 4. UDP ──────────────────────────────────────────────────────────
info "4. UDP：ss 经典 UDP 拒绝 / snell UDP-over-TCP over restls・jls"
run_probe "ss restls 经典 UDP 明确拒绝" \
    "${COMMON_ENV[@]}" PROTO=ss MODE=restls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_RESTLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    CHECK_UDP=1
run_probe "ss jls 经典 UDP 明确拒绝" \
    "${COMMON_ENV[@]}" PROTO=ss MODE=jls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_JLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    CHECK_UDP=1
run_probe "snell restls UDP-over-TCP 64/1200/8192B" \
    "${COMMON_ENV[@]}" RESTLS_SCRIPT="$SNELL_RESTLS_SCRIPT" \
    PROTO=snell MODE=restls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_RESTLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    CHECK_UDP=1 SIZES=64,1200,8192
run_probe "snell jls UDP-over-TCP 64/1200/8192B" \
    "${COMMON_ENV[@]}" PROTO=snell MODE=jls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_JLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    CHECK_UDP=1 SIZES=64,1200,8192

# ── 5. 负向 ─────────────────────────────────────────────────────────
info "5. 负向用例"
: > "$D/tls-dest.log" 2>/dev/null || true
expect_fail "ss restls 错误密码" "Restls" \
    env "${COMMON_ENV[@]}" RESTLS_PASSWORD=wrong-restls-pass \
    PROTO=ss MODE=restls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_RESTLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    EXPECT_FAIL=1 SIZES=64
sleep 0.3
# 认证失败时 mihomo 把连接回落成到 dest 的透明中继（dest 日志出现 ACCEPT）；
# 客户端随后在解密第一条服务端记录时失败（TLS 握手被掐断，dest 侧是 EOF），
# 所以证据是「回落发生」，不要求 dest 完成握手。
grep -q "ACCEPT" "$D/tls-dest.log" \
    || { echo "FAIL 错误 restls 密码时没有回落到伪装目标"; cat "$D/tls-dest.log"; exit 1; }
echo "PASS ss restls 错误密码回落证据（伪装目标收到回落连接）"

expect_fail "ss jls 错误密码" "JLS 认证失败" \
    env "${COMMON_ENV[@]}" JLS_PASSWORD=wrong-jls-pass \
    PROTO=ss MODE=jls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_JLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    EXPECT_FAIL=1 SIZES=64
expect_fail "ss jls 错误 SNI" "JLS 认证失败" \
    env "${COMMON_ENV[@]}" OBFS_HOST=wrong.example.com \
    PROTO=ss MODE=jls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_JLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    EXPECT_FAIL=1 SIZES=64
expect_fail "ss restls 伪装目标证书校验失败" "证书" \
    env "${COMMON_ENV[@]}" SKIP_CERT_VERIFY=0 \
    PROTO=ss MODE=restls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_RESTLS_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    EXPECT_FAIL=1 SIZES=64
expect_fail "ss restls 对端不是 restls（普通 ss inbound）" "Restls" \
    env "${COMMON_ENV[@]}" PROTO=ss MODE=restls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_PLAIN_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    EXPECT_FAIL=1 SIZES=64
expect_fail "ss jls 对端不是 jls（普通 ss inbound）" "JLS" \
    env "${COMMON_ENV[@]}" PROTO=ss MODE=jls SS_HOST=127.0.0.1 \
    SS_PORT="$SS_PLAIN_PORT" SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" \
    EXPECT_FAIL=1 SIZES=64

expect_fail "snell restls 错误密码" "Restls" \
    env "${COMMON_ENV[@]}" RESTLS_SCRIPT="$SNELL_RESTLS_SCRIPT" \
    RESTLS_PASSWORD=wrong-restls-pass \
    PROTO=snell MODE=restls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_RESTLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    EXPECT_FAIL=1 SIZES=64
expect_fail "snell jls 错误密码" "JLS 认证失败" \
    env "${COMMON_ENV[@]}" JLS_PASSWORD=wrong-jls-pass \
    PROTO=snell MODE=jls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_JLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    EXPECT_FAIL=1 SIZES=64
expect_fail "snell restls 伪装目标证书校验失败" "证书" \
    env "${COMMON_ENV[@]}" RESTLS_SCRIPT="$SNELL_RESTLS_SCRIPT" SKIP_CERT_VERIFY=0 \
    PROTO=snell MODE=restls SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_RESTLS_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    EXPECT_FAIL=1 SIZES=64

# ── 6. supports() 矩阵（组合互斥/参数拒绝，不联网）──────────────────
info "6. supports() 矩阵"
SUPPORTS=1 "$BIN" > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -q "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
echo "PASS supports 矩阵（缺字段/非法 version-hint/未实现字段/互斥/v6 规则）"

# ── 7. 默认路径回归（不带 obfs）─────────────────────────────────────
info "7. 默认路径回归（普通 ss / snell，不带插件或 obfs）"
run_probe "普通 ss 回归 1200B" \
    PROTO=ss MODE=none SS_HOST=127.0.0.1 SS_PORT="$SS_PLAIN_PORT" \
    SS_CIPHER=aes-128-gcm SS_PASSWORD="$SS_PASSWORD" SIZES=1200
run_probe "普通 snell 回归 1200B" \
    PROTO=snell MODE=none SNELL_SERVER=127.0.0.1 \
    SNELL_PORT="$SNELL_PLAIN_PORT" SNELL_PSK="$SNELL_PSK" SNELL_VERSION=4 \
    SIZES=1200

echo ""
echo "PASS SS/Snell Restls・JLS 自检全部通过（ss × restls/jls 64/1200/8192/65536B + snell jls 同尺寸 + snell restls（显式脚本）同尺寸 + UDP + 9 负向 + 互斥矩阵 + 默认路径回归）"
echo "NOTE Snell Restls + mihomo 默认 restls-script 的 [!] 限制见文件头与 CHECKLIST"
