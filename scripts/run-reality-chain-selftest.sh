#!/bin/bash
# REALITY 链式拨号（REALITY over 任意前置 ProxyStream）真实 E2E。
#
# 拓扑（全部本机、动态端口、独立进程）：
#
#   probe（生产代码：DialerRegistry + ChainedProxyDialer + RealityOverStream）
#     │  ① SS 客户端 → mihomo A shadowsocks inbound（前置）
#     │  ② 在 SS 流上跑 REALITY TLS 1.3 握手（socketpair 把前置流交给自写引擎）
#     │  ③ 内层 VLESS / Trojan / VMess → mihomo B REALITY inbound → 本机 echo
#     ▼
#   前置 A 的日志给出「流量真的经过前置」的证据；B 的 debug 日志给出
#   REALITY 认证成功的证据（两端 AuthKey 逐字节一致、握手 err=<nil>、
#   X25519 key_share、short-id）；错误 public-key/short-id 时 B 回落伪装站点
#   （forwarded SNI）且客户端明确「REALITY 认证失败」。
#
# 覆盖：
#   1) vless / trojan / vmess × REALITY over SS：64 / 1200 / 8192 / 65536B
#      逐字节回显；
#   2) REALITY 之上的 ws / grpc 传输层与 xtls-rprx-vision 在链式流上工作；
#   3) REALITY 认证证据：客户端 authKey 前 16 字节与 B 服务端日志逐字节一致、
#      short-id 一致、X25519MLKEM768=false、handshake err=<nil>；
#   4) 负向：错误 public-key / 错误 short-id → 明确「REALITY 认证失败」，
#      B 日志出现 forwarded SNI（认证失败回落 dest）；错误前置密码 / 前置
#      进程断开 → 15s 内明确失败不挂死；
#   5) 链式 UDP：ChainedProxyDialer.udpTransport 返回 nil 且日志明确
#      「UDP 不能链式转发」，不回退直连；
#   6) 无链式默认路径回归：不配 dialer-proxy 的 REALITY 节点仍走自建 socket
#      直连并回显，且前置日志零新增；
#   7) 支持/拒绝矩阵：REALITY × tcp/ws/grpc/httpupgrade/vision 支持链式，
#      与 mTLS/ECH/pinning/ShadowTLS/QUIC/vision×传输层 的互斥规则保持。
#
# 依赖：mihomo（仓库默认 build/servers/mihomo/mihomo，可用 MIHOMO 覆盖）、
#       swiftc / clang++ / python3(ssl) / openssl。缺依赖非 0。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/reality-chain"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
mkdir -p "$D/objc"

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }

info "依赖检查"
[ -x "$MIHOMO" ] || fail "需要 mihomo：MIHOMO_BIN=/path/to/mihomo $0（仓库内默认 build/servers/mihomo/mihomo）"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
"$PY" -c "import ssl" >/dev/null 2>&1 || fail "python3 没有 ssl 模块"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PYPORT
}

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
    wait 2>/dev/null || true
}
trap cleanup EXIT

wait_log() { # file marker [limit]
    local file="$1" marker="$2" limit="${3:-300}"
    for _ in $(seq 1 "$limit"); do
        grep -q "$marker" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "等待 $file 出现 '$marker' 超时" >&2
    cat "$file" >&2 2>/dev/null || true
    return 1
}

# 并发开发时别的 agent 可能在编译窗口内改源码（swiftc 会报
# "input file ... was modified during the build"），重试即可。
retry_build() {
    local attempt=1
    while true; do
        if "$@"; then return 0; fi
        if [ "$attempt" -ge 4 ]; then
            echo "  （重试 $attempt/4）" >&2
            return 1
        fi
        echo "  编译失败（可能有并发修改），重试 $attempt/4"
        attempt=$((attempt + 1))
        sleep 2
    done
}

# ── 端口与身份 ──────────────────────────────────────────────────────
FRONT_PORT=$(free_port)
VLESS_TCP_PORT=$(free_port)
VLESS_WS_PORT=$(free_port)
VLESS_GRPC_PORT=$(free_port)
VLESS_VISION_PORT=$(free_port)
TROJAN_TCP_PORT=$(free_port)
TROJAN_WS_PORT=$(free_port)
TROJAN_GRPC_PORT=$(free_port)
VMESS_TCP_PORT=$(free_port)
ECHO_PORT=$(free_port)
DEST_PORT=$(free_port)
FRONT_PASSWORD="reality-chain-front-pass"
TROJAN_PASSWORD="reality-chain-trojan-pass"
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
SNI="www.apple.com"
SHORT_ID=$("$PY" -c 'import secrets; print(secrets.token_hex(8))')

KEYS=$("$MIHOMO" generate reality-keypair)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/PublicKey/{print $2}')
WRONG_KEYS=$("$MIHOMO" generate reality-keypair)
WRONG_PUBLIC_KEY=$(echo "$WRONG_KEYS" | awk -F': ' '/PublicKey/{print $2}')
[ -n "$PRIVATE_KEY" ] && [ -n "$PUBLIC_KEY" ] || fail "mihomo 生成 REALITY 密钥失败"
[ "$WRONG_PUBLIC_KEY" != "$PUBLIC_KEY" ] || fail "错误公钥生成失败"

# ── 本机服务：echo（内层目标）+ dest（REALITY 伪装站点，认证失败时回落）────
info "启动本机 TCP echo（:${ECHO_PORT}）与 REALITY fallback dest（tls:${DEST_PORT}）"
cat > "$D/echo.py" <<PYECHO
import socket, threading
port = $ECHO_PORT
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(64)
print("ready", flush=True)
def handle(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    client, _ = s.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYECHO
"$PY" "$D/echo.py" > "$D/echo.log" 2>&1 &
PIDS+=($!)
wait_log "$D/echo.log" ready 200

"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$D/dest.key" \
    -out "$D/dest.crt" -days 1 -subj "/CN=$SNI" >/dev/null 2>&1
cat > "$D/dest.py" <<PYDEST
import ssl, socket, threading
port = $DEST_PORT
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("$D/dest.crt", "$D/dest.key")
server = socket.socket(); server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port)); server.listen(32)
print("ready", flush=True)
def handle(conn):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        while True:
            data = tls.recv(4096)
            if not data: break
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    except Exception:
        pass
    finally:
        try: conn.close()
        except OSError: pass
while True:
    client, _ = server.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PYDEST
"$PY" "$D/dest.py" > "$D/dest.log" 2>&1 &
PIDS+=($!)
wait_log "$D/dest.log" ready 200

# ── mihomo A：前置 shadowsocks inbound ─────────────────────────────
info "启动 mihomo A（前置 SS inbound :${FRONT_PORT}）"
mkdir -p "$D/mihomo-front"
cat > "$D/mihomo-front.yaml" <<YAML
log-level: info
mode: rule
listeners:
  - name: front
    type: shadowsocks
    listen: 127.0.0.1
    port: $FRONT_PORT
    cipher: aes-128-gcm
    password: "$FRONT_PASSWORD"
    udp: false
rules:
  - MATCH,DIRECT
YAML
"$MIHOMO" -d "$D/mihomo-front" -f "$D/mihomo-front.yaml" > "$D/mihomo-front.log" 2>&1 &
FRONT_PID=$!
PIDS+=("$FRONT_PID")
wait_log "$D/mihomo-front.log" "listening" 400 || fail "mihomo A（前置）启动失败"

# ── mihomo B：vless/trojan/vmess × REALITY inbound ─────────────────
# 一个进程多个 listener：每个 listener 独立端口，共用一对 REALITY 密钥。
# log-level: debug 才能拿到 utls REALITY 的认证握手日志（AuthKey / forwarded SNI）。
info "启动 mihomo B（vless/trojan/vmess × REALITY inbound）"
mkdir -p "$D/mihomo-reality"
reality_listener() { # name type port extra_yaml
    local name="$1" type="$2" port="$3" extra="${4:-}"
    cat <<LISTENER
  - name: $name
    type: $type
    listen: 127.0.0.1
    port: $port
    $extra
    reality-config:
      dest: 127.0.0.1:$DEST_PORT
      private-key: $PRIVATE_KEY
      short-id: ["$SHORT_ID"]
      server-names: ["$SNI"]
LISTENER
}
{
    echo "log-level: debug"
    echo "mode: rule"
    echo "listeners:"
    reality_listener vless-tcp vless "$VLESS_TCP_PORT" \
        "users:
      - username: u
        uuid: $UUID"
    reality_listener vless-ws vless "$VLESS_WS_PORT" \
        "users:
      - username: u
        uuid: $UUID
    ws-path: /reality-ws"
    reality_listener vless-grpc vless "$VLESS_GRPC_PORT" \
        "users:
      - username: u
        uuid: $UUID
    grpc-service-name: RealityGun"
    reality_listener vless-vision vless "$VLESS_VISION_PORT" \
        "users:
      - username: u
        uuid: $UUID
        flow: xtls-rprx-vision"
    reality_listener trojan-tcp trojan "$TROJAN_TCP_PORT" \
        "users:
      - username: u
        password: $TROJAN_PASSWORD"
    reality_listener trojan-ws trojan "$TROJAN_WS_PORT" \
        "users:
      - username: u
        password: $TROJAN_PASSWORD
    ws-path: /reality-ws"
    reality_listener trojan-grpc trojan "$TROJAN_GRPC_PORT" \
        "users:
      - username: u
        password: $TROJAN_PASSWORD
    grpc-service-name: RealityGun"
    reality_listener vmess-tcp vmess "$VMESS_TCP_PORT" \
        "users:
      - username: u
        uuid: $UUID"
    echo "rules:"
    echo "  - MATCH,DIRECT"
} > "$D/mihomo-reality.yaml"
"$MIHOMO" -d "$D/mihomo-reality" -f "$D/mihomo-reality.yaml" > "$D/mihomo-reality.log" 2>&1 &
PIDS+=($!)
wait_log "$D/mihomo-reality.log" "listening" 400 || {
    tail -40 "$D/mihomo-reality.log" >&2
    fail "mihomo B（REALITY）启动失败"
}
REALITY_LISTENERS=$(grep -c "proxy listening at" "$D/mihomo-reality.log")
[ "$REALITY_LISTENERS" -ge 8 ] || fail "mihomo B 只起了 $REALITY_LISTENERS 个 inbound（期望 8）"

# ── 编译探针 ────────────────────────────────────────────────────────
info "编译 REALITY 链式探针（生产 DialerRegistry / ChainedProxyDialer / 协议层）"
FW="$SELFTEST_TRANSPORT_FW"
PROBE_OBJS=()
for mm in ne/Proxy/Reality/RealityTLS.mm ne/Proxy/SwiftQUIC/QUICTLSBridge.mm; do
    obj="$D/objc/$(basename "$mm" .mm).o"
    if [ ! -f "$obj" ] || [ "$mm" -nt "$obj" ]; then
        retry_build clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
            "${SELFTEST_INCLUDES[@]}" \
            -I "$FW/SDPTransport.framework/Headers" \
            -c "$mm" -o "$obj" || fail "$mm 编译失败"
    fi
    PROBE_OBJS+=("$obj")
done
build_probe() {
    swiftc -O -swift-version 6 -strict-concurrency=minimal \
        -suppress-warnings \
        -import-objc-header Tools/RealitySelfTest/bridge.h \
        "${SELFTEST_INCLUDES[@]}" -I "$FW/SDPTransport.framework/Headers" \
        ne/Proxy/Core/ProxyStream.swift \
        ne/Proxy/Core/ProxyTransport.swift \
        ne/Proxy/Core/ShadowTLS.swift \
        ne/Proxy/Core/JLS.swift \
        ne/Proxy/Core/SOCKS5Address.swift \
        ne/Proxy/Core/WebSocket.swift \
        ne/Proxy/Core/GRPCTransport.swift \
        ne/Proxy/Core/TransportLayer.swift \
        ne/Proxy/Core/MKCP.swift \
        ne/Proxy/Core/Mekya.swift \
        ne/Proxy/Core/Blake3.swift \
        ne/Proxy/Core/AESECB.swift \
        ne/Proxy/Core/Dialer.swift \
        ne/Proxy/Core/Restls.swift \
        ne/Proxy/Core/SingMux.swift \
        ne/Proxy/Core/TLSMirror.swift \
        ne/Proxy/VMess/VMessCrypto.swift \
        ne/Proxy/VMess/VMessDialer.swift \
        ne/Proxy/VMess/VMessUDPTransport.swift \
        ne/Proxy/SSRDialer.swift \
        ne/Proxy/VLESS/VLESSProtocol.swift \
        ne/Proxy/VLESS/VLESSMux.swift \
        ne/Proxy/VLESS/VLESSDialer.swift \
        ne/Proxy/Trojan/TrojanDialer.swift \
        ne/Proxy/Trojan/TrojanUDPTransport.swift \
        ne/Proxy/Trojan/TrojanUDPFrame.swift \
        ne/Proxy/Reality/RealityVision.swift \
        ne/Proxy/Shadowsocks/ShadowsocksDialer.swift \
        ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
        ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
        ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
        Tools/RealityChainSelfTest/KCPTunStub.swift \
        ne/Merged/Net/UDPFlow.swift \
        ne/Merged/Core/Diag.swift \
        Shared/NativeProxyTypes.swift \
        Tools/RealityChainSelfTest/RegistryStubs.swift \
        "${PROBE_OBJS[@]}" \
        Tools/RealityChainSelfTest/main.swift \
        -F "$FW" -framework SDPTransport -framework Foundation \
        -framework Network -framework Security -lc++ \
        -o "$D/probe" 2>"$D/build.log"
}
retry_build build_probe || {
    echo "探针编译失败：" >&2
    grep -E "error:" "$D/build.log" | head -20 >&2
    exit 1
}
PROBE="$D/probe"

# ── 公共探针参数 ────────────────────────────────────────────────────
COMMON=(
    --front-server 127.0.0.1 --front-port "$FRONT_PORT"
    --front-cipher aes-128-gcm --front-password "$FRONT_PASSWORD"
    --node-host 127.0.0.1
    --reality-pubkey "$PUBLIC_KEY" --reality-shortid "$SHORT_ID"
    --reality-sni "$SNI"
    --echo-host 127.0.0.1 --echo-port "$ECHO_PORT"
)

front_forward_count() { # reality_port
    grep -c -- "--> 127.0.0.1:$1 " "$D/mihomo-front.log" 2>/dev/null || true
}

front_forward_snapshot() {
    front_forward_count "$1"
}

assert_front_forwarded() { # reality_port before label
    local port="$1" before="$2" label="$3"
    local after
    after=$(front_forward_count "$port")
    [ "$after" -gt "$before" ] || {
        grep -E "\[TCP\]" "$D/mihomo-front.log" | tail -20 >&2
        fail "${label}：前置 A 的日志没有新增 → REALITY 链路没有经过前置（$before → ${after}）"
    }
    echo "    [前置流量证据] mihomo A → REALITY :$port 转发 $before → $after 条"
    grep -- "--> 127.0.0.1:$port " "$D/mihomo-front.log" | tail -1 | sed 's/^/    /'
}

# ── 1) 支持/拒绝矩阵 ────────────────────────────────────────────────
info "1) 支持/拒绝矩阵（supportsChaining）"
"$PROBE" matrix || fail "支持/拒绝矩阵不符"

# ── 2) E2E：REALITY over SS → 内层协议 → echo ───────────────────────
run_e2e() { # label kind network port identity flow extra_args... -- sizes
    local label="$1" kind="$2" network="$3" port="$4" identity="$5" flow="$6"
    shift 6
    local extra=()
    while [ "${1:-}" != "--" ]; do extra+=("$1"); shift; done
    shift
    local sizes="$*"
    local before
    before=$(front_forward_snapshot "$port")
    local size
    for size in $sizes; do
        local log="$D/reality-$label-$size.log"
        : > "$log"
        env FLAME_REALITY_LOG="$log" "$PROBE" e2e \
            --node-type "$kind" --node-port "$port" --identity "$identity" \
            --network "$network" --flow "$flow" ${extra[@]+"${extra[@]}"} \
            --size "$size" "${COMMON[@]}" \
            || fail "$label ${size}B 链式回显失败"
        grep -q "authKey " "$log" || fail "$label ${size}B：客户端 REALITY 日志没有 authKey（没走 REALITY 认证）"
        grep -q "ClientHello " "$log" || fail "$label ${size}B：客户端没有发 ClientHello"
    done
    assert_front_forwarded "$port" "$before" "$label"
}

info "2) REALITY over SS：vless / trojan / vmess × 64/1200/8192/65536B"
run_e2e "vless-tcp" vless tcp "$VLESS_TCP_PORT" "$UUID" "" -- 64 1200 8192 65536
run_e2e "trojan-tcp" trojan tcp "$TROJAN_TCP_PORT" "$TROJAN_PASSWORD" "" -- 64 1200 8192 65536
run_e2e "vmess-tcp" vmess tcp "$VMESS_TCP_PORT" "$UUID" "" -- 64 1200 8192 65536

info "3) REALITY 之上的传输层：vless ws、trojan grpc、vless tcp + xtls-rprx-vision"
run_e2e "vless-ws" vless ws "$VLESS_WS_PORT" "$UUID" "" \
    --ws-path /reality-ws -- 64 1200 8192
run_e2e "trojan-grpc" trojan grpc "$TROJAN_GRPC_PORT" "$TROJAN_PASSWORD" "" \
    --grpc-service RealityGun -- 1200 8192
run_e2e "vless-vision" vless tcp "$VLESS_VISION_PORT" "$UUID" "xtls-rprx-vision" \
    -- 64 1200

# ── 4) REALITY 认证证据（两端 AuthKey 逐字节一致）────────────────────
info "4) REALITY 认证证据：客户端 AuthKey 与 mihomo B 服务端日志逐字节比对"
EVIDENCE_LOG="$D/reality-evidence.log"
: > "$EVIDENCE_LOG"
SERVER_BEFORE=$(wc -l < "$D/mihomo-reality.log")
SERVER_FALLBACK_BEFORE=$(grep -c "forwarded SNI" "$D/mihomo-reality.log" || true)
env FLAME_REALITY_LOG="$EVIDENCE_LOG" "$PROBE" e2e \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --flow "" --size 1200 "${COMMON[@]}" \
    || fail "认证证据用例回显失败"
tail -n +$((SERVER_BEFORE + 1)) "$D/mihomo-reality.log" > "$D/reality-server-slice.log"
AUTH_KEY_HEX=$(grep -o "authKey [0-9a-f]*" "$EVIDENCE_LOG" | tail -1 | awk '{print $2}')
[ -n "$AUTH_KEY_HEX" ] || fail "客户端日志没有 authKey"
AUTH_KEY_HEAD=$("$PY" - "$AUTH_KEY_HEX" <<'PYKEY'
import sys
hexs = sys.argv[1][:32]
data = bytes.fromhex(hexs)
print("[" + " ".join(str(b) for b in data) + "]")
PYKEY
)
grep -qF "hs.c.AuthKey[:16]: $AUTH_KEY_HEAD" "$D/reality-server-slice.log" || {
    grep -i "REALITY" "$D/reality-server-slice.log" | head -20 >&2
    fail "服务端 AuthKey[:16] 与客户端 $AUTH_KEY_HEAD 不一致（REALITY 认证不可信）"
}
echo "    [REALITY 认证证据] 两端 AuthKey[:16] 逐字节一致：$AUTH_KEY_HEAD"
SHORT_ID_ARRAY=$("$PY" - "$SHORT_ID" <<'PYKEY'
import sys
data = bytes.fromhex(sys.argv[1])
print("[" + " ".join(str(b) for b in data) + "]")
PYKEY
)
grep -qF "hs.c.ClientShortId: $SHORT_ID_ARRAY" "$D/reality-server-slice.log" \
    || fail "服务端看到的 ClientShortId 与配置 short-id 不一致"
echo "    [REALITY 认证证据] short-id 生效：$SHORT_ID_ARRAY"
grep -q "using X25519MLKEM768: false" "$D/reality-server-slice.log" \
    || fail "服务端没有走 X25519 key_share（客户端 REALITY 认证路径异常）"
grep -q "hs.handshake() err: <nil>" "$D/reality-server-slice.log" \
    || fail "服务端 REALITY 握手没有成功"
grep -q "hs.c.conn == conn: true" "$D/reality-server-slice.log" \
    || fail "服务端 REALITY 认证没有走到「已认证」分支"
SERVER_FALLBACK_AFTER=$(grep -c "forwarded SNI" "$D/mihomo-reality.log" || true)
[ "$SERVER_FALLBACK_AFTER" = "$SERVER_FALLBACK_BEFORE" ] || \
    fail "REALITY 认证成功后仍回落伪装站点（forwarded SNI 增加）"
echo "    [REALITY 认证证据] 服务端：X25519 + handshake err=<nil> + 已认证分支 + 零回落"

# ── 5) 负向：错误 public-key / 错误 short-id（含 dest 回落证据）──────
info "5) 负向：错误 public-key / 错误 short-id 必须「REALITY 认证失败」并回落 dest"
NEG_BEFORE=$(grep -c "forwarded SNI" "$D/mihomo-reality.log" || true)
env FLAME_REALITY_LOG="$D/reality-wrong-key.log" "$PROBE" expect-fail \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --expect "REALITY 认证失败" --size 64 \
    "${COMMON[@]}" --reality-pubkey "$WRONG_PUBLIC_KEY" \
    || fail "错误 public-key 没有明确失败"
NEG_AFTER=$(grep -c "forwarded SNI" "$D/mihomo-reality.log" || true)
[ "$NEG_AFTER" -gt "$NEG_BEFORE" ] || fail "错误 public-key 时服务端没有回落 dest（认证证据链不完整）"
echo "    [REALITY 回落证据] 错误 public-key → 服务端 forwarded SNI $NEG_BEFORE → $NEG_AFTER 条"
NEG_SHORT_BEFORE=$(grep -c "forwarded SNI" "$D/mihomo-reality.log" || true)
env FLAME_REALITY_LOG="$D/reality-wrong-shortid.log" "$PROBE" expect-fail \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --expect "REALITY 认证失败" --size 64 \
    "${COMMON[@]}" --reality-shortid "0011223344556677" \
    || fail "错误 short-id 没有明确失败"
NEG_SHORT_AFTER=$(grep -c "forwarded SNI" "$D/mihomo-reality.log" || true)
[ "$NEG_SHORT_AFTER" -gt "$NEG_SHORT_BEFORE" ] || \
    fail "错误 short-id 时服务端没有回落 dest（认证证据链不完整）"
echo "    [REALITY 回落证据] 错误 short-id → 服务端 forwarded SNI $NEG_SHORT_BEFORE → $NEG_SHORT_AFTER 条"

# ── 6) 负向：错误前置密码 / 前置断开（明确失败不挂死）────────────────
info "6) 负向：错误前置密码 / 前置进程断开，15s 内明确失败不挂死"
env "$PROBE" expect-fail \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --expect "前置流在 REALITY 握手完成前关闭|连接失败" --size 64 \
    "${COMMON[@]}" --front-password "wrong-front-password" \
    || fail "错误前置密码没有明确失败"

kill "$FRONT_PID" 2>/dev/null || true
wait "$FRONT_PID" 2>/dev/null || true
sleep 0.3
env "$PROBE" expect-fail \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --expect "连接失败" --size 64 "${COMMON[@]}" \
    || fail "前置断开没有明确失败"
info "重启 mihomo A（前置）"
FRONT_LISTEN_BEFORE=$(grep -c "proxy listening at" "$D/mihomo-front.log" || true)
"$MIHOMO" -d "$D/mihomo-front" -f "$D/mihomo-front.yaml" >> "$D/mihomo-front.log" 2>&1 &
FRONT_PID=$!
PIDS+=("$FRONT_PID")
for _ in $(seq 1 400); do
    NOW=$(grep -c "proxy listening at" "$D/mihomo-front.log" || true)
    [ "$NOW" -gt "$FRONT_LISTEN_BEFORE" ] && break
    kill -0 "$FRONT_PID" 2>/dev/null || fail "mihomo A 重启进程退出"
    sleep 0.05
done
NOW=$(grep -c "proxy listening at" "$D/mihomo-front.log" || true)
[ "$NOW" -gt "$FRONT_LISTEN_BEFORE" ] || fail "mihomo A 重启超时"

# ── 7) 链式 UDP 明确拒绝 ────────────────────────────────────────────
info "7) 链式 UDP：REALITY 节点配 xudp 也必须明确拒绝（不绕过前置直连）"
env "$PROBE" udp-reject \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --xudp true --size 64 "${COMMON[@]}" \
    || fail "链式 UDP 没有明确拒绝"

# ── 8) 无链式默认路径回归 ───────────────────────────────────────────
info "8) 无链式默认路径：不配 dialer-proxy 的 REALITY 节点仍直连并回显"
DIRECT_BEFORE=$(front_forward_count "$VLESS_TCP_PORT")
DIRECT_LOG="$D/reality-direct.log"
: > "$DIRECT_LOG"
env FLAME_REALITY_LOG="$DIRECT_LOG" "$PROBE" direct \
    --node-type vless --node-port "$VLESS_TCP_PORT" --identity "$UUID" \
    --network tcp --size 8192 "${COMMON[@]}" \
    || fail "无链式 REALITY 默认路径直连失败"
DIRECT_AFTER=$(front_forward_count "$VLESS_TCP_PORT")
[ "$DIRECT_AFTER" = "$DIRECT_BEFORE" ] || \
    fail "无链式直连竟然经过了前置（$DIRECT_BEFORE → ${DIRECT_AFTER}）"
grep -q "authKey " "$DIRECT_LOG" || fail "直连路径没有走 REALITY 认证"
echo "    [默认路径] 前置日志零新增（$DIRECT_BEFORE → ${DIRECT_AFTER}），REALITY 直连正常"

echo ""
echo "=== 全部通过：REALITY over ProxyStream 链式拨号（vless/trojan/vmess × REALITY，"
echo "    64/1200/8192/65536B 回显、REALITY 认证双向证据、ws/grpc/vision、"
echo "    前置流量证据、错误密钥/密码/前置断开负向、链式 UDP 拒绝、默认路径回归）==="
