#!/bin/bash
# dialer-proxy / underlying-proxy 真实链路自检（不启动 VPN、不需要签名）。
#
# 组成：
#   - 服务端：本机 mihomo，三个 inbound
#       front: shadowsocks（前置代理 A）
#       exit : vless 明文（allow-insecure，出口 B）
#       mid  : vless 明文（多级链的中间节点 C，验证「前置自己还有前置」）
#     规则 MATCH,DIRECT —— exit 转发到本机 echo。
#   - 目标：本机 Python TCP echo。
#   - 客户端：ne/Proxy 的**生产代码**（DialerRegistry / ChainedProxyDialer /
#     各协议 connectOver）编成命令行探针 Tools/DialerProxySelfTest。
#
# 覆盖：
#   1) 对照：exit 不配前置，直连 B 回显 64/1200/8192B（证明 B 本身可达）；
#   2) 节点级 `dialer-proxy: front`：本机 → front(SS) → B(VLESS) → echo，
#      回显逐字节一致；mihomo 日志出现 «* --> 127.0.0.1:$EXIT_PORT»（A 确实
#      把连接转给了 B，链没被优化成直连）；
#   3) 节点级 `underlying-proxy: front`（Surge 写法）等价链路；
#   4) 组级 `dialer-proxy: front`：走 production 的组级继承函数合并到成员；
#   5) 组名解析 + 多级链：exit 的 dialer-proxy 指组，组选中 mid，
#      mid 自己又 dialer-proxy=front；
#   6) 测速走链：DialerRegistry.probe 返回非 nil（不是直连 TCP 握手）；
#   7) 负向：自引用 / A↔B 环路 / 指向不存在策略 / 没有 connectOver 的协议
#      （VMess）配 dialer-proxy / socks5-tls 变体 —— 必须明确报错。
#
# 可重复跑：端口随机、进程退出清理。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/dialer-proxy"
mkdir -p "$D/mihomo-home"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
PY=python3
[ -x "$MIHOMO" ] || { echo "缺少 mihomo：$MIHOMO" >&2; exit 2; }
command -v "$PY" >/dev/null || { echo "需要 python3" >&2; exit 2; }

free_port() {
    "$PY" - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
}

FRONT_PORT=$(free_port)
EXIT_PORT=$(free_port)
MID_PORT=$(free_port)
ANYTLS_PORT=$(free_port)
SNELL_PORT=$(free_port)
ECHO_PORT=$(free_port)
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
SS_PASSWORD="dialer-proxy-front-pass"
ANYTLS_PASSWORD="dialer-proxy-anytls-pass"
SNELL_PSK="dialer-proxy-snell-psk-4"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

wait_log() { # file marker timeout
    local file="$1" marker="$2" limit="${3:-300}"
    for _ in $(seq 1 "$limit"); do
        grep -q "$marker" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "等待 $file 出现 '$marker' 超时" >&2
    cat "$file" >&2 2>/dev/null || true
    return 1
}

echo "==> 本机 TCP echo 127.0.0.1:$ECHO_PORT"
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(128)
print("READY", flush=True)
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()
while True:
    client, _ = srv.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PY
PIDS+=("$!")
wait_log "$D/echo.log" READY 200 || { echo "echo 启动失败" >&2; exit 1; }

echo "==> 启动三个本机 mihomo 进程：front(SS):$FRONT_PORT / mid(VLESS):$MID_PORT / exit(VLESS):$EXIT_PORT"
# 三个进程而不是一个进程内的三个 inbound：mihomo 的 loopback detector 会把
# 「同一进程内 A 的 outbound 本地端口 == B 的 inbound 对端地址」误判成环路并
# 拒绝转发。真实部署里前置与落地本来就是两台服务器，拆成三个进程既绕开这个
# 误判，也让「front 日志里出现 --> exit 端口」成为链路的直接证据。
for role in front mid exit; do mkdir -p "$D/mihomo-$role"; done
# AnyTLS/Snell 的链式 E2E 需要服务端：AnyTLS 必须有 TLS 证书（mihomo 只允许
# home 目录内的相对路径），用一次性自签证书 + 客户端 skip-cert-verify。
CERT="$D/mihomo-exit/cert.pem"
KEY="$D/mihomo-exit/key.pem"
if [ ! -f "$CERT" ] || [ ! -f "$KEY" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" \
        -days 2 -subj "/CN=localhost" >/dev/null 2>&1
fi
cat > "$D/mihomo-front.yaml" <<YAML
log-level: info
mode: rule
listeners:
  - name: front
    type: shadowsocks
    listen: 127.0.0.1
    port: $FRONT_PORT
    cipher: aes-128-gcm
    password: "$SS_PASSWORD"
    udp: false
rules:
  - MATCH,DIRECT
YAML
cat > "$D/mihomo-mid.yaml" <<YAML
log-level: info
mode: rule
listeners:
  - name: mid
    type: vless
    listen: 127.0.0.1
    port: $MID_PORT
    allow-insecure: true
    users:
      - username: u
        uuid: $UUID
rules:
  - MATCH,DIRECT
YAML
cat > "$D/mihomo-exit.yaml" <<YAML
log-level: info
mode: rule
listeners:
  - name: exit
    type: vless
    listen: 127.0.0.1
    port: $EXIT_PORT
    allow-insecure: true
    users:
      - username: u
        uuid: $UUID
  - name: anytls
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_PORT
    certificate: $CERT
    private-key: $KEY
    users:
      u: "$ANYTLS_PASSWORD"
  - name: snell
    type: snell
    listen: 127.0.0.1
    port: $SNELL_PORT
    psk: "$SNELL_PSK"
    version: 4
rules:
  - MATCH,DIRECT
YAML
for role in front mid exit; do
    "$MIHOMO" -d "$D/mihomo-$role" -f "$D/mihomo-$role.yaml" > "$D/mihomo-$role.log" 2>&1 &
    PIDS+=("$!")
done
for role in front mid exit; do
    wait_log "$D/mihomo-$role.log" "listening" 400 \
        || { echo "mihomo-$role 启动失败" >&2; exit 1; }
done
EXIT_LISTENERS=$(grep -c "listening" "$D/mihomo-exit.log")
[ "$EXIT_LISTENERS" -ge 3 ] || {
    echo "mihomo-exit 只起了 $EXIT_LISTENERS 个 inbound（期望 exit/anytls/snell）" >&2
    cat "$D/mihomo-exit.log" >&2
    exit 1
}
echo "    三个 mihomo 进程就绪（front/mid/exit+anytls+snell）"

echo "==> 编译 dialer-proxy 探针（生产协议层）"
BIN="$D/probe"
OBJ_DIR="$D/objc"
mkdir -p "$OBJ_DIR"
PROBE_OBJS=()
for mm in ne/Proxy/SwiftQUIC/QUICTLSBridge.mm ne/Proxy/HTTP2/HTTP2TLS.mm \
          ne/Proxy/Hysteria/HysteriaQUICC.mm ne/Proxy/Reality/RealityTLS.mm \
          ne/Proxy/MASQUE/MASQUEC.mm ne/Proxy/SSH/SSHClient.mm \
          ne/Proxy/Core/BoringTLS.mm ne/MITM/MITMTLSServer.mm \
          ne/Merged/OpenVPNTLS.mm; do
    obj="$OBJ_DIR/$(basename "$mm" .mm).o"
    if [ ! -f "$obj" ] || [ "$mm" -nt "$obj" ]; then
        clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
            -I "$SELFTEST_TRANSPORT_FW/SDPTransport.framework/Headers" \
            -IVendor/libssh2/include -c "$mm" -o "$obj"
    fi
    PROBE_OBJS+=("$obj")
done
QJS_DIR="$D/qjs"
mkdir -p "$QJS_DIR"
for f in quickjs.c libregexp.c libunicode.c cutils.c xsum.c flame_js.c; do
    obj="$QJS_DIR/${f%.c}.o"
    if [ ! -f "$obj" ] || [ "Vendor/QuickJS/$f" -nt "$obj" ]; then
        clang -O2 -D_GNU_SOURCE -I Vendor/QuickJS -c "Vendor/QuickJS/$f" -o "$obj"
    fi
    PROBE_OBJS+=("$obj")
done
build_probe() {
    swiftc -O -swift-version 6 -strict-concurrency=minimal -DBORING_TLS \
        ${PROXY_SOURCES} \
        "${SELFTEST_NE_SOURCES[@]}" \
        ne/MITM/*.swift ne/HTTP/*.swift ne/Capture/*.swift ne/Pipeline/RewriteConfig.swift \
        "${PROBE_OBJS[@]}" \
        Tools/DialerProxySelfTest/main.swift \
        -import-objc-header ne/bridge.h \
        -F "$SELFTEST_TRANSPORT_FW" -framework SDPTransport \
        -F "$SELFTEST_TSBRIDGE_FW" -framework Tsbridge \
        Vendor/libssh2/lib/libssh2.a \
        -L third_party/hev/lib -lhev-socks5-tunnel -lhev-task-system -llwip -lyaml -lresolv \
        -lc++ \
        -Xlinker -rpath -Xlinker "$SELFTEST_TRANSPORT_FW" \
        -Xlinker -rpath -Xlinker "$SELFTEST_TSBRIDGE_FW" \
        -o "$BIN" 2>"$D/build.log"
}

# 并行开发时别的 agent 可能在编译窗口内改源码（swiftc 直接报
# "input file ... was modified during the build"），重试即可；真正的编译
# 错误不重试。
attempt=0
while true; do
    attempt=$((attempt + 1))
    if build_probe; then break; fi
    if [ "$attempt" -lt 4 ] && grep -q "was modified during the build" "$D/build.log"; then
        echo "    编译窗口内源文件被其它任务修改，重试（$attempt/4）"
        sleep 5
        continue
    fi
    echo "探针编译失败：" >&2
    grep -E "\.swift:[0-9]+:[0-9]+: error:" "$D/build.log" | grep -v '"error:' \
        | head -20 >&2 || true
    grep -E "was modified during the build" "$D/build.log" | head -3 >&2 || true
    exit 1
done

COMMON=(
    --front-server 127.0.0.1 --front-port "$FRONT_PORT"
    --front-cipher aes-128-gcm --front-password "$SS_PASSWORD"
    --exit-server 127.0.0.1 --exit-port "$EXIT_PORT" --exit-uuid "$UUID"
    --mid-server 127.0.0.1 --mid-port "$MID_PORT" --mid-uuid "$UUID"
    --anytls-port "$ANYTLS_PORT" --anytls-password "$ANYTLS_PASSWORD"
    --snell-port "$SNELL_PORT" --snell-psk "$SNELL_PSK"
    --echo-host 127.0.0.1 --echo-port "$ECHO_PORT"
)

run_mode() { # mode label
    local mode="$1" label="$2"
    echo ""
    echo "--- $label"
    "$BIN" "$mode" "${COMMON[@]}"
}

# 转发计数：A(front) → B(exit) / A → M(mid) / M → B(exit)。
forward_count() { # file target_port
    grep -c -- "--> 127.0.0.1:$2" "$1" 2>/dev/null || true
}

# ── 1. 对照：直连出口 inbound ────────────────────────────────────────────
run_mode direct "对照：不配前置直连 exit inbound"
BASELINE=$(forward_count "$D/mihomo-front.log" "$EXIT_PORT")
[ "$BASELINE" = "0" ] || {
    echo "FAIL 对照用例不应经过 front，但日志已有 $BASELINE 条 front→exit" >&2
    exit 1
}

# ── 2. 节点级 dialer-proxy ──────────────────────────────────────────────
run_mode dialer "节点级 dialer-proxy=front"
sleep 0.5
AFTER=$(forward_count "$D/mihomo-front.log" "$EXIT_PORT")
[ "$AFTER" -gt "$BASELINE" ] || {
    echo "FAIL front 日志没有 front → exit 的转发记录（链没生效？）" >&2
    grep -E "\[TCP\]" "$D/mihomo-front.log" | tail -20 >&2
    exit 1
}
# 反向证据：exit 进程确实收到了 VLESS 连接并回源 echo。
EXIT_CONNS=$(forward_count "$D/mihomo-exit.log" "$ECHO_PORT")
[ "$EXIT_CONNS" -ge 3 ] || {
    echo "FAIL exit 进程没有转发到 echo（收到 $EXIT_CONNS 条）" >&2
    grep -E "\[TCP\]" "$D/mihomo-exit.log" | tail -20 >&2
    exit 1
}
echo "PASS front 日志证明流量经过前置 A → 出口 B（$BASELINE → $AFTER 条）"
grep -- "--> 127.0.0.1:$EXIT_PORT" "$D/mihomo-front.log" | tail -3 | sed 's/^/    /'

# ── 3. underlying-proxy 等价链路 ────────────────────────────────────────
run_mode underlying "节点级 underlying-proxy=front（Surge 写法）"

# ── 4. 组级 dialer-proxy 继承 ───────────────────────────────────────────
run_mode group-inherit "组级 dialer-proxy=front（组内成员继承）"

# ── 4b. 其它协议在已有流上握手（TLS-over-stream / 自定义 AEAD）──────────
run_mode anytls-chain "AnyTLS 链式（TLS-over-前置流 + 会话）"
run_mode snell-chain "Snell 链式（AEAD 握手叠在前置流上）"

# ── 5. 组名解析 + 多级链 ────────────────────────────────────────────────
MID_BEFORE=$(forward_count "$D/mihomo-front.log" "$MID_PORT")
MID_TO_EXIT_BEFORE=$(forward_count "$D/mihomo-mid.log" "$EXIT_PORT")
run_mode group "组名解析 + 多级链（exit → 组 → mid → front）"
sleep 0.5
MID_AFTER=$(forward_count "$D/mihomo-front.log" "$MID_PORT")
MID_TO_EXIT_AFTER=$(forward_count "$D/mihomo-mid.log" "$EXIT_PORT")
[ "$MID_AFTER" -gt "$MID_BEFORE" ] || {
    echo "FAIL front 没有把连接转给 mid（多级链第一层没走）" >&2
    exit 1
}
[ "$MID_TO_EXIT_AFTER" -gt "$MID_TO_EXIT_BEFORE" ] || {
    echo "FAIL mid 没有把连接转给 exit（多级链第二层没走）" >&2
    exit 1
}
echo "PASS 多级链物理证据：front → mid（$MID_BEFORE → $MID_AFTER 条）、mid → exit（$MID_TO_EXIT_BEFORE → $MID_TO_EXIT_AFTER 条）"

# ── 6. 测速走链 ─────────────────────────────────────────────────────────
run_mode probe "测速经前置链（不直连）"

# ── 7. 负向 ─────────────────────────────────────────────────────────────
run_mode negative-self "负向：dialer-proxy 指向自己"
run_mode negative-cycle "负向：A↔B 环路"
run_mode negative-missing "负向：指向不存在的策略"
run_mode negative-protocol "负向：VMess（无 connectOver）配 dialer-proxy"
run_mode negative-chained-protocol "负向：socks5-tls 变体配 dialer-proxy"

echo ""
echo "PASS dialer-proxy / underlying-proxy（节点级、underlying、组级继承、组名解析+多级链、AnyTLS/Snell 链式、测速走链、5 类负向）"
