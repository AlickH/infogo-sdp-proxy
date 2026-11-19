#!/bin/bash
# 通用 sing-mux（mihomo `smux` / sing-box `multiplex`）端到端自检。
#
# 组成：
#   - 服务端：sing-box v1.14.4（SING_BOX_BIN，默认 /tmp/sing-box），只作真实
#     对端、不链接进 App。四个 VLESS inbound，同一 UUID：
#       plain   : 127.0.0.1:<P>   multiplex {enabled: true}
#       padding : 127.0.0.1:<P>   multiplex {enabled: true, padding: true}
#       tls     : 127.0.0.1:<P>   multiplex {enabled: true} + 自签 TLS
#       nomux   : 127.0.0.1:<P>   不开 multiplex（负向对端）
#   - 目标：本机 Python TCP echo。
#   - 计数：plain/padding/tls 前面各加一个 TCP 计数转发器，每 accept 一条
#     连接记一行 CONN。smux 会话就是一条底层 TCP，连接数就是复用证据。
#   - 客户端：ne/Proxy 下与 App 同一份源码 + Tools/SingMuxSelfTest，编译成
#     命令行自检程序。
#
# 覆盖：
#   1) 单会话按字节回显：64/1200/8192/65536/1MB，max-connections=1 时同一
#      进程的 5 条逻辑连接只建 1 条底层 TCP；
#   2) 8 条并发逻辑流 × 1200B（1 条底层 TCP）；
#   3) 稳定性：8 并发 × 100 次 × 1200B（800 条逻辑连接）仍只建 1 条 TCP，
#      再加 1MB 大包；
#   4) 会话选择语义（与 metacubex/sing-mux v0.3.12 `offer` 对齐）：
#        max-connections=1        → 5 条逻辑连接 1 条 TCP；
#        max-streams=2            → 5 条逻辑连接 3 条 TCP；
#        max-connections=2,min-streams=2 → 4 条逻辑连接 2 条 TCP；
#        两个上限都为 0（默认）    → 3 条逻辑连接 3 条 TCP；
#   5) padding：服务端要求 padding 时客户端 padding=true 正常回显；客户端
#      不开 padding 被服务端 "non-padded connection rejected" 明确拒绝；
#   6) TLS：smux 会话跑在系统 TLS 上正常回显（自签证书 + skip-cert-verify）；
#   7) 负向（配置/注册期明确拒绝，不新建底层连接）：
#        smux + mux（VLESS mux.cool）互斥、h2mux 默认协议、yamux、未知字段、
#        负数上限、brutal、vision、xudp（未配 only-tcp）；
#   8) 负向（运行期明确失败，有时限不挂死）：服务端没开 multiplex；
#   9) 默认路径不变：不配 smux 的 VLESS TCP 64KB 回显照常工作。
#
# 依赖：sing-box 二进制（SING_BOX_BIN）、python3、openssl、swiftc、clang++。
# 缺依赖直接非 0 退出，不跳过任何用例。可重复跑：端口随机、退出清理。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="${PWD}"
WORK="$ROOT/build/smux-selftest"
mkdir -p "$WORK"

SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
PY="${PYTHON:-python3}"
UUID="b831381d-6324-4d53-ad4f-8cda48b30811"

fail() { echo "FAIL $*" >&2; exit 1; }

if [ ! -x "$SING_BOX_BIN" ]; then
    cat >&2 <<EOF
需要 sing-box 二进制：${SING_BOX_BIN}
  sing-box v1.14.4 的 vless inbound 支持 multiplex（sing-mux 服务端）。
  指定：SING_BOX_BIN=/path/to/sing-box $0
EOF
    exit 2
fi
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v openssl >/dev/null 2>&1 || fail "缺少 openssl"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"

PIDS=()
cleanup() {
    local pid
    for pid in "${PIDS[@]:-}"; do
        [ -n "${pid}" ] && kill "${pid}" 2>/dev/null || true
    done
    for pid in "${PIDS[@]:-}"; do
        [ -n "${pid}" ] && wait "${pid}" 2>/dev/null || true
    done
}
trap cleanup EXIT

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

wait_log() { # file marker limit(0.05s steps)
    local file="$1" marker="$2" limit="${3:-300}"
    local i
    for i in $(seq 1 "${limit}"); do
        grep -q "${marker}" "${file}" 2>/dev/null && return 0
        sleep 0.05
    done
    return 1
}

PLAIN_PORT=$(free_port)
PAD_PORT=$(free_port)
TLS_PORT=$(free_port)
NOMUX_PORT=$(free_port)
ECHO_PORT=$(free_port)
FWD_PLAIN=$(free_port)
FWD_PAD=$(free_port)
FWD_TLS=$(free_port)

echo "==> 目标 TCP echo：127.0.0.1:${ECHO_PORT}"
"$PY" - "$ECHO_PORT" > "$WORK/echo.log" 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(256)
print("READY", flush=True)
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data: break
            conn.sendall(data)
    finally:
        conn.close()
while True:
    client, _ = srv.accept()
    threading.Thread(target=serve, args=(client,), daemon=True).start()
PY
PIDS+=($!)
wait_log "$WORK/echo.log" "READY" || fail "echo 服务端未就绪"

echo "==> 计数转发器：${FWD_PLAIN}/${FWD_PAD}/${FWD_TLS} → 各 smux inbound"
start_forwarder() { # name listen target logfile
    local name="$1" listen="$2" target="$3" logfile="$4"
    "$PY" - "$listen" "$target" "$logfile" > "$WORK/forwarder-${name}.log" 2>&1 <<'PY' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
log = open(log_path, "a", buffering=1)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(256)
print("READY", flush=True)
def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                try: dst.shutdown(socket.SHUT_WR)
                except OSError: pass
                return
            dst.sendall(data)
    except OSError:
        try: dst.shutdown(socket.SHUT_WR)
        except OSError: pass
def handle(client):
    try:
        upstream = socket.create_connection(("127.0.0.1", target_port))
    except OSError:
        client.close(); return
    log.write("CONN\n")
    threading.Thread(target=relay, args=(client, upstream), daemon=True).start()
    threading.Thread(target=relay, args=(upstream, client), daemon=True).start()
while True:
    client, _ = srv.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
PY
    PIDS+=($!)
    wait_log "$WORK/forwarder-${name}.log" "READY" || fail "转发器 ${name} 未就绪"
}

rm -f "$WORK/conns-plain.log" "$WORK/conns-pad.log" "$WORK/conns-tls.log"
start_forwarder plain "$FWD_PLAIN" "$PLAIN_PORT" "$WORK/conns-plain.log"
start_forwarder pad "$FWD_PAD" "$PAD_PORT" "$WORK/conns-pad.log"
start_forwarder tls "$FWD_TLS" "$TLS_PORT" "$WORK/conns-tls.log"

conn_count() {
    local file="$1"
    if [ -f "$file" ]; then wc -l < "$file" | tr -d ' '; else echo 0; fi
}

echo "==> 自签 TLS 证书"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" \
    -out "$WORK/tls.crt" -days 1 -subj "/CN=localhost" >/dev/null 2>&1

cat > "$WORK/server.json" <<JSON
{
  "log": {"level": "debug", "timestamp": true},
  "inbounds": [
    {
      "type": "vless", "tag": "plain",
      "listen": "127.0.0.1", "listen_port": $PLAIN_PORT,
      "users": [{"uuid": "$UUID"}],
      "multiplex": {"enabled": true}
    },
    {
      "type": "vless", "tag": "padding",
      "listen": "127.0.0.1", "listen_port": $PAD_PORT,
      "users": [{"uuid": "$UUID"}],
      "multiplex": {"enabled": true, "padding": true}
    },
    {
      "type": "vless", "tag": "tls",
      "listen": "127.0.0.1", "listen_port": $TLS_PORT,
      "users": [{"uuid": "$UUID"}],
      "multiplex": {"enabled": true},
      "tls": {
        "enabled": true,
        "certificate_path": "$WORK/tls.crt",
        "key_path": "$WORK/tls.key"
      }
    },
    {
      "type": "vless", "tag": "nomux",
      "listen": "127.0.0.1", "listen_port": $NOMUX_PORT,
      "users": [{"uuid": "$UUID"}]
    }
  ],
  "outbounds": [{"type": "direct"}]
}
JSON

"$SING_BOX_BIN" check -c "$WORK/server.json" > "$WORK/check.log" 2>&1 \
    || { cat "$WORK/check.log"; fail "sing-box 配置校验失败"; }
echo "==> 启动 sing-box vless multiplex（plain:${PLAIN_PORT} pad:${PAD_PORT} tls:${TLS_PORT} nomux:${NOMUX_PORT}）"
"$SING_BOX_BIN" run -c "$WORK/server.json" -D "$WORK" > "$WORK/singbox.log" 2>&1 &
PIDS+=($!)
wait_log "$WORK/singbox.log" "sing-box started" || {
    cat "$WORK/singbox.log"; fail "sing-box 启动失败"
}
echo "    sing-box: $("$SING_BOX_BIN" version 2>&1 | head -1)"

echo "==> 编译客户端自检程序（与 App 同一份源码）"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
cat > "$WORK/ProbeStub.swift" <<'EOF'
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
}
extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
func appendUInt32BE(_ data: inout Data, _ value: UInt32) {
    data.append(contentsOf: [UInt8(value >> 24), UInt8((value >> 16) & 0xff),
                             UInt8((value >> 8) & 0xff), UInt8(value & 0xff)])
}
enum SSRandom {
    static func bytes(_ n: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        var out = Data(capacity: n)
        for _ in 0..<n { out.append(UInt8.random(in: .min ... .max, using: &rng)) }
        return out
    }
}
EOF
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    -c ne/Proxy/Reality/RealityTLS.mm -o "$WORK/RealityTLS.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$WORK/QUICTLSBridge.o"
swiftc -O -swift-version 6 -strict-concurrency=minimal -suppress-warnings \
    -import-objc-header Tools/RealitySelfTest/bridge.h \
    "${SELFTEST_INCLUDES[@]}" -I "$FW/Headers" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/SingMux.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Reality/RealityVision.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift ne/Proxy/Core/GRPCTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    "$WORK/ProbeStub.swift" "$WORK/RealityTLS.o" "$WORK/QUICTLSBridge.o" \
    Tools/SingMuxSelfTest/main.swift \
    -F "$(dirname "$FW")" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ -o "$WORK/singmux-selftest"
PROBE="$WORK/singmux-selftest"

SMUX="smux.enabled=true smux.protocol=smux"
plain_conns() { conn_count "$WORK/conns-plain.log"; }
pad_conns() { conn_count "$WORK/conns-pad.log"; }
tls_conns() { conn_count "$WORK/conns-tls.log"; }

echo ""
echo "--- 单会话：64/1200/8192/65536/1MB 逐字节回显（max-connections=1）---"
BEFORE=$(plain_conns)
"$PROBE" sizes "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 64,1200,8192,65536,1048576 \
    $SMUX smux.max-connections=1
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL 单会话：新建 $((AFTER - BEFORE)) 条底层 TCP，期望 1"; exit 1
}
echo "PASS 计数转发器确认：同一进程 5 条逻辑连接（含 1MB）只建 1 条底层 TCP"

echo ""
echo "--- 8 条并发逻辑流 × 1200B（max-connections=1）---"
BEFORE=$(plain_conns)
"$PROBE" streams "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 8 1200 $SMUX smux.max-connections=1
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL 并发流：新建 $((AFTER - BEFORE)) 条底层 TCP，期望 1"; exit 1
}
echo "PASS 计数转发器确认：8 条并发逻辑流只建 1 条底层 TCP"

echo ""
echo "--- 稳定性：8 并发 × 100 次 × 1200B（800 条逻辑连接，max-connections=1）---"
BEFORE=$(plain_conns)
"$PROBE" burst "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 8 100 1200 $SMUX smux.max-connections=1
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL 稳定性：新建 $((AFTER - BEFORE)) 条底层 TCP，期望 1"; exit 1
}
echo "PASS 计数转发器确认：800 条逻辑连接复用 1 条底层 TCP"

echo ""
echo "--- 会话选择：max-connections=1，5 条顺序逻辑连接 ---"
BEFORE=$(plain_conns)
"$PROBE" hold "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 5 64 $SMUX smux.max-connections=1
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL max-connections=1：新建 $((AFTER - BEFORE))，期望 1"; exit 1
}
echo "PASS max-connections=1：5 条逻辑连接 1 条底层 TCP"

echo ""
echo "--- 会话选择：max-streams=2，5 条顺序逻辑连接 ---"
BEFORE=$(plain_conns)
"$PROBE" hold "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 5 64 $SMUX smux.max-streams=2
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 3 ] || {
    echo "FAIL max-streams=2：新建 $((AFTER - BEFORE))，期望 3"; exit 1
}
echo "PASS max-streams=2：5 条逻辑连接 3 条底层 TCP（每会话 2 条流）"

echo ""
echo "--- 会话选择：max-connections=2 min-streams=2，4 条顺序逻辑连接 ---"
BEFORE=$(plain_conns)
"$PROBE" hold "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 4 64 $SMUX \
    smux.max-connections=2 smux.min-streams=2
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 2 ] || {
    echo "FAIL max-connections=2：新建 $((AFTER - BEFORE))，期望 2"; exit 1
}
echo "PASS max-connections=2/min-streams=2：4 条逻辑连接 2 条底层 TCP"

echo ""
echo "--- 会话选择：两个上限都为 0（默认，= 每条逻辑流一个新会话）---"
BEFORE=$(plain_conns)
"$PROBE" hold "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" 3 64 $SMUX
AFTER=$(plain_conns)
[ "$((AFTER - BEFORE))" -eq 3 ] || {
    echo "FAIL 默认选择：新建 $((AFTER - BEFORE))，期望 3"; exit 1
}
echo "PASS 默认（无上限）：3 条逻辑连接 3 条底层 TCP（与 metacubex/sing-mux v0.3.12 offer 一致）"

echo ""
echo "--- padding：服务端 multiplex.padding=true，客户端 padding=true ---"
BEFORE=$(pad_conns)
"$PROBE" sizes "$FWD_PAD" "$UUID" 127.0.0.1 "$ECHO_PORT" 64,8192,65536,1048576 \
    $SMUX smux.max-connections=1 smux.padding=true
AFTER=$(pad_conns)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL padding：新建 $((AFTER - BEFORE))，期望 1"; exit 1
}
echo "PASS padding 会话：64/8192/65536/1MB 逐字节回显，1 条底层 TCP"

echo ""
echo "--- padding 负向：服务端要求 padding，客户端不开必须被拒绝 ---"
BEFORE=$(pad_conns)
PAD_FAIL=$("$PROBE" read-fail "$FWD_PAD" "$UUID" 127.0.0.1 "$ECHO_PORT" 1200 \
    $SMUX smux.max-connections=1 2>&1)
echo "$PAD_FAIL" | sed 's/^/    /'
echo "$PAD_FAIL" | grep -q "EXPECTED-FAIL" || exit 1
AFTER=$(pad_conns)
[ "$((AFTER - BEFORE))" -ge 1 ] || {
    echo "FAIL padding 负向：没有建立底层 TCP（应当连上后被服务端拒绝）"; exit 1
}
echo "PASS padding 负向：客户端明确失败（服务端 non-padded connection rejected）"

echo ""
echo "--- TLS：smux 会话跑在系统 TLS（自签 + skip-cert-verify）---"
BEFORE=$(tls_conns)
"$PROBE" sizes "$FWD_TLS" "$UUID" 127.0.0.1 "$ECHO_PORT" 64,8192,65536,1048576 \
    $SMUX smux.max-connections=1 node.tls=true node.sni=localhost node.skip-cert-verify=true
AFTER=$(tls_conns)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL TLS：新建 $((AFTER - BEFORE))，期望 1"; exit 1
}
echo "PASS TLS：64/8192/65536/1MB 逐字节回显，1 条底层 TCP"

echo ""
echo "--- 负向（运行期）：服务端没开 multiplex，必须明确失败且不挂死 ---"
START=$(date +%s)
NOMUX_OUT=$("$PROBE" read-fail "$NOMUX_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" 1200 \
    $SMUX smux.max-connections=1 2>&1)
ELAPSED=$(( $(date +%s) - START ))
echo "$NOMUX_OUT" | sed 's/^/    /'
echo "$NOMUX_OUT" | grep -q "EXPECTED-FAIL" || exit 1
[ "$ELAPSED" -le 20 ] || {
    echo "FAIL 服务端未开 multiplex 时用了 ${ELAPSED}s，超时界限 20s"; exit 1
}
echo "PASS 服务端未开 multiplex：${ELAPSED}s 内明确失败（sing-mux 读失败/会话关闭）"

echo ""
echo "--- 负向（注册期）：不合法的 smux 配置必须明确拒绝，不建立底层连接 ---"
BEFORE=$(plain_conns)
expect_reject() { # label expected args...
    local label="$1" expected="$2"
    shift 2
    local out
    if out=$("$PROBE" reject "$FWD_PLAIN" "$UUID" 127.0.0.1 "$ECHO_PORT" "$expected" "$@" 2>&1); then
        echo "    PASS ${label}：${out}"
    else
        echo "$out" | sed 's/^/    /'
        echo "FAIL ${label}"; exit 1
    fi
}
expect_reject "smux 与 mux.cool 互斥" "互斥" \
    $SMUX node.mux=true
expect_reject "protocol 缺省=h2mux 未实现" "h2mux 未实现" \
    smux.enabled=true
expect_reject "protocol=yamux 未实现" "yamux 未实现" \
    smux.enabled=true smux.protocol=yamux
expect_reject "未知字段" "不支持的字段" \
    $SMUX smux.unknown-field=1
expect_reject "负数上限" "非负整数" \
    $SMUX smux.max-connections=-1
expect_reject "brutal-opts" "Brutal 未实现" \
    $SMUX smux.brutal-opts.enabled=true
expect_reject "smux 与 vision 互斥" "vision" \
    $SMUX node.flow=xtls-rprx-vision
expect_reject "xudp 未实现" "only-tcp" \
    $SMUX node.xudp=true
expect_reject "padding 非布尔" "必须是 true/false" \
    $SMUX smux.padding=maybe
AFTER=$(plain_conns)
[ "$AFTER" -eq "$BEFORE" ] || {
    echo "FAIL 注册期拒绝时不应建立底层连接（新建 $((AFTER - BEFORE)) 条）"; exit 1
}
echo "PASS 注册期拒绝：9 组非法 smux 配置都明确失败，0 条底层连接"

echo ""
echo "--- supports() 判定矩阵 ---"
"$PROBE" supports yes $SMUX
"$PROBE" supports yes $SMUX smux.max-connections=1 smux.padding=true
"$PROBE" supports yes $SMUX smux.only-tcp=true node.xudp=true
"$PROBE" supports no smux.enabled=true
"$PROBE" supports no smux.enabled=true smux.protocol=yamux
"$PROBE" supports no $SMUX node.mux=true
"$PROBE" supports no $SMUX node.flow=xtls-rprx-vision
"$PROBE" supports no $SMUX node.xudp=true
"$PROBE" supports yes

echo ""
echo "--- 默认路径不变：不配 smux 的 VLESS TCP 64KB 回显 ---"
"$PROBE" echo "$NOMUX_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" 65536
echo "PASS 不配 smux 的节点仍走原来的单连接 VLESS 路径"

echo ""
echo "--- sing-box 服务端日志证据 ---"
SESSIONS=$(grep -c "inbound connection to sp.mux.sing-box.arpa:444" "$WORK/singbox.log" || true)
STREAMS=$(grep -c "inbound multiplex connection to 127.0.0.1:${ECHO_PORT}" "$WORK/singbox.log" || true)
PADDED=$(grep -c "inbound/vless\[padding\].*inbound multiplex connection" "$WORK/singbox.log" || true)
[ "$SESSIONS" -ge 10 ] || {
    echo "FAIL sing-box 只看到 ${SESSIONS} 个 smux 会话，期望至少 10"; exit 1
}
[ "$STREAMS" -ge 800 ] || {
    echo "FAIL sing-box 只看到 ${STREAMS} 条 multiplex 逻辑连接，期望至少 800"; exit 1
}
echo "PASS sing-box 服务端确认：smux 会话 ${SESSIONS} 条，multiplex 逻辑流 ${STREAMS} 条，padding 会话 ${PADDED} 条"

echo ""
echo "--- 连接计数汇总（每条 = 一次底层 TCP accept）---"
echo "    plain  : $(plain_conns)"
echo "    padding: $(pad_conns)"
echo "    tls    : $(tls_conns)"

echo ""
echo "=== 全部通过 ==="
