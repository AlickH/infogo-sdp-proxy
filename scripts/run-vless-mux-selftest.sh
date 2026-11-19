#!/bin/bash
# VLESS mux.cool + XUDP 自检（不启动 VPN）。
#
# 组成：
#   - 服务端：本机 Xray-core（**仅测试对端**，不链接进 App），六个 VLESS
#     inbound：tcp / ws / grpc / tcp+tls / REALITY / REALITY+grpc，同一个 plain 用户。
#     （xray 26.3.27 的 REALITY 只支持 RAW/XHTTP/gRPC，ws+REALITY 由
#      scripts/run-reality-ws-selftest.sh 用 sing-box 服务端单独验证。）
#   - 目标：本机 Python TCP echo 与 UDP echo。
#   - 计数：客户端到 xray tcp inbound 之间加一个 TCP 转发器，每接受一条连接
#     记一行 CONN。客户端说「复用」时必须真的没有新建连接。
#   - 客户端：ne/Proxy 下与 App 同一份源码，编译成命令行自检程序。
#
# 覆盖：
#   1) mux：8 条并发逻辑流各 64KB 回显；mux-concurrency=8 时只占 1 条上游连接，
#      =4 时占 2 条；逻辑流全部退出后再拨一条仍然复用原连接。
#   2) XUDP：mux 共享模式下 TCP 流与 XUDP 关联同一条上游连接，
#      32/1200/8192B 回显一致；xudp 单独开时独占 mux 连接；两种都走一遍
#      UDPFlow（引擎的 UDP 关联路径），回程 IPv4/UDP 包地址与载荷正确。
#   3) mux 跑在 REALITY（无 vision）与系统 TLS 上。
#   4) 回归：非 mux 的 vless tcp / ws / grpc / tcp+tls 64KB 回显。
#   5) REALITY 的 grpc：ws/grpc 传输代码叠在 REALITY 自写 TLS 上 64KB 回显
#      （ws 由 run-reality-ws-selftest.sh 验证，xray 的 REALITY 不支持 ws）；
#      负向：REALITY+ws/grpc 配 vision、alpn 与 network 不符必须报错；
#      REALITY ClientHello 的 ALPN 按 network 分别是 http/1.1 / h2。
#   REALITY + vision 回归由 scripts/run-reality-selftest.sh 单独覆盖。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
WORK="$ROOT/build/vless-mux"
mkdir -p "$WORK"

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
}

XRAY_BIN="${XRAY_BIN:-$ROOT/build/xray}"
if [ ! -x "$XRAY_BIN" ]; then
    echo "==> 编译 Xray-core（仅作测试对端）"
    (cd Tools/XrayServer && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" GOSUMDB=off \
        go build -o "$ROOT/build/xray" github.com/xtls/xray-core/main)
    XRAY_BIN="$ROOT/build/xray"
fi
REALITY_SERVER="${REALITY_SERVER:-$ROOT/build/reality-server}"
echo "==> 编译 REALITY 测试组件（仅测试对端）"
(cd Tools/RealityServer && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" GOSUMDB=off \
    go build -o "$REALITY_SERVER" .)

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
TCP_PORT=$(free_port)
WS_PORT=$(free_port)
GRPC_PORT=$(free_port)
TLS_PORT=$(free_port)
REALITY_PORT=$(free_port)
REALITY_GRPC_PORT=$(free_port)
SNOOP_PORT=$(free_port)
DEST_PORT=$(free_port)
FWD_PORT=$(free_port)
ECHO_PORT=$(free_port)
UDP_PORT=$(free_port)

PIDS=""
cleanup() {
    for pid in $PIDS; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

echo "==> 目标回显：tcp:$ECHO_PORT udp:$UDP_PORT"
python3 - "$ECHO_PORT" > "$WORK/echo-tcp.log" 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(64)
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
PIDS="$PIDS $!"

python3 - "$UDP_PORT" > "$WORK/echo-udp.log" 2>&1 <<'PY' &
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port))
print("READY", flush=True)
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PY
PIDS="$PIDS $!"

# 计数转发器：客户端 → 转发器 → xray tcp inbound，每次 accept 记一行 CONN
echo "==> 计数转发器：$FWD_PORT → $TCP_PORT"
rm -f "$WORK/conns.log"
python3 - "$FWD_PORT" "$TCP_PORT" "$WORK/conns.log" > "$WORK/forwarder.log" 2>&1 <<'PY' &
import socket, sys, threading
listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
log = open(log_path, "a", buffering=1)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port)); srv.listen(64)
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
PIDS="$PIDS $!"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/tls.key" \
    -out "$WORK/tls.crt" -days 1 -subj "/CN=www.bing.com" >/dev/null 2>&1
KEYS=$("$XRAY_BIN" x25519)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/Password \(PublicKey\)/{print $2}')
SHORT_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')

"$REALITY_SERVER" -mode dest -addr "127.0.0.1:$DEST_PORT" \
    > "$WORK/reality-dest.log" 2>&1 &
PIDS="$PIDS $!"

cat > "$WORK/server.json" <<JSON
{
  "log": {"loglevel": "debug"},
  "inbounds": [
    {
      "listen": "127.0.0.1", "port": $TCP_PORT, "protocol": "vless",
      "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
      "streamSettings": {"network": "tcp"}
    },
    {
      "listen": "127.0.0.1", "port": $WS_PORT, "protocol": "vless",
      "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
      "streamSettings": {"network": "ws", "wsSettings": {"path": "/vlessws"}}
    },
    {
      "listen": "127.0.0.1", "port": $GRPC_PORT, "protocol": "vless",
      "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
      "streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "vlessgun"}}
    },
    {
      "listen": "127.0.0.1", "port": $TLS_PORT, "protocol": "vless",
      "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
      "streamSettings": {
        "network": "tcp", "security": "tls",
        "tlsSettings": {"certificates": [{"certificateFile": "$WORK/tls.crt", "keyFile": "$WORK/tls.key"}]}
      }
    },
    {
      "listen": "127.0.0.1", "port": $REALITY_PORT, "protocol": "vless",
      "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
      "streamSettings": {
        "network": "tcp", "security": "reality",
        "realitySettings": {
          "show": true, "dest": "127.0.0.1:$DEST_PORT",
          "serverNames": ["www.apple.com"], "privateKey": "$PRIVATE_KEY",
          "shortIds": ["$SHORT_ID"], "maxTimeDiff": 0
        }
      }
    },
    {
      "listen": "127.0.0.1", "port": $REALITY_GRPC_PORT, "protocol": "vless",
      "settings": {"clients": [{"id": "$UUID"}], "decryption": "none"},
      "streamSettings": {
        "network": "grpc", "grpcSettings": {"serviceName": "vlessgun"},
        "security": "reality",
        "realitySettings": {
          "show": true, "dest": "127.0.0.1:$DEST_PORT",
          "serverNames": ["www.apple.com"], "privateKey": "$PRIVATE_KEY",
          "shortIds": ["$SHORT_ID"], "maxTimeDiff": 0
        }
      }
    }
  ],
  "outbounds": [{"protocol": "freedom"}]
}
JSON

echo "==> 启动 Xray 服务端（tcp:$TCP_PORT ws:$WS_PORT grpc:${GRPC_PORT} tls:${TLS_PORT} reality:${REALITY_PORT} reality+grpc:${REALITY_GRPC_PORT}）"
"$XRAY_BIN" run -c "$WORK/server.json" > "$WORK/xray.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q "started" "$WORK/xray.log" 2>/dev/null && break
    sleep 0.05
done
grep -q "started" "$WORK/xray.log" || {
    echo "xray 启动失败"; cat "$WORK/xray.log"; exit 1
}
for port in "$ECHO_PORT" "$UDP_PORT" "$FWD_PORT"; do
    for _ in $(seq 1 100); do
        python3 - "$port" <<'PY' 2>/dev/null && break
import socket, sys
s = socket.socket(); s.settimeout(0.2)
try: s.connect(("127.0.0.1", int(sys.argv[1])))
except OSError: sys.exit(1)
finally: s.close()
PY
        sleep 0.05
    done
done

# ALPN 抓包：普通 TLS 1.3 服务端，只把 ClientHello 里的 ALPN 打出来
"$REALITY_SERVER" -mode alpnsnoop -addr "127.0.0.1:$SNOOP_PORT" \
    > "$WORK/alpn-snoop.log" 2>&1 &
PIDS="$PIDS $!"
for _ in $(seq 1 100); do
    grep -q "READY" "$WORK/alpn-snoop.log" 2>/dev/null && break
    sleep 0.05
done

echo "==> 编译原生客户端自检程序（与 App 同一份源码）"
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
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/Restls.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Reality/RealityVision.swift ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift ne/Proxy/Core/GRPCTransport.swift \
    ne/Merged/Net/UDPFlow.swift \
    "$WORK/ProbeStub.swift" "$WORK/RealityTLS.o" "$WORK/QUICTLSBridge.o" \
    Tools/VLESSMuxSelfTest/main.swift \
    -F "$(dirname "$FW")" -framework SDPTransport -framework Foundation \
    -framework Network -framework Security -lc++ -o "$WORK/vless-mux-selftest"

conn_count() {
    if [ -f "$WORK/conns.log" ]; then wc -l < "$WORK/conns.log" | tr -d ' '; else echo 0; fi
}

echo ""
echo "--- mux：8 条并发流，mux-concurrency=8 ---"
BEFORE=$(conn_count)
"$WORK/vless-mux-selftest" stream "$FWD_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" 8 8 1
AFTER=$(conn_count)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL mux 并发上游连接数：新建 $((AFTER - BEFORE))，期望 1"; exit 1
}
echo "PASS 计数转发器确认：8 条并发逻辑流只新建 1 条上游连接"

echo ""
echo "--- mux：8 条并发流，mux-concurrency=4 ---"
BEFORE=$(conn_count)
"$WORK/vless-mux-selftest" stream "$FWD_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" 4 8 2
AFTER=$(conn_count)
[ "$((AFTER - BEFORE))" -eq 2 ] || {
    echo "FAIL mux 并发上限：新建 $((AFTER - BEFORE))，期望 2"; exit 1
}
echo "PASS 计数转发器确认：上限 4 时 8 条流占 2 条上游连接"

echo ""
echo "--- XUDP：mux 共享（TCP 流 + UDP 关联同一条连接）---"
BEFORE=$(conn_count)
"$WORK/vless-mux-selftest" xudp "$FWD_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" "$UDP_PORT"
AFTER=$(conn_count)
[ "$((AFTER - BEFORE))" -eq 1 ] || {
    echo "FAIL XUDP 共享：新建 $((AFTER - BEFORE))，期望 1"; exit 1
}
echo "PASS 计数转发器确认：TCP 流与 XUDP 关联共享 1 条上游连接"

echo ""
echo "--- XUDP：xudp 单独开（每条 UDP 关联独占 mux 连接）---"
BEFORE=$(conn_count)
"$WORK/vless-mux-selftest" xudp "$FWD_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" "$UDP_PORT" dedicated
AFTER=$(conn_count)
[ "$((AFTER - BEFORE))" -eq 2 ] || {
    echo "FAIL XUDP 单独模式：新建 $((AFTER - BEFORE))，期望 2（两个关联各一条）"; exit 1
}
echo "PASS 计数转发器确认：xudp 单独模式下两个 UDP 关联各占 1 条 mux 连接"

echo ""
echo "--- mux：REALITY（无 vision）8 条并发流 ---"
VLESS_SELFTEST_REALITY_PUBKEY="$PUBLIC_KEY" \
VLESS_SELFTEST_REALITY_SHORTID="$SHORT_ID" \
VLESS_SELFTEST_SNI="www.apple.com" \
    "$WORK/vless-mux-selftest" stream "$REALITY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" 8 8 1

echo ""
echo "--- mux：系统 TLS 8 条并发流 ---"
"$WORK/vless-mux-selftest" stream "$TLS_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" 8 8 1 tls

echo ""
echo "--- 回归：非 mux vless tcp / ws / grpc / tcp+tls ---"
"$WORK/vless-mux-selftest" plain "$FWD_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" tcp 65536
"$WORK/vless-mux-selftest" plain "$WS_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" ws 65536 /vlessws
"$WORK/vless-mux-selftest" plain "$GRPC_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" grpc 65536 vlessgun
"$WORK/vless-mux-selftest" plain "$TLS_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" tcp-tls 65536

XUDP_NEW=$(grep -c "XUDP new" "$WORK/xray.log" || true)
MUX_SESSIONS=$(grep -c "received request for tcp:127.0.0.1:$ECHO_PORT" "$WORK/xray.log" || true)
[ "$XUDP_NEW" -ge 3 ] || {
    echo "FAIL Xray 日志里 XUDP 关联数 ${XUDP_NEW}，期望至少 3"; exit 1
}
[ "$MUX_SESSIONS" -ge 17 ] || {
    echo "FAIL Xray mux 逻辑流数 ${MUX_SESSIONS}，期望至少 17"; exit 1
}
echo "PASS Xray 服务端确认：XUDP 关联 $XUDP_NEW 个，mux 逻辑流 $MUX_SESSIONS 条"

echo ""
echo "--- REALITY 的 grpc：64KB 回显（REALITY 的 ws 见 run-reality-ws-selftest.sh）---"
REALITY_ENV=(
    "VLESS_SELFTEST_REALITY_PUBKEY=$PUBLIC_KEY"
    "VLESS_SELFTEST_REALITY_SHORTID=$SHORT_ID"
    "VLESS_SELFTEST_SNI=www.apple.com"
)
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    plain "$REALITY_GRPC_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" grpc 65536 vlessgun

echo ""
echo "--- REALITY 的 ws / grpc 节点由原生实现接管（supports）---"
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" supports ws - yes
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" supports grpc - yes
# vision 只认裸 tcp：叠了传输层的 REALITY+vision 在注册阶段就拒绝
# （connect 里仍有兜底报错，见下面的负向用例）。
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" supports ws xtls-rprx-vision no
"$WORK/vless-mux-selftest" supports ws - yes
"$WORK/vless-mux-selftest" supports grpc - yes

echo ""
echo "--- 负向：REALITY + ws/grpc 配 flow=xtls-rprx-vision 必须报错 ---"
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    reject "$REALITY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    ws /vlessws xtls-rprx-vision - "只对裸 tcp 有效"
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    reject "$REALITY_GRPC_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    grpc vlessgun xtls-rprx-vision - "只对裸 tcp 有效"

echo ""
echo "--- 负向：REALITY + ws/grpc 的 alpn 与 network 不符必须报错 ---"
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    reject "$REALITY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    ws /vlessws - h2 "需要 ALPN http/1.1"
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    reject "$REALITY_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    grpc vlessgun - http/1.1 "需要 ALPN h2"

echo ""
echo "--- REALITY ClientHello 的 ALPN：ws=http/1.1 grpc=h2（TLS 服务端抓）---"
# 普通 TLS 服务端会让 REALITY 认证失败，这里只看它收到的 ALPN
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    reject "$SNOOP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    ws - - - "REALITY 认证失败"
grep -q "ALPN \[http/1.1\]" "$WORK/alpn-snoop.log" || {
    echo "FAIL REALITY+ws 的 ClientHello 没有请求 ALPN http/1.1"; cat "$WORK/alpn-snoop.log"; exit 1
}
env "${REALITY_ENV[@]}" "$WORK/vless-mux-selftest" \
    reject "$SNOOP_PORT" "$UUID" 127.0.0.1 "$ECHO_PORT" \
    grpc - - - "REALITY 认证失败"
grep -q "ALPN \[h2\]" "$WORK/alpn-snoop.log" || {
    echo "FAIL REALITY+grpc 的 ClientHello 没有请求 ALPN h2"; cat "$WORK/alpn-snoop.log"; exit 1
}
echo "PASS ALPN：REALITY+ws 请求 http/1.1、REALITY+grpc 请求 h2"

echo ""
echo "=== 全部通过 ==="
