#!/bin/bash
# ss over kcptun 端到端自检：
#
#   本机 echo ← ss 服务端(sing-box) ← kcptun 服务端 ← 本机 kcptun 客户端(原生)
#                                                     ↑
#                                              可选的 UDP 丢包代理
#
# 不启动 VPN、不改系统网络；全部进程都监听 127.0.0.1。
#
# 依赖：
#   - sing-box 1.13+（SING_BOX_BIN，默认 /tmp/sing-box）
#   - kcptun 服务端（KCPTUN_SERVER，未设置时用 go install 到 build/kcptun-selftest/bin）
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/kcptun-selftest"
mkdir -p "$D"

SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box 1.13+：SING_BOX_BIN=/path/to/sing-box $0" >&2
    exit 2
fi

KCPTUN_SERVER="${KCPTUN_SERVER:-$D/bin/server}"
if [ ! -x "$KCPTUN_SERVER" ]; then
    echo "==> 编译 kcptun 服务端（go install github.com/xtaci/kcptun/server@latest）"
    GOBIN="$D/bin" go install github.com/xtaci/kcptun/server@latest
fi

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

SS_PASSWORD="kcptun-selftest-pass"
KCP_KEY="kcptun-selftest-key"
ECHO_PORT="$(free_port)"
SS_PORT="$(free_port)"
KCP_AES_PORT="$(free_port)"
KCP_AES128_PORT="$(free_port)"
KCP_AES192_PORT="$(free_port)"
KCP_SALSA_PORT="$(free_port)"
KCP_XOR_PORT="$(free_port)"
KCP_NONE_PORT="$(free_port)"
LOSS_PORT="$(free_port)"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

wait_log() { # file marker timeout
    local file="$1" marker="$2" limit="${3:-200}"
    for _ in $(seq 1 "$limit"); do
        grep -q "$marker" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "等待 $file 出现 '$marker' 超时" >&2
    cat "$file" >&2 2>/dev/null || true
    return 1
}

echo "==> echo 服务端 :$ECHO_PORT"
cat > "$D/echo.py" <<'PY'
import socket, threading
def serve(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", int(__import__("sys").argv[1])))
sock.listen(64)
print("ready", flush=True)
while True:
    conn, _ = sock.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
PY
python3 "$D/echo.py" "$ECHO_PORT" > "$D/echo.log" 2>&1 &
PIDS+=($!)
wait_log "$D/echo.log" ready

echo "==> ss 服务端（sing-box, aes-256-gcm）:$SS_PORT"
cat > "$D/sing-box.json" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [{
    "type": "shadowsocks",
    "tag": "ss-in",
    "listen": "127.0.0.1",
    "listen_port": $SS_PORT,
    "method": "aes-256-gcm",
    "password": "$SS_PASSWORD"
  }],
  "outbounds": [{ "type": "direct" }]
}
EOF
"$SING_BOX_BIN" run -c "$D/sing-box.json" > "$D/sing-box.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
    nc -z 127.0.0.1 "$SS_PORT" 2>/dev/null && break
    sleep 0.05
done
if ! nc -z 127.0.0.1 "$SS_PORT" 2>/dev/null; then
    echo "sing-box 启动失败" >&2; cat "$D/sing-box.log" >&2; exit 1
fi

start_kcptun() { # name listen_port crypt
    local name="$1" port="$2" crypt="$3"
    "$KCPTUN_SERVER" -l "127.0.0.1:$port" -t "127.0.0.1:$SS_PORT" \
        -key "$KCP_KEY" -crypt "$crypt" -mode fast3 \
        --datashard 0 --parityshard 0 --smuxver 2 \
        > "$D/kcptun-$name.log" 2>&1 &
    PIDS+=($!)
    wait_log "$D/kcptun-$name.log" "listening on"
}

echo "==> kcptun 服务端：aes / aes-128 / aes-192 / salsa20 / xor / none"
start_kcptun aes "$KCP_AES_PORT" aes
start_kcptun aes128 "$KCP_AES128_PORT" aes-128
start_kcptun aes192 "$KCP_AES192_PORT" aes-192
start_kcptun salsa20 "$KCP_SALSA_PORT" salsa20
start_kcptun xor "$KCP_XOR_PORT" xor
start_kcptun none "$KCP_NONE_PORT" none

echo "==> UDP 丢包代理 10% :$LOSS_PORT -> :$KCP_AES_PORT"
python3 "$ROOT/scripts/kcptun_lossy_udp.py" --listen "$LOSS_PORT" \
    --target "127.0.0.1:$KCP_AES_PORT" --loss 0.10 > "$D/lossy.log" 2>&1 &
PIDS+=($!)
wait_log "$D/lossy.log" ready

echo "==> 编译自检探针"
cat > "$D/ProbeStub.swift" <<'EOF'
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
EOF
xcrun swiftc -O -swift-version 6 -D SHADOWTLS_DISABLED -D RESTLS_JLS_DISABLED \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    Tools/KCPTunSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

probe() { # mode [extra env...]
    local mode="$1"; shift
    env MODE="$mode" SS_PORT="$SS_PORT" SS_PASSWORD="$SS_PASSWORD" \
        ECHO_PORT="$ECHO_PORT" KCP_KEY="$KCP_KEY" "$@" "$D/probe"
}

echo
echo "==> 功能：64B / 64KB / 1MB 回显（aes = AES-256）"
probe basic KCP_PORT="$KCP_AES_PORT" KCP_CRYPT=aes | tee "$D/basic-aes.log"
echo "==> 功能：none 混淆（仍带 nonce+CRC 包头）"
probe basic KCP_PORT="$KCP_NONE_PORT" KCP_CRYPT=none | tee "$D/basic-none.log"
echo "==> 功能：aes-128（密钥截断到 16 字节）"
probe basic KCP_PORT="$KCP_AES128_PORT" KCP_CRYPT=aes-128 | tee "$D/basic-aes128.log"
echo "==> 功能：aes-192（密钥截断到 24 字节）"
probe basic KCP_PORT="$KCP_AES192_PORT" KCP_CRYPT=aes-192 | tee "$D/basic-aes192.log"
echo "==> 功能：salsa20"
probe basic KCP_PORT="$KCP_SALSA_PORT" KCP_CRYPT=salsa20 | tee "$D/basic-salsa20.log"
echo "==> 功能：xor"
probe basic KCP_PORT="$KCP_XOR_PORT" KCP_CRYPT=xor | tee "$D/basic-xor.log"

echo
echo "==> 负向：错误 key / 非 kcptun 对端 / 不支持的 crypt"
probe negative KCP_PORT="$KCP_AES_PORT" | tee "$D/negative.log"

echo
echo "==> 丢包对比：1MB 回显（同一台机器、同一个 ss 服务端）"
probe timing RUN=direct | tee "$D/timing-direct.log"
probe timing RUN=kcptun KCP_PORT="$KCP_AES_PORT" KCP_CRYPT=aes \
    | tee "$D/timing-kcptun.log"
probe timing RUN=kcptun-lossy10 KCP_PORT="$LOSS_PORT" KCP_CRYPT=aes \
    | tee "$D/timing-kcptun-lossy10.log"

echo
echo "==> 汇总"
grep -h "RESULT" "$D"/timing-*.log
echo "全部日志：$D"
