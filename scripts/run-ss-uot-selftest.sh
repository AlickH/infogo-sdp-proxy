#!/bin/bash
# Shadowsocks `udp-over-tcp`（sing-box UOT）自检：
#   真实 sing-box shadowsocks inbound（classic AEAD）+ 本机 UDP echo。
#   - 正向：UOT v2 与 v1（legacy magic），IPv4 与域名目标，32/1200/8192B
#     回程逐字节一致，回包地址/端口正确；
#   - 回归：不开 UOT 时经典 SS UDP 路径不变；
#   - 负向：supports() 明确拒绝非法版本与 SS2022+UOT；对「只做经典 SS TCP、
#     不认识 UOT magic 目标」的服务端（脚本内置的最小参考服务端）明确失败，
#     不静默退化成经典 UDP。
#
# 需要 sing-box 1.14+（默认 /tmp/sing-box，可用 SING_BOX_BIN 覆盖）与 python3
# （cryptography，负向参考服务端用）。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
D="$ROOT/build/ss-uot"
mkdir -p "$D"

if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box：SING_BOX_BIN=/path/to/sing-box $0" >&2
    echo "（默认路径 ${SING_BOX_BIN} 不存在或不可执行）" >&2
    exit 2
fi
python3 -c "import cryptography" 2>/dev/null || {
    echo "需要 python3 的 cryptography 包（负向参考服务端用）" >&2
    exit 2
}

# 服务端固定 classic AEAD 的 aes-128-gcm（UOT 不依赖具体 AEAD，换 cipher
# 只影响加密层，这里固定一个便于复现）。
METHOD="aes-128-gcm"
PASSWORD="testpass"

free_tcp_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

# UDP echo 要同时监听 IPv4 与 IPv6 loopback：域名目标 "localhost" 由服务端
# 解析，可能落到 ::1 或 127.0.0.1 任一地址。
free_dual_udp_port() {
    python3 - <<'PY'
import socket
for _ in range(50):
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s4.bind(("127.0.0.1", 0))
    port = s4.getsockname()[1]
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s6.bind(("::1", port))
    except OSError:
        s4.close(); s6.close()
        continue
    s4.close(); s6.close()
    print(port)
    break
else:
    raise SystemExit("no dual-stack udp port")
PY
}

SS_PORT="$(free_tcp_port)"
UDP_SS_PORT="$(free_tcp_port)"
PLAIN_SS_PORT="$(free_tcp_port)"
ECHO_PORT="$(free_dual_udp_port)"

SERVER_PID=""
PLAIN_PID=""
ECHO_PID=""
cleanup() {
    [ -n "$PLAIN_PID" ] && kill "$PLAIN_PID" 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
    [ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> 启动本机 UDP echo（127.0.0.1 与 ::1，端口 ${ECHO_PORT}）"
cat > "$D/echo.py" <<'PY'
import socket, sys, threading, time
PORT = int(sys.argv[1])
socks = []
def mk(family, addr):
    s = socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(addr)
    socks.append(s)
mk(socket.AF_INET, ("127.0.0.1", PORT))
mk(socket.AF_INET6, ("::1", PORT))
print("ready", flush=True)
def loop(s):
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(data, addr)
for s in socks:
    threading.Thread(target=loop, args=(s,), daemon=True).start()
while True:
    time.sleep(3600)
PY
python3 "$D/echo.py" "$ECHO_PORT" > "$D/echo.log" 2>&1 &
ECHO_PID=$!
for _ in $(seq 1 100); do
    grep -q ready "$D/echo.log" 2>/dev/null && break
    sleep 0.05
done
grep -q ready "$D/echo.log" || { echo "UDP echo 启动失败"; cat "$D/echo.log"; exit 1; }

echo "==> 启动 sing-box shadowsocks inbound（${METHOD}，端口 ${SS_PORT}）"
# ss-uot-in 只开 TCP：UOT 走 SS 加密的 TCP 流，服务端没有 UDP listener，
# 因此正向用例不可能被经典 SS UDP 路径「碰巧跑通」。
# ss-udp-in 只开 UDP，单独验证未配置 UOT 时的经典 SS UDP 回归。
cat > "$D/sing-box.json" <<JSON
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "shadowsocks",
    "tag": "ss-uot-in",
    "listen": "127.0.0.1",
    "listen_port": $SS_PORT,
    "method": "$METHOD",
    "password": "$PASSWORD",
    "network": "tcp"
  }, {
    "type": "shadowsocks",
    "tag": "ss-udp-in",
    "listen": "127.0.0.1",
    "listen_port": $UDP_SS_PORT,
    "method": "$METHOD",
    "password": "$PASSWORD",
    "network": "udp"
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
"$SING_BOX_BIN" check -c "$D/sing-box.json"
"$SING_BOX_BIN" run -c "$D/sing-box.json" > "$D/sing-box.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 200); do
    grep -q "started" "$D/sing-box.log" 2>/dev/null && break
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "sing-box 启动失败："; cat "$D/sing-box.log"; exit 1
    fi
    sleep 0.05
done
grep -q "started" "$D/sing-box.log" || { echo "sing-box 未就绪"; cat "$D/sing-box.log"; exit 1; }
grep -q "inbound/shadowsocks\[ss-uot-in\]: tcp server started" "$D/sing-box.log" \
    || { echo "sing-box shadowsocks tcp server 未启动"; cat "$D/sing-box.log"; exit 1; }
grep -q "inbound/shadowsocks\[ss-udp-in\]: udp server started" "$D/sing-box.log" \
    || { echo "sing-box shadowsocks udp server 未启动"; cat "$D/sing-box.log"; exit 1; }

# 非 UOT 服务端：一个只做经典 SS AEAD TCP 的最小参考服务端。它只解出首帧
# 里的目标地址就关闭连接——真实的经典 SS 服务端在这个 UOT magic 地址上也会
# 解析/连接失败并关闭；客户端看到的同样是「无回包 + 连接关闭」，用来确认
# 客户端不会静默退化或当成经典 UDP。
echo "==> 启动最小经典 SS TCP 参考服务端（非 UOT，端口 ${PLAIN_SS_PORT}）"
cat > "$D/plain_ss_server.py" <<'PYSS'
"""最小经典 Shadowsocks AEAD 服务端（自检用）：只解出 TCP 目标地址，
不做 UOT 帧处理、也不回显，用来看客户端会不会静默退化。"""
import hashlib
import socket
import struct
import sys
import threading

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEYLEN = 16
PASSWORD = sys.argv[1].encode()
PORT = int(sys.argv[2])


def master_key():
    out = b""
    prev = b""
    while len(out) < KEYLEN:
        prev = hashlib.md5(prev + PASSWORD).digest()
        out += prev
    return out[:KEYLEN]


MASTER = master_key()


def subkey(salt):
    return HKDF(algorithm=hashes.SHA1(), length=KEYLEN, salt=salt,
                info=b"ss-subkey").derive(MASTER)


class Reader:
    def __init__(self, conn):
        self.conn = conn
        self.buf = b""
        self.key = None
        self.counter = 0

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.conn.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def nonce(self):
        n = self.counter
        self.counter += 1
        return n.to_bytes(12, "little")

    def read_frame(self):
        sealed = self.read_exact(2 + 16)
        length = struct.unpack(">H", AESGCM(self.key).decrypt(self.nonce(), sealed, None))[0]
        sealed = self.read_exact(length + 16)
        return AESGCM(self.key).decrypt(self.nonce(), sealed, None)


def target_of(data):
    atyp = data[0]
    if atyp == 0x01:
        host = ".".join(str(b) for b in data[1:5])
        off = 5
    elif atyp == 0x03:
        n = data[1]
        host = data[2:2 + n].decode("utf-8", "replace")
        off = 2 + n
    elif atyp == 0x04:
        host = "IPv6"
        off = 17
    else:
        return "?"
    port = int.from_bytes(data[off:off + 2], "big")
    return f"{host}:{port}"


def handle(conn):
    try:
        conn.settimeout(10)
        reader = Reader(conn)
        reader.key = subkey(reader.read_exact(KEYLEN))
        target = target_of(reader.read_frame())
        print(f"plain-ss: 目标 {target}（本服务端不支持 UOT，关闭连接）", flush=True)
    except Exception:
        pass
    finally:
        conn.close()


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", PORT))
server.listen(16)
print("ready", flush=True)
while True:
    conn, _ = server.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PYSS
python3 "$D/plain_ss_server.py" "$PASSWORD" "$PLAIN_SS_PORT" > "$D/plain-ss.log" 2>&1 &
PLAIN_PID=$!
for _ in $(seq 1 100); do
    grep -q ready "$D/plain-ss.log" 2>/dev/null && break
    sleep 0.05
done
grep -q ready "$D/plain-ss.log" || { echo "非 UOT 参考服务端启动失败"; cat "$D/plain-ss.log"; exit 1; }

echo "==> 编译 SS UOT 探针"
cat > "$D/ProbeStub.swift" <<'SWIFT'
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
SWIFT
swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED -D RESTLS_JLS_DISABLED \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/AESECB.swift ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
    ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift \
    ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Proxy/KCPTun/*.swift \
    Tools/ShadowsocksUOTSelfTest.swift \
    -framework Foundation -framework Network -framework Security -framework CryptoKit \
    -o "$D/probe"

echo "==> 运行 UOT E2E（tcp-only server=${SS_PORT}，udp server=${UDP_SS_PORT}，echo=${ECHO_PORT}）"
env SS_UOT_PORT="$SS_PORT" SS_UOT_CLASSIC_PORT="$UDP_SS_PORT" \
    SS_UOT_ECHO_PORT="$ECHO_PORT" \
    SS_UOT_METHOD="$METHOD" SS_UOT_PASSWORD="$PASSWORD" \
    SS_UOT_VERSIONS="2,1" \
    SS_UOT_NEGATIVE_PORT="$PLAIN_SS_PORT" "$D/probe"

echo "PASS shadowsocks udp-over-tcp（sing-box UOT v2/v1，IPv4/域名，32/1200/8192B）"
