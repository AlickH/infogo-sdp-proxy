#!/bin/bash
# 本地 SOCKS5 UDP ASSOCIATE 端到端自检（驱动真实的 LocalProxyServer 运行路径）。
#
# 覆盖：
#   - 客户端请求 ATYP=0x01(IPv4) / 0x03(域名) / 0x04(IPv6)；
#   - 回包 header 用**目标**地址族（域名目标回解析后的 IP，不再用客户端源地址）；
#   - 32/1200/8192B 回程载荷逐字节一致；
#   - FRAG≠0、未知 ATYP、长度不足的数据报被丢弃且关联不崩；
#   - DIRECT TCP 回环（127.0.0.1 / ::1）回归（DirectEgress 回环目标不绑物理网卡）。
#
# 不监听 11095/11096：探针直接驱动 `handleUDPAssociate` 的真实运行路径，
# 所以本机同时跑着 SDP 也不影响这个自检，可以反复独立执行。
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_DIR="build/local-socks-udp"
mkdir -p "$BUILD_DIR"
PORTFILE="$(mktemp -t local-socks-udp-echo-ports)"
PYSCRIPT="$(mktemp -t local-socks-udp-echo).py"
ECHO_LOG="$(mktemp -t local-socks-udp-echo-log)"
ECHO_PID=""
cleanup() {
  if [ -n "$ECHO_PID" ]; then
    kill "$ECHO_PID" >/dev/null 2>&1 || true
    wait "$ECHO_PID" >/dev/null 2>&1 || true
  fi
  rm -f "$PORTFILE" "$PYSCRIPT" "$ECHO_LOG"
}
trap cleanup EXIT

echo "==> 启动 Python IPv4/IPv6 echo（TCP + UDP）"
cat > "$PYSCRIPT" <<'PY'
import json, signal, socket, sys, threading

portfile = sys.argv[1]

def udp_echo(sock):
    while True:
        try:
            data, addr = sock.recvfrom(65535)
            sock.sendto(data, addr)
        except OSError:
            return

def serve(conn):
    try:
        while True:
            data = conn.recv(65535)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()

def tcp_echo(sock):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(conn,), daemon=True).start()

u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u4.bind(("127.0.0.1", 0))
u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); u6.bind(("::1", 0))
t4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t4.bind(("127.0.0.1", 0)); t4.listen(16)
t6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
t6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t6.bind(("::1", 0)); t6.listen(16)
for udp, sock in ((True, u4), (True, u6), (False, t4), (False, t6)):
    threading.Thread(target=udp_echo if udp else tcp_echo,
                     args=(sock,), daemon=True).start()

# 物理网卡 en0（IPv4 + 链路本地 IPv6）的 echo：给「非回环回归」用。
# 拿不到 en0 地址（例如 CI/无网卡环境）就跳过，不影响回环用例。
physical = {}
try:
    import re, subprocess
    out = subprocess.run(["ifconfig", "en0"], capture_output=True, text=True).stdout
    mv4 = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    mv6 = re.search(r"inet6 (fe80::[0-9a-f:]+)", out)
    if mv4 and mv6:
        v4, v6 = mv4.group(1), mv6.group(1)
        index = socket.if_nametoindex("en0")
        pu4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); pu4.bind((v4, 0))
        pu6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); pu6.bind((v6, 0, 0, index))
        pt4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        pt4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        pt4.bind((v4, 0)); pt4.listen(16)
        pt6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        pt6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        pt6.bind((v6, 0, 0, index)); pt6.listen(16)
        for udp, sock in ((True, pu4), (True, pu6), (False, pt4), (False, pt6)):
            threading.Thread(target=udp_echo if udp else tcp_echo,
                             args=(sock,), daemon=True).start()
        physical = {"en0_udp4": pu4.getsockname()[1],
                    "en0_udp6": pu6.getsockname()[1],
                    "en0_tcp4": pt4.getsockname()[1],
                    "en0_tcp6": pt6.getsockname()[1],
                    "en0_v4": v4, "en0_v6": v6}
except Exception:
    physical = {}

with open(portfile, "w") as f:
    data = {"udp4": u4.getsockname()[1], "udp6": u6.getsockname()[1],
            "tcp4": t4.getsockname()[1], "tcp6": t6.getsockname()[1]}
    data.update(physical)
    json.dump(data, f)
signal.pause()
PY
python3 "$PYSCRIPT" "$PORTFILE" >"$ECHO_LOG" 2>&1 &
ECHO_PID=$!

for _ in $(seq 1 100); do
  [ -s "$PORTFILE" ] && break
  sleep 0.05
done
if [ ! -s "$PORTFILE" ]; then
  echo "❌ Python echo 服务未就绪"
  cat "$ECHO_LOG" || true
  exit 1
fi
read -r UDP4 UDP6 TCP4 TCP6 PHYS_ARGS < <(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
keys = ("en0_udp4", "en0_udp6", "en0_tcp4", "en0_tcp6")
extra = " ".join(str(d[k]) for k in keys) if all(k in d for k in keys) else ""
print(d["udp4"], d["udp6"], d["tcp4"], d["tcp6"], extra)' "$PORTFILE")
echo "  echo: UDP4=127.0.0.1:$UDP4 UDP6=[::1]:$UDP6 TCP4=127.0.0.1:$TCP4 TCP6=[::1]:$TCP6"
if [ -n "$PHYS_ARGS" ]; then
  echo "  非回环 echo（en0）: $PHYS_ARGS"
fi

echo "==> 编译探针"
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
  ne/Merged/Core/Diag.swift ne/Merged/Core/LatencyStore.swift ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Net/DirectEgress.swift ne/Merged/Net/UDPFlow.swift \
  Shared/Streams.swift ne/MITM/NWBridge.swift \
  Tools/MITMRuntimeTestStub.swift \
  ne/Merged/Net/LocalProxyServer.swift ne/Merged/Net/LocalProxyServer+SOCKS5.swift ne/Merged/Net/LocalProxyServer+Routing.swift ne/Proxy/Core/ProxyStreamRelay.swift \
  Tools/LocalSocksUDPSelfTest.swift \
  -framework Network -framework NetworkExtension -framework SystemConfiguration -framework Security \
  -o "$BUILD_DIR/local-socks-udp-selftest"

echo "==> 运行"
PROBE_ARGS=("$UDP4" "$UDP6" "$TCP4" "$TCP6")
if [ -n "$PHYS_ARGS" ]; then
  # shellcheck disable=SC2206
  PROBE_ARGS+=($PHYS_ARGS)
fi
"$BUILD_DIR/local-socks-udp-selftest" "${PROBE_ARGS[@]}"

echo ""
echo "==> 编译/运行本地代理端口与认证自检"
read -r HTTP_PORT SOCKS_PORT < <(python3 -c '
import socket
ports = []
for _ in range(2):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    s.close()
print(ports[0], ports[1])')
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
  ne/Merged/Core/Diag.swift ne/Merged/Core/LatencyStore.swift ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Net/DirectEgress.swift ne/Merged/Net/UDPFlow.swift \
  Shared/Streams.swift ne/MITM/NWBridge.swift \
  Tools/MITMRuntimeTestStub.swift \
  Tools/LocalProxyTestSupport.swift \
  ne/Merged/Net/LocalProxyServer.swift ne/Merged/Net/LocalProxyServer+SOCKS5.swift ne/Merged/Net/LocalProxyServer+Routing.swift ne/Proxy/Core/ProxyStreamRelay.swift \
  Tools/LocalProxyAuthSelfTest.swift \
  -framework Network -framework NetworkExtension -framework SystemConfiguration -framework Security \
  -o "$BUILD_DIR/local-proxy-auth-selftest"
"$BUILD_DIR/local-proxy-auth-selftest" "$HTTP_PORT" "$SOCKS_PORT" "$TCP4"
