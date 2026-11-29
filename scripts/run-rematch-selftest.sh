#!/bin/bash
# rematch outbound / REMATCH-NAME 规则 / 顶层 sub-rules 的真实端到端自检。
#
# 覆盖面（全部走生产代码路径，不是照语义另写一套判定）：
#   - 配置解析：ProfileYAML.parse（rematch 节点字段、顶层 sub-rules、序列化往返）
#   - 规则表：RuleEngine.build + matchedRule（rematch 重匹配循环、REMATCH-NAME、
#     sub-rules 切表、环检测、非法配置明确报错）
#   - TCP：真实连接（DirectEgress 拨号，与生产 LocalProxyServer .direct 分支同一入口）
#     到 Python TCP echo，32/1200/8192B 逐字节回显
#   - UDP：生产 LocalProxyServer.handleUDPAssociate 的 SOCKS5 UDP 真实路径
#     到 Python UDP echo，回包地址/载荷逐字节校验
#   - 负向：target 都为空 / target-sub-rule 不存在 / REMATCH-NAME 名字不存在 /
#     rematch 出站重名 / sub-rules 名字重复 / REMATCH-NAME 名字为空，全部必须明确报错
#   - 环检测：A→B→A 与 A→A 必须明确检测（日志 + 兜底拒绝，不静默直连）
#
# 纯本机、动态端口、可重复执行；本机同时跑着 SDP 也不影响（不监听 11095/11096）。
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_DIR="build/rematch-selftest"
mkdir -p "$BUILD_DIR"
PORTFILE="$(mktemp -t rematch-echo-ports)"
PYSCRIPT="$(mktemp -t rematch-echo).py"
ECHO_LOG="$(mktemp -t rematch-echo-log)"
ECHO_PID=""
cleanup() {
  if [ -n "$ECHO_PID" ]; then
    kill "$ECHO_PID" >/dev/null 2>&1 || true
    wait "$ECHO_PID" >/dev/null 2>&1 || true
  fi
  rm -f "$PORTFILE" "$PYSCRIPT" "$ECHO_LOG"
}
trap cleanup EXIT

echo "==> 启动 Python TCP/UDP echo（127.0.0.1 动态端口）"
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
t4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
t4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t4.bind(("127.0.0.1", 0)); t4.listen(64)
threading.Thread(target=udp_echo, args=(u4,), daemon=True).start()
threading.Thread(target=tcp_echo, args=(t4,), daemon=True).start()

with open(portfile, "w") as f:
    json.dump({"tcp": t4.getsockname()[1], "udp": u4.getsockname()[1]}, f)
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
TCP_PORT="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tcp"])' "$PORTFILE")"
UDP_PORT="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["udp"])' "$PORTFILE")"
echo "  echo: TCP=127.0.0.1:$TCP_PORT UDP=127.0.0.1:$UDP_PORT"

echo "==> 编译探针（生产 Profile/ProfileYAML/RuleEngine/LocalProxyServer/DirectEgress）"
swiftc -O -swift-version 5 -parse-as-library \
  Shared/Profile.swift Shared/ProfileYAML.swift Shared/RuleSet.swift \
  ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
  ne/Merged/Core/Diag.swift ne/Merged/Core/LatencyStore.swift \
  ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Rule/RuleEngine.swift ne/Merged/Rule/GeoSite.swift ne/Merged/Rule/UserAgentRules.swift ne/Merged/Rule/WildcardMatch.swift \
  ne/Merged/Net/DirectEgress.swift ne/Merged/Net/UDPFlow.swift \
  Shared/Streams.swift ne/Merged/Net/LocalProxyServer.swift ne/Merged/Net/LocalProxyServer+SOCKS5.swift ne/Merged/Net/LocalProxyServer+Routing.swift ne/Proxy/Core/ProxyStreamRelay.swift \
  Tools/RematchSelfTest/main.swift \
  -framework Network -framework NetworkExtension -framework SystemConfiguration \
  -framework Security \
  -o "$BUILD_DIR/rematch-selftest"

echo "==> 运行"
"$BUILD_DIR/rematch-selftest" "$TCP_PORT" "$UDP_PORT"
