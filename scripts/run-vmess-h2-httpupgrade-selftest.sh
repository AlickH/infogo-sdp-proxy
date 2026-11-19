#!/bin/bash
# VMess h2 / httpupgrade 传输自检：真实 sing-box 服务端 + 本机 TCP echo。
#
# mihomo 的 vmess inbound 只有 ws/grpc（没有 h2/httpupgrade），真实可用的
# 服务端是 sing-box 的 v2ray transport：
#   - `http`        = HTTP/2（ALPN h2）
#   - `httpupgrade` = V2Ray HTTPUpgrade（HTTP/1.1 Upgrade，之后裸字节流）
# 客户端走生产 VMessDialer（network: h2 / httpupgrade），TLS 用自签证书 +
# skip-cert-verify，验证 1200/8192/65536B 回显与错误 path 的负向。
#
# 依赖 sing-box 1.13+：SING_BOX_BIN，默认 /tmp/sing-box。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
SING_BOX_BIN="${SING_BOX_BIN:-/tmp/sing-box}"
if [ ! -x "$SING_BOX_BIN" ]; then
    echo "需要 sing-box：SING_BOX_BIN=/path/to/sing-box $0" >&2
    exit 2
fi
D="$ROOT/build/vmess-h2-httpupgrade"
mkdir -p "$D"

# JLS.swift（VMessDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
# 本探针不跑 JLS，但生产代码编译/链接需要这份桥与符号（与 run-jls-vmess 一致）。
FW="$SELFTEST_TRANSPORT_FW"
mkdir -p "$D"
cat > "$D/jls-bridge.h" <<'JLSBRIDGE'
#import <Foundation/Foundation.h>
#import "QUICTLSBridge.h"
JLSBRIDGE
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}" \
    -I "$FW/SDPTransport.framework/Headers" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"


PY="${PYTHON:-python3}"
free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

echo "==> 编译 VMess 传输探针"
swiftc -swift-version 6 -O -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -import-objc-header "$D/jls-bridge.h" \
    -I "$FW/SDPTransport.framework/Headers" \
    "${SELFTEST_INCLUDES[@]}" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/SSRDialer.swift ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    Tools/RealityShadowSelfTestSupport.swift \
    Tools/RestlsSelfTestStub.swift \
    Tools/VMessSelfTest/main.swift \
    "$D/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation \
    -Xlinker -rpath -Xlinker "$FW" -lc++ \
    -o "$D/probe"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/tls.key" \
    -out "$D/tls.crt" -days 1 -subj "/CN=example.com" >/dev/null 2>&1

ECHO_PORT=$(free_port)
"$PY" - "$ECHO_PORT" > "$D/echo.log" 2>&1 <<'PYECHO' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port)); s.listen(32)
print("ready", flush=True)
def h(c):
    try:
        while True:
            d = c.recv(65536)
            if not d: break
            c.sendall(d)
    except OSError:
        pass
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=h, args=(c,), daemon=True).start()
PYECHO
ECHO_PID=$!
SB_PID=""
cleanup() {
    [ -n "$SB_PID" ] && kill "$SB_PID" 2>/dev/null || true
    kill "$ECHO_PID" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 100); do grep -q ready "$D/echo.log" 2>/dev/null && break; sleep 0.05; done

UUID="b831381d-6324-4d53-ad4f-8cda48b30811"

run_case() { # label network port transport_json path alpn
    local label="$1" network="$2" port="$3" transport="$4" path="$5" alpn="$6"
    cat > "$D/$label.json" <<JSON
{
  "log": {"level": "warn"},
  "inbounds": [{
    "type": "vmess", "tag": "vmess-in", "listen": "127.0.0.1", "listen_port": $port,
    "users": [{"uuid": "$UUID", "alterId": 0}],
    "tls": {"enabled": true, "certificate_path": "$D/tls.crt",
            "key_path": "$D/tls.key", "alpn": [$alpn]},
    "transport": $transport
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
    [ -n "$SB_PID" ] && kill "$SB_PID" 2>/dev/null || true
    sleep 0.2
    "$SING_BOX_BIN" run -c "$D/$label.json" > "$D/$label.log" 2>&1 &
    SB_PID=$!
    for _ in $(seq 1 100); do
        grep -q "started" "$D/$label.log" 2>/dev/null && break
        if ! kill -0 "$SB_PID" 2>/dev/null; then
            echo "sing-box 启动失败（$label）："; cat "$D/$label.log"; exit 1
        fi
        sleep 0.05
    done
    echo "==> vmess network=$network path=$path"
    for size in 1200 8192 65536; do
        env VMESS_TLS=1 VMESS_SNI=example.com VMESS_SKIP_VERIFY=1 \
            "$D/probe" 127.0.0.1 "$port" "$UUID" 0 auto \
            127.0.0.1 "$ECHO_PORT" "$size" "$network" "$path"
    done
}

run_case h2  h2  "$(free_port)" '{"type":"http","host":["example.com"],"path":"/h2test"}' /h2test '"h2"'
run_case hu  httpupgrade "$(free_port)" '{"type":"httpupgrade","host":"example.com","path":"/up"}' /up '"http/1.1"'

echo "==> 负向：h2 错误 path 必须明确失败"
NEG_PORT=$(free_port)
kill "$SB_PID" 2>/dev/null || true; sleep 0.2
cat > "$D/neg.json" <<JSON
{
  "log": {"level": "warn"},
  "inbounds": [{
    "type": "vmess", "tag": "vmess-in", "listen": "127.0.0.1", "listen_port": $NEG_PORT,
    "users": [{"uuid": "$UUID", "alterId": 0}],
    "tls": {"enabled": true, "certificate_path": "$D/tls.crt",
            "key_path": "$D/tls.key", "alpn": ["h2"]},
    "transport": {"type":"http","host":["example.com"],"path":"/h2test"}
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}]
}
JSON
"$SING_BOX_BIN" run -c "$D/neg.json" > "$D/neg.log" 2>&1 & SB_PID=$!
for _ in $(seq 1 100); do grep -q "started" "$D/neg.log" 2>/dev/null && break; sleep 0.05; done
if env VMESS_TLS=1 VMESS_SNI=example.com VMESS_SKIP_VERIFY=1 \
    "$D/probe" 127.0.0.1 "$NEG_PORT" "$UUID" 0 auto \
    127.0.0.1 "$ECHO_PORT" 1200 h2 /wrong-path > "$D/neg-probe.log" 2>&1; then
    echo "FAIL h2 错误 path 竟然成功"; cat "$D/neg-probe.log"; exit 1
fi
grep -q "FAIL" "$D/neg-probe.log" || { echo "FAIL 负向没有明确报错"; cat "$D/neg-probe.log"; exit 1; }
echo "PASS h2 错误 path 明确失败（$(grep -m1 "FAIL" "$D/neg-probe.log" | head -c 100)）"

echo
echo "PASS VMess h2 / httpupgrade 传输（真实 sing-box 服务端；1200/8192/65536B + 错误 path 负向）"
