#!/bin/bash
# VLESS 链式 UDP 自检：Xray VLESS TLS 服务端（xudp/mux.cool）+ 裸 TCP base + UDP echo。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/vless-chain-udp"
mkdir -p "$D"
WORK="$(mktemp -d)"
XRAY="${XRAY:-$PWD/build/xray}"
XRAY_PID=""
ECHO_PID=""
cleanup() {
  [ -n "$XRAY_PID" ] && kill "$XRAY_PID" >/dev/null 2>&1 || true
  [ -n "$ECHO_PID" ] && kill "$ECHO_PID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
[ -x "$XRAY" ] || { echo "缺少 xray：$XRAY"; exit 2; }

DEST_PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
"$PWD/build/reality-server" -mode dest -addr "127.0.0.1:$DEST_PORT" > "$WORK/dest.log" 2>&1 &
DEST_PID=$!
cleanup() {
  [ -n "$XRAY_PID" ] && kill "$XRAY_PID" >/dev/null 2>&1 || true
  [ -n "$DEST_PID" ] && kill "$DEST_PID" >/dev/null 2>&1 || true
  [ -n "$ECHO_PID" ] && kill "$ECHO_PID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
python3 - "$WORK/echo.port" <<'PYECHO' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PYECHO
ECHO_PID=$!
for _ in $(seq 1 100); do [ -s "$WORK/echo.port" ] && break; sleep 0.05; done
ECHO_PORT=$(cat "$WORK/echo.port")
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
UUID=$("$XRAY" uuid)
UUID_VISION=$("$XRAY" uuid)
KEYS=$("$XRAY" x25519)
PRIVATE_KEY=$(echo "$KEYS" | awk -F': ' '/PrivateKey/{print $2}')
PUBLIC_KEY=$(echo "$KEYS" | awk -F': ' '/Password \(PublicKey\)/{print $2}')
SHORT_ID=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
cat > "$WORK/server.json" <<JSON
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "127.0.0.1", "port": $PORT, "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID"},
      {"id": "$UUID_VISION", "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {"network": "tcp", "security": "reality",
      "realitySettings": {"show": false, "dest": "127.0.0.1:$DEST_PORT",
        "serverNames": ["www.apple.com"], "privateKey": "$PRIVATE_KEY",
        "shortIds": ["$SHORT_ID"], "maxTimeDiff": 0}}
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
"$XRAY" run -c "$WORK/server.json" > "$WORK/xray.log" 2>&1 &
XRAY_PID=$!
for _ in $(seq 1 200); do
  grep -q "started" "$WORK/xray.log" 2>/dev/null && break
  sleep 0.05
done
grep -q "started" "$WORK/xray.log" || { echo "❌ Xray 未就绪"; cat "$WORK/xray.log"; exit 1; }
echo "  Xray VLESS REALITY 127.0.0.1:$PORT  dest 127.0.0.1:$DEST_PORT  UDP echo 127.0.0.1:$ECHO_PORT"



FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I ne/Proxy/Reality \
  -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
  -c ne/Proxy/Reality/RealityTLS.mm -o "$D/RealityTLS.o" >/dev/null
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I ne/Proxy/SwiftQUIC \
  -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
  -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o" >/dev/null
cp build/ss-chain-udp/ProbeStub.swift "$D/ProbeStub.swift"

swiftc -O -swift-version 5 -parse-as-library -D SHADOWTLS_DISABLED \
  -import-objc-header Tools/RealitySelfTest/bridge.h \
  -I ne/Proxy/Reality -I ne/Proxy/SwiftQUIC -F "$FW" \
  ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
  ne/Proxy/Core/ShadowTLS.swift ne/Proxy/Core/JLS.swift \
  ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift "$D/ProbeStub.swift" \
  ne/Proxy/Core/SOCKS5Address.swift ne/Proxy/Core/WebSocket.swift \
  ne/Proxy/Core/Blake3.swift ne/Proxy/Core/AESECB.swift ne/Proxy/VMess/VMessCrypto.swift \
  ne/Proxy/Shadowsocks/ShadowsocksDialer.swift ne/Proxy/Shadowsocks/Shadowsocks2022.swift \
  Vendor/SpotierCore/EasyTierWire/ETKCP.swift ne/Proxy/KCPTun/*.swift \
  ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift ne/Proxy/Shadowsocks/Shadowsocks2022UDPTransport.swift \
  ne/Proxy/Core/GRPCTransport.swift ne/Proxy/Core/TransportLayer.swift \
  ne/Proxy/VMess/VMessDialer.swift ne/Proxy/VMess/VMessUDPTransport.swift \
  ne/Proxy/Core/TLSMirror.swift ne/Proxy/Core/MKCP.swift ne/Proxy/Core/Mekya.swift \
  ne/Proxy/Core/SingMux.swift \
  ne/Proxy/SSRDialer.swift ne/Proxy/VLESS/VLESSProtocol.swift ne/Proxy/VLESS/VLESSMux.swift \
  ne/Proxy/VLESS/VLESSDialer.swift \
  ne/Proxy/Trojan/TrojanUDPFrame.swift ne/Proxy/Trojan/TrojanUDPTransport.swift \
  ne/Proxy/Core/Restls.swift ne/Proxy/Trojan/TrojanDialer.swift ne/Proxy/Reality/RealityVision.swift \
  "$D/RealityTLS.o" "$D/QUICTLSBridge.o" Tools/VLESSChainUDPTest.swift \
  -framework SDPTransport -framework Foundation -framework Network -framework Security -lc++ \
  -o "$D/probe" || { echo "❌ 编译失败"; exit 1; }

VLESS_REALITY_PUBKEY="$PUBLIC_KEY" VLESS_REALITY_SHORTID="$SHORT_ID" \
  VLESS_REALITY_SNI="www.apple.com" \
  "$D/probe" "$PORT" "$ECHO_PORT" "$UUID" www.apple.com || {
  echo "==> Xray 日志"; tail -20 "$WORK/xray.log"; exit 1; }

echo "  vision 链式 UDP"
VLESS_FLOW="xtls-rprx-vision" \
  VLESS_REALITY_PUBKEY="$PUBLIC_KEY" VLESS_REALITY_SHORTID="$SHORT_ID" \
  VLESS_REALITY_SNI="www.apple.com" \
  "$D/probe" "$PORT" "$ECHO_PORT" "$UUID_VISION" www.apple.com || {
  echo "==> Xray 日志"; tail -20 "$WORK/xray.log"; exit 1; }
