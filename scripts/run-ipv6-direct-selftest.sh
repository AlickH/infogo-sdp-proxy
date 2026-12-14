#!/bin/bash
# IPv6 DIRECT 端到端自检：不启动 VPN，用 NEPacketTunnelFlow 替身当 utun，
# 驱动真实的 PacketDispatcher → StreamProxyEngine(hev) → DirectEgress 链路，
# 目标是物理网卡上的 IPv6 链路本地地址（同时回归同一条 IPv4 直连出口）。
#
# 需要 os_log 读取权限（本机用户进程自己的日志，不需要 root），
# 用来断言真正的 `__stream__ DIRECT →` 日志出现。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

D="build/ipv6-direct"
mkdir -p "$D"
FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
[ -f "$FW/SDPTransport" ] || { echo "缺少 BoringSSL：$FW" >&2; exit 1; }

echo "==> 编译 ObjC++ 桥"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I"$FW/Headers" \
    -c ne/MITM/MITMTLSServer.mm -o "$D/MITMTLSServer.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I"$FW/Headers" \
    -c ne/Proxy/Core/BoringTLS.mm -o "$D/BoringTLS.o"

echo "==> 编译 QuickJS"
QJS_OBJS=()
for f in quickjs.c libregexp.c libunicode.c cutils.c xsum.c flame_js.c; do
  o="$D/qjs-${f%.c}.o"
  clang -O2 -D_GNU_SOURCE -I Vendor/QuickJS -c "Vendor/QuickJS/$f" -o "$o"
  QJS_OBJS+=("$o")
done

echo "==> 编译 C 桥"
C_OBJS=()
for src in ne/lwip_bridge.c ne/hev_shim.c ne/Proxy/Core/NativeCryptoC.c \
           Vendor/Zstd/ETZstdShim.c Vendor/Zstd/zstddeclib.c; do
  o="$D/$(basename "$src" .c).o"
  clang -O2 -fblocks -D_GNU_SOURCE -Ine -Ithird_party/hev/include -Ithird_party/hev/lib \
      -IVendor/Zstd -c "$src" -o "$o"
  C_OBJS+=("$o")
done

echo "==> 构建 FlameShared 模块"
swift build --package-path Packages/FlameShared -c release >/dev/null
FLAMESHARED_MOD="Packages/FlameShared/.build/release"

echo "==> 编译"
swiftc -O -swift-version 5 -parse-as-library \
  -DBORING_TLS \
  -import-objc-header Tools/IPv6DirectBridge.h \
  -I"$FW/Headers" -Ine -Ithird_party/hev/include -IVendor/QuickJS -I"$FLAMESHARED_MOD" -F"$FWDIR" \
  ne/Merged/Core/EngineProtocol.swift ne/Merged/Net/SourceRewriter.swift \
  ne/Merged/Net/RequestLog.swift \
  ne/Merged/Rule/ProtocolSniffer.swift \
  ne/Merged/Rule/RuleHitStore.swift \
  ne/Merged/Net/UDPFlow.swift ne/Merged/Net/DirectEgress.swift \
  ne/Capture/PcapRecorder.swift \
  ne/Merged/Core/StreamProxyEngine.swift ne/Merged/Core/StreamProxyEngine+HevBridge.swift ne/Merged/Core/StreamProxyEngine+UDP.swift ne/Merged/Core/PacketDispatcher.swift ne/Merged/Core/PacketDispatcher+Pump.swift ne/Merged/Core/FlowWriteback.swift \
  ne/Merged/Core/Diag.swift ne/Merged/Net/HostsResolver.swift ne/Merged/Net/DnsProxy.swift \
  ne/Merged/Net/DnsDoTConnection.swift ne/Merged/Net/DnsMessage.swift \
  ne/Merged/Net/SystemDNS.swift ne/Merged/Net/RejectResponder.swift \
  ne/Merged/Core/LatencyStore.swift ne/Merged/Core/TrafficStatsStore.swift \
  ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift ne/Proxy/Core/ProxyStreamRelay.swift \
  ne/Proxy/Core/NativeRelay.swift \
  ne/Proxy/Core/BoringTLSStream.swift \
  ne/MITM/MITMTLSStream.swift ne/MITM/MITMInterceptor.swift ne/MITM/MITMRuntime.swift \
  ne/MITM/MITMScriptEngine.swift \
  ne/MITM/HTTP2MITM.swift ne/MITM/MITMConfig.swift ne/MITM/MITMHostList.swift \
  ne/MITM/ClientHello.swift \
  ne/Merged/Rule/WildcardMatch.swift ne/Merged/Rule/HTTPRuleEngine.swift \
  ne/HTTP/HTTP1Head.swift ne/HTTP/HTTP1Engine.swift ne/HTTP/HTTPTransaction.swift ne/HTTP/HTTPBodyDecoder.swift \
  ne/Capture/TransactionStore.swift ne/Capture/CaptureFilter.swift \
  ne/Capture/CaptureSession.swift ne/Capture/HARExport.swift \
  ne/Capture/BodyStore.swift ne/Capture/HeaderStore.swift \
  ne/Capture/CaptureConfig.swift ne/Capture/CaptureReader.swift \
  ne/Pipeline/RewriteConfig.swift \
  ne/Proxy/HTTP2/HPACK.swift ne/Proxy/HTTP2/HTTP2Client.swift \
  ne/Proxy/TrustTunnel/H2TLSBridge.swift \
  ne/MITM/H2UpstreamStream.swift ne/MITM/H2UpstreamPool.swift \
  ne/Proxy/SwiftQUIC/QUICHuffman.swift \
  Tools/IPv6DirectTestSupport.swift Tools/IPv6DirectSelfTest.swift \
  "$FLAMESHARED_MOD/libFlameShared.a" \
  "$D/MITMTLSServer.o" "$D/BoringTLS.o" "${QJS_OBJS[@]}" "${C_OBJS[@]}" \
  -framework SDPTransport -lc++ \
  -Xlinker -rpath -Xlinker "$FWDIR" \
  -framework Network -framework NetworkExtension -framework SystemConfiguration \
  -F Vendor/Tsbridge.xcframework/macos-arm64_x86_64 -framework Tsbridge \
  -L third_party/hev/lib -lhev-socks5-tunnel -lhev-task-system -llwip -lyaml \
  -o build/ipv6-direct-selftest

LOG="$(mktemp -t ipv6-direct-oslog)"
echo "==> 采集 os_log: ${LOG}"
log stream --predicate 'subsystem == "com.alick.flame.tunnel"' \
  --style compact > "$LOG" 2>&1 &
LOG_PID=$!
cleanup() { kill "$LOG_PID" >/dev/null 2>&1 || true; }
trap cleanup EXIT
sleep 0.5

echo "==> 运行"
./build/ipv6-direct-selftest

sleep 0.5
echo "==> 检查 DIRECT 日志"
if ! grep -a -q "__stream__ DIRECT →" "$LOG"; then
  echo "❌ 没有看到 __stream__ DIRECT 拨号日志"
  grep -a "\[proxy\]" "$LOG" | tail -10 || true
  exit 1
fi
grep -a "__stream__ DIRECT →" "$LOG" | tail -2
echo "✅ IPv6/IPv4 DIRECT 自检通过"
