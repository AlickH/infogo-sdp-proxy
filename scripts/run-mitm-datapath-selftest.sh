#!/bin/bash
# MITM 数据路径自检：客户端 TLS → MITM 拦截器 → 上游 TLS → HTTPS 源站。
#
# 两段 TLS 都是真的：客户端信任测试 CA，上游用 BoringTLS 验源站证书。
#
# 用法：./scripts/run-mitm-datapath-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

D="build/mitm-datapath"
mkdir -p "$D"

FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
[ -f "$FW/SDPTransport" ] || { echo "缺少 BoringSSL：$FW" >&2; exit 1; }
command -v python3 >/dev/null || { echo "缺少 python3" >&2; exit 1; }

echo "==> 编译 TLS h2 源站"
H2_BIN="$PWD/$D/h2-origin"
( cd Tools/h2-origin && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$H2_BIN" . ) || { echo "❌ h2 源站编译失败"; exit 1; }
export H2_ORIGIN_BIN="$H2_BIN"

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

echo "==> 编译 FlameShared 模块"
xcrun swiftc -O -wmo -suppress-warnings -parse-as-library \
    -module-name FlameShared \
    -emit-module -emit-module-path "$D/FlameShared.swiftmodule" \
    -emit-object -o "$D/FlameShared.o" \
    Packages/FlameShared/Sources/FlameShared/*.swift

echo "==> 编译并链接自检"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    -DBORING_TLS \
    -import-objc-header Tools/MITMDataPathBridge.h \
    -I"$D" -I"$FW/Headers" -Ine -IVendor/QuickJS -F"$FWDIR" \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/MITM/MITMTLSStream.swift \
    ne/MITM/MITMInterceptor.swift \
    ne/MITM/MITMRuntime.swift \
    ne/MITM/HTTP2MITM.swift \
    ne/MITM/MITMConfig.swift \
    ne/MITM/MITMHostList.swift \
    ne/MITM/ClientHello.swift \
    ne/Merged/Rule/WildcardMatch.swift \
    ne/Merged/Rule/HTTPRuleEngine.swift \
    ne/Merged/Core/EngineProtocol.swift \
    ne/Merged/Net/RejectResponder.swift \
    ne/HTTP/HTTP1Head.swift \
    ne/HTTP/HTTP1Engine.swift \
    ne/HTTP/HTTPBodyDecoder.swift \
    ne/HTTP/HTTPTransaction.swift \
    ne/Capture/TransactionStore.swift \
    ne/Capture/CaptureFilter.swift \
    ne/Capture/CaptureSession.swift \
    ne/Capture/HARExport.swift \
    ne/Capture/BodyStore.swift \
    ne/Capture/HeaderStore.swift \
    ne/Capture/CaptureConfig.swift \
    ne/Capture/CaptureReader.swift \
    ne/Pipeline/RewriteConfig.swift \
    ne/Proxy/HTTP2/HPACK.swift \
    ne/Proxy/HTTP2/HTTP2Client.swift \
    ne/Proxy/TrustTunnel/H2TLSBridge.swift \
    ne/MITM/H2UpstreamStream.swift \
    ne/MITM/H2UpstreamPool.swift \
    ne/MITM/MITMScriptEngine.swift \
    ne/Proxy/SwiftQUIC/QUICHuffman.swift \
    Tools/H2ClientTestSupport.swift \
    Tools/MITMDataPathSelfTest.swift \
    "$D/FlameShared.o" "$D/MITMTLSServer.o" "$D/BoringTLS.o" "${QJS_OBJS[@]}" \
    -framework SDPTransport -framework Foundation -framework Network -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -o "$D/MITMDataPathSelfTest"

"$D/MITMDataPathSelfTest"
