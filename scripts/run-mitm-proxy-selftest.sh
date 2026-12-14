#!/bin/bash
# MITM 端到端自检：TLS 解密 → HTTP/1.1 解析 → HTTP 规则 → 上游拨号 → 回程。
#
# 不启动 VPN、不经过 project.yml。客户端与源站都是 Python，代理是真实实现。
#
# 用法：./scripts/run-mitm-proxy-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/mitm-proxy"
mkdir -p "$D"

FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
if [ ! -f "$FW/SDPTransport" ]; then
    echo "缺少 BoringSSL：$FW" >&2
    exit 1
fi

echo "==> 编译 BoringSSL 服务端桥"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 -I"$FW/Headers" \
    -c ne/MITM/MITMTLSServer.mm -o "$D/MITMTLSServer.o"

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
    -import-objc-header Tools/MITMProxyBridge.h \
    -I"$D" -I"$FW/Headers" -Ine -IVendor/QuickJS -F"$FWDIR" \
    ne/MITM/MITMTLSStream.swift \
    ne/MITM/MITMScriptEngine.swift \
    ne/MITM/MITMHostList.swift \
    ne/MITM/MITMConfig.swift \
    ne/Merged/Rule/WildcardMatch.swift \
    ne/Merged/Rule/HTTPRuleEngine.swift \
    ne/Merged/Core/EngineProtocol.swift \
    ne/Merged/Net/RejectResponder.swift \
    ne/HTTP/HTTP1Head.swift \
    ne/HTTP/HTTPBodyDecoder.swift \
    ne/HTTP/HTTP1Engine.swift \
    ne/Pipeline/RewriteConfig.swift \
    ne/HTTP/HTTPTransaction.swift \
    ne/Capture/TransactionStore.swift \
    ne/Capture/CaptureFilter.swift \
    ne/Capture/CaptureSession.swift \
    ne/Capture/HARExport.swift \
    ne/Capture/CaptureReader.swift \
    ne/Capture/BodyStore.swift \
    ne/Capture/HeaderStore.swift \
    Tools/MITMProxySelfTest.swift \
    "$D/FlameShared.o" "$D/MITMTLSServer.o" "${QJS_OBJS[@]}" \
    -framework SDPTransport -framework Foundation -framework Network -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -o "$D/MITMProxySelfTest"

"$D/MITMProxySelfTest"
