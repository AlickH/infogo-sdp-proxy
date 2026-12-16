#!/bin/bash
# MITM 端到端自检：TLS 解密 → HTTP/1.1 解析 → HTTP 规则 → 上游拨号 → 回程。
#
# 不启动 VPN、不经过 project.yml。客户端与源站都是 Python，代理是真实实现（纯 Swift TLS + JavaScriptCore）。
#
# 用法：./scripts/run-mitm-proxy-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/mitm-proxy"
mkdir -p "$D"

echo "==> 编译 FlameShared 模块"
xcrun swiftc -O -wmo -suppress-warnings -parse-as-library \
    -module-name FlameShared \
    -emit-module -emit-module-path "$D/FlameShared.swiftmodule" \
    -emit-object -o "$D/FlameShared.o" \
    Packages/FlameShared/Sources/FlameShared/*.swift

echo "==> 编译并链接自检（纯 Swift TLS + JavaScriptCore）"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    -I"$D" \
    ne/Proxy/SwiftTLS/*.swift \
    ne/MITM/MITMTLSServer.swift \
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
    "$D/FlameShared.o" \
    -framework Foundation -framework Network -framework Security -framework JavaScriptCore \
    -o "$D/MITMProxySelfTest"

"$D/MITMProxySelfTest"
