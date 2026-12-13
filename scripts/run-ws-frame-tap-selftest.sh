#!/bin/bash
# WebSocketFrameTap 帧解析单元自检：只编译纯逻辑文件，不起网络。
#
# 用法：./scripts/run-ws-frame-tap-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/ws-frame-tap"
mkdir -p "$D"

echo "==> 编译并运行自检"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    ne/HTTP/HTTPBodyDecoder.swift \
    ne/HTTP/HTTP1Head.swift \
    ne/MITM/MITMHostList.swift \
    ne/Merged/Rule/WildcardMatch.swift \
    ne/MITM/MITMConfig.swift \
    ne/HTTP/WebSocketFrameTap.swift \
    Tools/WebSocketFrameTapSelfTest.swift \
    -framework Foundation \
    -o "$D/WebSocketFrameTapSelfTest"

"$D/WebSocketFrameTapSelfTest"
