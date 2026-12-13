#!/bin/bash
# trailers 与 GraphQL operation 单元自检：只编译纯逻辑文件，不起网络。
#
# 用法：./scripts/run-trailers-graphql-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/trailers-graphql"
mkdir -p "$D"

echo "==> 编译并运行自检"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    ne/HTTP/HTTPBodyDecoder.swift \
    ne/HTTP/HTTP1Head.swift \
    ne/HTTP/HTTPTransaction.swift \
    ne/HTTP/WebSocketFrameTap.swift \
    ne/Capture/TransactionStore.swift \
    ne/Capture/HeaderStore.swift \
    ne/Capture/BodyStore.swift \
    ne/Capture/CaptureFilter.swift \
    ne/Capture/CaptureSession.swift \
    ne/Capture/CaptureReader.swift \
    ne/Capture/CaptureConfig.swift \
    ne/MITM/MITMConfig.swift \
    ne/MITM/MITMHostList.swift \
    ne/Merged/Rule/WildcardMatch.swift \
    ne/Pipeline/RewriteConfig.swift \
    Tools/TrailersGraphQLSelfTest.swift \
    -framework Foundation \
    -o "$D/TrailersGraphQLSelfTest"

"$D/TrailersGraphQLSelfTest"
