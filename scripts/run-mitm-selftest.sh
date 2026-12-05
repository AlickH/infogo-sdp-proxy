#!/bin/bash
# MITM 纯逻辑层自检：ClientHello / host list / HTTP 头 / HTTP 规则。
#
# 不启动 VPN、不链接 BoringSSL、不经过 project.yml——直接 swiftc 编译
# 几个文件跑单元断言。这一层的改动应该先在这里绿，再谈接进 NE。
#
# 用法：./scripts/run-mitm-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/mitm-selftest"
mkdir -p "$D"

BIN="$D/MITMSelfTest"
xcrun swiftc -swift-version 6 -O -suppress-warnings \
    ne/MITM/ClientHello.swift \
    ne/MITM/MITMHostList.swift \
    ne/Merged/Rule/WildcardMatch.swift \
    ne/Merged/Rule/HTTPRuleEngine.swift \
    ne/HTTP/HTTP1Head.swift \
    ne/HTTP/HTTPBodyDecoder.swift \
    ne/HTTP/HTTPTransaction.swift \
    ne/Capture/TransactionStore.swift \
    ne/Capture/CaptureFilter.swift \
    ne/Capture/CaptureSession.swift \
    ne/Capture/HARExport.swift \
    ne/Capture/BodyStore.swift \
    ne/Capture/HeaderStore.swift \
    ne/Capture/CaptureReader.swift \
    ne/Capture/CaptureConfig.swift \
    ne/MITM/MITMConfig.swift \
    ne/Pipeline/RewriteConfig.swift \
    Tools/MITMSelfTest.swift \
    Tools/MITMSelfTest+Upgrade.swift \
    -o "$BIN"

"$BIN"
