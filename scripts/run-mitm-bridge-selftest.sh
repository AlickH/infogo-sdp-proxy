#!/bin/bash
# NWConnection ↔ fd 桥自检：系统代理入口 MITM 的基础设施。
#
# 覆盖：conn→fd / fd→conn 双向搬运、MSG_PEEK 不消费字节、
# FDByteStream 收发、ByteStreamProxyStream 的 receive 与 send 保序。
#
# 用法：./scripts/run-mitm-bridge-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

D="build/mitm-bridge"
mkdir -p "$D"

echo "==> 编译并链接自检"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    ne/Proxy/Core/ProxyStream.swift \
    ne/MITM/NWBridge.swift \
    Tools/NWBridgeSelfTest.swift \
    -framework Foundation -framework Network \
    -o "$D/NWBridgeSelfTest"

"$D/NWBridgeSelfTest"
