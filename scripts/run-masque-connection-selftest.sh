#!/bin/bash
# MASQUEConnection 包装层自检：处理器镜像加锁、cancel() 清理与强捕获自环。
# 用最小 MQCoreConnectionImpl 桩隔离 MASQUECore.swift，不 mock 网络。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
D="build/masque-connection-selftest"
mkdir -p "$D"

echo "==> 编译 MASQUEConnection 自检"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    ne/Proxy/MASQUE/MASQUEConnection.swift \
    Tools/MASQUEConnectionSelfTest.swift \
    -framework Foundation \
    -o "$D/masque-connection-selftest"

echo "==> 运行 MASQUEConnection 自检"
"$D/masque-connection-selftest"
