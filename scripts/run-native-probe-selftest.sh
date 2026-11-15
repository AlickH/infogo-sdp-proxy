#!/bin/bash
# 原生延迟探测自检：本地 SOCKS5 服务端 + DialerRegistry.probe。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
python3 Tools/SOCKS5TestServer.py >/tmp/native-probe-server.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 20); do
    grep -q ready /tmp/native-probe-server.log 2>/dev/null && break
    sleep 0.1
done
./scripts/build-shadowquic-obj.sh
if ! swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/*.swift build/ShadowQUICC.o \
    ne/Merged/UDPFlow.swift \
    macapp/Core/NativeProxyTypes.swift \
    Tools/NativeProbeSelfTest.swift \
    -import-objc-header ne/bridge.h \
    -framework NetworkExtension -framework Network \
    -F "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" \
    -o build/native-probe-selftest 2>/tmp/native-probe-build.log; then
    grep -E "error:" /tmp/native-probe-build.log | head -8
    exit 1
fi
./build/native-probe-selftest
