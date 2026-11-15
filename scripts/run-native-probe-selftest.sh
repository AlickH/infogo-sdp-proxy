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
FWDIR="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17 -Ine/Proxy -Ine/Proxy/SwiftQUIC
          -I"$FWDIR/SDPTransport.framework/Headers" -IVendor/libssh2/include)
PROBE_OBJS=()
for mm in ne/Proxy/SwiftQUIC/QUICTLSBridge.mm ne/Proxy/HTTP2TLS.mm \
          ne/Proxy/HysteriaQUICC.mm ne/Proxy/RealityTLS.mm \
          ne/Proxy/MASQUEC.mm ne/Proxy/SSHClient.mm; do
    obj="build/native-probe-$(basename "$mm" .mm).o"
    clang++ "${CXXFLAGS[@]}" -c "$mm" -o "$obj"
    PROBE_OBJS+=("$obj")
done
if ! swiftc -O -swift-version 5 -parse-as-library \
    ne/Proxy/*.swift ne/Proxy/SwiftQUIC/*.swift ne/Proxy/KCPTun/*.swift \
    Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
    ne/Merged/Diag.swift ne/Merged/UDPFlow.swift \
    macapp/Core/NativeProxyTypes.swift \
    macapp/Core/RuleStore.swift macapp/Core/SharedStore.swift macapp/Core/Config.swift \
    macapp/Core/SharedToken.swift macapp/Core/RSA.swift \
    macapp/Core/Gateway.swift macapp/Core/DNS.swift macapp/Core/Streams.swift \
    Tools/NativeProbeSelfTest.swift \
    "${PROBE_OBJS[@]}" \
    Vendor/libssh2/lib/libssh2.a \
    -import-objc-header ne/bridge.h \
    -framework NetworkExtension -framework Network \
    -F "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" \
    -o build/native-probe-selftest 2>/tmp/native-probe-build.log; then
    grep -E "error:" /tmp/native-probe-build.log | head -8
    exit 1
fi
./build/native-probe-selftest
