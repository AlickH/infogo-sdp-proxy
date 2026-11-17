#!/bin/bash
# 编译 KCP 代理验收 CLI（Vendor/SpotierCore + SwiftQUIC 依赖）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
OUT="${1:-$ROOT/build/et-kcpproxy/kcp-proxy-test}"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
BRIDGE_DIR="$(dirname "$OUT")/quic-bridge"
mkdir -p "$(dirname "$OUT")" "$BRIDGE_DIR"
printf '#import "QUICTLSBridge.h"\n' > "$BRIDGE_DIR/bridge.h"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
  "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers" \
  -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$BRIDGE_DIR/QUICTLSBridge.o"
xcrun swiftc -O -swift-version 5 -parse-as-library -strict-concurrency=minimal \
  -import-objc-header "$BRIDGE_DIR/bridge.h" \
  "${SELFTEST_INCLUDES[@]}" \
  ne/Proxy/Core/ProxyStream.swift \
  ne/Proxy/SwiftQUIC/QUICVarint.swift \
  ne/Proxy/SwiftQUIC/QUICCrypto.swift \
  ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
  ne/Proxy/SwiftQUIC/QUICDatagram.swift \
  ne/Proxy/SwiftQUIC/QUICSessionCache.swift \
  ne/Proxy/SwiftQUIC/QUICPacket.swift \
  ne/Proxy/SwiftQUIC/QUICFrames.swift \
  ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
  ne/Proxy/SwiftQUIC/QUICHandshake.swift \
  ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
  ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
  ne/Proxy/SwiftQUIC/QUICConnection.swift \
  ne/Proxy/SwiftQUIC/QUICStream.swift \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/KCPProxyTestSupport.swift \
  Tools/EasyTierKCPProxyTest.swift \
  "$BRIDGE_DIR/QUICTLSBridge.o" \
  -F "$FWDIR" -framework SDPTransport \
  -framework NetworkExtension -framework Network -framework Security -lc++ \
  -Xlinker -rpath -Xlinker "$FWDIR" \
  -o "$OUT"
