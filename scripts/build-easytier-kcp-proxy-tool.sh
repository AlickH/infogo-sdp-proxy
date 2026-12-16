#!/bin/bash
# 编译 KCP 代理验收 CLI（ne/Proxy/EasyTier + SwiftQUIC 依赖）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
OUT="${1:-$ROOT/build/et-kcpproxy/kcp-proxy-test}"
BRIDGE_DIR="$(dirname "$OUT")/quic-bridge"
mkdir -p "$(dirname "$OUT")" "$BRIDGE_DIR"
xcrun swiftc -O -swift-version 5 -parse-as-library -strict-concurrency=minimal \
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
  $(find ne/Proxy/EasyTier -name '*.swift') \
  Tools/KCPProxyTestSupport.swift \
  Tools/EasyTierKCPProxyTest.swift \
  -framework NetworkExtension -framework Network -framework Security  \
  ne/Proxy/SwiftTLS/*.swift ne/Proxy/SwiftQUIC/QUICTLSBridge.swift -o "$OUT"
