#!/bin/bash
# 编译 EasyTier wire 互通 CLI（ne/Proxy/EasyTier + SwiftQUIC 的 plaintext QUIC）。
#
# 用法: scripts/build-easytier-wire-tool.sh <输出路径> <入口 swift 文件>
#
# SwiftQUIC 走 BoringSSL 桥（SDPTransport.framework）：plaintext 模式的
# quic:// 传输复用同一份 SwiftQUICConnection，所以 CLI 必须链上桥接对象。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <output> <entry.swift>" >&2
  exit 2
fi
OUT="$1"
ENTRY="$2"
BRIDGE_DIR="$(dirname "$OUT")/quic-bridge"

mkdir -p "$(dirname "$OUT")" "$BRIDGE_DIR"

xcrun swiftc -O -swift-version 5 -parse-as-library -strict-concurrency=minimal \
  "${SELFTEST_INCLUDES[@]}" \
  ne/Proxy/Core/ProxyStream.swift \
  Tools/PhysicalPathStub.swift \
  ne/Merged/Core/Diag.swift \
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
  "$ENTRY" \
  -framework NetworkExtension -framework Network -framework Security  \
  ne/Proxy/SwiftTLS/*.swift ne/Proxy/SwiftQUIC/QUICTLSBridge.swift -o "$OUT"
