#!/bin/bash
# 编译 EasyTier wire 互通 CLI（Vendor/SpotierCore + SwiftQUIC 的 plaintext QUIC）。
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
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
BRIDGE_DIR="$(dirname "$OUT")/quic-bridge"

mkdir -p "$(dirname "$OUT")" "$BRIDGE_DIR"
printf '#import "QUICTLSBridge.h"\n#import "ETZstdShim.h"\n' > "$BRIDGE_DIR/bridge.h"

clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
  "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers" \
  -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$BRIDGE_DIR/QUICTLSBridge.o"

# ET25 数据面解压的 vendored zstd 解码器（与 FlameNE target 同源）。
clang -O2 -I Vendor/Zstd -c Vendor/Zstd/zstddeclib.c -o "$BRIDGE_DIR/zstddeclib.o"
clang -O2 -I Vendor/Zstd -c Vendor/Zstd/ETZstdShim.c -o "$BRIDGE_DIR/ETZstdShim.o"

xcrun swiftc -O -swift-version 5 -parse-as-library -strict-concurrency=minimal \
  -import-objc-header "$BRIDGE_DIR/bridge.h" \
  "${SELFTEST_INCLUDES[@]}" -I Vendor/Zstd \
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
  $(find Vendor/SpotierCore -name '*.swift') \
  "$ENTRY" \
  "$BRIDGE_DIR/QUICTLSBridge.o" "$BRIDGE_DIR/zstddeclib.o" "$BRIDGE_DIR/ETZstdShim.o" \
  -F "$FWDIR" -framework SDPTransport \
  -framework NetworkExtension -framework Network -framework Security -lc++ \
  -Xlinker -rpath -Xlinker "$FWDIR" \
  -o "$OUT"
