#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# EngineProtocol 依赖 FlameShared 的 RejectPolicy；按 Packages/FlameShared 单独构建，
# 不依赖 Xcode 构建产物（与 run-ipv6-direct-selftest.sh 的引入方式一致）。
echo "==> 构建 FlameShared 模块"
swift build --package-path "$ROOT/Packages/FlameShared" -c release >/dev/null
FLAMESHARED="$ROOT/Packages/FlameShared/.build/release"

swiftc -O -parse-as-library \
  -DDEBUG \
  -I "$FLAMESHARED" \
  -framework Foundation \
  -framework Network \
  -framework NetworkExtension \
  "$ROOT/ne/Merged/Core/EngineProtocol.swift" \
  "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
  "$ROOT/ne/Proxy/Core/NativeRelay.swift" \
  "$ROOT/ne/Proxy/Core/ProxyStreamRelay.swift" \
  "$ROOT/Tools/NetworkResetSelfTest.swift" \
  "$FLAMESHARED/libFlameShared.a" \
  -o "$TMP/network_reset_selftest"

"$TMP/network_reset_selftest"
