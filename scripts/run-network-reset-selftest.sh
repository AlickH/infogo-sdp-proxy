#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

swiftc -O -parse-as-library \
  -DDEBUG \
  -framework Foundation \
  -framework NetworkExtension \
  "$ROOT/ne/Merged/Core/EngineProtocol.swift" \
  "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
  "$ROOT/ne/Proxy/Core/NativeRelay.swift" \
  "$ROOT/ne/Proxy/Core/ProxyStreamRelay.swift" \
  "$ROOT/Tools/NetworkResetSelfTest.swift" \
  -o "$TMP/network_reset_selftest"

"$TMP/network_reset_selftest"
