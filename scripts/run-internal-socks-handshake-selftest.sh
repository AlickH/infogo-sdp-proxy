#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

swiftc -O -parse-as-library \
  -DDEBUG \
  -framework Foundation \
  "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
  "$ROOT/ne/Proxy/Core/NativeRelay.swift" \
  "$ROOT/Tools/InternalSocksHandshakeSelfTest.swift" \
  -o "$TMP/internal_socks_hs_selftest"

"$TMP/internal_socks_hs_selftest"
