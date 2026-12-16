#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DERIVED="${DERIVED_DATA_DIR:-$ROOT/build/DerivedData}"
FLAME_SHARED="$DERIVED/Build/Products/Debug/FlameShared.o"
if [[ ! -f "$FLAME_SHARED" ]]; then
  echo "缺少 $FLAME_SHARED，请先构建 FlameNE" >&2
  exit 1
fi
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

swiftc -O -swift-version 5 -parse-as-library \
  -DDEBUG \
  -I "$DERIVED/Build/Products/Debug" \
  -framework Foundation -framework Network -framework NetworkExtension -framework SystemConfiguration \
  "$ROOT/ne/Merged/Core/EngineProtocol.swift" \
  "$ROOT/ne/Merged/Core/Diag.swift" \
  "$ROOT/ne/Merged/Net/DnsMessage.swift" \
  "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
  "$ROOT/ne/Merged/Net/DnsDoTConnection.swift" \
  "$ROOT/ne/Merged/Net/DnsProxy.swift" \
  "$ROOT/Tools/DNSCacheSelfTest.swift" \
  "$FLAME_SHARED" \
  -o "$TMP/dns_cache_selftest"

"$TMP/dns_cache_selftest"
