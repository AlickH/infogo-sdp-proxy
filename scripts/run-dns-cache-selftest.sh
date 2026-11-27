#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

swiftc -O -swift-version 5 -parse-as-library \
  -DDEBUG \
  -framework Foundation -framework Network -framework NetworkExtension -framework SystemConfiguration \
  "$ROOT/ne/Merged/Core/EngineProtocol.swift" \
  "$ROOT/ne/Merged/Core/Diag.swift" \
  "$ROOT/ne/Merged/Net/DnsMessage.swift" \
  "$ROOT/ne/Merged/Net/DnsDoTConnection.swift" \
  "$ROOT/ne/Merged/Net/DnsProxy.swift" \
  "$ROOT/Tools/DNSCacheSelfTest.swift" \
  -o "$TMP/dns_cache_selftest"

"$TMP/dns_cache_selftest"
