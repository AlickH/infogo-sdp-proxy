#!/usr/bin/env bash
# Surge [General]/[Host] 运行时行为独立自检（HostsResolver / read-etc-hosts /
# exclude-simple-hostnames / udp-policy-not-supported-behaviour / hijack-dns / loglevel）。
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="/tmp/surge-runtime-selftest.$$"
trap 'rm -f "$BIN"' EXIT

swift build --package-path Packages/FlameShared >/dev/null
MOD_DIR="$(swift build --package-path Packages/FlameShared --show-bin-path)"

swiftc -O -swift-version 6 -parse-as-library \
  -I "$MOD_DIR/Modules" \
  -I "$MOD_DIR" \
  -L "$MOD_DIR" -lFlameShared \
  ne/Merged/Rule/WildcardMatch.swift \
  ne/Merged/Net/HostsResolver.swift \
  ne/Merged/Core/Diag.swift \
  Tools/SurgeRuntimeSelfTest.swift \
  -o "$BIN"

"$BIN"
