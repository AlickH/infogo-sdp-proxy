#!/usr/bin/env bash
# Surge [General]/[Host] 运行时行为独立自检（HostsResolver / read-etc-hosts /
# exclude-simple-hostnames / udp-policy-not-supported-behaviour / hijack-dns / loglevel）。
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="/tmp/surge-runtime-selftest.$$"
trap 'rm -f "$BIN"' EXIT

swiftc -O -swift-version 6 -parse-as-library \
  Shared/Profile.swift \
  Shared/ProfileYAML.swift \
  Shared/ProfileSurge.swift \
  ne/Merged/Rule/WildcardMatch.swift \
  ne/Merged/Net/HostsResolver.swift \
  ne/Merged/Core/Diag.swift \
  Tools/SurgeRuntimeSelfTest.swift \
  -o "$BIN"

"$BIN"
