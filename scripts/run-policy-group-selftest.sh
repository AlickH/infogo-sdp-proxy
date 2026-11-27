#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

swiftc -O -parse-as-library \
  -DDEBUG \
  -framework Foundation \
  "$ROOT/ne/Merged/Core/LatencyStore.swift" \
  "$ROOT/Tools/PolicyGroupSelfTest.swift" \
  -o "$TMP/policy_group_selftest"

"$TMP/policy_group_selftest"
