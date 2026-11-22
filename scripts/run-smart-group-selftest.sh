#!/bin/bash
# Smart 组评分 / 防抖 / LatencyStore 状态自检（纯逻辑，不需要隧道）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Core/LatencyStore.swift \
  Tools/SmartGroupSelfTest.swift \
  -o build/smart-group-selftest
./build/smart-group-selftest
