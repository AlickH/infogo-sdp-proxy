#!/bin/bash
# KCP ARQ 核心纯逻辑自检（丢包/抖动/乱序下的吞吐与重传行为）。不联网、不起进程。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
xcrun swiftc -O -swift-version 5 -parse-as-library \
  Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
  Tools/ETKCPUnitTest.swift \
  -o build/easytier-kcp-unit
./build/easytier-kcp-unit
