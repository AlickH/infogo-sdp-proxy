#!/bin/bash
# 纯 Swift 的 HY2 UDP flow 自检（mock transport，不需要网络/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Net/UDPFlow.swift \
  ne/Merged/Core/Diag.swift \
  Tools/UDPFlowSelfTest.swift \
  -o build/hy2-udp-flow-selftest
./build/hy2-udp-flow-selftest
