#!/bin/bash
# CUBIC 拥塞控制状态机自检（纯逻辑，不需要 QUIC 连接）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
  Tools/CUBICSelfTest.swift \
  -o build/cubic-selftest
./build/cubic-selftest
