#!/bin/bash
# BBRv1 拥塞控制状态机自检（纯逻辑）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/SwiftQUIC/QUICCongestionControl.swift \
  Tools/BBRSelfTest.swift \
  -o build/bbr-selftest
./build/bbr-selftest
