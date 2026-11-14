#!/bin/bash
# EasyTier 真实 UDP 自检：两个 MeshEngine 各开 UDP listener，
# 验证双向会话/路由/IPv4 包。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/EasyTierUDPSelfTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/easytier-udp-selftest
./build/easytier-udp-selftest
