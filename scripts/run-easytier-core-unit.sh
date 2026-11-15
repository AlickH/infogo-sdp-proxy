#!/bin/bash
# EasyTier 内核纯逻辑自检：路由表语义 / MagicDNS / 打洞与 STUN 编解码。
# 不联网、不起进程。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  $(find Vendor/SpotierCore -name '*.swift') \
  Tools/EasyTierCoreUnitTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/easytier-core-unit
./build/easytier-core-unit
