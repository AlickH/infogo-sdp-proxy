#!/bin/bash
# 路由表 / 前缀 / IP 包字段的纯逻辑自检（不需要 NE/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Net/SourceRewriter.swift \
  Tools/RouteTableSelfTest.swift \
  -framework NetworkExtension \
  -o build/route-table-selftest
./build/route-table-selftest
