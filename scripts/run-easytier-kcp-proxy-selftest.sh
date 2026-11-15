#!/bin/bash
# KCP 代理自检（不需要官方节点）：端点建连 + 源代理 TCP 终结 ↔ KCP ↔
# 目的代理拨真实 TCP + 能力协商回退。
#
# 只编译 KCP 相关文件 + 线协议（不依赖 QUIC/WireGuard 传输），不联网。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/et-kcpproxy
xcrun swiftc -O -swift-version 5 -parse-as-library -strict-concurrency=minimal \
  Vendor/SpotierCore/EasyTierWire/ETKCP.swift \
  Vendor/SpotierCore/EasyTierWire/ETKCPEndpoint.swift \
  Vendor/SpotierCore/EasyTierWire/ETKCPProxy.swift \
  Vendor/SpotierCore/EasyTierWire/ETWireProtocol.swift \
  Vendor/SpotierCore/Transport/TransportEndpoint.swift \
  Tools/KCPProxyTestSupport.swift \
  Tools/ETKCPProxySelfTest.swift \
  -o build/et-kcpproxy/kcp-proxy-selftest
./build/et-kcpproxy/kcp-proxy-selftest
