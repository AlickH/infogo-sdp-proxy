#!/bin/bash
# TunnelNetstack 独立自检：TCP 双向、双向 UDP 会话、ICMP Echo、allowInbound。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/Core/ProxyStream.swift \
  ne/Proxy/Core/TunnelNetstack.swift \
  Tools/TunnelNetstackSelfTest.swift \
  -framework Network \
  -o build/tunnel-netstack-selftest
./build/tunnel-netstack-selftest
