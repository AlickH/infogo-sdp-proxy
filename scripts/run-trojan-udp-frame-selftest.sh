#!/bin/bash
# Trojan UDP 帧的纯逻辑自检（不需要网络/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/Core/SOCKS5Address.swift \
  ne/Proxy/Trojan/TrojanUDPFrame.swift \
  Tools/TrojanUDPFrameSelfTest.swift \
  -framework Network \
  -o build/trojan-udp-frame-selftest
./build/trojan-udp-frame-selftest
