#!/bin/bash
# TrustTunnel 协议层自检（Basic/CONNECT/UDP 分帧/状态码），不需要 NE。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/TrustTunnel/TrustTunnelProtocol.swift \
  Tools/TrustTunnelProtocolSelfTest.swift \
  -o build/trusttunnel-selftest
./build/trusttunnel-selftest
