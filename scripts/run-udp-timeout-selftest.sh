#!/bin/bash
# W7 UDP 分级空闲超时自检。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Net/UDPFlow.swift \
  Tools/UDPTimeoutSelfTest.swift \
  -o build/udp-timeout-selftest
./build/udp-timeout-selftest
