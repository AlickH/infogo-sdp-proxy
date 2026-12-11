#!/bin/bash
# W1 异步 UDP 建流自检（PendingUDPFlow 限流/FIFO + 非阻塞投递）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Net/UDPFlow.swift \
  ne/Merged/Core/Diag.swift \
  Tools/UDPPendingSelfTest.swift \
  -o build/udp-pending-selftest
./build/udp-pending-selftest
