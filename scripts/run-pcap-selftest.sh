#!/bin/bash
# pcapng 写侧结构自检（不需要隧道）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Core/Diag.swift \
  ne/Capture/PcapRecorder.swift \
  Tools/PcapSelfTest.swift \
  -o build/pcap-selftest
./build/pcap-selftest
