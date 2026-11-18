#!/bin/bash
# ProtocolSniffer 域名提取的纯逻辑自检（不需要 NE/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Rule/ProtocolSniffer.swift \
  ne/Merged/Rule/RuleHitStore.swift \
  Tools/ProtocolSnifferSelfTest.swift \
  -o build/protocol-sniffer-selftest
./build/protocol-sniffer-selftest
