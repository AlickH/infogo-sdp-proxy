#!/bin/bash
# REJECT RST 构造的纯逻辑自检（不需要 NE/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Net/RejectResponder.swift \
  Tools/RejectResponderSelfTest.swift \
  -o build/reject-responder-selftest
./build/reject-responder-selftest
