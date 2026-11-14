#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/ZeroTierTransport.swift \
  ne/Merged/EngineProtocol.swift \
  ne/Merged/Diag.swift \
  ne/Merged/ZeroTierEngine.swift \
  Tools/ZeroTierSelfTest.swift \
  -o build/zt-selftest
./build/zt-selftest
