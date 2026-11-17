#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/ZeroTier/ZeroTierTransport.swift \
  ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Core/Diag.swift \
  ne/Proxy/ZeroTier/ZeroTierEngine.swift \
  Tools/ZeroTierSelfTest.swift \
  -o build/zt-selftest
./build/zt-selftest
