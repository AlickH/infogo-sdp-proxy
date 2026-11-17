#!/bin/bash
# ZeroTier 引擎自检：mock transport，验证路由/managed IP/MTU/DNS/动态路由。
# 不需要真实网络或签名扩展；Go 桥的数据面另由 controller 测试覆盖。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/ZeroTier/ZeroTierTransport.swift \
  ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Core/Diag.swift \
  ne/Proxy/ZeroTier/ZeroTierEngine.swift \
  Tools/ZeroTierSelfTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/zt-engine-selftest
./build/zt-engine-selftest
