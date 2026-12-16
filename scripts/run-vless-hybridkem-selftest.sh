#!/bin/bash
# VLESSHybridKEM 回归自检：X25519MLKEM768 往返、非法长度与失败清零。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
D="build/vless-hybridkem-selftest"
mkdir -p "$D"

echo "==> 编译 VLESSHybridKEM 自检"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    ne/Proxy/VLESS/VLESSHybridKEM.swift \
    Tools/VLESSHybridKEMSelfTest.swift \
    -framework Foundation -framework CryptoKit \
    -o "$D/vless-hybridkem-selftest"

echo "==> 运行 VLESSHybridKEM 自检"
"$D/vless-hybridkem-selftest"
