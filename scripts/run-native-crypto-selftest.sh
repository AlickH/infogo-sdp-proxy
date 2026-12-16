#!/bin/bash
# NativeCrypto 回归自检：RFC / libsodium 参考向量 + 非法参数与失败清零。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
D="build/native-crypto-selftest"
mkdir -p "$D"

echo "==> 编译 NativeCrypto 自检"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    ne/Proxy/Core/NativeCrypto.swift \
    Tools/NativeCryptoVectorSelfTest.swift \
    -framework Foundation \
    -o "$D/native-crypto-selftest"

echo "==> 运行 NativeCrypto 自检"
"$D/native-crypto-selftest"
