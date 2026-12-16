#!/bin/bash
# HQObfsCodec 回归自检：参数边界、加锁并发、Gecko 重组防护与各模式往返。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
D="build/hqobfs-selftest"
mkdir -p "$D"

echo "==> 编译 HQObfsCodec 自检"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    ne/Proxy/Hysteria/HQObfsCodec.swift \
    ne/Proxy/Snell/SnellCrypto.swift \
    Tools/HQObfsCodecSelfTest.swift \
    -framework Foundation -framework Security -framework CryptoKit \
    -o "$D/hqobfs-selftest"

echo "==> 运行 HQObfsCodec 自检"
"$D/hqobfs-selftest"
