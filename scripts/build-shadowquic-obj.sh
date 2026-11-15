#!/bin/bash
# 把 ShadowQuic 的 ObjC++ 客户端编成独立 object。
# 不跑 Xcode 的 swiftc 自检脚本用它，避免为整个工程引入 C++17 单文件编译设置。
set -euo pipefail
cd "$(dirname "$0")/.."
FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
mkdir -p build
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    -Ine/Proxy -I"$FW/Headers" \
    -c ne/Proxy/ShadowQUICC.mm -o build/ShadowQUICC.o
