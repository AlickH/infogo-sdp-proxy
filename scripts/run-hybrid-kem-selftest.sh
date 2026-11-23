#!/bin/bash
# X25519MLKEM768 混合密钥交换自检（客户端/服务端两侧 shared secret 对比）。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/hybrid-kem"
mkdir -p "$D"
FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
clang++ -std=c++17 -O2 -I ne/Proxy/Reality \
    -I "$FW/SDPTransport.framework/Headers" -F "$FW" \
    ne/Proxy/Reality/HybridKEM.cc Tools/HybridKEMSelfTest.cc \
    -framework SDPTransport -o "$D/probe"
"$D/probe"
