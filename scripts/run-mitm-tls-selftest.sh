#!/bin/bash
# MITM TLS 服务端自检：CA 签发 + per-SNI 叶子证书 + 真实握手 + HTTP 回环。
#
# 不启动 VPN、不经过 project.yml。服务端用 BoringSSL（SDPTransport 里的
# 静态库），客户端用 Python 的 OpenSSL 作独立校验方——避免「自己签、自己认」
# 的自洽陷阱。
#
# 用法：./scripts/run-mitm-tls-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/mitm-tls"
mkdir -p "$D"

FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
if [ ! -f "$FW/SDPTransport" ]; then
    echo "缺少 BoringSSL：$FW" >&2
    echo "（xcframework 不入库；在仓库根生成，或从主 checkout 软链过来）" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "缺少 python3（自检用它的 OpenSSL 做独立校验）" >&2
    exit 1
fi

CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17 -I"$FW/Headers")

echo "==> 编译 BoringSSL 服务端桥"
clang++ "${CXXFLAGS[@]}" -c ne/MITM/MITMTLSServer.mm -o "$D/MITMTLSServer.o"

echo "==> 编译并链接自检"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    -import-objc-header ne/MITM/MITMTLSServer.h \
    -I"$FW/Headers" -F"$FWDIR" \
    Tools/MITMTLSSelfTest.swift "$D/MITMTLSServer.o" \
    -framework SDPTransport -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" \
    -o "$D/MITMTLSSelfTest"

"$D/MITMTLSSelfTest"
