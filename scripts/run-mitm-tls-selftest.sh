#!/bin/bash
# MITM TLS 服务端自检：CA 签发 + per-SNI 叶子证书 + 真实握手 + HTTP 回环。
#
# 不启动 VPN、不经过 project.yml。服务端使用纯 Swift SwiftTLS + SwiftX509，
# 客户端用 Python 的 OpenSSL 作独立校验方——避免「自己签、自己认」的自洽陷阱。
#
# 用法：./scripts/run-mitm-tls-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."

D="build/mitm-tls"
mkdir -p "$D"

if ! command -v python3 >/dev/null 2>&1; then
    echo "缺少 python3（自检用它的 OpenSSL 做独立校验）" >&2
    exit 1
fi

echo "==> 编译并链接纯 Swift MITM TLS 自检"
xcrun swiftc -swift-version 6 -O -suppress-warnings -parse-as-library \
    ne/Proxy/SwiftTLS/SwiftASN1.swift \
    ne/Proxy/SwiftTLS/SwiftX509.swift \
    ne/Proxy/SwiftTLS/SwiftPKCS12.swift \
    ne/Proxy/SwiftTLS/SwiftTLSTypes.swift \
    ne/Proxy/SwiftTLS/SwiftTLSServer.swift \
    ne/Proxy/SwiftTLS/SwiftTLSX509Bridge.swift \
    ne/MITM/MITMTLSServer.swift \
    Tools/MITMTLSSelfTest.swift \
    -framework Foundation -framework Security \
    -o "$D/MITMTLSSelfTest"

"$D/MITMTLSSelfTest"
