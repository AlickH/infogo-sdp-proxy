#!/usr/bin/env bash
# 用真实节点验证一个原生拨号器：拨号 → 发 HTTP 请求 → 读响应。
#
# 用法（参数名与 Clash 节点字段一致）：
#   ./scripts/run-proxy-probe.sh --type trojan --server 1.2.3.4 --port 443 \
#       --password xxx --sni a.example.com --skip-cert-verify true \
#       --url http://www.gstatic.com/generate_204
#
# 大文件测速：
#   ./scripts/run-proxy-probe.sh --type anytls ... \
#       --url http://<你的测试源>/big.bin --max-bytes 0
#
# 退出码：0 = 拿到 HTTP 响应；1 = 拨号/读取失败。不经 NE，不需要签名。
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="${OUT:-build/proxyprobe}"
mkdir -p "$(dirname "$BIN")"

./scripts/build-shadowquic-obj.sh
swiftc -O -swift-version 5 \
    ne/Proxy/*.swift build/ShadowQUICC.o \
    macapp/Core/NativeProxyTypes.swift \
    Tools/ProxyProbe/main.swift \
    -import-objc-header ne/bridge.h \
    -F "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" \
    -o "$BIN"

exec "$BIN" "$@"
