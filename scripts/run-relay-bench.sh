#!/usr/bin/env bash
# NativeRelay 吞吐基准（不经 NE、不需要签名）。
#
# 链路：本程序 ⇄ 回环 TCP ⇄ NativeRelay ⇄ NWConnection ⇄ 本地 SOCKS5 ⇄ 目标
# 与真实环境同形——NativeRelay 的 fd 在线上也是「hev 的 SOCKS5 客户端连过来后
# accept 出来的回环 TCP socket」，不是 socketpair。
#
# 用法：
#   ./scripts/run-relay-bench.sh                 # 128MB，双向 + 半关闭
#   ./scripts/run-relay-bench.sh --size 512
#   ./scripts/run-relay-bench.sh --direction down
#
# 只测本机转发机制。真实节点的速度还取决于线路 RTT 与代理服务器，
# 不能用这个数字代表最终体验。
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="${OUT:-build/relaybench}"
mkdir -p "$(dirname "$BIN")"

./scripts/build-shadowquic-obj.sh
swiftc -O -swift-version 5 \
    ne/Proxy/*.swift build/ShadowQUICC.o \
    ne/Merged/UDPFlow.swift \
    macapp/Core/NativeProxyTypes.swift \
    Tools/RelayBench/main.swift \
    -import-objc-header ne/bridge.h \
    -F "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" -framework SDPTransport -lc++ \
    -Xlinker -rpath -Xlinker "$PWD/Vendor/SDPTransport.xcframework/macos-arm64" \
    -o "$BIN"

exec "$BIN" "$@"
