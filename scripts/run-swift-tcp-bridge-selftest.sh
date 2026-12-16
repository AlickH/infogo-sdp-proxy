#!/usr/bin/env bash
# LwIPDirectBridge 生命周期自检：从 StreamProxyEngine+HevBridge.swift 抽取真实桥接实现，
# 与纯 Swift TCP 栈、ProxyStream 协议一起独立编译运行（不依赖 lwIP C 桥 / Xcode）。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d /tmp/swift-tcp-bridge-selftest.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

SRC="$ROOT/ne/Merged/Core/StreamProxyEngine+HevBridge.swift"
EXTRACT="$TMP_DIR/BridgeExtract.swift"

{
  echo 'import Foundation'
  echo ''
  # 来源门控 / clientHelloLength 等纯函数（private extension 改为 internal 供自测调用）
  awk '
    /^private extension StreamProxyEngine \{/ { printing = 1 }
    /^\/\/ MARK: - 纯 Swift 用户态 TCP 栈直连交付/ { printing = 0 }
    printing { print }
  ' "$SRC" | sed 's/^private extension StreamProxyEngine {/extension StreamProxyEngine {/'
  echo ''
  # LwIPTCPStream + LwIPDirectBridge
  awk '
    /^final class LwIPTCPStream: ProxyStream/ { printing = 1 }
    /^extension StreamProxyEngine \{/ { if (printing) exit }
    printing { print }
  ' "$SRC"
  # IPv6 扩展头解析 / needsHintUpdate / isUDPPacket（纯静态函数，供上层口径自测）
  echo ''
  echo 'extension StreamProxyEngine {'
  awk '
    /^    private static func ipv6Transport\(of packet: Data\)/ { printing = 1 }
    /^    \/\/\/ 客户端侧地址文本/ { printing = 0 }
    printing { print }
  ' "$ROOT/ne/Merged/Core/StreamProxyEngine.swift"
  echo '}'
} > "$EXTRACT"

grep -q '^final class LwIPDirectBridge' "$EXTRACT"
grep -q '^final class LwIPTCPStream' "$EXTRACT"
grep -q 'isExternalLANSource' "$EXTRACT"
grep -q 'func clientHelloLength' "$EXTRACT"
! grep -q 'func handleLwIPDirectAccept' "$EXTRACT"

swiftc -O -parse-as-library \
  -framework Foundation -framework Network \
  "$ROOT/ne/Merged/Net/SwiftTCPStack.swift" \
  "$ROOT/ne/Proxy/Core/ProxyStream.swift" \
  "$ROOT/Tools/SwiftTCPTestSupport.swift" \
  "$EXTRACT" \
  "$ROOT/Tools/SwiftTCPBridgeSelfTest.swift" \
  -o "$TMP_DIR/swift-tcp-bridge-selftest"

"$TMP_DIR/swift-tcp-bridge-selftest"
