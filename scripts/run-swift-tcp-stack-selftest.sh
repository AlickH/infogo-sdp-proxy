#!/usr/bin/env bash
# 纯 Swift TCP 栈回归自检：直接驱动 SwiftTCPStack，构造原始 IP/TCP 包与假时钟。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d /tmp/swift-tcp-stack-selftest.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

swiftc -O -parse-as-library \
  "$ROOT/ne/Merged/Net/SwiftTCPStack.swift" \
  "$ROOT/Tools/SwiftTCPTestSupport.swift" \
  "$ROOT/Tools/SwiftTCPStackSelfTest.swift" \
  -framework Foundation \
  -o "$TMP_DIR/swift-tcp-stack-selftest"

"$TMP_DIR/swift-tcp-stack-selftest"
