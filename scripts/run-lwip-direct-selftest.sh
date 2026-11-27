#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d /tmp/lwip-direct-selftest.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

clang -c -fno-modules -O2 \
  -I"$ROOT/third_party/hev/include" \
  -I"$ROOT/ne" \
  "$ROOT/ne/lwip_bridge.c" \
  -o "$TMP_DIR/lwip_bridge.o"

swiftc -O \
  -import-objc-header "$ROOT/ne/lwip_bridge.h" \
  "$ROOT/Tools/LwIPDirectSelfTest.swift" \
  "$TMP_DIR/lwip_bridge.o" \
  -L"$ROOT/third_party/hev/lib" \
  -llwip -lhev-task-system \
  -o "$TMP_DIR/LwIPDirectSelfTest"

"$TMP_DIR/LwIPDirectSelfTest"
