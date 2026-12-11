#!/bin/bash
# ProtocolSniffer 域名提取的纯逻辑自检（不需要 NE/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
DERIVED="${DERIVED_DATA_DIR:-$ROOT/build/DerivedData}"
FLAME_SHARED="$DERIVED/Build/Products/Debug/FlameShared.o"
if [[ ! -f "$FLAME_SHARED" ]]; then
  echo "缺少 $FLAME_SHARED，请先构建 FlameNE" >&2
  exit 1
fi
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  -I "$DERIVED/Build/Products/Debug" \
  ne/Merged/Rule/ProtocolSniffer.swift \
  ne/Merged/Rule/RuleHitStore.swift \
  Tools/ProtocolSnifferSelfTest.swift \
  "$FLAME_SHARED" \
  -o build/protocol-sniffer-selftest
./build/protocol-sniffer-selftest
