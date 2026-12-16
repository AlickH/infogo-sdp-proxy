#!/bin/bash
# Helper 内核 pktap BPF 过滤 / 报文解析 / TCP-UDP 分桶归属表 / NetstatParser 自检。
set -euo pipefail
cd "$(dirname "$0")/.."
BUILD="build/helper-pktap-selftest"
mkdir -p "$BUILD"

clang -c helper/shim/HelperShims.c -o "$BUILD/HelperShims.o" -Wall -Wextra -Wno-unused-parameter
swiftc -parse-as-library -D HELPER_ATTRIBUTION_STANDALONE_TEST \
  -import-objc-header helper/shim/HelperShims.h \
  helper/daemon/ProcessAttribution.swift \
  Tools/HelperPktapSelfTest.swift \
  "$BUILD/HelperShims.o" \
  -lpcap -framework Foundation \
  -o "$BUILD/helper-pktap-selftest"

"$BUILD/helper-pktap-selftest"
