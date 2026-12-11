#!/bin/bash
# PROCESS 异步查询服务自检（临时 HTTP helper，不需要 NE/签名）。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Core/Diag.swift \
  ne/Merged/Net/RequestLog.swift \
  ne/Merged/Core/TrafficStatsStore.swift \
  Tools/ProcessLookupSelfTest.swift \
  -o build/process-lookup-selftest
./build/process-lookup-selftest
