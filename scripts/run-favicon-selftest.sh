#!/bin/bash
# favicon 抓取自检：直接编译生产代码 macapp/FaviconFetcher.swift，对真实域名验证。
#
# 覆盖：根目录图标、只在主域名 / www. 上的图标、HTML <link rel=icon> 声明、
# 聚合接口兜底、没有站点的域名必须返回 nil、并发抓取的总耗时。
# 需要联网；个别站点在当前网络不可达时按跳过处理。
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  macapp/FaviconFetcher.swift \
  Tools/FaviconSelfTest.swift \
  -o build/favicon-selftest
./build/favicon-selftest
