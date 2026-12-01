#!/bin/bash
# MMDB 国家代码两条口径的自检（严格 GEOIP 口径 / 展示口径）。
#
# 用本机真实 GeoLite2-Country 库验证：任播段只有 registered_country，
# 严格口径返回 nil、展示口径取登记国；有 country 的地址两口径一致。
# 库位置可用 MMDB_COUNTRY 覆盖，缺库时自检跳过。
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p build
swiftc -O -swift-version 5 -parse-as-library \
  ne/Merged/Rule/MMDB.swift \
  Tools/MMDBCountrySelfTest.swift \
  -o build/mmdb-country-selftest
./build/mmdb-country-selftest
