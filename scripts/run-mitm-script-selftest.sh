#!/bin/bash
# JavaScriptCore MITM 脚本引擎自检（纯 Swift，不需要 MITM 数据面）。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/mitm-script"
mkdir -p "$D"
xcrun swiftc -O -swift-version 6 -parse-as-library \
  ne/MITM/MITMScriptEngine.swift \
  Tools/MITMScriptSelfTest.swift \
  -framework Foundation -framework JavaScriptCore \
  -o "$D/probe"
"$D/probe"
