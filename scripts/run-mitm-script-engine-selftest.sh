#!/bin/bash
# MITMScriptEngine（纯 Swift + JavaScriptCore）自检。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/mitm-script-engine"
mkdir -p "$D"
swiftc -O -swift-version 5 -parse-as-library \
  ne/MITM/MITMScriptEngine.swift Tools/MITMScriptEngineSelfTest.swift \
  -framework Foundation -framework JavaScriptCore -o "$D/probe"
"$D/probe"
