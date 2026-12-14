#!/bin/bash
# MITMScriptEngine（Swift 封装）自检。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/mitm-script-engine"
mkdir -p "$D"
OBJS=()
for f in quickjs.c libregexp.c libunicode.c cutils.c xsum.c flame_js.c; do
  o="$D/${f%.c}.o"
  clang -O2 -D_GNU_SOURCE -I Vendor/QuickJS -c "Vendor/QuickJS/$f" -o "$o"
  OBJS+=("$o")
done
swiftc -O -swift-version 5 -parse-as-library \
  -import-objc-header Vendor/QuickJS/flame_js.h \
  ne/MITM/MITMScriptEngine.swift Tools/MITMScriptEngineSelfTest.swift \
  "${OBJS[@]}" -framework Foundation -o "$D/probe"
"$D/probe"
