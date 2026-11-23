#!/bin/bash
# QuickJS MITM 脚本引擎自检（纯逻辑，不需要 MITM 数据面）。
set -euo pipefail
cd "$(dirname "$0")/.."
D="$PWD/build/mitm-script"
mkdir -p "$D"
SRC=(quickjs.c libregexp.c libunicode.c cutils.c xsum.c sdp_js.c)
OBJS=()
for f in "${SRC[@]}"; do
  o="$D/${f%.c}.o"
  clang -O2 -D_GNU_SOURCE -I Vendor/QuickJS -c "Vendor/QuickJS/$f" -o "$o"
  OBJS+=("$o")
done
swiftc -O -swift-version 5 -parse-as-library \
  -import-objc-header Vendor/QuickJS/sdp_js.h \
  Tools/MITMScriptSelfTest.swift "${OBJS[@]}" \
  -framework Foundation -o "$D/probe"
"$D/probe"
