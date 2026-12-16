#!/bin/bash
# 原生延迟探测自检：本地 SOCKS5 服务端 + DialerRegistry.probe。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
mkdir -p build
python3 Tools/SOCKS5TestServer.py >/tmp/native-probe-server.log 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 20); do
    grep -q ready /tmp/native-probe-server.log 2>/dev/null && break
    sleep 0.1
done
PROBE_OBJS=()
# FlameShared 已是独立包（源码 import FlameShared）：先以模块形式构建，主编译只链接产物、不再重复编其源码。
swift build --package-path Packages/FlameShared -c release >/dev/null
FLAMESHARED_MOD="Packages/FlameShared/.build/release"
NE_SOURCES=()
for _f in "${SELFTEST_NE_SOURCES[@]}"; do
    case "$_f" in
        *FlameShared*) ;;
        *) NE_SOURCES+=("$_f") ;;
    esac
done
if ! swiftc -O -swift-version 5 -parse-as-library -DBORING_TLS \
    -I "$FLAMESHARED_MOD" \
    ${PROXY_SOURCES} \
    "${NE_SOURCES[@]}" \
    "$FLAMESHARED_MOD/libFlameShared.a" \
    ne/MITM/*.swift ne/HTTP/*.swift ne/Capture/*.swift ne/Pipeline/RewriteConfig.swift \
    Tools/NativeProbeSelfTest.swift \
    -lresolv \
    -framework NetworkExtension -framework Network -framework Security -framework JavaScriptCore \
    -o build/native-probe-selftest 2>/tmp/native-probe-build.log; then
    grep -E "error:" /tmp/native-probe-build.log | head -8
    exit 1
fi
./build/native-probe-selftest
