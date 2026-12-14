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
FWDIR="$PWD/Vendor/SDPTransport.xcframework/macos-arm64"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17 "${SELFTEST_INCLUDES[@]}"
          -I"$FWDIR/SDPTransport.framework/Headers" -IVendor/libssh2/include)
PROBE_OBJS=()
for mm in ne/Proxy/SwiftQUIC/QUICTLSBridge.mm ne/Proxy/HTTP2/HTTP2TLS.mm \
          ne/Proxy/Hysteria/HysteriaQUICC.mm ne/Proxy/Reality/RealityTLS.mm \
          ne/Proxy/MASQUE/MASQUEC.mm ne/Proxy/SSH/SSHClient.mm \
          ne/Proxy/Core/BoringTLS.mm ne/MITM/MITMTLSServer.mm \
          ne/Merged/OpenVPNTLS.mm; do
    obj="build/native-probe-$(basename "$mm" .mm).o"
    clang++ "${CXXFLAGS[@]}" -c "$mm" -o "$obj"
    PROBE_OBJS+=("$obj")
done
for mm in ne/Proxy/VLESS/VLESSHybridKEM.mm; do
    obj="build/native-probe-$(basename "$mm" .mm).o"
    clang++ "${CXXFLAGS[@]}" -c "$mm" -o "$obj"
    PROBE_OBJS+=("$obj")
done
for src in Vendor/QuickJS/quickjs.c Vendor/QuickJS/libregexp.c Vendor/QuickJS/libunicode.c \
           Vendor/QuickJS/cutils.c Vendor/QuickJS/xsum.c Vendor/QuickJS/flame_js.c \
           Vendor/Zstd/ETZstdShim.c Vendor/Zstd/zstddeclib.c \
           ne/lwip_bridge.c ne/hev_shim.c ne/Proxy/Core/NativeCryptoC.c; do
    obj="build/native-probe-$(basename "$src" .c).o"
    clang -O2 -fblocks "${SELFTEST_INCLUDES[@]}" -Ithird_party/hev/include -Ithird_party/hev/lib -Ine -c "$src" -o "$obj"
    PROBE_OBJS+=("$obj")
done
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
    "${SELFTEST_INCLUDES[@]}" -I "$FLAMESHARED_MOD" \
    ${PROXY_SOURCES} \
    "${NE_SOURCES[@]}" \
    "$FLAMESHARED_MOD/libFlameShared.a" \
    ne/MITM/*.swift ne/HTTP/*.swift ne/Capture/*.swift ne/Pipeline/RewriteConfig.swift \
    Tools/NativeProbeSelfTest.swift \
    "${PROBE_OBJS[@]}" \
    Vendor/libssh2/lib/libssh2.a \
    -L third_party/hev/lib -lhev-socks5-tunnel -lhev-task-system -llwip -lyaml -lresolv \
    -import-objc-header ne/bridge.h \
    -framework NetworkExtension -framework Network \
    -F "$SELFTEST_TRANSPORT_FW" -framework SDPTransport \
    -F "$SELFTEST_TSBRIDGE_FW" -framework Tsbridge \
    -lc++ \
    -Xlinker -rpath -Xlinker "$SELFTEST_TRANSPORT_FW" \
    -Xlinker -rpath -Xlinker "$SELFTEST_TSBRIDGE_FW" \
    -o build/native-probe-selftest 2>/tmp/native-probe-build.log; then
    grep -E "error:" /tmp/native-probe-build.log | head -8
    exit 1
fi
./build/native-probe-selftest
