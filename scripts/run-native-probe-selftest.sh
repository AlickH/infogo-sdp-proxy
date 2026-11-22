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
if ! swiftc -O -swift-version 5 -parse-as-library -DBORING_TLS \
    ${PROXY_SOURCES} \
    "${SELFTEST_NE_SOURCES[@]}" \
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
