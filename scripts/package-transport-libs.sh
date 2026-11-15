#!/bin/bash
# 把传输库的静态库打包成 macOS xcframework，并用 Swift 探针验证 import + 调用。
#
# TRANSPORT_LIBS 与构建脚本一致：
#   boringssl                          只打包 BoringSSL（Headers 只有 openssl/）
#   boringssl,ngtcp2,nghttp3,nghttp2  全量（默认）
#
# 先跑 scripts/build-transport-libs.sh（同名的 TRANSPORT_LIBS 值）；本脚本
# 默认使用 build/transportlibs。产物默认写到 Vendor/SDPTransport.xcframework，
# 可用 SDP_TRANSPORT_XCFWK 指到临时路径先验证。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
WORK="${TRANSPORT_LIBS_DIR:-$ROOT/build/transportlibs}"
OUT="${SDP_TRANSPORT_XCFWK:-$ROOT/Vendor/SDPTransport.xcframework}"
STAGE="$WORK/stage"
FW="$STAGE/SDPTransport.framework"
TRANSPORT_LIBS="${TRANSPORT_LIBS:-boringssl,ngtcp2,nghttp3,nghttp2}"

case "$TRANSPORT_LIBS" in
    boringssl)                         SLIM=1 ;;
    boringssl,ngtcp2,nghttp3,nghttp2)  SLIM=0 ;;
    *)
        echo "TRANSPORT_LIBS 只支持 'boringssl' 或全量 'boringssl,ngtcp2,nghttp3,nghttp2'（当前：${TRANSPORT_LIBS}）" >&2
        exit 1
        ;;
esac

LIBS=("$WORK/build-boringssl/libcrypto.a" "$WORK/build-boringssl/libssl.a")
if [ "$SLIM" = 0 ]; then
    LIBS+=("$WORK/build-ngtcp2/lib/libngtcp2.a"
           "$WORK/build-ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a"
           "$WORK/build-nghttp3/lib/libnghttp3.a"
           "$WORK/build-nghttp2/lib/libnghttp2.a")
fi
for lib in "${LIBS[@]}"; do
    if [ ! -f "$lib" ]; then
        TRANSPORT_LIBS="$TRANSPORT_LIBS" "$ROOT/scripts/build-transport-libs.sh"
        break
    fi
done

rm -rf "$STAGE"
mkdir -p "$FW/Headers/openssl" "$FW/Modules"
cp -R "$WORK/boringssl/include/openssl/." "$FW/Headers/openssl/"

if [ "$SLIM" = 0 ]; then
    mkdir -p "$FW/Headers/ngtcp2" "$FW/Headers/nghttp3" "$FW/Headers/nghttp2"
    cp "$WORK/ngtcp2/lib/includes/ngtcp2/ngtcp2.h" "$FW/Headers/ngtcp2/"
    cp "$WORK/build-ngtcp2/lib/includes/ngtcp2/version.h" "$FW/Headers/ngtcp2/"
    cp "$WORK/ngtcp2/crypto/includes/ngtcp2/ngtcp2_crypto.h" "$FW/Headers/ngtcp2/"
    cp "$WORK/ngtcp2/crypto/includes/ngtcp2/ngtcp2_crypto_boringssl.h" "$FW/Headers/ngtcp2/"
    cp "$WORK/nghttp3/lib/includes/nghttp3/nghttp3.h" "$FW/Headers/nghttp3/"
    cp "$WORK/build-nghttp3/lib/includes/nghttp3/version.h" "$FW/Headers/nghttp3/"
    cp "$WORK/nghttp2/lib/includes/nghttp2/nghttp2.h" "$FW/Headers/nghttp2/"
    cp "$WORK/build-nghttp2/lib/includes/nghttp2/nghttp2ver.h" "$FW/Headers/nghttp2/"

    cat > "$FW/Headers/SDPTransport.h" <<'HEADER'
#ifndef SDP_TRANSPORT_H
#define SDP_TRANSPORT_H
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <nghttp3/nghttp3.h>
#include <nghttp2/nghttp2.h>
#endif
HEADER
else
    cat > "$FW/Headers/SDPTransport.h" <<'HEADER'
#ifndef SDP_TRANSPORT_H
#define SDP_TRANSPORT_H
#include <openssl/ssl.h>
#include <openssl/evp.h>
#endif
HEADER
fi

cat > "$FW/Modules/module.modulemap" <<'MODULE'
framework module SDPTransport {
    umbrella header "SDPTransport.h"
    export *
    module * { export * }
}
MODULE

cat > "$FW/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.alick.sdp-transport</string>
<key>CFBundleName</key><string>SDPTransport</string>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleExecutable</key><string>SDPTransport</string>
</dict></plist>
PLIST

if [ "$SLIM" = 1 ]; then
    libtool -static -o "$FW/SDPTransport" \
        "$WORK/build-boringssl/libssl.a" \
        "$WORK/build-boringssl/libcrypto.a"
else
    libtool -static -o "$FW/SDPTransport" \
        "$WORK/build-boringssl/libcrypto.a" \
        "$WORK/build-boringssl/libssl.a" \
        "$WORK/build-ngtcp2/lib/libngtcp2.a" \
        "$WORK/build-ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a" \
        "$WORK/build-nghttp3/lib/libnghttp3.a" \
        "$WORK/build-nghttp2/lib/libnghttp2.a"
fi

rm -rf "$OUT"
xcodebuild -create-xcframework -framework "$FW" -output "$OUT" >/dev/null
echo "已生成: $OUT"
SLICE="$OUT/macos-arm64/SDPTransport.framework"
if [ "$SLIM" = 1 ]; then
    cat > "$WORK/transport-swift-probe.swift" <<'PROBE'
import Foundation
import SDPTransport

print("BoringSSL EVP_sha256 \(EVP_sha256() != nil ? "ok" : "nil")")
print("BoringSSL TLS_method \(TLS_method() != nil ? "ok" : "nil")")
PROBE
    swiftc -swift-version 5 -F "$(dirname "$SLICE")" -framework SDPTransport \
        -I "$SLICE/Headers" -lc++ "$WORK/transport-swift-probe.swift" \
        -o "$WORK/transport-swift-probe"
else
    swiftc -swift-version 5 -F "$(dirname "$SLICE")" -framework SDPTransport \
        -I "$SLICE/Headers" -lc++ "$ROOT/Tools/TransportLibsSwiftProbe.swift" \
        -o "$WORK/transport-swift-probe"
fi
"$WORK/transport-swift-probe"
