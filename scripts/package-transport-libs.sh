#!/bin/bash
# 把 BoringSSL/ngtcp2/nghttp3/nghttp2 的静态库打包成 macOS xcframework，
# 并用 Swift 探针验证 import + 调用。
#
# 先跑 scripts/build-transport-libs.sh；本脚本默认使用 build/transportlibs。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
WORK="${TRANSPORT_LIBS_DIR:-$ROOT/build/transportlibs}"
OUT="${SDP_TRANSPORT_XCFWK:-$ROOT/Vendor/SDPTransport.xcframework}"
STAGE="$WORK/stage"
FW="$STAGE/SDPTransport.framework"

if [ ! -f "$WORK/build-boringssl/libcrypto.a" ]; then
    "$ROOT/scripts/build-transport-libs.sh"
fi

rm -rf "$STAGE"
mkdir -p "$FW/Headers/openssl" "$FW/Headers/ngtcp2" "$FW/Headers/nghttp3" \
         "$FW/Headers/nghttp2" "$FW/Modules"

cp -R "$WORK/boringssl/include/openssl/." "$FW/Headers/openssl/"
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

libtool -static -o "$FW/SDPTransport" \
    "$WORK/build-boringssl/libcrypto.a" \
    "$WORK/build-boringssl/libssl.a" \
    "$WORK/build-ngtcp2/lib/libngtcp2.a" \
    "$WORK/build-ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a" \
    "$WORK/build-nghttp3/lib/libnghttp3.a" \
    "$WORK/build-nghttp2/lib/libnghttp2.a"

rm -rf "$OUT"
xcodebuild -create-xcframework -framework "$FW" -output "$OUT" >/dev/null
echo "已生成: $OUT"
SLICE="$OUT/macos-arm64/SDPTransport.framework"
swiftc -swift-version 5 -F "$(dirname "$SLICE")" -framework SDPTransport \
    -I "$SLICE/Headers" -lc++ "$ROOT/Tools/TransportLibsSwiftProbe.swift" \
    -o "$WORK/transport-swift-probe"
"$WORK/transport-swift-probe"
