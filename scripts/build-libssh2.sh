#!/bin/bash
# 构建 libssh2 静态库（macOS arm64），给 ne/Proxy/SSH/SSHClient.mm 用。
#
# 为什么不链接系统库：macOS 不提供 libssh2——SDK 里没有 libssh2.h，
# /usr/lib 与 dyld 共享缓存里也没有 libssh2.dylib（脚本会先校验这一点）。
# 所以把 libssh2 源码按固定版本编进 Vendor。
#
# 加密后端用 SDPTransport.xcframework 里的 BoringSSL：macOS 不自带 OpenSSL，
# 而 SSH 需要的 RSA/ECDSA/Ed25519 都由 libcrypto 提供。BoringSSL 只用于
# 编译期头文件和链接期符号；App 里它已经由 SDPTransport 静态框架提供，
# 这里不会额外打包一份。
#
# 产物（gitignore）：
#   Vendor/libssh2/include/libssh2.h
#   Vendor/libssh2/lib/libssh2.a
#
#   ./scripts/build-libssh2.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"

LIBSSH2_TAG="${LIBSSH2_TAG:-libssh2-1.11.1}"
WORK="${LIBSSH2_WORK:-$ROOT/build/libssh2}"
OUT="${LIBSSH2_OUT:-$ROOT/Vendor/libssh2}"
DEPLOYMENT="${MACOSX_DEPLOYMENT_TARGET:-13.0}"
ARCH="${LIBSSH2_ARCH:-arm64}"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 8)"

# 记录系统是否真的提供 libssh2（当前 macOS 27 SDK 不提供；如果将来提供，
# 仍用固定版本构建，避免不同机器编出不同 ABI）。
SDK_HEADER="$(xcrun --show-sdk-path --sdk macosx)/usr/include/libssh2.h"
if [ -f "$SDK_HEADER" ]; then
    echo "注意：SDK 提供 $SDK_HEADER；本脚本仍静态编译 ${LIBSSH2_TAG} 以保证可复现。" >&2
fi
if [ -e /usr/lib/libssh2.dylib ]; then
    echo "注意：系统存在 /usr/lib/libssh2.dylib；仍使用 Vendored 版本。" >&2
fi

TRANSPORT_FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
if [ ! -f "$TRANSPORT_FW/SDPTransport" ]; then
    cat >&2 <<EOF
缺少 SDPTransport（BoringSSL）：$TRANSPORT_FW/SDPTransport

先构建传输库：
  ./scripts/build-transport-libs.sh
  ./scripts/package-transport-libs.sh
EOF
    exit 1
fi

mkdir -p "$WORK"
cd "$WORK"

if [ -d libssh2-src/.git ]; then
    git -C libssh2-src fetch --depth 1 origin "refs/tags/$LIBSSH2_TAG:refs/tags/$LIBSSH2_TAG" >/dev/null 2>&1 || true
    git -C libssh2-src checkout -q "$LIBSSH2_TAG"
else
    git clone -q --depth 1 --branch "$LIBSSH2_TAG" \
        https://github.com/libssh2/libssh2.git libssh2-src
fi

rm -rf build
cmake -S libssh2-src -B build -G "Unix Makefiles" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_OSX_ARCHITECTURES="$ARCH" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOYMENT" \
    -DBUILD_SHARED_LIBS=OFF \
    -DBUILD_STATIC_LIBS=ON \
    -DBUILD_TESTING=OFF \
    -DBUILD_EXAMPLES=OFF \
    -DENABLE_ZLIB_COMPRESSION=OFF \
    -DCRYPTO_BACKEND=OpenSSL \
    -DOPENSSL_INCLUDE_DIR="$TRANSPORT_FW/Headers" \
    -DOPENSSL_CRYPTO_LIBRARY="$TRANSPORT_FW/SDPTransport" \
    -DOPENSSL_SSL_LIBRARY="$TRANSPORT_FW/SDPTransport" \
    -DCMAKE_INSTALL_PREFIX="$WORK/prefix" >/dev/null
cmake --build build -j"$JOBS" >/dev/null

# 探针：强制拉入全部目标文件，确认 BoringSSL 能满足 libssh2 的所有
# 加密符号（只链接 version.o 发现不了缺符号）。
cat > "$WORK/probe.c" <<'PROBE'
#include <stdio.h>
#include <libssh2.h>
int main(void) {
    printf("%s\n", libssh2_version(0));
    return 0;
}
PROBE
clang -O2 -I libssh2-src/include "$WORK/probe.c" \
    -Wl,-force_load,build/src/libssh2.a \
    "$TRANSPORT_FW/SDPTransport" \
    -lc++ -framework Security -framework Foundation \
    -o "$WORK/probe"
"$WORK/probe"

rm -rf "$OUT"
mkdir -p "$OUT/include" "$OUT/lib"
cp libssh2-src/include/libssh2.h "$OUT/include/"
cp build/src/libssh2.a "$OUT/lib/"
cp libssh2-src/COPYING "$OUT/COPYING"

echo "已生成: $OUT/lib/libssh2.a（${LIBSSH2_TAG}，${ARCH}，BoringSSL 后端）"
ls -lh "$OUT/lib/libssh2.a"
