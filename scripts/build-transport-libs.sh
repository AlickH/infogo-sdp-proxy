#!/bin/bash
# 构建 QUIC/TLS/HTTP 传输轮子的 macOS arm64 静态库，并链接一个探针。
#
# 这些库全部是宽松许可，可静态链接进闭源 App Store 扩展：
#   BoringSSL   0.20261105.0  OpenSSL/SSLeay
#   ngtcp2      v1.26.0       MIT
#   nghttp3     v1.19.0       MIT
#   nghttp2     v1.71.0       MIT
#
# 产物在 build/transportlibs（gitignore），不提交。探针验证四者能同时链接、
# BoringSSL 的 SHA-256 可用。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
WORK="${TRANSPORT_LIBS_DIR:-$ROOT/build/transportlibs}"
DEPLOYMENT="${MACOSX_DEPLOYMENT_TARGET:-26.0}"
ARCH="arm64"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 8)"
mkdir -p "$WORK"
cd "$WORK"

clone() {
    local repo="$1" tag="$2" dir="$3"
    if [ -d "$dir/.git" ]; then
        git -C "$dir" fetch --depth 1 origin "refs/tags/$tag:refs/tags/$tag" >/dev/null 2>&1 || true
        git -C "$dir" checkout -q "$tag" 2>/dev/null || true
    else
        git clone -q --depth 1 --branch "$tag" "$repo" "$dir"
    fi
    git -C "$dir" submodule update --init --recursive >/dev/null 2>&1 || true
}

clone https://github.com/google/boringssl.git 0.20261105.0 boringssl
clone https://github.com/ngtcp2/ngtcp2.git v1.26.0 ngtcp2
clone https://github.com/ngtcp2/nghttp3.git v1.19.0 nghttp3
clone https://github.com/nghttp2/nghttp2.git v1.71.0 nghttp2

COMMON=(-G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_OSX_ARCHITECTURES="$ARCH" -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOYMENT")

# 1) BoringSSL
if [ ! -f build-boringssl/libcrypto.a ] || [ ! -f build-boringssl/libssl.a ]; then
    cmake -S boringssl -B build-boringssl "${COMMON[@]}" -DBUILD_TESTING=OFF >/dev/null
    cmake --build build-boringssl --target crypto ssl -j"$JOBS" >/dev/null
fi

# 2) ngtcp2（BoringSSL 后端）
if [ ! -f build-ngtcp2/lib/libngtcp2.a ]; then
    cmake -S ngtcp2 -B build-ngtcp2 "${COMMON[@]}" \
        -DENABLE_LIB_ONLY=ON -DBUILD_TESTING=OFF \
        -DENABLE_BORINGSSL=ON \
        -DBORINGSSL_INCLUDE_DIR="$WORK/boringssl/include" \
        -DBORINGSSL_LIBRARIES="$WORK/build-boringssl/libcrypto.a;$WORK/build-boringssl/libssl.a" \
        -DCMAKE_INSTALL_PREFIX="$WORK/prefix" >/dev/null
    cmake --build build-ngtcp2 -j"$JOBS" >/dev/null
    cmake --install build-ngtcp2 --prefix "$WORK/prefix" >/dev/null 2>&1 || true
fi

# 3) nghttp3（需要 sfparse 子模块）
if [ ! -f build-nghttp3/lib/libnghttp3.a ]; then
    cmake -S nghttp3 -B build-nghttp3 "${COMMON[@]}" \
        -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \
        -DBUILD_TESTING=OFF -DCMAKE_PREFIX_PATH="$WORK/prefix" \
        -DCMAKE_INSTALL_PREFIX="$WORK/prefix" >/dev/null
    cmake --build build-nghttp3 -j"$JOBS" >/dev/null
fi

# 4) nghttp2
if [ ! -f build-nghttp2/lib/libnghttp2.a ]; then
    cmake -S nghttp2 -B build-nghttp2 "${COMMON[@]}" \
        -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
        -DENABLE_LIB_ONLY=ON -DENABLE_TESTS=OFF -DENABLE_APP=OFF -DENABLE_HPACK_TOOLS=OFF \
        -DCMAKE_INSTALL_PREFIX="$WORK/prefix" >/dev/null
    cmake --build build-nghttp2 -j"$JOBS" >/dev/null
fi

# 5) 探针
clang -O2 -I"$WORK/boringssl/include" \
    -I"$WORK/ngtcp2/lib/includes" -I"$WORK/build-ngtcp2/lib/includes" \
    -I"$WORK/nghttp3/lib/includes" -I"$WORK/build-nghttp3/lib/includes" \
    -I"$WORK/nghttp2/lib/includes" -I"$WORK/build-nghttp2/lib/includes" \
    "$ROOT/Tools/TransportLibsProbe.c" \
    "$WORK/build-nghttp3/lib/libnghttp3.a" \
    "$WORK/build-ngtcp2/lib/libngtcp2.a" \
    "$WORK/build-ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a" \
    "$WORK/build-nghttp2/lib/libnghttp2.a" \
    "$WORK/build-boringssl/libssl.a" "$WORK/build-boringssl/libcrypto.a" \
    -lc++ -lpthread -framework Security -framework Foundation \
    -o "$WORK/transport-probe"
"$WORK/transport-probe"

echo
echo "静态库:"
ls -lh "$WORK/build-boringssl/libcrypto.a" "$WORK/build-boringssl/libssl.a" \
       "$WORK/build-ngtcp2/lib/libngtcp2.a" \
       "$WORK/build-ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a" \
       "$WORK/build-nghttp3/lib/libnghttp3.a" \
       "$WORK/build-nghttp2/lib/libnghttp2.a" | awk '{print "  " $5, $9}'
