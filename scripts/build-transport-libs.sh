#!/bin/bash
# 构建传输轮子的 macOS arm64 静态库，并链接一个探针。
#
# TRANSPORT_LIBS 选择构建范围：
#   boringssl                          只构建 BoringSSL（App 当前只需要它）
#   boringssl,ngtcp2,nghttp3,nghttp2  全量（默认）
#
# BoringSSL 是基础库（ngtcp2 依赖它），两种模式都会构建。
#
# 这些库全部是宽松许可，可静态链接进闭源 App Store 扩展：
#   BoringSSL   0.20261105.0  OpenSSL/SSLeay
#   ngtcp2      v1.26.0       MIT
#   nghttp3     v1.19.0       MIT
#   nghttp2     v1.71.0       MIT
#
# 产物在 build/transportlibs（gitignore），不提交。探针验证所选的库能同时
# 链接、BoringSSL 的 SHA-256 可用；全量模式还会打印三者版本号。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
WORK="${TRANSPORT_LIBS_DIR:-$ROOT/build/transportlibs}"
DEPLOYMENT="${MACOSX_DEPLOYMENT_TARGET:-26.0}"
ARCH="arm64"
JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 8)"
TRANSPORT_LIBS="${TRANSPORT_LIBS:-boringssl,ngtcp2,nghttp3,nghttp2}"

case "$TRANSPORT_LIBS" in
    boringssl)                         SLIM=1 ;;
    boringssl,ngtcp2,nghttp3,nghttp2)  SLIM=0 ;;
    *)
        echo "TRANSPORT_LIBS 只支持 'boringssl' 或全量 'boringssl,ngtcp2,nghttp3,nghttp2'（当前：${TRANSPORT_LIBS}）" >&2
        exit 1
        ;;
esac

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
if [ "$SLIM" = 0 ]; then
    clone https://github.com/ngtcp2/ngtcp2.git v1.26.0 ngtcp2
    clone https://github.com/ngtcp2/nghttp3.git v1.19.0 nghttp3
    clone https://github.com/nghttp2/nghttp2.git v1.71.0 nghttp2
fi

COMMON=(-G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_OSX_ARCHITECTURES="$ARCH" -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOYMENT")

# 1) BoringSSL
if [ ! -f build-boringssl/libcrypto.a ] || [ ! -f build-boringssl/libssl.a ]; then
    cmake -S boringssl -B build-boringssl "${COMMON[@]}" -DBUILD_TESTING=OFF >/dev/null
    cmake --build build-boringssl --target crypto ssl -j"$JOBS" >/dev/null
fi

if [ "$SLIM" = 0 ]; then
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
fi

# 5) 探针
if [ "$SLIM" = 1 ]; then
    # 只验证 BoringSSL：libssl 取 TLS_method，libcrypto 做一次 SHA-256。
    cat > "$WORK/boringssl-probe.c" <<'PROBE'
#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

int main(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    if (!ctx) {
        fprintf(stderr, "BoringSSL SSL_CTX_new failed\n");
        return 1;
    }
    SSL_CTX_free(ctx);

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(md, "probe", 5) != 1 ||
        EVP_DigestFinal_ex(md, digest, &len) != 1) {
        fprintf(stderr, "BoringSSL digest failed\n");
        return 1;
    }
    EVP_MD_CTX_free(md);
    printf("BoringSSL SHA-256 %u bytes: ", len);
    for (unsigned int i = 0; i < len; i++) printf("%02x", digest[i]);
    printf("\n");
    return 0;
}
PROBE
    clang -O2 -I"$WORK/boringssl/include" \
        "$WORK/boringssl-probe.c" \
        "$WORK/build-boringssl/libssl.a" "$WORK/build-boringssl/libcrypto.a" \
        -lc++ -lpthread -framework Security -framework Foundation \
        -o "$WORK/transport-probe"
else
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
fi
"$WORK/transport-probe"

echo
echo "静态库:"
LIBS=("$WORK/build-boringssl/libcrypto.a" "$WORK/build-boringssl/libssl.a")
if [ "$SLIM" = 0 ]; then
    LIBS+=("$WORK/build-ngtcp2/lib/libngtcp2.a"
           "$WORK/build-ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a"
           "$WORK/build-nghttp3/lib/libnghttp3.a"
           "$WORK/build-nghttp2/lib/libnghttp2.a")
fi
ls -lh "${LIBS[@]}" | awk '{print "  " $5, $9}'
