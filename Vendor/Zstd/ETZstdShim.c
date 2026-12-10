#include "ETZstdShim.h"
#include "zstddeclib.h"

long et_zstd_decompress(void *dst, size_t dstCap, const void *src, size_t srcSize) {
    if (dst == NULL || src == NULL || dstCap == 0 || srcSize == 0) {
        return -1;
    }
    ZSTD_DCtx *dctx = ZSTD_createDCtx();
    if (dctx == NULL) {
        return -1;
    }
    size_t result = ZSTD_decompressDCtx(dctx, dst, dstCap, src, srcSize);
    (void)ZSTD_freeDCtx(dctx);
    if (ZSTD_isError(result)) {
        return -1;
    }
    return (long)result;
}
