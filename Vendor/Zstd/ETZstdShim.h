#ifndef ET_ZSTD_SHIM_H
#define ET_ZSTD_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Decompress one zstd frame (the format produced by a single
/// ZSTD_compress / EasyTier compressor output) into dst.
/// Returns the decompressed byte count, or -1 on any failure
/// (invalid frame, dst too small, allocation failure, NULL args).
/// dstCap must be the exact expected decompressed size when the caller
/// knows it (EasyTier headerLength); the decoder never writes past dstCap.
long et_zstd_decompress(void *dst, size_t dstCap, const void *src, size_t srcSize);

#ifdef __cplusplus
}
#endif

#endif /* ET_ZSTD_SHIM_H */
