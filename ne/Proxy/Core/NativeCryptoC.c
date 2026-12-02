#include "NativeCryptoC.h"

#include <string.h>

static inline uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static inline uint32_t rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

/* ============================================================================
 * ChaCha20 & HChaCha20
 * ============================================================================ */

#define CHACHA_QR(a, b, c, d) do { \
    a += b; d = rotl32(d ^ a, 16); \
    c += d; b = rotl32(b ^ c, 12); \
    a += b; d = rotl32(d ^ a,  8); \
    c += d; b = rotl32(b ^ c,  7); \
} while (0)

static void chacha20_core_rounds(uint32_t x[16]) {
    for (int i = 0; i < 10; i++) {
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }
}

void native_hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out32[32]) {
    uint32_t x[16];
    x[0] = 0x61707865U;
    x[1] = 0x3320646eU;
    x[2] = 0x79622d32U;
    x[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) {
        x[4 + i] = load32_le(key + i * 4);
    }
    for (int i = 0; i < 4; i++) {
        x[12 + i] = load32_le(nonce16 + i * 4);
    }
    chacha20_core_rounds(x);
    for (int i = 0; i < 4; i++) {
        store32_le(out32 + i * 4, x[i]);
        store32_le(out32 + 16 + i * 4, x[12 + i]);
    }
}

void native_chacha20_xor(const uint8_t key[32],
                         const uint8_t nonce12[12],
                         uint32_t counter,
                         const uint8_t *in_buf,
                         uint8_t *out_buf,
                         size_t len) {
    uint32_t state[16];
    state[0] = 0x61707865U;
    state[1] = 0x3320646eU;
    state[2] = 0x79622d32U;
    state[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) {
        state[4 + i] = load32_le(key + i * 4);
    }
    state[12] = counter;
    state[13] = load32_le(nonce12 + 0);
    state[14] = load32_le(nonce12 + 4);
    state[15] = load32_le(nonce12 + 8);

    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        uint32_t x[16];
        memcpy(x, state, sizeof(x));
        chacha20_core_rounds(x);
        for (int i = 0; i < 16; i++) {
            store32_le(block + i * 4, x[i] + state[i]);
        }
        state[12]++;
        size_t chunk = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < chunk; i++) {
            out_buf[off + i] = in_buf[off + i] ^ block[i];
        }
        off += chunk;
    }
}

/* ============================================================================
 * Salsa20 (20-round & 12-round) & HSalsa20
 * ============================================================================ */

#define SALSA_QR(y0, y1, y2, y3) do { \
    y1 ^= rotl32(y0 + y3,  7); \
    y2 ^= rotl32(y1 + y0,  9); \
    y3 ^= rotl32(y2 + y1, 13); \
    y0 ^= rotl32(y3 + y2, 18); \
} while (0)

static void salsa20_core_rounds(uint32_t x[16], int rounds) {
    int double_rounds = rounds / 2;
    for (int i = 0; i < double_rounds; i++) {
        /* Column rounds */
        SALSA_QR(x[0],  x[4],  x[8],  x[12]);
        SALSA_QR(x[5],  x[9],  x[13], x[1]);
        SALSA_QR(x[10], x[14], x[2],  x[6]);
        SALSA_QR(x[15], x[3],  x[7],  x[11]);
        /* Row rounds */
        SALSA_QR(x[0],  x[1],  x[2],  x[3]);
        SALSA_QR(x[5],  x[6],  x[7],  x[4]);
        SALSA_QR(x[10], x[11], x[8],  x[9]);
        SALSA_QR(x[15], x[12], x[13], x[14]);
    }
}

void native_hsalsa20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out32[32]) {
    uint32_t x[16];
    x[0]  = 0x61707865U;
    x[1]  = load32_le(key + 0);
    x[2]  = load32_le(key + 4);
    x[3]  = load32_le(key + 8);
    x[4]  = load32_le(key + 12);
    x[5]  = 0x3320646eU;
    x[6]  = load32_le(nonce16 + 0);
    x[7]  = load32_le(nonce16 + 4);
    x[8]  = load32_le(nonce16 + 8);
    x[9]  = load32_le(nonce16 + 12);
    x[10] = 0x79622d32U;
    x[11] = load32_le(key + 16);
    x[12] = load32_le(key + 20);
    x[13] = load32_le(key + 24);
    x[14] = load32_le(key + 28);
    x[15] = 0x6b206574U;

    salsa20_core_rounds(x, 20);

    store32_le(out32 +  0, x[0]);
    store32_le(out32 +  4, x[5]);
    store32_le(out32 +  8, x[10]);
    store32_le(out32 + 12, x[15]);
    store32_le(out32 + 16, x[6]);
    store32_le(out32 + 20, x[7]);
    store32_le(out32 + 24, x[8]);
    store32_le(out32 + 28, x[9]);
}

void native_salsa20_xor(const uint8_t key[32],
                        const uint8_t nonce8[8],
                        uint64_t counter,
                        int rounds,
                        const uint8_t *in_buf,
                        uint8_t *out_buf,
                        size_t len) {
    uint32_t state[16];
    state[0]  = 0x61707865U;
    state[1]  = load32_le(key + 0);
    state[2]  = load32_le(key + 4);
    state[3]  = load32_le(key + 8);
    state[4]  = load32_le(key + 12);
    state[5]  = 0x3320646eU;
    state[6]  = load32_le(nonce8 + 0);
    state[7]  = load32_le(nonce8 + 4);
    state[8]  = (uint32_t)(counter & 0xffffffffULL);
    state[9]  = (uint32_t)(counter >> 32);
    state[10] = 0x79622d32U;
    state[11] = load32_le(key + 16);
    state[12] = load32_le(key + 20);
    state[13] = load32_le(key + 24);
    state[14] = load32_le(key + 28);
    state[15] = 0x6b206574U;

    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        uint32_t x[16];
        memcpy(x, state, sizeof(x));
        salsa20_core_rounds(x, rounds);
        for (int i = 0; i < 16; i++) {
            store32_le(block + i * 4, x[i] + state[i]);
        }
        counter++;
        state[8] = (uint32_t)(counter & 0xffffffffULL);
        state[9] = (uint32_t)(counter >> 32);

        size_t chunk = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < chunk; i++) {
            out_buf[off + i] = in_buf[off + i] ^ block[i];
        }
        off += chunk;
    }
}

/* ============================================================================
 * Poly1305 (32-bit Donna algorithm, RFC 8439 compatible)
 * ============================================================================ */

void native_poly1305_mac(const uint8_t key32[32],
                         const uint8_t *msg,
                         size_t len,
                         uint8_t tag16[16]) {
    uint32_t r0 = (load32_le(key32 +  0)     ) & 0x3ffffffU;
    uint32_t r1 = (load32_le(key32 +  3) >> 2) & 0x3ffff03U;
    uint32_t r2 = (load32_le(key32 +  6) >> 4) & 0x3ffc0ffU;
    uint32_t r3 = (load32_le(key32 +  9) >> 6) & 0x3f03fffU;
    uint32_t r4 = (load32_le(key32 + 12) >> 8) & 0x00fffffU;

    uint32_t s1 = r1 * 5;
    uint32_t s2 = r2 * 5;
    uint32_t s3 = r3 * 5;
    uint32_t s4 = r4 * 5;

    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

    while (len > 0) {
        uint8_t buf[16];
        uint32_t hibit;
        if (len >= 16) {
            memcpy(buf, msg, 16);
            hibit = (1U << 24);
            msg += 16;
            len -= 16;
        } else {
            memset(buf, 0, sizeof(buf));
            memcpy(buf, msg, len);
            buf[len] = 1;
            hibit = 0;
            msg += len;
            len = 0;
        }

        h0 += (load32_le(buf +  0)     ) & 0x3ffffffU;
        h1 += (load32_le(buf +  3) >> 2) & 0x3ffffffU;
        h2 += (load32_le(buf +  6) >> 4) & 0x3ffffffU;
        h3 += (load32_le(buf +  9) >> 6) & 0x3ffffffU;
        h4 += (load32_le(buf + 12) >> 8) | hibit;

        uint64_t d0 = ((uint64_t)h0 * r0) + ((uint64_t)h1 * s4) + ((uint64_t)h2 * s3) + ((uint64_t)h3 * s2) + ((uint64_t)h4 * s1);
        uint64_t d1 = ((uint64_t)h0 * r1) + ((uint64_t)h1 * r0) + ((uint64_t)h2 * s4) + ((uint64_t)h3 * s3) + ((uint64_t)h4 * s2);
        uint64_t d2 = ((uint64_t)h0 * r2) + ((uint64_t)h1 * r1) + ((uint64_t)h2 * r0) + ((uint64_t)h3 * s4) + ((uint64_t)h4 * s3);
        uint64_t d3 = ((uint64_t)h0 * r3) + ((uint64_t)h1 * r2) + ((uint64_t)h2 * r1) + ((uint64_t)h3 * r0) + ((uint64_t)h4 * s4);
        uint64_t d4 = ((uint64_t)h0 * r4) + ((uint64_t)h1 * r3) + ((uint64_t)h2 * r2) + ((uint64_t)h3 * r1) + ((uint64_t)h4 * r0);

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffU;
        h1 += c;
    }

    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffU;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffU;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffU;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffU;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffU;
    h1 += c;

    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = ((h0      ) | (h1 << 26)) & 0xffffffffU;
    h1 = ((h1 >>  6) | (h2 << 20)) & 0xffffffffU;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffU;
    h3 = ((h3 >> 18) | (h4 <<  8)) & 0xffffffffU;

    uint64_t f;
    f = (uint64_t)h0 + load32_le(key32 + 16);                h0 = (uint32_t)f;
    f = (uint64_t)h1 + load32_le(key32 + 20) + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + load32_le(key32 + 24) + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + load32_le(key32 + 28) + (f >> 32);    h3 = (uint32_t)f;

    store32_le(tag16 +  0, h0);
    store32_le(tag16 +  4, h1);
    store32_le(tag16 +  8, h2);
    store32_le(tag16 + 12, h3);
}

int native_ct_equal16(const uint8_t a[16], const uint8_t b[16]) {
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0 ? 1 : 0;
}

/* ============================================================================
 * NaCl secretbox (XSalsa20-Poly1305)
 * ============================================================================ */

void native_xsalsa20poly1305_seal(const uint8_t key32[32],
                                  const uint8_t nonce24[24],
                                  const uint8_t *plaintext,
                                  size_t len,
                                  uint8_t *out_buf) {
    uint8_t subkey[32];
    native_hsalsa20(key32, nonce24, subkey);

    /* First 64-byte Salsa20 block: bytes [0..31] = Poly1305 key, [32..63] = first 32B keystream */
    uint8_t first_in[64];
    uint8_t first_out[64];
    memset(first_in, 0, sizeof(first_in));
    size_t first_chunk = len < 32 ? len : 32;
    if (first_chunk > 0) {
        memcpy(first_in + 32, plaintext, first_chunk);
    }
    native_salsa20_xor(subkey, nonce24 + 16, 0, 20, first_in, first_out, 64);

    if (first_chunk > 0) {
        memcpy(out_buf + 16, first_out + 32, first_chunk);
    }
    if (len > 32) {
        native_salsa20_xor(subkey, nonce24 + 16, 1, 20,
                           plaintext + 32, out_buf + 16 + 32, len - 32);
    }

    native_poly1305_mac(first_out, out_buf + 16, len, out_buf);
}

int native_xsalsa20poly1305_open(const uint8_t key32[32],
                                 const uint8_t nonce24[24],
                                 const uint8_t *in_buf,
                                 size_t in_len,
                                 uint8_t *out_buf) {
    if (in_len < 16) return 0;
    size_t ct_len = in_len - 16;

    uint8_t subkey[32];
    native_hsalsa20(key32, nonce24, subkey);

    uint8_t first_in[64];
    uint8_t first_out[64];
    memset(first_in, 0, sizeof(first_in));
    size_t first_chunk = ct_len < 32 ? ct_len : 32;
    if (first_chunk > 0) {
        memcpy(first_in + 32, in_buf + 16, first_chunk);
    }
    native_salsa20_xor(subkey, nonce24 + 16, 0, 20, first_in, first_out, 64);

    uint8_t expected_tag[16];
    native_poly1305_mac(first_out, in_buf + 16, ct_len, expected_tag);
    if (!native_ct_equal16(expected_tag, in_buf)) {
        return 0;
    }

    if (first_chunk > 0) {
        memcpy(out_buf, first_out + 32, first_chunk);
    }
    if (ct_len > 32) {
        native_salsa20_xor(subkey, nonce24 + 16, 1, 20,
                           in_buf + 16 + 32, out_buf + 32, ct_len - 32);
    }
    return 1;
}
