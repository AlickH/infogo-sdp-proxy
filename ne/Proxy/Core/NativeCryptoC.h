#ifndef NATIVE_CRYPTO_C_H
#define NATIVE_CRYPTO_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// HChaCha20 (draft-irtf-cfrg-xchacha): 32-byte key + 16-byte nonce -> 32-byte subkey.
/// Used for WireGuard Cookie Reply (XChaCha20-Poly1305).
void native_hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out32[32]);

/// Raw IETF ChaCha20 XOR stream cipher (32-byte key, 12-byte nonce, 32-bit block counter).
/// Used for AmneziaWG v3 header_protection_key.
void native_chacha20_xor(const uint8_t key[32],
                         const uint8_t nonce12[12],
                         uint32_t counter,
                         const uint8_t *in_buf,
                         uint8_t *out_buf,
                         size_t len);

/// HSalsa20: 32-byte key + 16-byte nonce -> 32-byte subkey.
/// Used for NaCl crypto_box (Tailscale DISCO).
void native_hsalsa20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out32[32]);

/// Salsa20/R XOR stream cipher (rounds = 20 for XSalsa20/NaCl, rounds = 12 for ZeroTier).
/// 32-byte key, 8-byte nonce, 64-bit block counter (little-endian in state[8..9]).
void native_salsa20_xor(const uint8_t key[32],
                        const uint8_t nonce8[8],
                        uint64_t counter,
                        int rounds,
                        const uint8_t *in_buf,
                        uint8_t *out_buf,
                        size_t len);

/// RFC 8439 / Donna Poly1305 one-time authenticator (32-byte key -> 16-byte tag).
void native_poly1305_mac(const uint8_t key32[32],
                         const uint8_t *msg,
                         size_t len,
                         uint8_t tag16[16]);

/// Constant-time 16-byte tag comparison. Returns 1 if equal, 0 otherwise.
int native_ct_equal16(const uint8_t a[16], const uint8_t b[16]);

/// NaCl secretbox (XSalsa20-Poly1305) seal:
/// Given 32-byte precomputed key (HSalsa20(ecdh, 0) for crypto_box) and 24-byte nonce,
/// writes 16-byte tag followed by `len` bytes of ciphertext into `out_buf` (must be >= len + 16).
void native_xsalsa20poly1305_seal(const uint8_t key32[32],
                                  const uint8_t nonce24[24],
                                  const uint8_t *plaintext,
                                  size_t len,
                                  uint8_t *out_buf);

/// NaCl secretbox (XSalsa20-Poly1305) open:
/// `in_buf` has 16-byte tag followed by `ct_len` bytes of ciphertext (total `in_len >= 16`).
/// Writes `in_len - 16` plaintext bytes into `out_buf`. Returns 1 on success, 0 on auth failure.
int native_xsalsa20poly1305_open(const uint8_t key32[32],
                                 const uint8_t nonce24[24],
                                 const uint8_t *in_buf,
                                 size_t in_len,
                                 uint8_t *out_buf);

#ifdef __cplusplus
}
#endif

#endif /* NATIVE_CRYPTO_C_H */
