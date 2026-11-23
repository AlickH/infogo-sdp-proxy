#pragma once

#include <openssl/bytestring.h>
#include <openssl/curve25519.h>
#include <openssl/mlkem.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <vector>

/// X25519MLKEM768（TLS group 0x11ec）的密钥交换。
///
/// 线格式：
///   client key_share = ML-KEM-768 公钥(1184) || X25519 公钥(32)   = 1216
///   server key_share = ML-KEM-768 密文(1088) || X25519 公钥(32)   = 1120
///   shared secret    = ML-KEM ss(32) || X25519 ss(32)             = 64
///
/// 头文件实现（inline）是有意的：RealityTLS.mm 被大量自检脚本单独编译，
/// 把依赖收敛在头文件里，避免每个脚本都要额外链接一个 .cc。
struct HybridKEMKeyPair {
    uint8_t mlkemPublic[1184];
    struct MLKEM768_private_key *mlkemPrivate = nullptr;
    uint8_t x25519Public[32];
    uint8_t x25519Private[32];
};

inline void hybrid_keypair_free(HybridKEMKeyPair &keyPair) {
    delete keyPair.mlkemPrivate;
    keyPair.mlkemPrivate = nullptr;
}

inline bool hybrid_client_generate(HybridKEMKeyPair &keyPair,
                                   std::vector<uint8_t> &share) {
    constexpr size_t kPublic = 1184;
    constexpr size_t kX25519 = 32;
    hybrid_keypair_free(keyPair);
    keyPair.mlkemPrivate = new (std::nothrow) struct MLKEM768_private_key;
    if (!keyPair.mlkemPrivate) { return false; }
    MLKEM768_generate_key(keyPair.mlkemPublic, nullptr, keyPair.mlkemPrivate);
    X25519_keypair(keyPair.x25519Public, keyPair.x25519Private);
    share.resize(kPublic + kX25519);
    std::memcpy(share.data(), keyPair.mlkemPublic, kPublic);
    std::memcpy(share.data() + kPublic, keyPair.x25519Public, kX25519);
    return true;
}

inline bool hybrid_client_shared(const HybridKEMKeyPair &keyPair,
                                 const uint8_t *serverShare,
                                 size_t serverShareLen,
                                 std::vector<uint8_t> &shared) {
    constexpr size_t kCiphertext = 1088;
    constexpr size_t kMLKEMSecret = 32;
    constexpr size_t kX25519 = 32;
    if (!keyPair.mlkemPrivate || serverShareLen != kCiphertext + kX25519) {
        return false;
    }
    uint8_t mlkemSecret[kMLKEMSecret];
    if (MLKEM768_decap(mlkemSecret, serverShare, kCiphertext,
                       keyPair.mlkemPrivate) != 1) {
        return false;
    }
    uint8_t x25519Secret[kX25519];
    if (X25519(x25519Secret, keyPair.x25519Private,
               serverShare + kCiphertext) != 1) {
        return false;
    }
    shared.resize(kMLKEMSecret + kX25519);
    std::memcpy(shared.data(), mlkemSecret, kMLKEMSecret);
    std::memcpy(shared.data() + kMLKEMSecret, x25519Secret, kX25519);
    return true;
}

inline bool hybrid_server_encap(const uint8_t *clientShare,
                                size_t clientShareLen,
                                std::vector<uint8_t> &serverShare,
                                std::vector<uint8_t> &shared) {
    constexpr size_t kPublic = 1184;
    constexpr size_t kCiphertext = 1088;
    constexpr size_t kMLKEMSecret = 32;
    constexpr size_t kX25519 = 32;
    if (clientShareLen != kPublic + kX25519) { return false; }
    CBS cbs;
    CBS_init(&cbs, clientShare, kPublic);
    struct MLKEM768_public_key publicKey;
    if (MLKEM768_parse_public_key(&publicKey, &cbs) != 1) { return false; }
    uint8_t ciphertext[kCiphertext];
    uint8_t mlkemSecret[kMLKEMSecret];
    MLKEM768_encap(ciphertext, mlkemSecret, &publicKey);
    uint8_t ephemeralPublic[kX25519];
    uint8_t ephemeralPrivate[kX25519];
    X25519_keypair(ephemeralPublic, ephemeralPrivate);
    uint8_t x25519Secret[kX25519];
    if (X25519(x25519Secret, ephemeralPrivate, clientShare + kPublic) != 1) {
        return false;
    }
    serverShare.resize(kCiphertext + kX25519);
    std::memcpy(serverShare.data(), ciphertext, kCiphertext);
    std::memcpy(serverShare.data() + kCiphertext, ephemeralPublic, kX25519);
    shared.resize(kMLKEMSecret + kX25519);
    std::memcpy(shared.data(), mlkemSecret, kMLKEMSecret);
    std::memcpy(shared.data() + kMLKEMSecret, x25519Secret, kX25519);
    return true;
}
