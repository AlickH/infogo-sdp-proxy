#include "HybridKEM.h"

#include <openssl/bytestring.h>
#include <openssl/curve25519.h>
#include <openssl/mlkem.h>

#include <cstring>
#include <new>

namespace {
constexpr size_t kMLKEMPublicBytes = 1184;
constexpr size_t kMLKEMCiphertextBytes = 1088;
constexpr size_t kMLKEMSharedBytes = 32;
constexpr size_t kX25519Bytes = 32;
constexpr size_t kClientShareBytes = kMLKEMPublicBytes + kX25519Bytes;
constexpr size_t kServerShareBytes = kMLKEMCiphertextBytes + kX25519Bytes;
constexpr size_t kSharedBytes = kMLKEMSharedBytes + kX25519Bytes;
}  // namespace

void hybrid_keypair_free(HybridKEMKeyPair &keyPair) {
    delete keyPair.mlkemPrivate;
    keyPair.mlkemPrivate = nullptr;
}

bool hybrid_client_generate(HybridKEMKeyPair &keyPair,
                            std::vector<uint8_t> &share) {
    hybrid_keypair_free(keyPair);
    keyPair.mlkemPrivate =
        new (std::nothrow) struct MLKEM768_private_key;
    if (!keyPair.mlkemPrivate) { return false; }
    MLKEM768_generate_key(keyPair.mlkemPublic, nullptr, keyPair.mlkemPrivate);
    X25519_keypair(keyPair.x25519Public, keyPair.x25519Private);
    share.resize(kClientShareBytes);
    std::memcpy(share.data(), keyPair.mlkemPublic, kMLKEMPublicBytes);
    std::memcpy(share.data() + kMLKEMPublicBytes, keyPair.x25519Public,
                kX25519Bytes);
    return true;
}

bool hybrid_client_shared(const HybridKEMKeyPair &keyPair,
                          const uint8_t *serverShare, size_t serverShareLen,
                          std::vector<uint8_t> &shared) {
    if (!keyPair.mlkemPrivate || serverShareLen != kServerShareBytes) {
        return false;
    }
    uint8_t mlkemSecret[kMLKEMSharedBytes];
    if (MLKEM768_decap(mlkemSecret, serverShare, kMLKEMCiphertextBytes,
                       keyPair.mlkemPrivate) != 1) {
        return false;
    }
    uint8_t x25519Secret[kX25519Bytes];
    if (X25519(x25519Secret, keyPair.x25519Private,
               serverShare + kMLKEMCiphertextBytes) != 1) {
        return false;
    }
    shared.resize(kSharedBytes);
    std::memcpy(shared.data(), mlkemSecret, kMLKEMSharedBytes);
    std::memcpy(shared.data() + kMLKEMSharedBytes, x25519Secret, kX25519Bytes);
    return true;
}

bool hybrid_server_encap(const uint8_t *clientShare, size_t clientShareLen,
                         std::vector<uint8_t> &serverShare,
                         std::vector<uint8_t> &shared) {
    if (clientShareLen != kClientShareBytes) { return false; }
    CBS cbs;
    CBS_init(&cbs, clientShare, kMLKEMPublicBytes);
    struct MLKEM768_public_key publicKey;
    if (MLKEM768_parse_public_key(&publicKey, &cbs) != 1) { return false; }
    uint8_t ciphertext[kMLKEMCiphertextBytes];
    uint8_t mlkemSecret[kMLKEMSharedBytes];
    MLKEM768_encap(ciphertext, mlkemSecret, &publicKey);
    uint8_t ephemeralPublic[kX25519Bytes];
    uint8_t ephemeralPrivate[kX25519Bytes];
    X25519_keypair(ephemeralPublic, ephemeralPrivate);
    uint8_t x25519Secret[kX25519Bytes];
    if (X25519(x25519Secret, ephemeralPrivate,
               clientShare + kMLKEMPublicBytes) != 1) {
        return false;
    }
    serverShare.resize(kServerShareBytes);
    std::memcpy(serverShare.data(), ciphertext, kMLKEMCiphertextBytes);
    std::memcpy(serverShare.data() + kMLKEMCiphertextBytes, ephemeralPublic,
                kX25519Bytes);
    shared.resize(kSharedBytes);
    std::memcpy(shared.data(), mlkemSecret, kMLKEMSharedBytes);
    std::memcpy(shared.data() + kMLKEMSharedBytes, x25519Secret, kX25519Bytes);
    return true;
}
