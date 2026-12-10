#import "VLESSHybridKEM.h"

#import "../Reality/HybridKEM.h"

namespace {

struct HybridClientHandle {
    HybridKEMKeyPair keyPair;
};

struct MLKEMHandle {
    struct MLKEM768_private_key *privateKey = nullptr;
};

} // namespace

extern "C" {

void *vless_hybrid_client_keygen(uint8_t *shareOut, size_t shareOutLen) {
    if (!shareOut || shareOutLen != VLESS_HYBRID_CLIENT_SHARE_LEN) {
        return nullptr;
    }
    auto *handle = new (std::nothrow) HybridClientHandle;
    if (!handle) {
        return nullptr;
    }
    std::vector<uint8_t> share;
    if (!hybrid_client_generate(handle->keyPair, share) ||
        share.size() != VLESS_HYBRID_CLIENT_SHARE_LEN) {
        hybrid_keypair_free(handle->keyPair);
        delete handle;
        return nullptr;
    }
    std::memcpy(shareOut, share.data(), share.size());
    return handle;
}

int vless_hybrid_client_shared(void *handle, const uint8_t *serverShare,
                               size_t serverShareLen, uint8_t *sharedOut,
                               size_t sharedOutLen) {
    if (!handle || !serverShare || !sharedOut ||
        serverShareLen != VLESS_HYBRID_SERVER_SHARE_LEN ||
        sharedOutLen != VLESS_HYBRID_SHARED_LEN) {
        return -1;
    }
    auto *client = static_cast<HybridClientHandle *>(handle);
    std::vector<uint8_t> shared;
    if (!hybrid_client_shared(client->keyPair, serverShare, serverShareLen,
                              shared) ||
        shared.size() != VLESS_HYBRID_SHARED_LEN) {
        return -2;
    }
    std::memcpy(sharedOut, shared.data(), shared.size());
    return 0;
}

void vless_hybrid_client_free(void *handle) {
    if (!handle) {
        return;
    }
    auto *client = static_cast<HybridClientHandle *>(handle);
    hybrid_keypair_free(client->keyPair);
    delete client;
}

int vless_mlkem768_encap(const uint8_t *publicKey, size_t publicKeyLen,
                         uint8_t *ciphertextOut, size_t ciphertextLen,
                         uint8_t *secretOut, size_t secretLen) {
    if (!publicKey || !ciphertextOut || !secretOut ||
        publicKeyLen != VLESS_MLKEM768_PUBLIC_LEN ||
        ciphertextLen != VLESS_MLKEM768_CIPHERTEXT_LEN ||
        secretLen != VLESS_MLKEM768_SECRET_LEN) {
        return -1;
    }
    CBS cbs;
    CBS_init(&cbs, publicKey, publicKeyLen);
    struct MLKEM768_public_key parsed;
    if (MLKEM768_parse_public_key(&parsed, &cbs) != 1) {
        return -2;
    }
    MLKEM768_encap(ciphertextOut, secretOut, &parsed);
    return 0;
}

void *vless_mlkem768_keygen(uint8_t *publicKeyOut, size_t publicKeyOutLen) {
    if (!publicKeyOut || publicKeyOutLen != VLESS_MLKEM768_PUBLIC_LEN) {
        return nullptr;
    }
    auto *handle = new (std::nothrow) MLKEMHandle;
    if (!handle) {
        return nullptr;
    }
    handle->privateKey = new (std::nothrow) struct MLKEM768_private_key;
    if (!handle->privateKey) {
        delete handle;
        return nullptr;
    }
    MLKEM768_generate_key(publicKeyOut, nullptr, handle->privateKey);
    return handle;
}

int vless_mlkem768_decap(void *handle, const uint8_t *ciphertext,
                         size_t ciphertextLen, uint8_t *secretOut,
                         size_t secretLen) {
    if (!handle || !ciphertext || !secretOut ||
        ciphertextLen != VLESS_MLKEM768_CIPHERTEXT_LEN ||
        secretLen != VLESS_MLKEM768_SECRET_LEN) {
        return -1;
    }
    auto *key = static_cast<MLKEMHandle *>(handle);
    if (!key->privateKey) {
        return -1;
    }
    if (MLKEM768_decap(secretOut, ciphertext, ciphertextLen,
                       key->privateKey) != 1) {
        return -2;
    }
    return 0;
}

void vless_mlkem768_key_free(void *handle) {
    if (!handle) {
        return;
    }
    auto *key = static_cast<MLKEMHandle *>(handle);
    delete key->privateKey;
    delete key;
}

} // extern "C"
