#include "HybridKEM.h"

#include <cstdio>
#include <vector>

int main() {
    HybridKEMKeyPair keyPair;
    std::vector<uint8_t> clientShare;
    if (!hybrid_client_generate(keyPair, clientShare)) {
        std::printf("FAIL generate\n");
        return 1;
    }
    if (clientShare.size() != 1216) {
        std::printf("FAIL client share size %zu\n", clientShare.size());
        return 1;
    }
    std::vector<uint8_t> serverShare, serverSecret;
    if (!hybrid_server_encap(clientShare.data(), clientShare.size(),
                             serverShare, serverSecret)) {
        std::printf("FAIL server encap\n");
        return 1;
    }
    if (serverShare.size() != 1120) {
        std::printf("FAIL server share size %zu\n", serverShare.size());
        return 1;
    }
    std::vector<uint8_t> clientSecret;
    if (!hybrid_client_shared(keyPair, serverShare.data(), serverShare.size(),
                              clientSecret)) {
        std::printf("FAIL client shared\n");
        return 1;
    }
    if (clientSecret.size() != 64 || clientSecret != serverSecret) {
        std::printf("FAIL shared mismatch (%zu)\n", clientSecret.size());
        return 1;
    }
    bool nonzero = false;
    for (uint8_t byte : clientSecret) { if (byte != 0) { nonzero = true; } }
    if (!nonzero) {
        std::printf("FAIL shared secret is all zero\n");
        return 1;
    }
    hybrid_keypair_free(keyPair);
    std::printf("PASS X25519MLKEM768 shared secret 64B\n");
    return 0;
}
