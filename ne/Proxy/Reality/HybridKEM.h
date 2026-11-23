#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

/// X25519MLKEM768（TLS group 0x11ec）的客户端/服务端两侧密钥交换。
///
/// 线格式：
///   client key_share = ML-KEM-768 公钥(1184) || X25519 公钥(32)   = 1216
///   server key_share = ML-KEM-768 密文(1088) || X25519 公钥(32)   = 1120
///   shared secret    = ML-KEM ss(32) || X25519 ss(32)             = 64
struct HybridKEMKeyPair {
    uint8_t mlkemPublic[1184];
    // BoringSSL 的 private key 结构体不稳定，只在本文件内使用。
    struct MLKEM768_private_key *mlkemPrivate = nullptr;
    uint8_t x25519Public[32];
    uint8_t x25519Private[32];
};

/// 生成客户端密钥对；`share` 为 1216 字节的 ClientHello key_share。
bool hybrid_client_generate(HybridKEMKeyPair &keyPair,
                            std::vector<uint8_t> &share);

/// 客户端用服务端 1120 字节 key_share 计算 64 字节 shared secret。
bool hybrid_client_shared(const HybridKEMKeyPair &keyPair,
                          const uint8_t *serverShare, size_t serverShareLen,
                          std::vector<uint8_t> &shared);

/// 服务端（测试/自检用）：封装客户端 1216 字节 key_share，产出 1120 字节
/// 服务端 key_share 与 64 字节 shared secret。
bool hybrid_server_encap(const uint8_t *clientShare, size_t clientShareLen,
                         std::vector<uint8_t> &serverShare,
                         std::vector<uint8_t> &shared);

void hybrid_keypair_free(HybridKEMKeyPair &keyPair);
