#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// VLESS Encryption (VL-1) 的 ML-KEM-768 / X25519 混合密钥交换 C 接口。
///
/// 薄封装 `ne/Proxy/Reality/HybridKEM.h`（BoringSSL MLKEM768 + X25519），
/// 线格式与 REALITY 的 X25519MLKEM768 相同：
///
///   client share = ML-KEM-768 公钥(1184) || X25519 公钥(32)   = 1216
///   server share = ML-KEM-768 密文(1088) || X25519 公钥(32)   = 1120
///   shared       = ML-KEM ss(32) || X25519 ss(32)             = 64
///
/// 所有权与线程语义（单线程）：
///   - keygen 返回的不透明句柄由调用方持有，通过对应的 *_free 释放一次；
///     释放后不得再用，重复释放与对 NULL 释放之外的未定义操作由调用方避免；
///   - 同一句柄不得并发调用：shared/decap 会读取句柄内的私钥状态，调用方
///     必须串行化（VL-1 的握手在单条流的串行队列上执行，天然满足）；
///   - 输出缓冲区由调用方提供，函数只写入调用方给出的长度，不做任何分配
///     之外的事情，无回调。
///
/// 失败返回负值、不崩溃：参数为 NULL、长度不符返回 -1，密码学操作失败
/// 返回 -2，句柄为空返回 -1（*_free(NULL) 是安全的 no-op）。

enum {
    VLESS_HYBRID_CLIENT_SHARE_LEN = 1216,
    VLESS_HYBRID_SERVER_SHARE_LEN = 1120,
    VLESS_HYBRID_SHARED_LEN = 64,
    VLESS_MLKEM768_PUBLIC_LEN = 1184,
    VLESS_MLKEM768_CIPHERTEXT_LEN = 1088,
    VLESS_MLKEM768_SECRET_LEN = 32,
};

/// 客户端混合密钥生成：填充 1216 字节 client share 到 shareOut，
/// 返回句柄（NULL = 失败）。之后用 vless_hybrid_client_shared 解封服务端
/// 返回的 1120 字节 share 得到 64 字节共享秘密。
void *vless_hybrid_client_keygen(uint8_t *shareOut, size_t shareOutLen);

/// 解封：serverShare 必须是 1120 字节，sharedOut 必须是 64 字节。
/// 成功返回 0，参数错误返回 -1，解封/协商失败返回 -2。
int vless_hybrid_client_shared(void *handle, const uint8_t *serverShare,
                               size_t serverShareLen, uint8_t *sharedOut,
                               size_t sharedOutLen);

/// 释放 vless_hybrid_client_keygen 返回的句柄（NULL 安全）。
void vless_hybrid_client_free(void *handle);

/// ML-KEM-768 封装（VLESS Encryption 的 NFS relay 到 ML-KEM 公钥时用）：
/// publicKey 1184 字节，ciphertextOut 1088 字节，secretOut 32 字节。
/// 成功返回 0，参数错误返回 -1，封装失败返回 -2。
int vless_mlkem768_encap(const uint8_t *publicKey, size_t publicKeyLen,
                         uint8_t *ciphertextOut, size_t ciphertextLen,
                         uint8_t *secretOut, size_t secretLen);

/// 纯 ML-KEM-768 密钥生成：填充 1184 字节公钥到 publicKeyOut，返回句柄
/// （NULL = 失败），供 vless_mlkem768_decap 使用。
void *vless_mlkem768_keygen(uint8_t *publicKeyOut, size_t publicKeyOutLen);

/// 纯 ML-KEM-768 解封：ciphertext 1088 字节，secretOut 32 字节。
/// 成功返回 0，参数错误返回 -1，解封失败返回 -2。
int vless_mlkem768_decap(void *handle, const uint8_t *ciphertext,
                         size_t ciphertextLen, uint8_t *secretOut,
                         size_t secretLen);

/// 释放 vless_mlkem768_keygen 返回的句柄（NULL 安全）。
void vless_mlkem768_key_free(void *handle);

#ifdef __cplusplus
}
#endif
