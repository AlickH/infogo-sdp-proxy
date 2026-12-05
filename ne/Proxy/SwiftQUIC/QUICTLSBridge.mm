// SwiftQUIC 的 BoringSSL 桥实现。
//
// 设计参考 Chromium/quiche 对 SSL_set_quic_method 的用法：
//   - TLS 只负责握手状态机与握手密钥；数据由 QUIC 层搬运；
//   - add_handshake_data 只追加到对应加密级别，flush_flight 才通知发包；
//   - set_read_secret / set_write_secret 把 traffic secret 交给 QUIC 层，
//     QUIC 层再按 RFC 9001 派生出 key/iv/hp；
//   - 证书校验用 Security.framework 的 SecTrust（BoringSSL 自带的默认根
//     证书在 macOS 上不可靠），自定义 verify 回调拿到的是整条证书链。
//
// 本文件不包含任何 ngtcp2/nghttp3 代码。

#import "QUICTLSBridge.h"

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/chacha.h>
#include <openssl/cipher.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/curve25519.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pool.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#import <Security/Security.h>

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <string>
#include <vector>

NSString * const QUICTLErrorDomain = @"QUICTLErrorDomain";

static NSError *QUICTLError(NSString *message) {
    return [NSError errorWithDomain:QUICTLErrorDomain
                               code:1
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"tls"}];
}

static NSString *QUICLastError(void) {
    unsigned long code = ERR_get_error();
    if (code == 0) { return @"未知 BoringSSL 错误"; }
    char buffer[256];
    ERR_error_string_n(code, buffer, sizeof(buffer));
    return [NSString stringWithUTF8String:buffer] ?: @"BoringSSL 错误";
}

/// 把 BoringSSL 错误队列里的内容拼成一行，并报告其中是否有 ECH 被拒
/// （SSL_R_ECH_REJECTED）。调用方负责在 SSL 调用前 ERR_clear_error。
/// 与 TCP 的 BoringTLS.mm 同源：ECH 拒绝恢复握手完成后 BoringSSL 用
/// SSL_R_ECH_REJECTED 结束握手，必须在这里识别出来，不能当普通 TLS 错误。
static NSString *QUICDrainErrorQueue(BOOL *hasECHRejected) {
    NSMutableString *text = [NSMutableString string];
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        if (ERR_GET_REASON(e) == SSL_R_ECH_REJECTED) {
            if (hasECHRejected != NULL) { *hasECHRejected = YES; }
        }
        char buffer[256];
        ERR_error_string_n(e, buffer, sizeof(buffer));
        if (text.length > 0) { [text appendString:@"; "]; }
        [text appendString:[NSString stringWithUTF8String:buffer] ?: @"?"];
    }
    return text;
}

/// private-key 是否是加密 PEM。BoringSSL 的 PEM_read_bio_PrivateKey 在
/// 没有密码回调时会用默认回调去读 stdin/终端——在 NE 里那样会挂住。所以先
/// 显式识别加密 PEM 并明确拒绝，绝不猜密码。
static BOOL QUICIsEncryptedPrivateKeyPEM(NSString *pem) {
    if (pem.length == 0) { return NO; }
    if ([pem containsString:@"-----BEGIN ENCRYPTED PRIVATE KEY-----"]) { return YES; }
    // OpenSSL 传统 PEM 头：Proc-Type: 4,ENCRYPTED / DEK-Info。
    if ([pem containsString:@"Proc-Type: 4,ENCRYPTED"]) { return YES; }
    if ([pem containsString:@"DEK-Info:"]) { return YES; }
    return NO;
}

/// 把 PEM 证书链装进 SSL_CTX：第一张是 leaf，其余是中间证书。
/// 与 BoringTLS（TCP）的 mTLS 语义一致。
static BOOL QUICUsePEMCertificateChain(SSL_CTX *ctx, NSString *pem,
                                       NSString **errorOut) {
    const char *utf8 = pem.UTF8String;
    if (utf8 == NULL) {
        if (errorOut) { *errorOut = @"证书 PEM 编码无效"; }
        return NO;
    }
    BIO *bio = BIO_new_mem_buf(utf8, (int)strlen(utf8));
    if (bio == NULL) {
        if (errorOut) { *errorOut = @"创建证书 PEM BIO 失败"; }
        return NO;
    }
    X509 *leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    if (leaf == NULL) {
        ERR_clear_error();
        BIO_free(bio);
        if (errorOut) { *errorOut = @"certificate 里没有可解析的 PEM 证书"; }
        return NO;
    }
    BOOL ok = NO;
    do {
        if (SSL_CTX_use_certificate(ctx, leaf) != 1) {
            if (errorOut) { *errorOut = @"设置客户端 leaf 证书失败"; }
            break;
        }
        BOOL chainOk = YES;
        for (;;) {
            X509 *chainCert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
            if (chainCert == NULL) {
                ERR_clear_error();
                break;
            }
            int rc = SSL_CTX_add_extra_chain_cert(ctx, chainCert);
            if (rc != 1) {
                X509_free(chainCert);
                if (errorOut) { *errorOut = @"设置客户端中间证书失败"; }
                chainOk = NO;
                break;
            }
            // add_extra_chain_cert 接管所有权。
        }
        ok = chainOk;
    } while (0);
    X509_free(leaf);
    BIO_free(bio);
    return ok;
}

/// 把 PEM 私钥（PKCS#8 / SEC1 / PKCS#1）装进 SSL_CTX，并校验与证书匹配。
static BOOL QUICUsePEMPrivateKey(SSL_CTX *ctx, NSString *pem,
                                 NSString **errorOut) {
    const char *utf8 = pem.UTF8String;
    if (utf8 == NULL) {
        if (errorOut) { *errorOut = @"私钥 PEM 编码无效"; }
        return NO;
    }
    BIO *bio = BIO_new_mem_buf(utf8, (int)strlen(utf8));
    if (bio == NULL) {
        if (errorOut) { *errorOut = @"创建私钥 PEM BIO 失败"; }
        return NO;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (key == NULL) {
        ERR_clear_error();
        if (errorOut) { *errorOut = @"private-key 里没有可解析的 PEM 私钥"; }
        return NO;
    }
    int rc = SSL_CTX_use_PrivateKey(ctx, key);
    EVP_PKEY_free(key);
    if (rc != 1) {
        ERR_clear_error();
        if (errorOut) {
            *errorOut = @"客户端证书与私钥不匹配（SSL_CTX_use_PrivateKey 失败）";
        }
        return NO;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        ERR_clear_error();
        if (errorOut) { *errorOut = @"客户端证书与私钥不匹配"; }
        return NO;
    }
    return YES;
}

static const EVP_MD *QUICDigest(QUICHash hash) {
    return hash == QUICHashSHA384 ? EVP_sha384() : EVP_sha256();
}

// MARK: - 原语

NSData *QUICRandomBytes(NSUInteger length) {
    if (length == 0) { return [NSData data]; }
    NSMutableData *data = [NSMutableData dataWithLength:length];
    if (RAND_bytes((uint8_t *)data.mutableBytes, (size_t)length) != 1) { return [NSData data]; }
    return data;
}

NSData *QUICHKDFExtract(QUICHash hash, NSData *salt, NSData *ikm) {
    uint8_t out[EVP_MAX_MD_SIZE];
    size_t outLen = 0;
    if (HKDF_extract(out, &outLen, QUICDigest(hash),
                     (const uint8_t *)ikm.bytes, ikm.length,
                     salt.length == 0 ? NULL : (const uint8_t *)salt.bytes,
                     salt.length) != 1) {
        return nil;
    }
    return [NSData dataWithBytes:out length:outLen];
}

NSData *QUICHKDFExpand(QUICHash hash, NSData *prk, NSData *info, NSUInteger length) {
    if (length == 0) { return [NSData data]; }
    NSMutableData *out = [NSMutableData dataWithLength:length];
    if (HKDF_expand((uint8_t *)out.mutableBytes, (size_t)length, QUICDigest(hash),
                    (const uint8_t *)prk.bytes, prk.length,
                    info.length == 0 ? NULL : (const uint8_t *)info.bytes,
                    info.length) != 1) {
        return nil;
    }
    return out;
}

NSData *QUICAESECBEncrypt(NSData *key, NSData *block) {
    if ((key.length != 16 && key.length != 32) || block.length != 16) { return nil; }
    const EVP_CIPHER *cipher = key.length == 16 ? EVP_aes_128_ecb() : EVP_aes_256_ecb();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) { return nil; }
    uint8_t out[32];
    int outLen = 0;
    BOOL ok = EVP_EncryptInit_ex(ctx, cipher, NULL,
                                 (const uint8_t *)key.bytes, NULL) == 1 &&
              EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
              EVP_EncryptUpdate(ctx, out, &outLen,
                                (const uint8_t *)block.bytes, 16) == 1 &&
              outLen == 16;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? [NSData dataWithBytes:out length:16] : nil;
}

NSData *QUICChaCha20XOR(NSData *key, NSData *nonce, uint32_t counter, NSData *input) {
    if (key.length != 32 || nonce.length != 12) { return nil; }
    if (input.length == 0) { return [NSData data]; }
    NSMutableData *out = [NSMutableData dataWithLength:input.length];
    CRYPTO_chacha_20((uint8_t *)out.mutableBytes, (const uint8_t *)input.bytes, input.length,
                     (const uint8_t *)key.bytes, (const uint8_t *)nonce.bytes,
                     counter);
    return out;
}

static const EVP_AEAD *QUICAead(QUICCipher cipher) {
    switch (cipher) {
        case QUICCipherAES128GCM: return EVP_aead_aes_128_gcm();
        case QUICCipherAES256GCM: return EVP_aead_aes_256_gcm();
        case QUICCipherChaCha20Poly1305: return EVP_aead_chacha20_poly1305();
    }
    return NULL;
}

NSData *QUICAeadSeal(QUICCipher cipher, NSData *key, NSData *nonce, NSData *aad,
                     NSData *plaintext) {
    const EVP_AEAD *aead = QUICAead(cipher);
    if (aead == NULL || nonce.length != 12) { return nil; }
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, aead, (const uint8_t *)key.bytes, key.length, 16,
                          NULL) != 1) {
        return nil;
    }
    NSMutableData *out = [NSMutableData dataWithLength:plaintext.length + 16];
    size_t outLen = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx, (uint8_t *)out.mutableBytes, &outLen, out.length,
                               (const uint8_t *)nonce.bytes, nonce.length,
                               (const uint8_t *)plaintext.bytes, plaintext.length,
                               aad.length == 0 ? NULL : (const uint8_t *)aad.bytes,
                               aad.length);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1) { return nil; }
    [out setLength:outLen];
    return out;
}

NSData *QUICAeadOpen(QUICCipher cipher, NSData *key, NSData *nonce, NSData *aad,
                     NSData *ciphertext) {
    const EVP_AEAD *aead = QUICAead(cipher);
    if (aead == NULL || nonce.length != 12 || ciphertext.length < 16) { return nil; }
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, aead, (const uint8_t *)key.bytes, key.length, 16,
                          NULL) != 1) {
        return nil;
    }
    NSMutableData *out = [NSMutableData dataWithLength:ciphertext.length - 16];
    size_t outLen = 0;
    int ok = EVP_AEAD_CTX_open(&ctx, (uint8_t *)out.mutableBytes, &outLen, out.length,
                               (const uint8_t *)nonce.bytes, nonce.length,
                               (const uint8_t *)ciphertext.bytes, ciphertext.length,
                               aad.length == 0 ? NULL : (const uint8_t *)aad.bytes,
                               aad.length);
    EVP_AEAD_CTX_cleanup(&ctx);
    if (ok != 1) { return nil; }
    [out setLength:outLen];
    return out;
}

struct QUICProtectionCtx {
    QUICCipher cipher;
    EVP_AEAD_CTX aeadCtx;
    AES_KEY hpAesKey;
    uint8_t hpKey[32];
    uint8_t iv[12];
};

QUICProtectionCtx *QUICProtectionCreate(
    QUICCipher cipher,
    const uint8_t *key, size_t keyLen,
    const uint8_t *iv, size_t ivLen,
    const uint8_t *hpKey, size_t hpKeyLen) {
    const EVP_AEAD *aead = QUICAead(cipher);
    if (aead == NULL || ivLen != 12) { return NULL; }
    QUICProtectionCtx *ctx = (QUICProtectionCtx *)calloc(1, sizeof(QUICProtectionCtx));
    if (ctx == NULL) { return NULL; }
    ctx->cipher = cipher;
    if (EVP_AEAD_CTX_init(&ctx->aeadCtx, aead, key, keyLen, 16, NULL) != 1) {
        free(ctx);
        return NULL;
    }
    memcpy(ctx->iv, iv, 12);
    if (cipher == QUICCipherChaCha20Poly1305) {
        if (hpKeyLen != 32) {
            EVP_AEAD_CTX_cleanup(&ctx->aeadCtx);
            free(ctx);
            return NULL;
        }
        memcpy(ctx->hpKey, hpKey, 32);
    } else {
        if ((hpKeyLen != 16 && hpKeyLen != 32) ||
            AES_set_encrypt_key(hpKey, (unsigned)(hpKeyLen * 8), &ctx->hpAesKey) != 0) {
            EVP_AEAD_CTX_cleanup(&ctx->aeadCtx);
            free(ctx);
            return NULL;
        }
    }
    return ctx;
}

void QUICProtectionDestroy(QUICProtectionCtx *ctx) {
    if (ctx == NULL) { return; }
    EVP_AEAD_CTX_cleanup(&ctx->aeadCtx);
    OPENSSL_cleanse(ctx, sizeof(QUICProtectionCtx));
    free(ctx);
}

static inline void QUICBuildNonce(const uint8_t iv[12], uint64_t pn, uint8_t out[12]) {
    memcpy(out, iv, 12);
    for (int i = 11; i >= 4; --i) {
        out[i] ^= (uint8_t)(pn & 0xff);
        pn >>= 8;
    }
}

int QUICProtectionOpen(
    const QUICProtectionCtx *ctx,
    uint64_t packetNumber,
    const uint8_t *aad, size_t aadLen,
    const uint8_t *ciphertext, size_t ciphertextLen,
    uint8_t *outPlaintext, size_t *outLen) {
    if (ctx == NULL || ciphertextLen < 16) { return 0; }
    uint8_t nonce[12];
    QUICBuildNonce(ctx->iv, packetNumber, nonce);
    size_t written = 0;
    int ok = EVP_AEAD_CTX_open(&ctx->aeadCtx,
                               outPlaintext, &written, ciphertextLen - 16,
                               nonce, 12,
                               ciphertext, ciphertextLen,
                               aadLen == 0 ? NULL : aad, aadLen);
    if (ok == 1 && outLen != NULL) { *outLen = written; }
    return ok == 1 ? 1 : 0;
}

int QUICProtectionSeal(
    const QUICProtectionCtx *ctx,
    uint64_t packetNumber,
    const uint8_t *aad, size_t aadLen,
    const uint8_t *plaintext, size_t plaintextLen,
    uint8_t *outCiphertext, size_t *outLen) {
    if (ctx == NULL) { return 0; }
    uint8_t nonce[12];
    QUICBuildNonce(ctx->iv, packetNumber, nonce);
    size_t written = 0;
    int ok = EVP_AEAD_CTX_seal(&ctx->aeadCtx,
                               outCiphertext, &written, plaintextLen + 16,
                               nonce, 12,
                               plaintextLen == 0 ? NULL : plaintext, plaintextLen,
                               aadLen == 0 ? NULL : aad, aadLen);
    if (ok == 1 && outLen != NULL) { *outLen = written; }
    return ok == 1 ? 1 : 0;
}

int QUICProtectionHeaderMask(
    const QUICProtectionCtx *ctx,
    const uint8_t *sample16,
    uint8_t *outMask5) {
    if (ctx == NULL || sample16 == NULL || outMask5 == NULL) { return 0; }
    if (ctx->cipher == QUICCipherChaCha20Poly1305) {
        uint32_t counter = (uint32_t)sample16[0] |
                           ((uint32_t)sample16[1] << 8) |
                           ((uint32_t)sample16[2] << 16) |
                           ((uint32_t)sample16[3] << 24);
        static const uint8_t zeros[5] = {0, 0, 0, 0, 0};
        CRYPTO_chacha_20(outMask5, zeros, 5, ctx->hpKey, sample16 + 4, counter);
        return 1;
    }
    uint8_t blockOut[16];
    AES_encrypt(sample16, blockOut, &ctx->hpAesKey);
    memcpy(outMask5, blockOut, 5);
    return 1;
}

// MARK: - 批量 UDP 收发（macOS recvmsg_x / sendmsg_x）

struct QUICMsghdrX {
    void            *msg_name;
    socklen_t        msg_namelen;
    struct iovec    *msg_iov;
    int              msg_iovlen;
    void            *msg_control;
    socklen_t        msg_controllen;
    int              msg_flags;
    size_t           msg_datalen;
};

typedef ssize_t (*QUICRecvmsgXFn)(int, const struct QUICMsghdrX *, unsigned int, int);
typedef ssize_t (*QUICSendmsgXFn)(int, const struct QUICMsghdrX *, unsigned int, int);

static QUICRecvmsgXFn gQUICRecvmsgX = NULL;
static QUICSendmsgXFn gQUICSendmsgX = NULL;

static void QUICResolveBatchUDP(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gQUICRecvmsgX = (QUICRecvmsgXFn)dlsym(RTLD_DEFAULT, "recvmsg_x");
        gQUICSendmsgX = (QUICSendmsgXFn)dlsym(RTLD_DEFAULT, "sendmsg_x");
    });
}

int QUICUDPRecvBatch(
    int fd,
    uint8_t *buf,
    size_t stride,
    uint32_t *outLens,
    int maxCount) {
    if (fd < 0 || buf == NULL || outLens == NULL || stride == 0 || maxCount <= 0) {
        return 0;
    }
    if (maxCount > 64) { maxCount = 64; }
    QUICResolveBatchUDP();
    if (gQUICRecvmsgX != NULL) {
        struct iovec iovs[64];
        struct QUICMsghdrX msgs[64];
        memset(msgs, 0, (size_t)maxCount * sizeof(struct QUICMsghdrX));
        for (int i = 0; i < maxCount; ++i) {
            iovs[i].iov_base = buf + (size_t)i * stride;
            iovs[i].iov_len = stride;
            msgs[i].msg_iov = &iovs[i];
            msgs[i].msg_iovlen = 1;
        }
        ssize_t n = gQUICRecvmsgX(fd, msgs, (unsigned int)maxCount, MSG_DONTWAIT);
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) {
                outLens[i] = (uint32_t)msgs[i].msg_datalen;
            }
            return (int)n;
        }
        if (n == 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 0;
        }
        return -1;
    }
    int count = 0;
    for (; count < maxCount; ++count) {
        ssize_t n = recv(fd, buf + (size_t)count * stride, stride, MSG_DONTWAIT);
        if (n > 0) {
            outLens[count] = (uint32_t)n;
        } else {
            if (count == 0 && n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                return -1;
            }
            break;
        }
    }
    return count;
}

int QUICUDPSendBatch(
    int fd,
    const uint8_t *buf,
    size_t stride,
    const uint32_t *lens,
    int count) {
    if (fd < 0 || buf == NULL || lens == NULL || stride == 0 || count <= 0) {
        return 0;
    }
    if (count == 1) {
        ssize_t n = send(fd, buf, (size_t)lens[0], MSG_DONTWAIT);
        return n >= 0 ? 1 : 0;
    }
    if (count > 64) { count = 64; }
    QUICResolveBatchUDP();
    if (gQUICSendmsgX != NULL) {
        struct iovec iovs[64];
        struct QUICMsghdrX msgs[64];
        memset(msgs, 0, (size_t)count * sizeof(struct QUICMsghdrX));
        for (int i = 0; i < count; ++i) {
            iovs[i].iov_base = (void *)(buf + (size_t)i * stride);
            iovs[i].iov_len = (size_t)lens[i];
            msgs[i].msg_iov = &iovs[i];
            msgs[i].msg_iovlen = 1;
        }
        ssize_t sent = gQUICSendmsgX(fd, msgs, (unsigned int)count, MSG_DONTWAIT);
        return sent > 0 ? (int)sent : 0;
    }
    int sent = 0;
    for (; sent < count; ++sent) {
        ssize_t n = send(fd, buf + (size_t)sent * stride, (size_t)lens[sent], MSG_DONTWAIT);
        if (n < 0) { break; }
    }
    return sent;
}

NSData *QUICGCMSeal(NSData *key, NSData *nonce, NSData *plaintext) {
    if (key.length != 32 || nonce.length == 0) { return nil; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) { return nil; }
    NSMutableData *out = [NSMutableData dataWithLength:plaintext.length + 16];
    int length = 0;
    int finalLength = 0;
    BOOL ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                  (int)nonce.length, NULL) == 1 &&
              EVP_EncryptInit_ex(ctx, NULL, NULL,
                                 (const uint8_t *)key.bytes,
                                 (const uint8_t *)nonce.bytes) == 1 &&
              EVP_EncryptUpdate(ctx, (uint8_t *)out.mutableBytes, &length,
                                (const uint8_t *)plaintext.bytes,
                                (int)plaintext.length) == 1 &&
              EVP_EncryptFinal_ex(ctx, (uint8_t *)out.mutableBytes + length,
                                  &finalLength) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                                  (uint8_t *)out.mutableBytes + plaintext.length) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok || (NSUInteger)(length + finalLength) != plaintext.length) { return nil; }
    return out;
}

NSData *QUICGCMOpen(NSData *key, NSData *nonce, NSData *ciphertext) {
    if (key.length != 32 || nonce.length == 0 || ciphertext.length < 16) { return nil; }
    NSUInteger plainLength = ciphertext.length - 16;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) { return nil; }
    NSMutableData *out = [NSMutableData dataWithLength:plainLength];
    int length = 0;
    int finalLength = 0;
    BOOL ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                  (int)nonce.length, NULL) == 1 &&
              EVP_DecryptInit_ex(ctx, NULL, NULL,
                                 (const uint8_t *)key.bytes,
                                 (const uint8_t *)nonce.bytes) == 1 &&
              EVP_DecryptUpdate(ctx, (uint8_t *)out.mutableBytes, &length,
                                (const uint8_t *)ciphertext.bytes,
                                (int)plainLength) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                  (void *)((const uint8_t *)ciphertext.bytes
                                           + plainLength)) == 1 &&
              EVP_DecryptFinal_ex(ctx, (uint8_t *)out.mutableBytes + length,
                                  &finalLength) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok || (NSUInteger)(length + finalLength) != plainLength) { return nil; }
    return out;
}

NSData *QUICX25519PublicFromPrivate(NSData *privateKey) {
    if (privateKey.length != 32) { return nil; }
    uint8_t publicKey[32];
    X25519_public_from_private(publicKey, (const uint8_t *)privateKey.bytes);
    return [NSData dataWithBytes:publicKey length:32];
}

NSData *QUICX25519SharedSecret(NSData *privateKey, NSData *peerPublicKey) {
    if (privateKey.length != 32 || peerPublicKey.length != 32) { return nil; }
    uint8_t secret[32];
    if (X25519(secret, (const uint8_t *)privateKey.bytes,
               (const uint8_t *)peerPublicKey.bytes) != 1) {
        return nil;
    }
    uint8_t aggregate = 0;
    for (size_t i = 0; i < 32; i++) { aggregate |= secret[i]; }
    if (aggregate == 0) { return nil; }
    return [NSData dataWithBytes:secret length:32];
}

static BOOL QUICSignatureAlgorithm(uint16_t algorithm, const EVP_MD **md,
                                   BOOL *pss) {
    *pss = NO;
    switch (algorithm) {
        case 0x0403: *md = EVP_sha256(); return YES;  // ecdsa_secp256r1_sha256
        case 0x0503: *md = EVP_sha384(); return YES;  // ecdsa_secp384r1_sha384
        case 0x0603: *md = EVP_sha512(); return YES;  // ecdsa_secp521r1_sha512
        case 0x0804: *md = EVP_sha256(); *pss = YES; return YES;  // rsa_pss_rsae_sha256
        case 0x0805: *md = EVP_sha384(); *pss = YES; return YES;  // rsa_pss_rsae_sha384
        case 0x0806: *md = EVP_sha512(); *pss = YES; return YES;  // rsa_pss_rsae_sha512
        case 0x0807: *md = NULL; return YES;  // ed25519
        case 0x0808: *md = NULL; return YES;  // ed448
        default: return NO;
    }
}

BOOL QUICVerifyCertificateSignature(NSData *certificateDER, NSData *signature,
                                    NSData *content, uint16_t algorithm,
                                    NSError **error) {
    const uint8_t *cursor = (const uint8_t *)certificateDER.bytes;
    X509 *certificate = d2i_X509(NULL, &cursor, (long)certificateDER.length);
    if (certificate == NULL) {
        if (error != NULL) { *error = QUICTLError(@"CertificateVerify：证书解析失败"); }
        return NO;
    }
    EVP_PKEY *key = X509_get_pubkey(certificate);
    X509_free(certificate);
    if (key == NULL) {
        if (error != NULL) { *error = QUICTLError(@"CertificateVerify：无法取出证书公钥"); }
        return NO;
    }
    const EVP_MD *md = NULL;
    BOOL pss = NO;
    if (!QUICSignatureAlgorithm(algorithm, &md, &pss)) {
        EVP_PKEY_free(key);
        if (error != NULL) {
            *error = QUICTLError([NSString stringWithFormat:
                @"CertificateVerify：不支持的签名算法 0x%04x", algorithm]);
        }
        return NO;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        EVP_PKEY_free(key);
        return NO;
    }
    EVP_PKEY_CTX *pkeyContext = NULL;
    BOOL ok = EVP_DigestVerifyInit(ctx, &pkeyContext, md, NULL, key) == 1;
    if (ok && pss && pkeyContext != NULL) {
        ok = EVP_PKEY_CTX_set_rsa_padding(pkeyContext, RSA_PKCS1_PSS_PADDING) == 1 &&
             EVP_PKEY_CTX_set_rsa_pss_saltlen(pkeyContext,
                                              RSA_PSS_SALTLEN_DIGEST) == 1;
    }
    if (ok) {
        ok = EVP_DigestVerify(ctx,
                              (const uint8_t *)signature.bytes, signature.length,
                              (const uint8_t *)content.bytes, content.length) == 1;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (!ok && error != NULL) {
        *error = QUICTLError([NSString stringWithFormat:
            @"CertificateVerify：签名校验失败（算法 0x%04x）", algorithm]);
    }
    return ok;
}

BOOL QUICVerifyCertificateChain(NSArray<NSData *> *derChain, NSString *hostname,
                                NSError **error) {
    if (derChain.count == 0) {
        if (error != NULL) { *error = QUICTLError(@"证书链为空"); }
        return NO;
    }
    // 先用 BoringSSL 的 X509 把每一张证书解析一遍，确保传入 SecTrust 的是
    // 合法 DER（并统一拒绝畸形链）。
    for (NSData *der in derChain) {
        const uint8_t *cursor = (const uint8_t *)der.bytes;
        X509 *certificate = d2i_X509(NULL, &cursor, (long)der.length);
        if (certificate == NULL) {
            if (error != NULL) { *error = QUICTLError(@"证书链包含无法解析的 X509"); }
            return NO;
        }
        X509_free(certificate);
    }
    NSMutableArray *certificates = [NSMutableArray array];
    for (NSData *der in derChain) {
        CFDataRef data = CFDataCreate(NULL, (const uint8_t *)der.bytes,
                                      (CFIndex)der.length);
        if (data == NULL) { return NO; }
        SecCertificateRef certificate = SecCertificateCreateWithData(NULL, data);
        CFRelease(data);
        if (certificate == NULL) {
            if (error != NULL) { *error = QUICTLError(@"证书链包含无法解析的证书"); }
            return NO;
        }
        [certificates addObject:(__bridge_transfer id)certificate];
    }
    SecPolicyRef policy = SecPolicyCreateSSL(true,
        hostname.length > 0 ? (__bridge CFStringRef)hostname : NULL);
    if (policy == NULL) { return NO; }
    SecTrustRef trust = NULL;
    OSStatus status = SecTrustCreateWithCertificates(
        (__bridge CFArrayRef)certificates, policy, &trust);
    CFRelease(policy);
    if (status != errSecSuccess || trust == NULL) {
        if (error != NULL) { *error = QUICTLError(@"SecTrustCreateWithCertificates 失败"); }
        return NO;
    }
    CFErrorRef trustError = NULL;
    BOOL ok = SecTrustEvaluateWithError(trust, &trustError);
    if (!ok && error != NULL) {
        NSString *message = @"证书链校验失败";
        if (trustError != NULL) {
            CFStringRef description = CFErrorCopyDescription(trustError);
            if (description != NULL) {
                message = [NSString stringWithFormat:@"证书链校验失败：%@",
                           (__bridge NSString *)description];
                CFRelease(description);
            }
        }
        *error = QUICTLError(message);
    }
    if (trustError != NULL) { CFRelease(trustError); }
    CFRelease(trust);
    return ok;
}

NSData *QUICX509SubjectPublicKeyInfo(NSData *certificateDER) {
    const uint8_t *cursor = (const uint8_t *)certificateDER.bytes;
    X509 *certificate = d2i_X509(NULL, &cursor, (long)certificateDER.length);
    if (certificate == NULL) { return nil; }
    X509_PUBKEY *publicKey = X509_get_X509_PUBKEY(certificate);
    NSData *result = nil;
    int length = publicKey != NULL ? i2d_X509_PUBKEY(publicKey, NULL) : -1;
    if (length > 0) {
        NSMutableData *encoded = [NSMutableData dataWithLength:(NSUInteger)length];
        uint8_t *out = (uint8_t *)encoded.mutableBytes;
        if (i2d_X509_PUBKEY(publicKey, &out) == length) { result = encoded; }
    }
    X509_free(certificate);
    return result;
}

// MARK: - QUIC TLS 回调

// 注意：BoringSSL 要求 set_write_secret 先于 set_read_secret 到达同一级别
// （见 ssl.h 的说明），但两侧到达时间仍可能不同，所以这里按级别缓存，
// 每次有新 secret 就把当前已知的两侧一起交给上层。

static int QUICCbSetReadSecret(SSL *ssl, enum ssl_encryption_level_t level,
                               const SSL_CIPHER *cipher, const uint8_t *secret,
                               size_t secretLen);

static int QUICCbSetWriteSecret(SSL *ssl, enum ssl_encryption_level_t level,
                                const SSL_CIPHER *cipher, const uint8_t *secret,
                                size_t secretLen);

static int QUICCbAddHandshakeData(SSL *ssl, enum ssl_encryption_level_t level,
                                  const uint8_t *data, size_t len);

static int QUICCbFlushFlight(SSL *ssl);

static int QUICCbSendAlert(SSL *ssl, enum ssl_encryption_level_t level, uint8_t alert);

static int QUICCbNewSession(SSL *ssl, SSL_SESSION *session);

static const SSL_QUIC_METHOD kQUICMethods = {
    QUICCbSetReadSecret,
    QUICCbSetWriteSecret,
    QUICCbAddHandshakeData,
    QUICCbFlushFlight,
    QUICCbSendAlert,
};

@interface QUICTLSClient () {
    SSL_CTX *_ctx;
    SSL *_ssl;
    NSString *_serverName;
    NSString *_verifyHost;
    BOOL _insecure;
    BOOL _handshakeComplete;
    BOOL _closed;
    uint8_t _alert;
    uint16_t _cipherID;
    NSMutableDictionary<NSNumber *, NSData *> *_readSecrets;
    NSMutableDictionary<NSNumber *, NSData *> *_writeSecrets;
    NSData *_sessionBlob;
    BOOL _earlyDataCapableSession;
    BOOL _earlyDataOffered;
    BOOL _earlyDataRejected;
    NSData *_pinnedServerPublicKey;
    NSString *_pinnedCertificateSHA256;
    BOOL _pinVerified;
    BOOL _echRequested;
    BOOL _echRejected;
    NSData *_echRetryConfigs;
}

- (enum ssl_verify_result_t)verifyPeer:(SSL *)ssl outAlert:(uint8_t *)outAlert;
- (void)noteReadSecret:(NSData *)secret level:(NSInteger)level cipherID:(uint16_t)cipherID;
- (void)noteWriteSecret:(NSData *)secret level:(NSInteger)level cipherID:(uint16_t)cipherID;
- (void)notifySecretsForLevel:(NSInteger)level;
- (void)noteAlert:(uint8_t)alert;
- (void)noteNewSession:(SSL_SESSION *)session;
- (BOOL)failWithError:(NSError **)error message:(NSString *)message;
- (BOOL)checkHandshakeResult:(int)result error:(NSError **)error;
- (NSError *)handshakeError:(int)sslError;
- (BOOL)finishHandshakeWithError:(NSError **)error;
- (BOOL)verifyPinnedPublicKeyWithError:(NSError **)error;

@end

static QUICTLSClient *QUICClientFromSSL(SSL *ssl) {
    return (__bridge QUICTLSClient *)SSL_get_app_data(ssl);
}

static enum ssl_verify_result_t QUICCbVerify(SSL *ssl, uint8_t *outAlert) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client == nil) { return ssl_verify_invalid; }
    return [client verifyPeer:ssl outAlert:outAlert];
}

static int QUICCbSetReadSecret(SSL *ssl, enum ssl_encryption_level_t level,
                               const SSL_CIPHER *cipher, const uint8_t *secret,
                               size_t secretLen) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client == nil) { return 0; }
    [client noteReadSecret:[NSData dataWithBytes:secret length:secretLen]
                     level:(NSInteger)level
                  cipherID:SSL_CIPHER_get_protocol_id(cipher)];
    return 1;
}

static int QUICCbSetWriteSecret(SSL *ssl, enum ssl_encryption_level_t level,
                                const SSL_CIPHER *cipher, const uint8_t *secret,
                                size_t secretLen) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client == nil) { return 0; }
    [client noteWriteSecret:[NSData dataWithBytes:secret length:secretLen]
                      level:(NSInteger)level
                   cipherID:SSL_CIPHER_get_protocol_id(cipher)];
    return 1;
}

static int QUICCbAddHandshakeData(SSL *ssl, enum ssl_encryption_level_t level,
                                  const uint8_t *data, size_t len) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client == nil) { return 0; }
    QUICHandshakeDataBlock block = client.handshakeDataHandler;
    if (block != nil && len > 0) {
        block((NSInteger)level, [NSData dataWithBytes:data length:len]);
    }
    return 1;
}

static int QUICCbFlushFlight(SSL *ssl) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client == nil) { return 0; }
    QUICFlushBlock block = client.flushHandler;
    if (block != nil) { block(); }
    return 1;
}

static int QUICCbNewSession(SSL *ssl, SSL_SESSION *session) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client != nil) {
        [client noteNewSession:session];
    }
    // 返回 0 表示回调不接管所有权，SSL_SESSION 仍由 BoringSSL 管理。
    return 0;
}

static int QUICCbSendAlert(SSL *ssl, enum ssl_encryption_level_t level, uint8_t alert) {
    QUICTLSClient *client = QUICClientFromSSL(ssl);
    if (client == nil) { return 0; }
    [client noteAlert:alert];
    QUICAlertBlock block = client.alertHandler;
    if (block != nil) { block((NSInteger)level, alert); }
    return 1;
}

@implementation QUICTLSClient

- (instancetype)initWithServerName:(NSString *)serverName
                        verifyHost:(NSString *)verifyHost
                              alpn:(NSArray<NSString *> *)alpn
                          insecure:(BOOL)insecure
                   transportParams:(NSData *)transportParams
                           session:(NSData *)session
                  enableEarlyData:(BOOL)enableEarlyData
          clientCertificateChain:(NSArray<NSData *> *)clientCertificateChain
                  clientPrivateKey:(NSData *)clientPrivateKey
              clientCertificatePEM:(NSString *)clientCertificatePEM
                  clientPrivateKeyPEM:(NSString *)clientPrivateKeyPEM
             pinnedServerPublicKey:(NSData *)pinnedServerPublicKey
           pinnedCertificateSHA256:(NSString *)pinnedCertificateSHA256
                     echConfigList:(NSData *)echConfigList
                             error:(NSError **)error {
    self = [super init];
    if (self == nil) { return nil; }
    _serverName = [serverName copy] ?: @"";
    _verifyHost = [verifyHost copy] ?: @"";
    _insecure = insecure;
    _pinnedServerPublicKey = [pinnedServerPublicKey copy];
    _pinnedCertificateSHA256 = pinnedCertificateSHA256.length > 0
        ? [[pinnedCertificateSHA256 stringByReplacingOccurrencesOfString:@":" withString:@""] lowercaseString]
        : nil;
    _echRequested = echConfigList.length > 0;
    _readSecrets = [NSMutableDictionary dictionary];
    _writeSecrets = [NSMutableDictionary dictionary];

    _ctx = SSL_CTX_new(TLS_client_method());
    if (_ctx == NULL) {
        [self failWithError:error message:@"SSL_CTX_new 失败"];
        return nil;
    }
    if (SSL_CTX_set_min_proto_version(_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(_ctx, TLS1_3_VERSION) != 1) {
        [self failWithError:error message:@"无法限定 TLS 1.3"];
        return nil;
    }
    if (_insecure && _pinnedCertificateSHA256.length == 0) {
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_custom_verify(_ctx, SSL_VERIFY_PEER, QUICCbVerify);
    }
    // 客户端会话缓存只用来接收 NewSessionTicket（由 sessionHandler 接管
    // 持久化），不依赖 BoringSSL 自己的内存缓存。
    SSL_CTX_set_session_cache_mode(_ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(_ctx, QUICCbNewSession);

    BOOL hasDERCertificate = clientCertificateChain.count > 0
        || clientPrivateKey.length > 0;
    BOOL hasPEMCertificate = clientCertificatePEM.length > 0
        || clientPrivateKeyPEM.length > 0;
    if (hasDERCertificate && hasPEMCertificate) {
        [self failWithError:error
                    message:@"客户端证书不能同时用 PEM 与 DER 两种形式"];
        return nil;
    }
    if (hasPEMCertificate) {
        if (clientCertificatePEM.length == 0 || clientPrivateKeyPEM.length == 0) {
            [self failWithError:error
                        message:@"certificate 与 private-key 必须成对配置"];
            return nil;
        }
        if (QUICIsEncryptedPrivateKeyPEM(clientPrivateKeyPEM)) {
            [self failWithError:error
                        message:@"private-key 是加密私钥，本实现不支持密码保护"
                                @"（请提供无密码的 PEM 私钥）"];
            return nil;
        }
        NSString *reason = nil;
        if (!QUICUsePEMCertificateChain(_ctx, clientCertificatePEM, &reason)) {
            [self failWithError:error message:reason ?: @"加载客户端 PEM 证书失败"];
            return nil;
        }
        if (!QUICUsePEMPrivateKey(_ctx, clientPrivateKeyPEM, &reason)) {
            [self failWithError:error message:reason ?: @"加载客户端 PEM 私钥失败"];
            return nil;
        }
    }

    if (clientCertificateChain.count > 0) {
        if (clientPrivateKey.length == 0) {
            [self failWithError:error message:@"提供客户端证书时必须同时提供私钥"];
            return nil;
        }
        const uint8_t *cursor = (const uint8_t *)clientCertificateChain.firstObject.bytes;
        X509 *leaf = d2i_X509(NULL, &cursor, (long)clientCertificateChain.firstObject.length);
        if (leaf == NULL || SSL_CTX_use_certificate(_ctx, leaf) != 1) {
            if (leaf != NULL) { X509_free(leaf); }
            [self failWithError:error message:@"加载客户端 leaf 证书失败"];
            return nil;
        }
        X509_free(leaf);
        for (NSUInteger i = 1; i < clientCertificateChain.count; i++) {
            NSData *der = clientCertificateChain[i];
            const uint8_t *p = (const uint8_t *)der.bytes;
            X509 *chainCert = d2i_X509(NULL, &p, (long)der.length);
            if (chainCert == NULL ||
                SSL_CTX_add_extra_chain_cert(_ctx, chainCert) != 1) {
                if (chainCert != NULL) { X509_free(chainCert); }
                [self failWithError:error message:@"加载客户端中间证书失败"];
                return nil;
            }
        }
        const uint8_t *keyCursor = (const uint8_t *)clientPrivateKey.bytes;
        EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &keyCursor,
                                            (long)clientPrivateKey.length);
        if (key == NULL || SSL_CTX_use_PrivateKey(_ctx, key) != 1) {
            if (key != NULL) { EVP_PKEY_free(key); }
            [self failWithError:error message:@"加载客户端私钥失败"];
            return nil;
        }
        EVP_PKEY_free(key);
        if (SSL_CTX_check_private_key(_ctx) != 1) {
            [self failWithError:error message:@"客户端证书与私钥不匹配"];
            return nil;
        }
    }

    _ssl = SSL_new(_ctx);
    if (_ssl == NULL) {
        [self failWithError:error message:@"SSL_new 失败"];
        return nil;
    }
    SSL_set_app_data(_ssl, (__bridge void *)self);
    SSL_set_connect_state(_ssl);
    if (SSL_set_quic_method(_ssl, &kQUICMethods) != 1) {
        [self failWithError:error message:@"SSL_set_quic_method 失败"];
        return nil;
    }
    SSL_set_quic_use_legacy_codepoint(_ssl, 0);

    if (session.length > 0) {
        SSL_SESSION *cached = SSL_SESSION_from_bytes(
            (const uint8_t *)session.bytes, session.length, _ctx);
        if (cached == NULL) {
            [self failWithError:error message:@"SSL_SESSION_from_bytes 失败"];
            return nil;
        }
        _earlyDataCapableSession = SSL_SESSION_early_data_capable(cached) == 1;
        if (SSL_set_session(_ssl, cached) != 1) {
            SSL_SESSION_free(cached);
            [self failWithError:error message:@"SSL_set_session 失败"];
            return nil;
        }
        SSL_SESSION_free(cached);
        if (enableEarlyData) {
            SSL_set_early_data_enabled(_ssl, 1);
        }
    }

    if (_serverName.length > 0) {
        if (SSL_set_tlsext_host_name(_ssl, _serverName.UTF8String) != 1) {
            [self failWithError:error message:@"设置 SNI 失败"];
            return nil;
        }
    }

    if (echConfigList.length > 0) {
        // QUIC 的 TLS 已经是纯 TLS 1.3，ECH 只存在于 TLS 1.3，不需要抬版本。
        if (SSL_set1_ech_config_list(_ssl,
                                     (const uint8_t *)echConfigList.bytes,
                                     (size_t)echConfigList.length) != 1) {
            [self failWithError:error
                        message:@"ECHConfigList 无法解析（ech-opts.config 不是合法 "
                                @"base64 ECHConfigList）"];
            return nil;
        }
        // 配置合法但里面没有本实现支持的 HPKE 套件时直接失败，不能悄悄
        // 退回明文 ClientHello（与 TCP BoringTLS 的语义一致）。
        SSL_set_reject_unusable_ech_config(_ssl, 1);
    }

    NSMutableData *alpnWire = [NSMutableData data];
    for (NSString *proto in alpn) {
        NSData *bytes = [proto dataUsingEncoding:NSUTF8StringEncoding];
        if (bytes.length == 0 || bytes.length > 255) {
            [self failWithError:error message:@"ALPN 名称非法"];
            return nil;
        }
        uint8_t length = (uint8_t)bytes.length;
        [alpnWire appendBytes:&length length:1];
        [alpnWire appendData:bytes];
    }
    if (alpnWire.length == 0) {
        [self failWithError:error message:@"ALPN 不能为空"];
        return nil;
    }
    if (SSL_set_alpn_protos(_ssl, (const uint8_t *)alpnWire.bytes, (unsigned)alpnWire.length) != 0) {
        [self failWithError:error message:@"设置 ALPN 失败"];
        return nil;
    }

    if (SSL_set_quic_transport_params(_ssl, (const uint8_t *)transportParams.bytes,
                                      transportParams.length) != 1) {
        [self failWithError:error message:@"设置 transport params 失败"];
        return nil;
    }
    return self;
}

- (void)dealloc {
    if (_ssl != NULL) { SSL_free(_ssl); }
    if (_ctx != NULL) { SSL_CTX_free(_ctx); }
}

- (BOOL)failWithError:(NSError **)error message:(NSString *)message {
    if (error != NULL) {
        *error = QUICTLError([NSString stringWithFormat:@"%@：%@", message, QUICLastError()]);
    }
    return NO;
}

- (enum ssl_verify_result_t)verifyPeer:(SSL *)ssl outAlert:(uint8_t *)outAlert {
    const STACK_OF(CRYPTO_BUFFER) *chain = SSL_get0_peer_certificates(ssl);
    if (chain == NULL || sk_CRYPTO_BUFFER_num(chain) == 0) {
        return ssl_verify_invalid;
    }
    if (_pinnedCertificateSHA256.length == 64) {
        for (size_t i = 0; i < sk_CRYPTO_BUFFER_num(chain); i++) {
            const CRYPTO_BUFFER *buffer = sk_CRYPTO_BUFFER_value(chain, i);
            uint8_t digest[SHA256_DIGEST_LENGTH];
            SHA256(CRYPTO_BUFFER_data(buffer), CRYPTO_BUFFER_len(buffer), digest);
            char hex[SHA256_DIGEST_LENGTH * 2 + 1];
            static const char digits[] = "0123456789abcdef";
            for (int j = 0; j < SHA256_DIGEST_LENGTH; j++) {
                hex[j * 2] = digits[digest[j] >> 4];
                hex[j * 2 + 1] = digits[digest[j] & 0x0f];
            }
            hex[SHA256_DIGEST_LENGTH * 2] = '\0';
            if (strcmp(hex, _pinnedCertificateSHA256.UTF8String) == 0) {
                return ssl_verify_ok;
            }
        }
        NSLog(@"[swift-quic] 证书 SHA-256 fingerprint 不匹配");
        return ssl_verify_invalid;
    }
    NSMutableArray *certificates = [NSMutableArray array];
    for (size_t i = 0; i < sk_CRYPTO_BUFFER_num(chain); i++) {
        const CRYPTO_BUFFER *buffer = sk_CRYPTO_BUFFER_value(chain, i);
        CFDataRef data = CFDataCreate(NULL, CRYPTO_BUFFER_data(buffer),
                                      (CFIndex)CRYPTO_BUFFER_len(buffer));
        if (data == NULL) { return ssl_verify_invalid; }
        SecCertificateRef certificate = SecCertificateCreateWithData(NULL, data);
        CFRelease(data);
        if (certificate == NULL) { return ssl_verify_invalid; }
        [certificates addObject:(__bridge_transfer id)certificate];
    }
    // ECH 被服务端拒绝时，BoringSSL 会用 ECHConfig 里的 public name 完成一次
    // 恢复握手（这次握手只用于认证 retry configs，随后握手会以
    // SSL_R_ECH_REJECTED 失败）。恢复握手必须按 public name 验证证书，而不是
    // 真实 SNI，否则会拿真实名字去校验一张 public name 的证书。
    NSString *verifyName = _verifyHost.length > 0 ? _verifyHost : _serverName;
    const char *echName = NULL;
    size_t echNameLen = 0;
    SSL_get0_ech_name_override(ssl, &echName, &echNameLen);
    if (echName != NULL && echNameLen > 0) {
        NSString *override = [[NSString alloc] initWithBytes:echName
                                                      length:echNameLen
                                                    encoding:NSUTF8StringEncoding];
        if (override.length > 0) { verifyName = override; }
    }
    if (!_insecure && verifyName.length == 0) {
        return ssl_verify_invalid;
    }
    CFStringRef hostname = verifyName.length > 0
        ? (__bridge CFStringRef)verifyName : NULL;
    SecPolicyRef policy = SecPolicyCreateSSL(true, hostname);
    if (policy == NULL) { return ssl_verify_invalid; }
    SecTrustRef trust = NULL;
    OSStatus status = SecTrustCreateWithCertificates((__bridge CFArrayRef)certificates,
                                                     policy, &trust);
    CFRelease(policy);
    if (status != errSecSuccess || trust == NULL) { return ssl_verify_invalid; }
    CFErrorRef trustError = NULL;
    BOOL ok = SecTrustEvaluateWithError(trust, &trustError);
    if (!ok && trustError != NULL) {
        CFStringRef description = CFErrorCopyDescription(trustError);
        NSLog(@"[swift-quic] 证书校验失败：%@",
              description != NULL ? (__bridge NSString *)description : @"未知错误");
        if (description != NULL) { CFRelease(description); }
    }
    if (trustError != NULL) { CFRelease(trustError); }
    CFRelease(trust);
    return ok ? ssl_verify_ok : ssl_verify_invalid;
}

- (void)noteReadSecret:(NSData *)secret level:(NSInteger)level cipherID:(uint16_t)cipherID {
    _readSecrets[@(level)] = secret;
    if (cipherID != 0) { _cipherID = cipherID; }
    [self notifySecretsForLevel:level];
}

- (void)noteWriteSecret:(NSData *)secret level:(NSInteger)level cipherID:(uint16_t)cipherID {
    _writeSecrets[@(level)] = secret;
    if (level == 1) { _earlyDataOffered = YES; }
    if (cipherID != 0) { _cipherID = cipherID; }
    [self notifySecretsForLevel:level];
}

- (void)noteNewSession:(SSL_SESSION *)session {
    if (_sessionBlob == nil) {
        uint8_t *bytes = NULL;
        size_t length = 0;
        if (SSL_SESSION_to_bytes(session, &bytes, &length) == 1 && bytes != NULL) {
            _sessionBlob = [NSData dataWithBytes:bytes length:length];
            OPENSSL_free(bytes);
        }
    }
    QUICSessionBlock block = self.sessionHandler;
    if (block != nil && _sessionBlob != nil) {
        block(_sessionBlob);
    }
}

- (void)noteAlert:(uint8_t)alert {
    _alert = alert;
}

- (void)notifySecretsForLevel:(NSInteger)level {
    QUICSecretsBlock block = self.secretsHandler;
    if (block == nil) { return; }
    NSData *read = _readSecrets[@(level)];
    NSData *write = _writeSecrets[@(level)];
    if (read == nil && write == nil) { return; }
    block(level, read, write, _cipherID);
}

- (NSError *)handshakeError:(int)sslError {
    BOOL echRejected = NO;
    NSString *queue = QUICDrainErrorQueue(&echRejected);
    if (echRejected) {
        // 服务端拒绝 ECH：BoringSSL 已经用 public name 完成过一次恢复握手。
        // 不允许降级成明文 SNI 继续用，必须失败；retry configs 也只交给
        // 调用方诊断，不自动重试（与 TCP BoringTLS 的行为一致）。
        _echRejected = YES;
        const uint8_t *retry = NULL;
        size_t retryLen = 0;
        SSL_get0_ech_retry_configs(_ssl, &retry, &retryLen);
        if (retry != NULL && retryLen > 0) {
            _echRetryConfigs = [NSData dataWithBytes:retry length:retryLen];
        }
        NSString *hint = _echRetryConfigs != nil
            ? @"服务端提供了 retry configs（本实现不自动重试，需要更新 ech-opts.config）"
            : @"服务端未接受 ECH（没有 retry configs：服务端没配 ech-key，"
              @"或 ech-opts.config 与服务端密钥不匹配）";
        return QUICTLError([NSString stringWithFormat:@"ECH_REJECTED：%@%@", hint,
                            queue.length > 0
                                ? [NSString stringWithFormat:@"（%@）", queue] : @""]);
    }
    if (queue.length > 0) {
        return QUICTLError([NSString stringWithFormat:
            @"TLS 握手失败（SSL_get_error=%d，alert=%u）：%@",
            sslError, (unsigned)_alert, queue]);
    }
    return QUICTLError([NSString stringWithFormat:
        @"TLS 握手失败（SSL_get_error=%d，alert=%u）：%@",
        sslError, (unsigned)_alert, QUICLastError()]);
}

/// 握手进入「TLS 已完成」状态时的统一收尾：ECH 是否真的被接受、公钥 pin。
/// ECH 请求了但服务端没接受时不能继续（那就是静默降级成明文 SNI）。
- (BOOL)finishHandshakeWithError:(NSError **)error {
    _handshakeComplete = YES;
    if (_echRequested && SSL_ech_accepted(_ssl) != 1) {
        if (error != NULL) {
            *error = QUICTLError(@"ECH_REJECTED：服务端没有接受 ECH（握手不能继续）");
        }
        return NO;
    }
    return [self verifyPinnedPublicKeyWithError:error];
}

- (BOOL)checkHandshakeResult:(int)result error:(NSError **)error {
    // 0-RTT 时 SSL_do_handshake 会在客户端被允许发 early data 后提前返回 1，
    // 此时握手并未完成，不能把 _handshakeComplete 置为 YES。
    if (result == 1) {
        if (SSL_is_init_finished(_ssl)) {
            return [self finishHandshakeWithError:error];
        }
        return YES;
    }
    if (SSL_is_init_finished(_ssl)) {
        return [self finishHandshakeWithError:error];
    }
    int code = SSL_get_error(_ssl, result);
    switch (code) {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            return YES;
        case SSL_ERROR_EARLY_DATA_REJECTED: {
            // 不是致命错误：Swift 层会丢弃 0-RTT 数据，重置后继续握手。
            _earlyDataRejected = YES;
            QUICEarlyDataRejectedBlock block = self.earlyDataRejectedHandler;
            if (block != nil) { block(); }
            return YES;
        }
        case SSL_ERROR_SSL:
        case SSL_ERROR_SYSCALL:
        default: {
            if (error != NULL) { *error = [self handshakeError:code]; }
            return NO;
        }
    }
}

- (BOOL)verifyPinnedPublicKeyWithError:(NSError **)error {
    if (_pinnedServerPublicKey.length == 0 || _pinVerified) { return YES; }
    const STACK_OF(CRYPTO_BUFFER) *chain = SSL_get0_peer_certificates(_ssl);
    if (chain == NULL || sk_CRYPTO_BUFFER_num(chain) == 0) {
        if (error != NULL) { *error = QUICTLError(@"公钥 pin 校验失败：服务端没有证书"); }
        return NO;
    }
    const CRYPTO_BUFFER *buffer = sk_CRYPTO_BUFFER_value(chain, 0);
    const uint8_t *cursor = CRYPTO_BUFFER_data(buffer);
    X509 *leaf = d2i_X509(NULL, &cursor, (long)CRYPTO_BUFFER_len(buffer));
    if (leaf == NULL) {
        if (error != NULL) { *error = QUICTLError(@"公钥 pin 校验失败：leaf 证书解析失败"); }
        return NO;
    }
    X509_PUBKEY *publicKey = X509_get_X509_PUBKEY(leaf);
    int encodedLength = publicKey != NULL ? i2d_X509_PUBKEY(publicKey, NULL) : -1;
    if (encodedLength <= 0) {
        X509_free(leaf);
        if (error != NULL) { *error = QUICTLError(@"公钥 pin 校验失败：SPKI 编码失败"); }
        return NO;
    }
    NSMutableData *encoded = [NSMutableData dataWithLength:(NSUInteger)encodedLength];
    uint8_t *out = (uint8_t *)encoded.mutableBytes;
    if (i2d_X509_PUBKEY(publicKey, &out) != encodedLength) {
        X509_free(leaf);
        if (error != NULL) { *error = QUICTLError(@"公钥 pin 校验失败：SPKI 编码失败"); }
        return NO;
    }
    X509_free(leaf);
    if (![encoded isEqualToData:_pinnedServerPublicKey]) {
        if (error != NULL) {
            *error = QUICTLError(@"服务端公钥 pin 不匹配");
        }
        return NO;
    }
    _pinVerified = YES;
    return YES;
}

- (BOOL)startWithError:(NSError **)error {
    if (_closed) {
        if (error != NULL) { *error = QUICTLError(@"TLS 已关闭"); }
        return NO;
    }
    if (self.isHandshakeComplete) { return YES; }
    ERR_clear_error();
    int result = SSL_do_handshake(_ssl);
    return [self checkHandshakeResult:result error:error];
}

- (BOOL)provideHandshakeData:(NSData *)data level:(NSInteger)level error:(NSError **)error {
    if (_closed) {
        if (error != NULL) { *error = QUICTLError(@"TLS 已关闭"); }
        return NO;
    }
    ERR_clear_error();
    if (SSL_provide_quic_data(_ssl, (enum ssl_encryption_level_t)level,
                              (const uint8_t *)data.bytes, data.length) != 1) {
        return [self failWithError:error message:@"SSL_provide_quic_data 失败"];
    }
    if (!self.isHandshakeComplete) { return [self startWithError:error]; }
    return [self processPostHandshake:error];
}

- (BOOL)processPostHandshake:(NSError **)error {
    ERR_clear_error();
    if (SSL_process_quic_post_handshake(_ssl) != 1) {
        return [self failWithError:error message:@"处理 post-handshake 数据失败"];
    }
    return YES;
}

- (BOOL)isHandshakeComplete {
    return _handshakeComplete || SSL_is_init_finished(_ssl);
}

- (BOOL)isECHRequested { return _echRequested; }

- (BOOL)isECHAccepted {
    if (!self.isHandshakeComplete || !_echRequested || _ssl == NULL) { return NO; }
    return SSL_ech_accepted(_ssl) == 1;
}

- (NSData *)peerTransportParams {
    const uint8_t *params = NULL;
    size_t length = 0;
    SSL_get_peer_quic_transport_params(_ssl, &params, &length);
    if (params == NULL || length == 0) { return [NSData data]; }
    return [NSData dataWithBytes:params length:length];
}

- (NSString *)negotiatedALPN {
    const uint8_t *proto = NULL;
    unsigned int length = 0;
    SSL_get0_alpn_selected(_ssl, &proto, &length);
    if (proto == NULL || length == 0) { return @""; }
    return [[NSString alloc] initWithBytes:proto length:length
                                  encoding:NSUTF8StringEncoding] ?: @"";
}

- (uint16_t)cipherID {
    if (_cipherID != 0) { return _cipherID; }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(_ssl);
    return cipher != NULL ? SSL_CIPHER_get_protocol_id(cipher) : 0;
}

- (BOOL)resetEarlyDataReject:(NSError **)error {
    if (!_earlyDataRejected) {
        if (error != NULL) { *error = QUICTLError(@"没有待重置的 0-RTT 拒绝"); }
        return NO;
    }
    SSL_reset_early_data_reject(_ssl);
    _earlyDataRejected = NO;
    return YES;
}

- (NSData *)exportKeyingMaterialWithLabel:(NSData *)label
                                  context:(NSData *)context
                                   length:(NSUInteger)length {
    if (length == 0 || !self.isHandshakeComplete) { return nil; }
    NSMutableData *out = [NSMutableData dataWithLength:length];
    int usedContext = (context.length > 0) ? 1 : 0;
    int ok = SSL_export_keying_material(
        _ssl, (uint8_t *)out.mutableBytes, (size_t)length,
        (const char *)label.bytes, (size_t)label.length,
        context.length > 0 ? (const uint8_t *)context.bytes : NULL,
        (size_t)context.length, usedContext);
    if (ok != 1) { return nil; }
    return out;
}

- (NSData *)sessionBlob { return _sessionBlob; }
- (BOOL)isSessionReused { return SSL_session_reused(_ssl) == 1; }
- (BOOL)isEarlyDataCapableSession { return _earlyDataCapableSession; }
- (BOOL)isEarlyDataOffered { return _earlyDataOffered; }
- (BOOL)isEarlyDataAccepted { return SSL_early_data_accepted(_ssl) == 1; }
- (BOOL)isEarlyDataRejected { return _earlyDataRejected; }

@end
