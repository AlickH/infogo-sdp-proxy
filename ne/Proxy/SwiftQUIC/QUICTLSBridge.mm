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
#include <openssl/chacha.h>
#include <openssl/cipher.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/pool.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#import <Security/Security.h>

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
}

- (enum ssl_verify_result_t)verifyPeer:(SSL *)ssl outAlert:(uint8_t *)outAlert;
- (void)noteReadSecret:(NSData *)secret level:(NSInteger)level cipherID:(uint16_t)cipherID;
- (void)noteWriteSecret:(NSData *)secret level:(NSInteger)level cipherID:(uint16_t)cipherID;
- (void)notifySecretsForLevel:(NSInteger)level;
- (void)noteAlert:(uint8_t)alert;
- (void)noteNewSession:(SSL_SESSION *)session;
- (BOOL)failWithError:(NSError **)error message:(NSString *)message;
- (BOOL)checkHandshakeResult:(int)result error:(NSError **)error;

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
                              alpn:(NSArray<NSString *> *)alpn
                          insecure:(BOOL)insecure
                   transportParams:(NSData *)transportParams
                           session:(NSData *)session
                  enableEarlyData:(BOOL)enableEarlyData
                             error:(NSError **)error {
    self = [super init];
    if (self == nil) { return nil; }
    _serverName = [serverName copy] ?: @"";
    _insecure = insecure;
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
    if (_insecure) {
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_NONE, NULL);
    } else {
        SSL_CTX_set_custom_verify(_ctx, SSL_VERIFY_PEER, QUICCbVerify);
    }
    // 客户端会话缓存只用来接收 NewSessionTicket（由 sessionHandler 接管
    // 持久化），不依赖 BoringSSL 自己的内存缓存。
    SSL_CTX_set_session_cache_mode(_ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(_ctx, QUICCbNewSession);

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
    CFStringRef hostname = _serverName.length > 0
        ? (__bridge CFStringRef)_serverName : NULL;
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

- (BOOL)checkHandshakeResult:(int)result error:(NSError **)error {
    // 0-RTT 时 SSL_do_handshake 会在客户端被允许发 early data 后提前返回 1，
    // 此时握手并未完成，不能把 _handshakeComplete 置为 YES。
    if (result == 1) {
        if (SSL_is_init_finished(_ssl)) { _handshakeComplete = YES; }
        return YES;
    }
    if (SSL_is_init_finished(_ssl)) {
        _handshakeComplete = YES;
        return YES;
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
            NSString *message = [NSString stringWithFormat:
                @"TLS 握手失败（SSL_get_error=%d，alert=%u）：%@",
                code, (unsigned)_alert, QUICLastError()];
            if (error != NULL) { *error = QUICTLError(message); }
            return NO;
        }
    }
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
