// SwiftQUIC 的 BoringSSL 桥。
//
// 这一层只做两件事：
//   1. 把 BoringSSL QUIC TLS（SSL_set_quic_method）包装成 ObjC 对象，让 Swift
//      提供 CRYPTO 数据、拿回握手密钥与待发送的握手数据；
//   2. 暴露 QUIC 需要的加密原语：HKDF、AEAD、头保护掩码、随机数。
//
// 头文件刻意不包含 <openssl/*.h>：Swift 侧只看到 NSData/整数，BoringSSL 的
// 类型全部留在 QUICTLSBridge.mm 里，避免污染桥接头（ne/bridge.h）。

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// AEAD 算法。数值与 TLS 1.3 cipher suite 一一对应，由 Swift 侧从 cipherID 映射。
typedef NS_ENUM(NSInteger, QUICCipher) {
    QUICCipherAES128GCM = 0,
    QUICCipherAES256GCM = 1,
    QUICCipherChaCha20Poly1305 = 2,
};

/// HKDF 哈希。
typedef NS_ENUM(NSInteger, QUICHash) {
    QUICHashSHA256 = 0,
    QUICHashSHA384 = 1,
};

FOUNDATION_EXPORT NSString * const QUICTLErrorDomain;

/// 密码学随机数（RAND_bytes）。
FOUNDATION_EXPORT NSData *QUICRandomBytes(NSUInteger length);

/// HKDF-Extract(hash, salt, ikm)。失败返回 nil。
FOUNDATION_EXPORT NSData * _Nullable QUICHKDFExtract(QUICHash hash, NSData *salt,
                                                     NSData *ikm);

/// HKDF-Expand(hash, prk, info, length)。失败返回 nil。
FOUNDATION_EXPORT NSData * _Nullable QUICHKDFExpand(QUICHash hash, NSData *prk,
                                                    NSData *info, NSUInteger length);

/// 单块 AES-ECB 加密（QUIC 头保护）。
FOUNDATION_EXPORT NSData * _Nullable QUICAESECBEncrypt(NSData *key, NSData *block);

/// ChaCha20 流加密（QUIC 头保护）。counter 是块计数器。
FOUNDATION_EXPORT NSData * _Nullable QUICChaCha20XOR(NSData *key, NSData *nonce,
                                                     uint32_t counter, NSData *input);

/// AEAD 加密，返回 ciphertext||tag。tag 固定 16 字节。
FOUNDATION_EXPORT NSData * _Nullable QUICAeadSeal(QUICCipher cipher, NSData *key,
                                                  NSData *nonce, NSData *aad,
                                                  NSData *plaintext);

/// AEAD 解密。认证失败返回 nil。
FOUNDATION_EXPORT NSData * _Nullable QUICAeadOpen(QUICCipher cipher, NSData *key,
                                                  NSData *nonce, NSData *aad,
                                                  NSData *ciphertext);

/// 预初始化的 QUIC 包保护上下文（复用 EVP_AEAD_CTX + AES_KEY + IV，零每包密钥展开与 NSData 桥接）。
typedef struct QUICProtectionCtx QUICProtectionCtx;
FOUNDATION_EXPORT QUICProtectionCtx * _Nullable QUICProtectionCreate(
    QUICCipher cipher,
    const uint8_t * _Nonnull key, size_t keyLen,
    const uint8_t * _Nonnull iv, size_t ivLen,
    const uint8_t * _Nonnull hpKey, size_t hpKeyLen);
FOUNDATION_EXPORT void QUICProtectionDestroy(QUICProtectionCtx * _Nullable ctx);
FOUNDATION_EXPORT int QUICProtectionOpen(
    const QUICProtectionCtx * _Nonnull ctx,
    uint64_t packetNumber,
    const uint8_t * _Nullable aad, size_t aadLen,
    const uint8_t * _Nonnull ciphertext, size_t ciphertextLen,
    uint8_t * _Nonnull outPlaintext, size_t * _Nonnull outLen);
FOUNDATION_EXPORT int QUICProtectionSeal(
    const QUICProtectionCtx * _Nonnull ctx,
    uint64_t packetNumber,
    const uint8_t * _Nullable aad, size_t aadLen,
    const uint8_t * _Nullable plaintext, size_t plaintextLen,
    uint8_t * _Nonnull outCiphertext, size_t * _Nonnull outLen);
FOUNDATION_EXPORT int QUICProtectionHeaderMask(
    const QUICProtectionCtx * _Nonnull ctx,
    const uint8_t * _Nonnull sample16,
    uint8_t * _Nonnull outMask5);

/// 批量非阻塞接收已连接 UDP socket 的数据报（macOS 上优先走 recvmsg_x 单次 syscall 收多包，
/// 不支持时自动退化为 recv 循环）。buf 为连续 slab（maxCount * stride 字节），返回实际包数。
FOUNDATION_EXPORT int QUICUDPRecvBatch(
    int fd,
    uint8_t * _Nonnull buf,
    size_t stride,
    uint32_t * _Nonnull outLens,
    int maxCount);

/// 批量非阻塞发送已连接 UDP socket 的数据报（macOS 上优先走 sendmsg_x 单次 syscall 发多包，
/// 单包直接走 send，不支持时自动退化为 send 循环）。返回实际发出包数。
FOUNDATION_EXPORT int QUICUDPSendBatch(
    int fd,
    const uint8_t * _Nonnull buf,
    size_t stride,
    const uint32_t * _Nonnull lens,
    int count);

/// AES-256-GCM，nonce 长度任意（ShadowQUIC JLS 直接拿 32 字节 SHA-256 当 nonce）。
/// 返回 ciphertext||tag；认证失败返回 nil。
FOUNDATION_EXPORT NSData * _Nullable QUICGCMSeal(NSData *key, NSData *nonce,
                                                 NSData *plaintext);
FOUNDATION_EXPORT NSData * _Nullable QUICGCMOpen(NSData *key, NSData *nonce,
                                                 NSData *ciphertext);

/// X25519：从 32 字节私钥算公钥；与对端 32 字节公钥算共享密钥。
FOUNDATION_EXPORT NSData * _Nullable QUICX25519PublicFromPrivate(NSData *privateKey);
FOUNDATION_EXPORT NSData * _Nullable QUICX25519SharedSecret(NSData *privateKey,
                                                            NSData *peerPublicKey);

/// 用 leaf 证书的公钥验证 TLS 1.3 CertificateVerify 签名。
/// algorithm 是 TLS SignatureScheme（0x0403/0x0804/0x0807 等）。
FOUNDATION_EXPORT BOOL QUICVerifyCertificateSignature(NSData *certificateDER,
                                                      NSData *signature,
                                                      NSData *content,
                                                      uint16_t algorithm,
                                                      NSError **error);

/// 证书链校验：DER 链先由 BoringSSL X509 解析，路径/信任由系统 SecTrust 判定
/// （BoringSSL 在 macOS 上没有可用的系统根证书库）。hostname 为 nil 时只校验链。
FOUNDATION_EXPORT BOOL QUICVerifyCertificateChain(NSArray<NSData *> *derChain,
                                                  NSString * _Nullable hostname,
                                                  NSError **error);

/// leaf 证书的 SubjectPublicKeyInfo（DER），用于公钥 pin。
FOUNDATION_EXPORT NSData * _Nullable QUICX509SubjectPublicKeyInfo(NSData *certificateDER);

typedef void (^QUICSecretsBlock)(NSInteger level, NSData * _Nullable readSecret,
                                 NSData * _Nullable writeSecret, uint16_t cipherID);
typedef void (^QUICHandshakeDataBlock)(NSInteger level, NSData *data);
typedef void (^QUICFlushBlock)(void);
typedef void (^QUICAlertBlock)(NSInteger level, uint8_t alert);
typedef void (^QUICSessionBlock)(NSData *sessionBlob);
typedef void (^QUICEarlyDataRejectedBlock)(void);

/// 一条 QUIC 客户端 TLS 握手。
///
/// 加密级别：0=Initial 1=0-RTT 2=Handshake 3=1-RTT（与 BoringSSL 的
/// ssl_encryption_level_t 一致）。所有方法必须在同一个串行队列上调用；
/// 回调在该队列同步执行。
@interface QUICTLSClient : NSObject

/// serverName 为 nil 时不发 SNI；alpn 不能为空。insecure 为 YES 时跳过证书校验。
/// session 是上一次连接通过 sessionHandler 拿到的 SSL_SESSION 序列化数据；
/// 传 nil 表示完整握手。enableEarlyData 为 YES 时会尝试 0-RTT。
/// 客户端证书（mTLS）有两种输入，二选一：
///   - clientCertificatePEM / clientPrivateKeyPEM：PEM 文本（certificate 可含
///     多张证书，leaf 在前）。节点配置 `certificate`/`private-key` 走这条；
///     与 BoringTLS（TCP）的 mTLS 语义一致。加密私钥明确拒绝，不猜密码。
///   - clientCertificateChain（leaf 在前的 DER 链）/ clientPrivateKey（SEC1
///     或 PKCS#8 DER）：已经做过 PEM 解码的调用方（例如 MASQUE 走的
///     SecIdentity）用这条。
/// 两组同时提供按配置错误处理。不提供客户端证书时不调用任何证书相关
/// SSL API，ClientHello 与实现 mTLS 之前逐字节一致。
/// pinnedServerPublicKey 非空时，握手完成后比对服务端 leaf 证书的
/// SubjectPublicKeyInfo（DER），不一致按握手失败处理。
/// echConfigList 是已解码的 ECHConfigList（含 2 字节长度前缀；mihomo 的
/// `ech-opts.config` base64 解码结果），nil 表示不开 ECH（ClientHello 与
/// 实现 ECH 之前逐字节一致）。开了 ECH 后 SSL_set_reject_unusable_ech_config
/// 会让「配置里没有本实现支持的 HPKE 套件」直接失败，而不是悄悄退回明文
/// ClientHello；服务端拒绝 ECH（SSL_R_ECH_REJECTED）同样按握手失败上报，
/// 绝不降级成明文 SNI 继续连接。
- (nullable instancetype)initWithServerName:(nullable NSString *)serverName
                                 verifyHost:(nullable NSString *)verifyHost
                                       alpn:(NSArray<NSString *> *)alpn
                                   insecure:(BOOL)insecure
                            transportParams:(NSData *)transportParams
                                    session:(nullable NSData *)session
                           enableEarlyData:(BOOL)enableEarlyData
                   clientCertificateChain:(NSArray<NSData *> *)clientCertificateChain
                           clientPrivateKey:(nullable NSData *)clientPrivateKey
                   clientCertificatePEM:(nullable NSString *)clientCertificatePEM
                       clientPrivateKeyPEM:(nullable NSString *)clientPrivateKeyPEM
                      pinnedServerPublicKey:(nullable NSData *)pinnedServerPublicKey
                    pinnedCertificateSHA256:(nullable NSString *)pinnedCertificateSHA256
                              echConfigList:(nullable NSData *)echConfigList
                                      error:(NSError **)error;

/// set_read_secret/set_write_secret 回调。某一侧尚未派生时传 nil。
@property (nonatomic, copy, nullable) QUICSecretsBlock secretsHandler;
/// add_handshake_data：某一级别待发送的 CRYPTO 数据（按调用顺序追加）。
@property (nonatomic, copy, nullable) QUICHandshakeDataBlock handshakeDataHandler;
/// flush_flight：当前 flight 结束，可以发包了。
@property (nonatomic, copy, nullable) QUICFlushBlock flushHandler;
/// send_alert：TLS alert。level 是出错所在级别。
@property (nonatomic, copy, nullable) QUICAlertBlock alertHandler;
/// NewSessionTicket（post-handshake CRYPTO）到达时回调，参数可直接持久化。
@property (nonatomic, copy, nullable) QUICSessionBlock sessionHandler;
/// 服务端拒绝 0-RTT。Swift 层此时应丢弃 0-RTT 包与发送状态，
/// 调用 resetEarlyDataReject: 后继续握手。
@property (nonatomic, copy, nullable) QUICEarlyDataRejectedBlock earlyDataRejectedHandler;

/// 驱动 handshake。YES 表示没有致命错误（WANT_READ 也是 YES）。
- (BOOL)startWithError:(NSError **)error;

/// 喂入某加密级别的 CRYPTO 数据，然后继续驱动 handshake。
- (BOOL)provideHandshakeData:(NSData *)data level:(NSInteger)level error:(NSError **)error;

/// 握手完成后处理 post-handshake 消息（NewSessionTicket 等）。
- (BOOL)processPostHandshake:(NSError **)error;

/// 0-RTT 被服务端拒绝后重置 TLS 状态，让握手继续完成。
- (BOOL)resetEarlyDataReject:(NSError **)error;

/// TLS keying material exporter（RFC 5705 / TLS 1.3）。TUIC v5 用它把
/// UUID 作为 label、口令作为 context 派生 32 字节 token。握手完成前返回 nil。
- (nullable NSData *)exportKeyingMaterialWithLabel:(NSData *)label
                                           context:(NSData *)context
                                            length:(NSUInteger)length;

/// 本次握手是否请求了 ECH（构造时传了非空 ECHConfigList）。
@property (nonatomic, readonly, getter=isECHRequested) BOOL echRequested;
/// 服务端是否接受了 ECH（BoringSSL SSL_ech_accepted）。只有握手成功且
/// echRequested 为 YES 时才可能为 YES。
@property (nonatomic, readonly, getter=isECHAccepted) BOOL echAccepted;
@property (nonatomic, readonly, getter=isHandshakeComplete) BOOL handshakeComplete;
@property (nonatomic, readonly) NSData *peerTransportParams;
@property (nonatomic, readonly) NSString *negotiatedALPN;
@property (nonatomic, readonly) uint16_t cipherID;
/// 最近一次 NewSessionTicket 的序列化结果；没有则为 nil。
@property (nonatomic, readonly, nullable) NSData *sessionBlob;
@property (nonatomic, readonly, getter=isSessionReused) BOOL sessionReused;
/// 传入的 session 是否支持 0-RTT。
@property (nonatomic, readonly, getter=isEarlyDataCapableSession) BOOL earlyDataCapableSession;
/// 本次握手是否真的提供了 0-RTT 密钥。
@property (nonatomic, readonly, getter=isEarlyDataOffered) BOOL earlyDataOffered;
@property (nonatomic, readonly, getter=isEarlyDataAccepted) BOOL earlyDataAccepted;
@property (nonatomic, readonly, getter=isEarlyDataRejected) BOOL earlyDataRejected;

@end

NS_ASSUME_NONNULL_END
