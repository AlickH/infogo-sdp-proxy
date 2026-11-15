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
- (nullable instancetype)initWithServerName:(nullable NSString *)serverName
                                       alpn:(NSArray<NSString *> *)alpn
                                   insecure:(BOOL)insecure
                            transportParams:(NSData *)transportParams
                                    session:(nullable NSData *)session
                           enableEarlyData:(BOOL)enableEarlyData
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
