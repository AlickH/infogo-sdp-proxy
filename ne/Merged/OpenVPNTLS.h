#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// OpenVPN 控制通道的字节流接口。
///
/// OpenVPN 的 TLS 不跑在 socket 上，而是封装在它自己的可靠控制通道
/// （P_CONTROL_V1 + ACK/重传）里。BoringSSL 通过 memory BIO 读写，
/// `OVPNTLSClient` 调用这个协议把 BIO 里的字节交给控制通道，或从控制通道
/// 取回字节。实现方负责在 deadline 到达时返回 nil。
@protocol OVPNTLSIO <NSObject>

/// 读最多 max 字节；deadline 到返回 nil，通道关闭也返回 nil。
- (nullable NSData *)readTLS:(NSUInteger)max deadline:(NSDate *)deadline
    NS_SWIFT_NAME(readTLS(_:deadline:));

/// 把 TLS 记录写进控制通道。
- (BOOL)writeTLS:(NSData *)data error:(NSError **)error
    NS_SWIFT_NAME(writeTLS(_:));

/// 控制通道是否已关闭。
- (BOOL)isTLSClosed NS_SWIFT_NAME(isTLSClosed());

@end

typedef NS_ENUM(NSInteger, OVPNTLSReadStatus) {
    OVPNTLSReadStatusOK = 0,
    OVPNTLSReadStatusTimeout,
    OVPNTLSReadStatusClosed,
    OVPNTLSReadStatusError,
};

/// 一次 TLS 读取的结果：显式区分「超时」与「错误」，调用方不用靠 nil 猜。
@interface OVPNTLSReadResult : NSObject
@property (nonatomic, readonly) OVPNTLSReadStatus status;
@property (nonatomic, readonly, copy, nullable) NSData *data;
@property (nonatomic, readonly, copy, nullable) NSError *error;
- (instancetype)init NS_UNAVAILABLE;
@end

/// OpenVPN 控制通道上的 TLS 客户端（BoringSSL + 自定义 memory BIO）。
///
/// 证书校验：
/// - CA 只来自配置里的 `ca`，不走系统根证书（OpenVPN 用的通常是私有 CA）；
/// - `remote-cert-tls server|client` 要求对端证书带对应 EKU 和 keyUsage 扩展；
/// - `verify-x509-name` 支持 `subject`（默认）/ `name` / `name-prefix`。
///
/// 方法都只在控制线程上调用；握手/读写是阻塞的，deadline 到返回超时。
@interface OVPNTLSClient : NSObject

- (nullable instancetype)initWithIO:(id<OVPNTLSIO>)io
                              caPEM:(NSString *)caPEM
                         clientCert:(nullable NSString *)clientCertPEM
                          clientKey:(nullable NSString *)clientKeyPEM
                     minimumVersion:(nullable NSString *)minimumVersion
                      remoteCertTLS:(nullable NSString *)remoteCertTLS
                     verifyX509Name:(nullable NSString *)verifyX509Name
                 verifyX509NameType:(nullable NSString *)verifyX509NameType
                              error:(NSError **)error
    NS_SWIFT_NAME(init(io:caPEM:clientCert:clientKey:minimumVersion:remoteCertTLS:verifyX509Name:verifyX509NameType:));

/// 完成握手；失败抛 NSError。
- (BOOL)handshakeWithDeadline:(NSDate *)deadline error:(NSError **)error
    NS_SWIFT_NAME(handshake(deadline:));

/// 读明文。deadline 到返回 Timeout；通道关闭/协议错误返回对应 status。
- (OVPNTLSReadResult *)readMax:(NSUInteger)max deadline:(NSDate *)deadline;

/// 写明文。deadline 到抛超时；通道关闭/协议错误抛 NSError。
- (BOOL)write:(NSData *)data deadline:(NSDate *)deadline error:(NSError **)error
    NS_SWIFT_NAME(write(_:deadline:));

/// 标记关闭。不发送 close_notify：OpenVPN 重协商会直接丢弃旧 TLS 会话，
/// 而且关闭时控制通道可能已经不可用。
- (void)close;

#if defined(OVPN_TLS_SELFTEST)
/// 自检专用：发送 TLS 1.3 KeyUpdate，验证后握手记录不会进入 OpenVPN
/// 控制消息分类。生产构建不包含此方法。
- (BOOL)sendKeyUpdateForTesting:(NSError **)error
    NS_SWIFT_NAME(sendKeyUpdateForTesting());
#endif

@property (nonatomic, readonly, getter=isHandshakeComplete) BOOL handshakeComplete;
/// 例如 "TLSv1.3"。
@property (nonatomic, readonly, copy, nullable) NSString *negotiatedVersion;
/// 例如 "TLS_AES_256_GCM_SHA384"。
@property (nonatomic, readonly, copy, nullable) NSString *negotiatedCipher;
/// 服务端证书 subject（OpenVPN 的 X509_NAME_print_ex 格式）。
@property (nonatomic, readonly, copy, nullable) NSString *peerSubject;

@end

NS_ASSUME_NONNULL_END
