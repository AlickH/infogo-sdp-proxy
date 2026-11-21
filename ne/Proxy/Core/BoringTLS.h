//
// BoringTLS.h
// 通用 TLS 客户端（BoringSSL + memory BIO）。
//
// 为什么需要它：Network.framework 的 TLS 只能选 sni/alpn/skip-verify，做不了
// mTLS（客户端证书）、ECH、证书 pinning，也改不了 ClientHello。这些修饰器
// 在 mihomo 里都是节点级 TLS 选项，必须在同一条 ClientHello 上生效。
//
// 分工：
//   - 本层只做 TLS 状态机（握手、加解密、证书校验）；字节收发由调用方通过
//     ProxyStream 驱动（见 Swift 的 BoringTLSStream）。不用 fd：代理拨号拿到
//     的是 NWConnection，不是 socket。
//   - 校验语义与 mihomo component/ca 对齐：
//       * 默认：系统信任链 + 主机名（DNS 用 SSL_set1_host，IP 用
//         X509_VERIFY_PARAM_set1_ip_asc）；
//       * fingerprint：SHA-256(证书 DER)，命中任意一张链上证书即通过；命中
//         非叶证书时以命中证书为信任根再验一次链（mihomo 同语义）；
//       * name-cert-verify：用显式名字对系统信任链验一次；
//       * skip-cert-verify：不验。
//   - ECH 配置由调用方给 base64 解码后的 ECHConfigList；本层只负责
//     SSL_set1_ech_config_list + 服务端是否接受的判定。ECH 被拒（服务端不
//     支持/密钥不匹配）时明确失败，不静默退回外层明文 ClientHello——那等于
//     把真实 SNI 暴露给中间人。
//
// 线程模型：调用方保证同一连接上的调用串行（BoringTLSStream 用内部串行队列
// 保证）。本类不加锁。
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const BoringTLSErrorDomain;

typedef NS_ERROR_ENUM(BoringTLSErrorDomain, BoringTLSErrorCode) {
    BoringTLSErrorConfig = 1,
    BoringTLSErrorHandshake,
    BoringTLSErrorCertificate,
    BoringTLSErrorECH,
    BoringTLSErrorRead,
    BoringTLSErrorWrite,
    BoringTLSErrorClosed,
};

/// 是否是「配置不合法」类错误（Swift 侧据此选 badConfig/transport）。
FOUNDATION_EXPORT BOOL BoringTLSIsConfigurationError(NSError * _Nullable error);

/// 非阻塞三态：与 MITMTLSServer 的 IOStatus 同构，调用方据此外层等 fd/流。
typedef NS_ENUM(NSInteger, BoringTLSStatus) {
    BoringTLSStatusOK = 0,
    BoringTLSStatusWantRead = 1,
    BoringTLSStatusWantWrite = 2,
    BoringTLSStatusClosed = 3,
    BoringTLSStatusError = 4,
};

/// TLS 修饰器参数。所有 PEM 文本 / 路径解析在 Swift 侧完成，本层只收 PEM 文本。
@interface BoringTLSOptions : NSObject

/// SNI 与主机名校验用的名字。IP 字面量时不发 SNI，改用 IP SAN 校验。
@property(nonatomic, copy) NSString *serverName;
@property(nonatomic) BOOL skipVerify;
@property(nonatomic, copy) NSArray<NSString *> *alpn;
/// 客户端证书（PEM，可含多张链证书）。
@property(nonatomic, copy, nullable) NSString *clientCertificatePEM;
/// 客户端私钥（PEM）。
@property(nonatomic, copy, nullable) NSString *clientPrivateKeyPEM;
/// 序列化 ECHConfigList（含 2 字节长度前缀），nil 表示不开 ECH。
@property(nonatomic, copy, nullable) NSData *echConfigList;
/// 规范化后的十六进制 SHA-256（无冒号、小写），空表示不 pin。
@property(nonatomic, copy, nullable) NSString *fingerprintHex;
/// 显式证书名字校验；为空时用 serverName。
@property(nonatomic, copy, nullable) NSString *nameCertVerify;
/// 自定义上游信任根（单张 DER 证书）。
///
/// 用于「上游是内网/自签证书」的场景：不跳过校验，而是显式信任指定根，
/// 链校验与主机名校验仍然照常做。MITM 的 `upstream-ca-path` 走这里。
@property(nonatomic, copy, nullable) NSData *rootCADER;
/// 强制 TLS 版本上限（@"1.2" / @"1.3"）。nil 表示库默认。
/// ShadowTLS v1 需要 TLS 1.2：mihomo 的 v1 中继靠 ChangeCipherSpec 判断
/// 握手结束，TLS 1.3 的加密 ClientHello 后续记录会让它直接报错。
@property(nonatomic, copy, nullable) NSString *maxTLSVersion;

@end

/// 一条 TLS 客户端会话。
@interface BoringTLSClient : NSObject

/// 建 SSL_CTX/SSL 并完成全部配置。参数不合法（PEM 解析失败、ECHConfigList
/// 畸形、fingerprint 长度不对等）在这里明确报错，不会推迟到握手。
- (nullable instancetype)initWithOptions:(BoringTLSOptions *)options
                                   error:(NSError **)error;

@property(nonatomic, readonly) BOOL handshakeComplete;
/// 服务端是否接受了 ECH。握手成功后才有意义。
@property(nonatomic, readonly) BOOL echAccepted;
@property(nonatomic, readonly, copy, nullable) NSString *negotiatedVersion;
@property(nonatomic, readonly, copy, nullable) NSString *negotiatedCipher;
@property(nonatomic, readonly, copy, nullable) NSString *peerSubject;
/// 协商出的 ALPN；没协商出时为 nil。
@property(nonatomic, readonly, copy, nullable) NSString *negotiatedALPN;

/// 推进握手。返回 OK 表示握手完成（并已通过证书/ECH 校验）。
- (BoringTLSStatus)handshake:(NSError **)error;

/// 把对端字节喂给 TLS。握手/读写返回 WantRead 时调用。
- (void)feedInput:(NSData *)data;

/// 取走待发送的 TLS 记录（可能为空）。每次 SSL 调用后都要取。
- (nullable NSData *)takeOutput;

/// 读明文。返回 OK 时 `data` 非空。
- (BoringTLSStatus)readMax:(NSUInteger)maxLength
                      data:(NSData * _Nullable * _Nonnull)data
                     error:(NSError **)error;

/// 写明文。返回 OK 时 `consumed` 为本次写出的字节数（可能小于 data.length）。
- (BoringTLSStatus)write:(NSData *)data
                consumed:(NSUInteger *)consumed
                   error:(NSError **)error;

/// 发 close_notify（半关闭写侧）。返回 OK 后须把 takeOutput 发完。
- (BoringTLSStatus)sendCloseNotify:(NSError **)error;

@end

NS_ASSUME_NONNULL_END
