// HTTP/2 的 TLS 传输（BoringSSL + TCP）。
//
// MASQUE 的 `network: h2` 需要和 HTTP/3 相同的认证语义：
//   - 客户端用 `private-key`（SEC1/PKCS8 EC 私钥）现场签一张自签证书；
//   - 用 `public-key`（PKIX DER）pin 服务端叶子证书的公钥；
//   - ALPN 固定 h2。
//
// 这一层只做 TCP + TLS 的字节流和证书策略；HTTP/2 帧、HPACK 与 CONNECT
// 语义在 Swift 的 HTTP2Client 里。所有回调都在传入的串行队列上执行。

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const HTTP2TLSErrorDomain;

/// 从 EC 私钥（SEC1/PKCS8 DER）生成自签客户端证书（DER）。
/// 失败返回 nil 并写入 error。
FOUNDATION_EXPORT NSData * _Nullable HTTP2TLSCreateClientCertificate(
    NSData *privateKeyDER, NSError * _Nullable * _Nullable error);

/// 一条已完成 TCP 连接、可按需发起 TLS 的流。`start` 之后才会握手。
@interface HTTP2TLSStream : NSObject

/// sni 为空表示不发 SNI。skipVerify 为 YES 时不校验证书链；
/// pinnedServerKeyDER 非空时跳过链校验，但在握手后比对叶子证书公钥
/// （与 mihomo 的 WARP 做法一致）。调用方必须保证 privateKey 与
/// certificate 匹配。
- (instancetype)initWithHost:(NSString *)host
                                 port:(uint16_t)port
                                  sni:(nullable NSString *)sni
                        privateKeyDER:(nullable NSData *)privateKeyDER
                      certificateDER:(nullable NSData *)certificateDER
                 pinnedServerKeyDER:(nullable NSData *)pinnedServerKeyDER
                           skipVerify:(BOOL)skipVerify
                     allowMissingALPN:(BOOL)allowMissingALPN
                                queue:(dispatch_queue_t)queue;

/// allowMissingALPN：服务端未协商 ALPN 是否按 HTTP/2 继续。
/// 默认 NO（行为/错误文案与实现该参数前一致）。YES 只给 TrustTunnel 用：
/// mihomo 的 trusttunnel inbound 用 Go net/http 强制 h2，但服务端
/// tls.Config.NextProtos 为空、不协商 ALPN；官方 trusttunnel endpoint 会协商
/// h2。允许缺失时仍要求「若服务端显式协商了非 h2，就明确失败」。

@property (nonatomic, readonly) double handshakeMilliseconds;
@property (nonatomic, copy, nullable) void (^handshakeHandler)(NSError * _Nullable error);
@property (nonatomic, copy, nullable) void (^dataHandler)(NSData *data);
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);

- (void)start;
/// 数据进入发送缓冲即回调 nil（不表示对端已收到）。
- (void)writeData:(NSData *)data
       completion:(void (^ _Nullable)(NSError * _Nullable error))completion;
/// 本地关闭，不再触发回调。
- (void)close;

@end

NS_ASSUME_NONNULL_END
