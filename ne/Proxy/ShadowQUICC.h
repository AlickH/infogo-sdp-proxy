#import <Foundation/Foundation.h>

/// ShadowQuic（QUIC + JLS TLS）原生客户端。
///
/// 协议（spongebob888/shadowquic，与 mihomo transport/shadowquic 一致）：
/// 一条 QUIC 连接上开若干双向流，每条流首字节是命令（0x01 = TCP connect），
/// 后面跟 SOCKS5 地址；认证完全由 JLS 在 TLS ClientHello/ServerHello 的
/// random 字段里完成（不是 TLS 扩展，见 ShadowQUICC.mm 顶部的说明）。
///
/// 线程模型：所有 C 回调都在内部私有串行队列上执行；ObjC 方法可以从任意
/// 线程调用，内部会切到该队列。Swift 侧再把回调切回拨号队列。
NS_ASSUME_NONNULL_BEGIN

@class ShadowQuicStream;

FOUNDATION_EXPORT NSErrorDomain const SQCErrorDomain;

typedef NS_ENUM(NSInteger, SQCErrorCode) {
    /// 配置/参数非法（server、端口、ALPN 等）
    SQCErrorConfig = 1,
    /// 代理服务器域名解析失败
    SQCErrorResolve,
    /// UDP socket 创建/连接失败
    SQCErrorSocket,
    /// QUIC/TLS 握手超时
    SQCErrorHandshakeTimeout,
    /// QUIC/TLS 握手失败（含 JLS 认证失败）
    SQCErrorHandshake,
    /// 连接被对端或本端关闭
    SQCErrorConnectionClosed,
    /// 流被取消
    SQCErrorCanceled,
    /// 服务端重置了流
    SQCErrorStreamReset,
    /// 协议错误（地址格式等）
    SQCErrorProtocol,
};

typedef void (^SQCCompletion)(NSError * _Nullable error);
typedef void (^SQCReadCompletion)(NSData * _Nullable data, BOOL eof,
                                  NSError * _Nullable error);

/// 一条到 ShadowQuic 服务端的 QUIC 连接，可并发开多条流。
@interface ShadowQuicConnection : NSObject

/// host 是服务端域名或 IP；sni 为空时用 host（IP 字面量不发 SNI，与 Go 一致）。
/// alpn 是逗号分隔的列表，为空时用 "h3"。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSString *)alpn
                    username:(NSString *)username
                    password:(NSString *)password NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// 打开一条到 host:port 的双向流，并写入 command=0x01 + SOCKS5 地址。
/// 完成即表示请求已入队（与 mihomo 的 DialContext 语义一致，服务端不回 ack）。
/// completion 在内部队列上执行。
- (void)openStreamToHost:(NSString *)host
                    port:(uint16_t)port
              completion:(void (^)(ShadowQuicStream * _Nullable stream,
                                   NSError * _Nullable error))completion;

/// 打开 UDP ASSOCIATE 的控制流（command=0x04 + 0.0.0.0:0）。
/// 建好后由 Swift 侧在这条流上写「目标地址 + u16 id」。
- (void)openAssociation:(void (^)(ShadowQuicStream * _Nullable control,
                                  NSError * _Nullable error))completion;

/// 打开一条客户端→服务端的单向流，用于 UDP 数据（首 2 字节是目标 id）。
- (void)openUniStream:(void (^)(ShadowQuicStream * _Nullable stream,
                                NSError * _Nullable error))completion;

/// 服务端发起的单向流（每条 UDP 目标一条）。在内部队列上执行。
- (void)setUniStreamHandler:(void (^ _Nullable)(ShadowQuicStream *stream))handler;

/// 空闲 keep-alive 间隔（毫秒）；0 关闭。QUIC PING 由 ngtcp2 定时发送。
- (void)setKeepAliveInterval:(uint64_t)milliseconds;

/// 是否还能开新流（握手完成、连接未失效）。
@property (nonatomic, readonly) BOOL usable;

/// 彻底关闭连接，所有在途流收到错误。
- (void)cancel;

@end

/// 一条 ShadowQuic 双向流，对应 ProxyStream。
@interface ShadowQuicStream : NSObject

/// 串行调用；completion 在数据被 ngtcp2 接收（进入发送缓冲）后执行。
- (void)sendData:(NSData *)data completion:(SQCCompletion)completion;

/// 同一时刻只能有一个在途 receive；isDone 表示对端 EOF（半关闭）。
- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(SQCReadCompletion)completion;

/// 关闭写侧（发送 FIN），读侧继续。
- (void)finishSend;

/// 连接层失败（没有 pending receive 时也能通知到转发层）。
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);

/// 立即取消：给服务端发 RESET_STREAM，之后不再有回调。
- (void)cancel;

@end

NS_ASSUME_NONNULL_END
