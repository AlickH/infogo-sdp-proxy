#import <Foundation/Foundation.h>

/// Hysteria2 / Hysteria v1 的 QUIC 客户端（ngtcp2 + nghttp3 + BoringSSL）。
///
/// 与 ShadowQuic / MASQUE 共用 Vendor/SDPTransport 里的传输库，但协议层不同：
///
///   - Hysteria2：QUIC/TLS1.3（ALPN h3）上先用 HTTP/3 POST
///     https://hysteria/auth 认证（Hysteria-Auth / Hysteria-CC-RX /
///     Hysteria-Padding 头），认证通过后：
///       * TCP：每条连接一条 QUIC 双向流，首帧 TCPRequest（varint 0x401 +
///         地址 + padding），服务端回 TCPResponse；
///       * UDP：QUIC DATAGRAM，载荷是 udpMessage（sessionID/packetID/
///         fragID/fragCount/地址/数据），大包按 1200 字节分片；
///       * 混淆：salamander（BLAKE2b-256(PSK||salt) XOR，salt 前导）
///         或 gecko（在 salamander 之上把 QUIC 长头包随机分片 + padding）；
///       * 端口跳跃：定时换一个 UDP 本地端口并向另一个服务端端口做 QUIC
///         连接迁移（ngtcp2 immediate migration）。
///
///   - Hysteria v1：QUIC/TLS1.3（ALPN hysteria）上第一条双向流做 version=3
///     认证与速率协商；每条 TCP 一条双向流（clientRequest / serverResponse）；
///     UDP 先开一条双向流拿 sessionID，载荷走 QUIC DATAGRAM 的 udpMessage。
///
/// 线程模型：所有 ngtcp2/nghttp3 操作都在内部串行队列上；ObjC 方法可从任意
/// 线程调用，回调默认在内部队列上，Swift 侧再切回拨号队列。
/// `receiveWithAddress:` 是阻塞调用，**不能**从回调里调用。
NS_ASSUME_NONNULL_BEGIN

@class HQStream;
@class Hysteria2UDPSession;
@class Hysteria1UDPSession;

FOUNDATION_EXPORT NSErrorDomain const HQErrorDomain;

typedef NS_ENUM(NSInteger, HQErrorCode) {
    HQErrorConfig = 1,
    HQErrorResolve,
    HQErrorSocket,
    HQErrorHandshakeTimeout,
    HQErrorHandshake,
    HQErrorAuthentication,
    HQErrorProtocol,
    HQErrorConnectionClosed,
    HQErrorCanceled,
    HQErrorStreamReset,
    HQErrorUnsupported,
};

typedef void (^HQCompletion)(NSError * _Nullable error);
typedef void (^HQReadCompletion)(NSData * _Nullable data, BOOL eof,
                                 NSError * _Nullable error);

/// 一条 Hysteria 双向流，对应 ProxyStream。
@interface HQStream : NSObject
- (void)sendData:(NSData *)data completion:(HQCompletion)completion;
- (void)receiveMaximumLength:(NSUInteger)length completion:(HQReadCompletion)completion;
- (void)finishSend;
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);
- (void)cancel;
@end

// MARK: - Hysteria2

@interface Hysteria2Client : NSObject

/// downBps/upBps 为 bytes/s；0 表示未知。
///
/// downBps 写进 Hysteria-CC-RX，让服务端按该速率做 Brutal 发送；upBps 本应
/// 用于本端 Brutal 发送，但 ngtcp2 没有 Brutal 实现，这里只用 BBR v2。
/// ports 是端口跳跃的服务端端口列表（nil/空表示不跳跃）；hopSeconds 最小 5。
- (instancetype)initWithServer:(NSString *)server
                          port:(uint16_t)port
                           sni:(nullable NSString *)sni
                      insecure:(BOOL)insecure
                          auth:(NSString *)auth
                       downBps:(uint64_t)downBps
                         upBps:(uint64_t)upBps
                      obfsType:(nullable NSString *)obfsType
                  obfsPassword:(nullable NSString *)obfsPassword
                      geckoMin:(NSInteger)geckoMin
                      geckoMax:(NSInteger)geckoMax
                         ports:(nullable NSArray<NSNumber *> *)ports
                    hopSeconds:(double)hopSeconds NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// 建立 QUIC 连接并完成 HTTP/3 认证。completion 在内部队列上执行。
/// 重复调用：已就绪会立即回调；失败后调用会返回同一个错误。
- (void)connectWithCompletion:(HQCompletion)completion;

/// 打开一条 TCP 流：写 Hysteria2 TCPRequest，等 TCPResponse 后回调。
- (void)openStreamToHost:(NSString *)host
                    port:(uint16_t)port
              completion:(void (^)(HQStream * _Nullable stream,
                                   NSError * _Nullable error))completion;

/// 新建一个 UDP 会话（QUIC DATAGRAM）。服务端未启用 UDP 时回调错误。
- (void)createUDPSessionWithCompletion:(void (^)(Hysteria2UDPSession * _Nullable session,
                                                 NSError * _Nullable error))completion;

@property (nonatomic, readonly) BOOL udpEnabled;
@property (nonatomic, readonly) BOOL usable;
- (void)cancel;

@end

/// Hysteria2 UDP 会话：发送 udpMessage、阻塞读取一个响应。
@interface Hysteria2UDPSession : NSObject
- (void)sendData:(NSData *)data host:(NSString *)host port:(uint16_t)port
      completion:(HQCompletion)completion;
/// 阻塞直到收到一条完整消息或会话关闭；关闭返回 nil。
- (nullable NSData *)receiveWithAddress:(NSString * _Nullable * _Nullable)address
    NS_SWIFT_NAME(receiveBlocking(address:));
- (void)close;
@end

// MARK: - Hysteria v1

@interface Hysteria1Client : NSObject

/// auth 是已解码的认证字节（base64 或明文）。
/// alpn 为空时用 "hysteria"。
///
/// obfsType: nil/"" = 不混淆；"xplus" = 16 字节 salt + SHA256 XOR；
/// "wechat" = 13 字节 wechat 视频通话头（obfsPassword 非空时头之后再做
/// XPlus）。
/// ports 是端口跳跃的目标端口列表（nil/空表示不跳跃）；hopSeconds 为 0
/// 时用 v1 默认值 10 秒。
- (instancetype)initWithServer:(NSString *)server
                          port:(uint16_t)port
                           sni:(nullable NSString *)sni
                      insecure:(BOOL)insecure
                          auth:(NSData *)auth
                         upBps:(uint64_t)upBps
                       downBps:(uint64_t)downBps
                          alpn:(nullable NSArray<NSString *> *)alpn
                      fastOpen:(BOOL)fastOpen
                    disableMTU:(BOOL)disableMTU
                      obfsType:(nullable NSString *)obfsType
                  obfsPassword:(nullable NSString *)obfsPassword
                         ports:(nullable NSArray<NSNumber *> *)ports
                    hopSeconds:(double)hopSeconds NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

- (void)connectWithCompletion:(HQCompletion)completion;
- (void)openStreamToHost:(NSString *)host
                    port:(uint16_t)port
              completion:(void (^)(HQStream * _Nullable stream,
                                   NSError * _Nullable error))completion;
- (void)createUDPSessionWithCompletion:(void (^)(Hysteria1UDPSession * _Nullable session,
                                                 NSError * _Nullable error))completion;
@property (nonatomic, readonly) BOOL usable;
- (void)cancel;

@end

// MARK: - 包连接层混淆（给 SwiftQUIC 的 QUICPacketTransform 复用）

/// Hysteria2 的 salamander / gecko。作用在完整 UDP 包上，QUIC 层无感知：
/// 发送时 wrapOutgoing 可能把一个 QUIC 包拆成多个线上包（gecko），
/// 接收时 unwrapIncoming 每次吃一个线上包，分片未齐时返回 nil。
@interface HQObfsCodec : NSObject
/// type: "salamander" / "gecko"；password 为 obfs-password。
- (nullable instancetype)initWithType:(NSString *)type
                            password:(NSString *)password
                           minPacket:(NSInteger)minPacket
                           maxPacket:(NSInteger)maxPacket NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;
- (NSArray<NSData *> *)wrapOutgoing:(NSData *)packet;
- (nullable NSData *)unwrapIncoming:(NSData *)packet;
@end

@interface Hysteria1UDPSession : NSObject
- (void)sendData:(NSData *)data host:(NSString *)host port:(uint16_t)port
      completion:(HQCompletion)completion;
- (nullable NSData *)receiveWithAddress:(NSString * _Nullable * _Nullable)address
    NS_SWIFT_NAME(receiveBlocking(address:));
- (void)close;
@end

NS_ASSUME_NONNULL_END
