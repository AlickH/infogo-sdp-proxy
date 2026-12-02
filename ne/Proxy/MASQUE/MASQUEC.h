#import <Foundation/Foundation.h>
#import "MASQUEErrors.h"

/// MASQUE（HTTP/3 / HTTP/2）原生客户端。
///
/// ── 实现的形态 ────────────────────────────────────────────────────────────
///
/// 协议实现全部在 Swift：HTTP/3（`SwiftQUIC/QUICH3.swift`，构建在
/// SwiftQUIC 之上）+ QPACK，或 `network: h2` 的最小 HTTP/2 客户端
/// （`HTTP2Client.swift`）；TLS 由 BoringSSL 完成。本头文件是给 ObjC /
/// C++ 调用方的兼容接口。提供两种数据面：
///
/// 1. **TCP over HTTP/3 CONNECT（L4 模式）**：与 mihomo `network: h3-l4proxy`
///    完全一致——在 QUIC 上开一条双向流，发送普通 CONNECT（`:method=CONNECT`
///    + `:authority=目标`），2xx 之后请求流就是一条裸 TCP 字节管道。Cloudflare
///    的 `consumer-masque-proxy.cloudflareclient.com` 就是这种端点。
///
/// 2. **UDP over CONNECT-UDP（RFC 9298）**：扩展 CONNECT
///    （`:protocol=connect-udp`，`:path=/.well-known/masque/udp/<host>/<port>/`）
///    + `capsule-protocol: ?1`。UDP 载荷既可以用 DATAGRAM capsule
///    （RFC 9297，type 0x00）承载，也可以用 H3 Datagram 承载；本实现在
///    对端 SETTINGS 允许时优先用 H3 Datagram，否则用 capsule。
///
/// CONNECT-UDP 只能承载 UDP：RFC 9298 没有把 TCP 放进去。要承载 TCP 目标，
/// 标准做法就是上面的 CONNECT（L4 代理）或 CONNECT-IP + 用户态 IP 栈
/// （RFC 9484；本模块的 `openIPWithURI:` 提供 CONNECT-IP 请求流，
/// `MASQUEEngine` 负责上面的 IP 栈与 utun 转发）。
///
/// ── 认证 ──────────────────────────────────────────────────────────────────
///
/// 与 mihomo 的 masque 一致：`private-key` 是 base64 的 SEC1 EC 私钥，用作
/// TLS 客户端证书（自签、现生成）；`public-key` 是 base64 的 PKIX 服务端
/// 公钥，握手完成后与对端叶子证书的公钥比较（mihomo 的 WARP 做法）。
/// `skipCertVerify` 为 true 时两者都不校验，仅用于本地测试。
///
/// ── 线程模型 ──────────────────────────────────────────────────────────────
///
/// 所有回调都在内部串行队列上执行（每个连接一个）。ObjC 方法可以从任意
/// 线程调用，内部会切到该队列；completion / handler 也都在该队列上执行，
/// Swift 侧需要再切回自己的队列。
NS_ASSUME_NONNULL_BEGIN

@class MASQUEStream;
@class MASQUEUDPFlow;
@class MASQUEIPFlow;

typedef void (^MASQUECompletion)(NSError * _Nullable error);
typedef void (^MASQUEReadCompletion)(NSData * _Nullable data, BOOL eof,
                                     NSError * _Nullable error);

/// 一条到 MASQUE 服务端的 HTTP/3 连接，可并发开多条请求流。
@interface MASQUEConnection : NSObject

/// host 是服务端域名或 IP；sni 为空时用 host（IP 字面量不发 SNI）。
/// privateKey / publicKey 是 base64 DER；都为 nil 且 skipCertVerify=NO 时
/// 走系统信任链校验（仅自建服务端会遇到）。network 为空时 ALPN 固定 h3。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify;

/// network="h2" 时走 TLS + HTTP/2（与 mihomo 的 `network: h2` 一致）：
/// - CONNECT-IP：CONNECT + `cf-connect-proto: cf-connect-ip`，IP 包走
///   请求流的 DATAGRAM capsule（一条连接只承载一条流）；
/// - CONNECT-UDP：RFC 8441 扩展 CONNECT（`:protocol=connect-udp`）+
///   RFC 9298，每个目标一条流，载荷同样走 DATAGRAM capsule。服务端必须
///   在 SETTINGS 里开 ENABLE_CONNECT_PROTOCOL，否则 openUDP 明确失败。
/// 其余值仍走 HTTP/3。这个模式没有 L4 TCP 字节流，openTCP 会返回错误。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network;

/// 同上，另带 QUIC 连接选项（与 mihomo 的 congestion-controller / cwnd /
/// bbr-profile 对应）。无效组合（brutal 无速率、h2 下的 QUIC 选项等）在
/// 建连前明确失败；nil/0 表示用默认值。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network
           congestionControl:(nullable NSString *)congestionControl
                        cwnd:(NSInteger)cwnd
                  bbrProfile:(nullable NSString *)bbrProfile;

/// 支持 HTTP Proxy-Authorization Basic 认证（username / password）。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network
           congestionControl:(nullable NSString *)congestionControl
                        cwnd:(NSInteger)cwnd
                  bbrProfile:(nullable NSString *)bbrProfile
                    username:(nullable NSString *)username
                    password:(nullable NSString *)password;
- (instancetype)init NS_UNAVAILABLE;

/// 是否还能开新流（握手完成、连接未失效）。
@property (nonatomic, readonly) BOOL usable;

/// 打开一条到 host:port 的 HTTP/3 CONNECT 隧道（TCP 字节流）。
/// completion 在 HTTP/3 响应到达后执行：2xx 返回 stream，否则返回错误。
- (void)openTCPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(MASQUEStream * _Nullable stream,
                               NSError * _Nullable error))completion;

/// 打开一条到 host:port 的 CONNECT-UDP 隧道（UDP 数据报）。
///
/// HTTP/3 与 HTTP/2 两种传输都支持；h2 下每个目标一条请求流，可以先
/// 并发开多条。HTTP/3 优先用 H3 Datagram，h2 一律用 DATAGRAM capsule。
- (void)openUDPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(MASQUEUDPFlow * _Nullable flow,
                               NSError * _Nullable error))completion;

/// 打开一条 CONNECT-IP 隧道（RFC 9484，L3）。uri 是请求的目标 URI
/// （mihomo 默认 https://cloudflareaccess.com），决定 :scheme/:authority/:path。
- (void)openIPWithURI:(NSString *)uri
           completion:(void (^)(MASQUEIPFlow * _Nullable flow,
                               NSError * _Nullable error))completion;

/// 当前 QUIC 连接的平滑 RTT（毫秒；未就绪返回 0）。completion 在内部队列执行。
- (void)getRTTMilliseconds:(void (^)(double milliseconds))completion;

/// 彻底关闭连接，所有在途流收到错误。
- (void)cancel;

@end

/// 一条 HTTP/3 CONNECT 隧道（TCP 字节流），对应 ProxyStream。
@interface MASQUEStream : NSObject

/// 串行调用；completion 在数据进入发送缓冲后执行。
- (void)sendData:(NSData *)data completion:(MASQUECompletion)completion;

/// 同一时刻只能有一个在途 receive；eof 表示对端 EOF（半关闭）。
- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(MASQUEReadCompletion)completion;

/// 关闭写侧（发送 FIN），读侧继续。
- (void)finishSend;

/// 连接层失败（没有 pending receive 时也能通知到转发层）。
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);

/// 立即取消：给服务端发 RESET_STREAM/STOP_SENDING，之后不再有回调。
- (void)cancel;

@end

/// 一条 CONNECT-UDP 隧道。每个目标 host:port 一条请求流。
@interface MASQUEUDPFlow : NSObject

/// 发送一个 UDP 载荷。未收到 2xx 前会先排队；完成后返回 nil。
- (void)sendPayload:(NSData *)payload completion:(MASQUECompletion)completion;

/// 收到一个 UDP 载荷时回调（内部队列）。可先设置 handler 再发送，
/// 也可以在 2xx 之后设置——此前到达的载荷会暂存。
@property (nonatomic, copy, nullable) void (^receiveHandler)(NSData *payload);

/// 连接层失败；之后不会再有 receiveHandler 回调。
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);

/// 立即取消请求流。
- (void)cancel;

@end

/// 一条 CONNECT-IP 隧道（RFC 9484）。IP 包用 HTTP Datagram 承载：
/// Context ID=0(varint) + 完整 IP 包；capsule 只用于地址/路由配置。
@interface MASQUEIPFlow : NSObject

/// 当前 QUIC 路径能承载的最大 IP 包（字节，已扣掉 QSID/Context ID/AEAD
/// 开销）。未就绪时返回 1200。引擎按 min(mtu, 这个值) 分片。
@property (nonatomic, readonly) NSUInteger maxPacketSize;

/// 发送一个完整 IP 包（IPv4 或 IPv6）。
- (void)sendPacket:(NSData *)packet completion:(MASQUECompletion)completion;

/// 批量发送多个完整 IP 包（配合底层 sendmsg_x 单次批量入队发送）。
- (void)sendPackets:(NSArray<NSData *> *)packets;

/// 收到一个完整 IP 包（Context ID=0）时回调（内部队列）。
@property (nonatomic, copy, nullable) void (^packetHandler)(NSData *packet);

/// ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT 更新时回调（内部队列）。
/// addresses / routes 都是 CIDR 字符串；routes 已把 start/end 区间
/// 展开成前缀列表（RFC 9484 的 ROUTE_ADVERTISEMENT 是区间表示）。
/// addressesAssigned / routesAdvertised 表示这次回调里对应字段是否真的收到过
/// 服务端 capsule：空列表 + NO 表示「还没收到」，空列表 + YES 表示「全部撤销」。
@property (nonatomic, copy, nullable) void (^configurationHandler)(
    NSArray<NSString *> *addresses, NSArray<NSString *> *routes,
    BOOL addressesAssigned, BOOL routesAdvertised);

/// 连接层失败；之后不会再有 packetHandler / configurationHandler 回调。
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);

/// 立即取消请求流。
- (void)cancel;

@end

NS_ASSUME_NONNULL_END
