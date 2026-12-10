#import <Foundation/Foundation.h>

/// VLESS REALITY 的外层传输：自己实现的 TLS 1.3 客户端 + REALITY 认证。
///
/// **为什么不用 BoringSSL 的 SSL 状态机**：REALITY 认证要求客户端知道
/// ClientHello 里 key_share 的**私钥**（AuthKey = X25519(客户端临时私钥,
/// 服务端静态公钥)），BoringSSL 的 SSL 对象内部生成并持有该私钥、不对外暴露，
/// 也不允许注入自定义 key_share（只有 set1_group_ids / set1_client_key_shares，
/// 都只选组不注入密钥）。uTLS 之所以能做，是它自己构造 ClientHello。
///
/// 所以这里按 uTLS 的思路自己实现 TLS 1.3 客户端（握手 + 记录层），
/// BoringSSL 只提供密码学原语（X25519 / HKDF / AES-GCM / SHA / HMAC / X509 /
/// Ed25519 验签）。与 xray-core `transport/internet/reality/reality.go` 对齐：
///
///   - session_id = 32 字节：版本(3) + 保留(1) + BE 时间(4) + shortId(≤8)
///   - AuthKey = HKDF-SHA256(salt=random[:20], ikm=X25519(私钥, 服务端公钥),
///                          info="REALITY")[:32]
///   - AAD = 整个 ClientHello（session_id 位置清零），nonce = random[20:32]，
///     AES-256-GCM 加密 session_id[:16] → 16 字节密文 + 16 字节 tag
///   - 服务端临时证书：叶证书公钥必须是 Ed25519，且 certificate.signature
///     == HMAC-SHA512(AuthKey, 公钥 32 字节)。不匹配说明拿的是真网站证书
///     （认证失败/被重放），必须断开。
///
/// 指纹：Chrome 形态（GREASE、对应 cipher suites / 扩展顺序 / 曲线 / 签名算法、
/// ALPN h2+http/1.1）。**故意不带 X25519MLKEM768**：带上就得实现 ML-KEM 混合
/// 密钥交换，否则新版服务端会走 HelloRetryRequest；见 RealityTLS.mm 顶部说明。
///
/// vision（xtls-rprx-vision）的 "Direct" 切换会让服务端**跳过外层 TLS**、
/// 直接在 TCP 上写内层 TLS 记录。因此本类提供 switchToRawRead/TakeLeftover 与
/// switchToRawWrite：切到裸 TCP，并把外层 TLS 里已解密未读走、以及 socket 里
/// 已读入未消费的字节一并交回，保证字节流不断裂。
NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const RTLErrorDomain;

typedef NS_ENUM(NSInteger, RTLErrorCode) {
    /// 参数非法（公钥长度、SNI、ALPN 等）
    RTLErrorConfig = 1,
    /// 域名解析失败
    RTLErrorResolve,
    /// TCP 建连/收发失败
    RTLErrorSocket,
    /// TLS 握手超时
    RTLErrorHandshakeTimeout,
    /// TLS 握手失败（含服务端 flight 校验、Finished 校验）
    RTLErrorHandshake,
    /// REALITY 认证失败：拿到的是真证书（可能是中间人或被重放）
    RTLErrorRealityAuth,
    /// 连接被对端关闭
    RTLErrorConnectionClosed,
    /// 本端取消
    RTLErrorCanceled,
    /// 协议错误（记录越界、非预期消息）
    RTLErrorProtocol,
    /// JLS 认证失败：ServerHello.random 解不开（密码错、SNI 不匹配或对端不是 JLS）
    RTLErrorJlsAuth,
};

typedef void (^RTLCompletion)(NSError * _Nullable error);
typedef void (^RTLReadCompletion)(NSData * _Nullable data, BOOL eof,
                                  NSError * _Nullable error);

/// 一条到 REALITY 服务端的 TLS 1.3 连接。构造即开始建连与握手。
///
/// 线程模型：所有 C++ 状态都在内部私有串行队列上；ObjC 方法可从任意线程调用。
/// `sendData` 在握手完成前会排队（VLESS 请求头必须在握手之后发）。
@interface RealityTLSStream : NSObject

/// 注入默认物理出口网卡索引提供者（由 MergedProvider 注入 `PhysicalPath.shared.index`）。
/// 对公网目标自动绑定 `IP_BOUND_IF` / `IPV6_BOUND_IF`，避免 TUN 模式下回环进 `utun`。
+ (void)setDefaultPhysicalInterfaceProvider:(uint32_t (^ _Nullable)(void))provider;

/// publicKey：服务端 REALITY 公钥（32 字节，配置里的 base64url 解出来的）。
/// shortId：0~8 字节（配置里的 hex）。
/// alpn：为空时用 Chrome 的 ["h2", "http/1.1"]。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                   publicKey:(NSData *)publicKey
                     shortId:(nullable NSData *)shortId
                        alpn:(nullable NSArray<NSString *> *)alpn NS_DESIGNATED_INITIALIZER;

/// 同上，显式控制是否在 ClientHello 里带 X25519MLKEM768 混合 key_share：
/// YES（默认入口即此语义）走 chrome-133 形态；NO 回退旧形态（仅 X25519），
/// 供对老版本 REALITY 服务端认证失败后的单次回退使用。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                   publicKey:(NSData *)publicKey
                     shortId:(nullable NSData *)shortId
                        alpn:(nullable NSArray<NSString *> *)alpn
        preferHybridKeyShare:(BOOL)preferHybridKeyShare
    NS_SWIFT_NAME(init(host:port:sni:publicKey:shortId:alpn:preferHybridKeyShare:));

/// 在一条**已经建立好**的双向字节流上跑 REALITY 握手（链式拨号 /
/// underlying-proxy：REALITY 跑在任意 `ProxyStream` 之上）。
///
/// 与上面的 host/port 初始化器的唯一区别是**不做域名解析与 TCP 建连**：
/// 调用方（Swift 侧 RealityOverStream）用 socketpair 准备一条字节管道，
/// 把一端 fd 交给本对象，另一端和前置 `ProxyStream` 对接。引擎看到的仍然
/// 是一条普通 fd 上的字节流，TLS 记录层、REALITY 认证、vision 的 raw 切换
/// 全部走同一条代码路径——本类里没有「链式」这个分支概念。
///
/// fd 的所有权转移给本对象：cancel / 失败 / 析构时关闭。调用方必须保证
/// fd 是一个已连接、双向的流式套接字（SOCK_STREAM）。
- (instancetype)initWithConnectedFD:(int)connectedFD
                                sni:(nullable NSString *)sni
                          publicKey:(NSData *)publicKey
                            shortId:(nullable NSData *)shortId
                               alpn:(nullable NSArray<NSString *> *)alpn
    NS_DESIGNATED_INITIALIZER
    NS_SWIFT_NAME(init(connectedFD:sni:publicKey:shortId:alpn:));

/// ShadowTLS v3 用的普通 TLS 1.3 握手模式：不跑 REALITY 认证，
/// 生成自定义 session_id，握手后可用 switchToRaw* 取裸 socket。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
             shadowTLSPassword:(NSString *)password
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify
    NS_SWIFT_NAME(init(host:port:sni:shadowPassword:alpn:skipVerify:))
    NS_DESIGNATED_INITIALIZER;

/// 通用 TLS 1.3 客户端（`client-fingerprint: chrome` 的落地点）。
///
/// 与 ShadowTLS 的 plain 模式共用同一条「自建 ClientHello + 自算 key schedule」
/// 的 TLS 1.3 握手路径，区别只有两处：
///   - ClientHello 补齐 Chrome 120 的完整形态：uTLS `HelloChrome_120` 的扩展
///     声明顺序，加上 encrypted_client_hello GREASE（0xfe0d）与 BoringSSL
///     padding（0x0015），JA3 字段与 Go uTLS 参考一致；
///   - 握手完成后**保留 TLS 记录层**（等同普通 TLS 连接），不像 ShadowTLS /
///     Restls 那样切裸字节流，业务数据正常加解密。
///
/// 证书校验与 ShadowTLS 普通模式相同：skipVerify=false 时用系统信任链 +
/// SNI 主机名验证，true 时不验；TLS Finished 始终逐字节校验。
/// 本初始化器不参与 REALITY 认证：调用方必须已确认节点不是 REALITY /
/// ShadowTLS / Restls / JLS（这些各自有自己的 TLS 层）。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify
    NS_DESIGNATED_INITIALIZER;

/// Restls 客户端用的普通 TLS 1.3 握手模式（mihomo `restls-opts`）。
///
/// 与 ShadowTLS 的 plain 模式共用同一条「自建 ClientHello + 自己算 key schedule」
/// 的握手路径，只把三处协议差异做成可选回调（REALITY / ShadowTLS 不设置这些
/// 回调时行为与原来逐字节一致）：
///
///   - `sessionIdProvider`：握手前用最终 ClientHello（含 4 字节握手头）和
///     ClientHello.random 换 32 字节 session_id。Restls 的客户端认证就是
///     session_id = BLAKE3(密码派生密钥, key_share 列表)[:16]；返回值会写回
///     ClientHello 的 session_id 字段，并且 transcript 用的是写回后的字节，
///     与实际发送一致。返回值长度不是 32 时握手明确失败。
///   - `maskProvider`：握手期间收到的**第一条服务端加密记录**（applicationData
///     记录）的密文会被 XOR 上它返回的前 16 字节（Restls 服务端用密码对
///     ServerHello.random 做 BLAKE3 得到同一 mask）。回调参数是 ServerHello.random。
///   - `finishedObserver`：client Finished 记录的**线上原始字节**（5 字节记录头 +
///     密文）。Restls 第一条应用数据记录的 HMAC 要把它算进去。只读，不改变发送字节。
///
/// 握手完成后自动切到裸字节流（与 ShadowTLS v3 相同），调用方在该字节流上
/// 自己跑 Restls 记录层。三个回调都必填，在内部串行队列上执行。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify
      restlsSessionIdProvider:(NSData * (^)(NSData *clientHello, NSData *helloRandom))sessionIdProvider
    restlsFirstRecordMaskProvider:(NSData * (^)(NSData *serverRandom))maskProvider
        restlsClientFinishedObserver:(void (^)(NSData *clientFinishedRecord))finishedObserver
    NS_DESIGNATED_INITIALIZER
    NS_SWIFT_NAME(init(host:port:sni:alpn:skipVerify:restlsSessionId:restlsFirstRecordMask:restlsClientFinished:));

/// JLS 客户端（mihomo `jls-opts`）用的普通 TLS 1.3 握手模式。
///
/// JLS 与 ShadowTLS / Restls 一样是「TLS 层协议」：复用同一条自建 ClientHello
/// + 自算 key schedule 的 plain 握手路径，只把两处协议差异做成必填回调
/// （REALITY / ShadowTLS / Restls 不设置这些回调时行为与原来逐字节一致）：
///
///   - `clientHelloRandomProvider`：参数是 **random 32 字节已清零的完整
///     ClientHello 握手消息**（含 4 字节握手头）。JLS 的客户端认证就是
///     fakeRandom = AES-256-GCM(SHA256(password||authData),
///     nonce=SHA256(username||authData), seed16)；返回值会写回 ClientHello 的
///     random 字段，transcript 用的是写回后的字节，与实际发送一致。返回值不是
///     32 字节时握手明确失败。
///   - `serverHelloAuthenticator`：参数是收到的**完整 ServerHello 握手消息**
///     （含 4 字节握手头）。返回 YES 表示 JLS 认证通过；返回 NO 握手以
///     `RTLErrorJlsAuth` 明确失败（不回落普通 TLS）。认证通过后服务端证书
///     是现场生成的自签伪装证书，因此证书链与 CertificateVerify 校验跳过，
///     TLS Finished 仍逐字节校验。
///
/// 握手完成后**仍然使用 TLS 记录层**（与 ShadowTLS/Restls 切裸字节流不同）。
/// 两个回调都必填，在内部串行队列上执行。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
      jlsClientHelloRandomProvider:(NSData * _Nullable (^)(NSData *clientHelloWithZeroRandom))randomProvider
        jlsServerHelloAuthenticator:(BOOL (^)(NSData *serverHello))serverHelloAuthenticator
    NS_DESIGNATED_INITIALIZER
    NS_SWIFT_NAME(init(host:port:sni:alpn:jlsClientHelloRandom:jlsServerHelloAuthenticator:));

/// 通用浏览器指纹（目前 chrome / firefox-120）。`profile` 非法返回 nil。
- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify
                     profile:(NSString *)profile
    NS_SWIFT_NAME(init(host:port:sni:alpn:skipVerify:profile:));

/// ShadowTLS 握手拿到的 ServerHello random（32 字节）。
@property (nonatomic, readonly, copy, nullable) NSData *serverRandom;

/// ShadowTLS v1/v2 的 plain 握手期间从 socket 读到的全部原始字节。
/// v2 用它算第一段 payload 的 8 字节 HMAC-SHA1 前缀（服务端用同样的哈希）。
@property (nonatomic, readonly, copy, nullable) NSData *plainHandshakeReceivedBytes;

/// ShadowTLS v3 握手期间喂给 readHMAC 的全部 0x17 密文载荷，供上层初始化 ignoreCtx。
@property (nonatomic, readonly, copy, nullable) NSData *shadowHandshakeHMACInput;

/// 用握手期导出的 TLS 1.3 serverApp 密钥解密一条外部 0x17 记录（供 Restls 校验外源记录）。
/// 成功时递增 serverApp.seq，将内部记录类型写入 innerType 并返回剥离填充后的明文；
/// 密钥未就绪或 AEAD MAC 不匹配返回 nil。
- (nullable NSData *)decryptServerAppRecord:(NSData *)record innerType:(uint8_t *)innerType;
- (instancetype)init NS_UNAVAILABLE;

/// 发送明文字节（内部按 TLS 记录分片）。completion 在真正写入 socket 后执行。
- (void)sendBytes:(NSData *)data completion:(RTLCompletion)completion;

/// 同一时刻只能有一个在途 receive；eof 表示对端半关闭。
- (void)receiveMaximumLength:(NSUInteger)length completion:(RTLReadCompletion)completion;

/// 握手完成（或失败）时回调；调用时已经 ready 则立即回调。
///
/// ws / grpc 要在开始自己的握手（HTTP Upgrade / HTTP/2 preface）之前先确认
/// 服务端选中的 ALPN，所以需要一个「握手结束」的同步点。握手前 sendBytes
/// 虽然也会排队，但它的 completion 要等真正写出，拿不到「还没写任何上层字节」的时机。
- (void)whenReady:(RTLCompletion)completion;

/// 关闭写侧（flush 后 shutdown(SHUT_WR)），读侧继续。
- (void)finishSend;

/// 取消整条连接。
- (void)cancel;

/// 连接层失败（没有在途 receive 时也能通知到上层）。
@property (nonatomic, copy, nullable) void (^failureHandler)(NSError *error);

/// 握手是否已完成（可以发业务数据）。
@property (nonatomic, readonly) BOOL ready;

/// 服务端选中的 ALPN（可能为空字符串）。
@property (nonatomic, readonly) NSString *negotiatedALPN;

/// vision Direct：此后不再经过外层 TLS。返回尚未交付的字节
/// （已解密的明文 + 已从 socket 读入但未消费的原始字节），调用方要先处理它。
/// 只能在「没有在途 receive」时调用。
- (NSData *)switchToRawReadAndTakeLeftover;

/// vision Direct：此后写入的字节直接进 TCP（不再加密）。
- (void)switchToRawWrite;

@end

NS_ASSUME_NONNULL_END
