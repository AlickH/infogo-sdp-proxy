#import <Foundation/Foundation.h>
#import "MASQUEErrors.h"

/// MASQUE 的 Swift 核心与 ObjC 包装层之间的协议。
///
/// `MASQUEC.mm` 只保留 ObjC 类型与回调转发，所有 HTTP/3、HTTP/2、CAPSULE
/// 与 CONNECT-IP 状态都在 Swift 里（`MASQUECore.swift`）。这样 C++ 侧不再
/// 依赖 ngtcp2 / nghttp3 / nghttp2，自检程序仍然使用同一套 MasqueC.h API。
///
/// 线程约定：所有回调都在核心内部的串行队列上执行；协议方法可以从任意
/// 线程调用，实现内部会切回自己的队列。
NS_ASSUME_NONNULL_BEGIN

typedef void (^MQCoreCompletion)(NSError * _Nullable error);
typedef void (^MQCoreReadCompletion)(NSData * _Nullable data, BOOL eof,
                                     NSError * _Nullable error);

/// 一条 CONNECT（TCP）隧道。
@protocol MQCoreStream <NSObject>
- (void)sendData:(NSData *)data completion:(MQCoreCompletion)completion;
- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(MQCoreReadCompletion)completion;
- (void)finishSend;
- (void)cancel;
/// 连接层失败（没有在途 receive 时也能通知到转发层）。
- (void)setFailureHandler:(void (^ _Nullable)(NSError *error))handler;
@end

/// 一条 CONNECT-UDP 隧道。
@protocol MQCoreUDPFlow <NSObject>
- (void)sendPayload:(NSData *)payload completion:(MQCoreCompletion)completion;
/// 收到 UDP 载荷；handler 设置之前到达的载荷会暂存并回放。
- (void)setReceiveHandler:(void (^ _Nullable)(NSData *payload))handler;
- (void)setFailureHandler:(void (^ _Nullable)(NSError *error))handler;
- (void)cancel;
@end

/// 一条 CONNECT-IP 隧道（RFC 9484）。
@protocol MQCoreIPFlow <NSObject>
/// 内层 IP 包上限（字节）。
@property (nonatomic, readonly) NSUInteger maxPacketSize;
- (void)sendPacket:(NSData *)packet completion:(MQCoreCompletion)completion;
- (void)sendPackets:(NSArray<NSData *> *)packets;
- (void)setPacketHandler:(void (^ _Nullable)(NSData *packet))handler;
/// addresses/routes 是全量替换语义；addressesAssigned / routesAdvertised
/// 表示这次回调里对应字段是否收到过服务端 capsule。
- (void)setConfigurationHandler:
    (void (^ _Nullable)(NSArray<NSString *> *addresses,
                        NSArray<NSString *> *routes,
                        BOOL addressesAssigned,
                        BOOL routesAdvertised))handler;
- (void)setFailureHandler:(void (^ _Nullable)(NSError *error))handler;
- (void)cancel;
@end

/// 一条 MASQUE 连接（HTTP/3 或 `network: h2` 的 HTTP/2）。
@protocol MQCoreConnection <NSObject>
@property (nonatomic, readonly) BOOL usable;
- (void)openTCPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(id<MQCoreStream> _Nullable stream,
                               NSError * _Nullable error))completion;
- (void)openUDPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(id<MQCoreUDPFlow> _Nullable flow,
                               NSError * _Nullable error))completion;
- (void)openIPWithURI:(NSString *)uri
           completion:(void (^)(id<MQCoreIPFlow> _Nullable flow,
                               NSError * _Nullable error))completion;
- (void)getRTTMilliseconds:(void (^)(double milliseconds))completion;
- (void)cancel;
@end

/// Swift 实现的连接类（运行时类名 `MQCoreConnectionImpl`）。
@protocol MQCoreConnectionCreating <NSObject>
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
@end

NS_ASSUME_NONNULL_END
