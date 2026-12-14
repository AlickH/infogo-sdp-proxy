#ifndef FLAME_SSH_CLIENT_H
#define FLAME_SSH_CLIENT_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// SSH 连接层（libssh2）：一条 TCP 连接 + 一次握手/认证 + 一条 direct-tcpip 通道。
///
/// 每个 ProxyStream 一条独立会话。SSH 的多路复用只用于这一条通道；不共享
/// 会话是为了让每条流的读写互不阻塞，也避免为多个通道实现事件分发。
///
/// 线程模型：连接/握手/认证/通道 I/O 全部在一条专用线程上，libssh2 会话
/// 只被这条线程访问；send/receive/cancel 可以从任意线程调用，只操作受锁
/// 保护的缓冲区并唤醒 I/O 线程。回调在 I/O 线程上执行（也可能是调用线程
/// 上的立即失败），调用方负责切到自己的队列。

typedef void (^SSHConnectCompletion)(NSError * _Nullable error);
typedef void (^SSHSendCompletion)(NSError * _Nullable error);
typedef void (^SSHReceiveCompletion)(NSData * _Nullable data, BOOL eof,
                                     NSError * _Nullable error);

/// 所有公开方法都自行加锁；I/O 线程独占 libssh2 会话。
NS_SWIFT_SENDABLE
@interface SSHClient : NSObject

/// 注入默认物理出口网卡索引提供者（由 MergedProvider 注入 PhysicalPath.shared.index）。
/// 公网目标自动绑定 IP_BOUND_IF / IPV6_BOUND_IF，避免 TUN 模式下回环进 utun。
+ (void)setDefaultPhysicalInterfaceProvider:(uint32_t (^ _Nullable)(void))provider;

- (instancetype)initWithServer:(NSString *)server
                          port:(uint16_t)port
                      username:(NSString *)username
                      password:(nullable NSString *)password
                    privateKey:(nullable NSString *)privateKey
                    passphrase:(nullable NSString *)passphrase
                      hostKeys:(nullable NSArray<NSString *> *)hostKeys
           hostKeyAlgorithms:(nullable NSArray<NSString *> *)hostKeyAlgorithms
              connectTimeout:(NSTimeInterval)timeout NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// 连接失败/连接中断（没有 pending receive 时也能通知到转发层）。
/// 正常 cancel 不回调。
@property (nonatomic, copy, nullable) void (^onFailure)(NSError *error);

/// 异步连接 SSH 服务器，完成握手、认证后打开到 host:port 的 direct-tcpip 通道。
/// 只允许调用一次；回调在 I/O 线程上。
- (void)connectToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(SSHConnectCompletion)completion;

/// 发送数据。多个 send 可以同时在途，完成回调按调用顺序触发。
- (void)send:(NSData *)data completion:(SSHSendCompletion)completion;

/// 读数据。同一时刻只能有一个未完成的 receive。
/// eof=YES 表示对端不再发送数据（半关闭），不是整条连接已拆。
- (void)receiveWithMaximumLength:(NSUInteger)maximumLength
                      completion:(SSHReceiveCompletion)completion;

/// 关闭写侧（对端收到 EOF），读侧继续可用。
- (void)finishSend;

/// 立即拆除连接；之后所有未完成的回调以“已取消”完成。
- (void)cancel;

@end

NS_ASSUME_NONNULL_END

#endif
