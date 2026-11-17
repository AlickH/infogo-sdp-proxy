#import <Foundation/Foundation.h>

/// 包连接层混淆（QUIC 无感知）。
///
/// Hysteria2 的 salamander / gecko 与 Hysteria v1 的 XPlus / wechat 都在
/// 这里，作用在完整 UDP 包上。QUIC 连接层（SwiftQUIC）只把组好的载荷
/// 交给 `wrapOutgoing`/`unwrapIncoming`，不关心具体混淆。
///
///   - salamander：out = salt(8) || (payload XOR BLAKE2b256(PSK||salt))；
///   - gecko：在 salamander 之上把 QUIC 长头包（首字节 bit7=1）拆成 2..8
///     片，每片加 5 字节头 + 随机 padding，使线上包落在 [min,max]；
///   - xplus（v1）：out = salt(16) || (payload XOR SHA256(PSK||salt))；
///   - wechat（v1）：13 字节视频通话头（a1 08 | u32 sn | 00 10 11 18 30
///     22 30），配 PSK 时头之后再做 XPlus。
NS_ASSUME_NONNULL_BEGIN

@interface HQObfsCodec : NSObject

/// type: "salamander" / "gecko"（Hysteria2）或 "xplus" / "wechat"
/// （Hysteria v1）。未知类型返回 nil。
- (nullable instancetype)initWithType:(NSString *)type
                            password:(NSString *)password
                           minPacket:(NSInteger)minPacket
                           maxPacket:(NSInteger)maxPacket NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

/// 发送：一个 QUIC 包可能被拆成多个线上包（gecko）。
- (NSArray<NSData *> *)wrapOutgoing:(NSData *)packet;
/// 接收：分片未齐时返回 nil。
- (nullable NSData *)unwrapIncoming:(NSData *)packet;
@end

NS_ASSUME_NONNULL_END
