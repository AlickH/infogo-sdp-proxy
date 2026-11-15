#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const MASQUEErrorDomain;

/// MASQUE 客户端的错误码。Swift 核心与 ObjC 包装层共用。
typedef NS_ENUM(NSInteger, MASQUEErrorCode) {
    /// 配置/参数非法（server、端口、密钥等）
    MASQUEErrorConfig = 1,
    /// 代理服务器域名解析失败
    MASQUEErrorResolve,
    /// UDP/TCP socket 创建或连接失败
    MASQUEErrorSocket,
    /// QUIC/TLS 握手超时
    MASQUEErrorHandshakeTimeout,
    /// QUIC/TLS 握手失败（含公钥 pin、ALPN 不匹配）
    MASQUEErrorHandshake,
    /// 连接被对端或本端关闭
    MASQUEErrorConnectionClosed,
    /// 流被取消
    MASQUEErrorCanceled,
    /// 服务端重置了流
    MASQUEErrorStreamReset,
    /// 协议错误（HTTP/2、HTTP/3、QPACK、capsule 格式等）
    MASQUEErrorProtocol,
    /// CONNECT 被服务端拒绝（非 2xx）
    MASQUEErrorHTTPStatus,
};

NS_ASSUME_NONNULL_END
