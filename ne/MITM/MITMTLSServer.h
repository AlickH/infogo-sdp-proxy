//
// MITMTLSServer.h
// MITM 的 TLS 服务端桥（BoringSSL）。
//
// 为什么不是 Swift + Security.framework：
//   - Secure Transport / NWListener 的 TLS 只接受一个 sec_identity，没有
//     per-SNI 换证书的回调，而 MITM 必须按客户端请求的域名现场签证书；
//   - 上游可能是 ProxyStream 而不是 TCP socket，证书与握手必须能跑在任意
//     字节流上，不能绑死 NWConnection。
//
// 这一层只做三件事：CA/叶子证书、TLS 握手、加解密读写。HTTP 解析、路由、
// 抓包都在 Swift 里，不在这层。
//
// 线程模型：一个连接一个 MITMSpikeConnection，调用方保证同一连接上的
// accept/read/write/close 串行；不同连接之间互不影响。fd 用阻塞模式，
// 调用方负责超时（阻塞 fd 上的 SSL_accept 会一直等）。
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const MITMTLSErrorDomain;

/// 生成一张 MITM 用的 CA（EC P-256，自签，basicConstraints=CA:TRUE）。
///
/// 返回字典键：`certDER` / `keyDER`（PKCS#8）/ `certPEM`（供用户安装信任）。
/// 私钥只应有这一份，调用方负责放进 Keychain；本函数不落盘。
FOUNDATION_EXPORT NSDictionary * _Nullable MITMTLSGenerateCA(NSError **error);

/// 用 CA 创建一个服务端上下文。可重复用于多条连接。
FOUNDATION_EXPORT void * _Nullable MITMTLSCreateServer(NSData *caCertDER,
                                                       NSData *caKeyDER,
                                                       NSError **error);

FOUNDATION_EXPORT void MITMTLSFreeServer(void *server);

/// 在已连接的 fd 上完成服务端握手（阻塞）。
///
/// 握手期间按 ClientHello 的 SNI 现场签发叶子证书；ALPN 只接受
/// `http/1.1`，客户端只提供 `h2` 时握手失败——调用方应把它当作
/// 「这条连接不能 MITM」，回落到透传，而不是降级成 h1 蒙混过去。
FOUNDATION_EXPORT void * _Nullable MITMTLSAccept(void *server,
                                                 int fd,
                                                 NSError **error);

/// 握手协商出的 SNI（小写）。没有 SNI 时为 nil。
FOUNDATION_EXPORT NSString * _Nullable MITMTLSConnectionSNI(void *connection);

/// 协商出的 ALPN；客户端没发 ALPN 时为 nil。
FOUNDATION_EXPORT NSString * _Nullable MITMTLSConnectionALPN(void *connection);

/// 读明文。返回空 Data 表示对端关闭；出错返回 nil。
FOUNDATION_EXPORT NSData * _Nullable MITMTLSRead(void *connection,
                                                 NSUInteger maxLength,
                                                 NSError **error);

/// 写明文。返回 NO 表示失败。
FOUNDATION_EXPORT BOOL MITMTLSWrite(void *connection,
                                    NSData *data,
                                    NSError **error);

/// 关闭并释放连接（含 fd 之外的 SSL 状态，不关闭 fd 本身）。
FOUNDATION_EXPORT void MITMTLSCloseConnection(void *connection);

NS_ASSUME_NONNULL_END
