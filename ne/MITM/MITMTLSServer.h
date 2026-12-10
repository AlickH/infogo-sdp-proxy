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
/// 返回字典键：`certDER` / `keyDER`（EC SEC1 DER）/ `certPEM`（供用户安装信任）。
/// 私钥只应有这一份，调用方负责放进 Keychain；本函数不落盘。
FOUNDATION_EXPORT NSDictionary * _Nullable MITMTLSGenerateCA(NSError **error);

/// 用 CA 创建一个服务端上下文。可重复用于多条连接。
FOUNDATION_EXPORT void * _Nullable MITMTLSCreateServer(NSData *caCertDER,
                                                       NSData *caKeyDER,
                                                       NSError **error);

/// 同上，但接受 PEM 文本。CA 由主 App 生成后以文件形式放在共享容器里，
/// NE 读到的是 PEM；DER 转换放在 C 层，Swift 不需要自己解 PEM。
FOUNDATION_EXPORT void * _Nullable MITMTLSCreateServerFromPEM(NSData *caCertPEM,
                                                              NSData *caKeyPEM,
                                                              NSError **error);

/// PEM 证书 → DER（单张）。给 `BoringTLSOptions.rootCADER` 这类只接受 DER 的
/// 调用方用；PEM 解析留在 C 层，Swift 不重复实现。
FOUNDATION_EXPORT NSData * _Nullable MITMTLSCertificateDERFromPEM(NSData *pem,
                                                                  NSError **error);

/// 将 PEM 证书与私钥打包为 PKCS#12（.p12）字节，供用户导出到其它设备。
FOUNDATION_EXPORT NSData * _Nullable MITMTLSExportPKCS12(NSData *certPEM,
                                                         NSData *keyPEM,
                                                         NSString *password,
                                                         NSString * _Nullable friendlyName,
                                                         NSError **error);

/// 解析 PKCS#12（.p12）字节为 PEM 证书与私钥字典（键：`certPEM`、`keyPEM`）。
/// 供配置中 `[MITM]` 的 `ca-p12` + `ca-passphrase` 导入生效。
FOUNDATION_EXPORT NSDictionary * _Nullable MITMTLSImportPKCS12(NSData *p12Data,
                                                               NSString *password,
                                                               NSError **error);

/// 使用 MITM CA 签发包含多个 SAN 主机名/IP 的服务端叶子证书并打包为 PKCS#12（供 HTTP API HTTPS 监听使用）。
FOUNDATION_EXPORT NSData * _Nullable MITMTLSExportLeafPKCS12(NSData *caCertPEM,
                                                             NSData *caKeyPEM,
                                                             NSArray<NSString *> *hosts,
                                                             NSString *password,
                                                             NSString * _Nullable friendlyName,
                                                             NSError **error);

/// 控制服务端 ALPN 是否允许协商 HTTP/2（h2）。默认 YES。
FOUNDATION_EXPORT void MITMTLSSetEnableH2(void *server, BOOL enable);

/// 为匹配的主机名模式注册自定义服务器证书（支持精确域名、*.example.com、* 通配）。
/// 握手时按注册顺序使用第一条匹配项，替代 CA 动态签发。
FOUNDATION_EXPORT BOOL MITMTLSAddCustomCertificatePEM(void *server,
                                                      NSString *hostPattern,
                                                      NSData *certPEM,
                                                      NSData *keyPEM,
                                                      NSError **error);

FOUNDATION_EXPORT void MITMTLSFreeServer(void *server);

/// 握手/读写进度。非阻塞接口用它告诉调用方接下来等哪一侧。
///
/// 这个三态是接入 NE 的关键：数据面不能为每条连接占一个线程，必须由持有
/// fd 的一方（hev / NWConnection / dispatch source）在可读可写时驱动。
typedef NS_ENUM(NSInteger, MITMTLSIOStatus) {
    /// 握手完成；或本次读到了数据；或写有进展。
    MITMTLSIOStatusOK = 0,
    /// 需要等 fd 可读，然后再次调用。
    MITMTLSIOStatusWantRead = 1,
    /// 需要等 fd 可写，然后再次调用。
    MITMTLSIOStatusWantWrite = 2,
    /// 对端正常关闭。
    MITMTLSIOStatusClosed = 3,
    /// 失败；`error` 里有详情。
    MITMTLSIOStatusError = 4,
};

/// 开始握手：把 fd 设为非阻塞并创建 SSL 会话，立即返回。
///
/// 握手期间按 ClientHello 的 SNI 匹配自定义服务器证书或现场签发叶子证书；
/// 默认允许协商 `h2` 与 `http/1.1`（可通过 `MITMTLSSetEnableH2` 关闭 `h2`）。
/// 若关闭 `h2` 且客户端仅提供 `h2`，握手失败，调用方应回落到透传。
FOUNDATION_EXPORT void * _Nullable MITMTLSAcceptStart(void *server,
                                                      int fd,
                                                      NSError **error);

/// 推进握手。返回 OK 表示握手完成；其余按需等 fd 或报错。
FOUNDATION_EXPORT MITMTLSIOStatus MITMTLSHandshakeStep(void *connection,
                                                       NSError **error);

/// 阻塞版握手：内部用非阻塞步骤 + poll 驱动，超过 `timeout` 秒失败。
///
/// 给自检和不需要事件驱动的调用方用。**不要**在数据面热路径上用：它会占住
/// 调用线程直到握手完成或超时。
FOUNDATION_EXPORT void * _Nullable MITMTLSAccept(void *server,
                                                 int fd,
                                                 NSTimeInterval timeout,
                                                 NSError **error);

/// 握手协商出的 SNI（小写）。没有 SNI 时为 nil。
FOUNDATION_EXPORT NSString * _Nullable MITMTLSConnectionSNI(void *connection);

/// 协商出的 ALPN；客户端没发 ALPN 时为 nil。
FOUNDATION_EXPORT NSString * _Nullable MITMTLSConnectionALPN(void *connection);

/// 非阻塞读。OK 且 `*outData` 为本次读到的数据（可能为空表示关闭）。
FOUNDATION_EXPORT MITMTLSIOStatus MITMTLSReadTry(void *connection,
                                                 NSUInteger maxLength,
                                                 NSData * _Nullable * _Nonnull outData,
                                                 NSError **error);

/// 非阻塞写。OK 时 `*written` 是本次写出的字节数，可能小于总长。
FOUNDATION_EXPORT MITMTLSIOStatus MITMTLSWriteTry(void *connection,
                                                  NSData *data,
                                                  NSUInteger *written,
                                                  NSError **error);

/// 零拷贝非阻塞写：直接从调用方原始指针写入，避免分片重试时的 subdata 拷贝。
FOUNDATION_EXPORT MITMTLSIOStatus MITMTLSWriteBytesTry(void *connection,
                                                       const void *bytes,
                                                       NSUInteger length,
                                                       NSUInteger *written,
                                                       NSError **error);

/// 阻塞读：内部 poll 驱动，超时返回 nil 并置 error；对端关闭返回空 Data。
FOUNDATION_EXPORT NSData * _Nullable MITMTLSRead(void *connection,
                                                 NSUInteger maxLength,
                                                 NSTimeInterval timeout,
                                                 NSError **error);

/// 阻塞写：写满或超时。返回 NO 表示失败或超时。
FOUNDATION_EXPORT BOOL MITMTLSWrite(void *connection,
                                    NSData *data,
                                    NSTimeInterval timeout,
                                    NSError **error);

/// 半关闭写侧：发 close_notify 并 shutdown(fd, SHUT_WR)。读侧仍然可用。
///
/// 不能只 `shutdown` 而不发 close_notify：客户端会把它当成截断（truncated），
/// 部分实现直接报错而不是正常 EOF。
FOUNDATION_EXPORT void MITMTLSShutdownWrite(void *connection);

/// 关闭并释放连接（含 fd 之外的 SSL 状态，不关闭 fd 本身）。
FOUNDATION_EXPORT void MITMTLSCloseConnection(void *connection);

NS_ASSUME_NONNULL_END
