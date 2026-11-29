#import "HTTP2TLS.h"

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <climits>
#include <cstring>
#include <string>

NSErrorDomain const HTTP2TLSErrorDomain = @"HTTP2TLSErrorDomain";

enum {
    HTTP2TLSErrorConfig = 1,
    HTTP2TLSErrorResolve = 2,
    HTTP2TLSErrorSocket = 3,
    HTTP2TLSErrorHandshake = 4,
    HTTP2TLSErrorClosed = 5,
};

static NSError *H2TLSError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:HTTP2TLSErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static bool h2_is_ip_literal(const std::string &host) {
    struct in_addr v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

static EVP_PKEY *h2_parse_private_key(NSData *der) {
    if (der.length == 0) { return nullptr; }
    const uint8_t *bytes = (const uint8_t *)der.bytes;
    EVP_PKEY *key = d2i_AutoPrivateKey(nullptr, &bytes, (long)der.length);
    if (key) { return key; }
    ERR_clear_error();
    bytes = (const uint8_t *)der.bytes;
    EC_KEY *ec = d2i_ECPrivateKey(nullptr, &bytes, (long)der.length);
    if (!ec) { return nullptr; }
    EVP_PKEY *wrapped = EVP_PKEY_new();
    if (!wrapped || EVP_PKEY_assign_EC_KEY(wrapped, ec) != 1) {
        if (wrapped) { EVP_PKEY_free(wrapped); }
        EC_KEY_free(ec);
        return nullptr;
    }
    return wrapped;
}

/// 用 EC 私钥签一张自签证书（DER）。WARP 只取证书里的公钥。
static NSData *h2_make_self_signed_certificate(EVP_PKEY *key, NSError **error) {
    X509 *cert = X509_new();
    if (!cert) {
        if (error) { *error = H2TLSError(HTTP2TLSErrorHandshake, @"X509_new 失败"); }
        return nil;
    }
    NSData *result = nil;
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_set_version(cert, 2);
    X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, key);
    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)"masque", -1, -1, 0);
    X509_set_issuer_name(cert, name);
    if (X509_sign(cert, key, EVP_sha256()) <= 0) {
        if (error) {
            *error = H2TLSError(HTTP2TLSErrorHandshake, @"客户端证书签名失败");
        }
        X509_free(cert);
        return nil;
    }
    unsigned char *buffer = nullptr;
    int length = i2d_X509(cert, &buffer);
    if (length > 0 && buffer) {
        result = [NSData dataWithBytes:buffer length:(NSUInteger)length];
    } else if (error) {
        *error = H2TLSError(HTTP2TLSErrorHandshake, @"客户端证书编码失败");
    }
    if (buffer) { OPENSSL_free(buffer); }
    X509_free(cert);
    return result;
}

NSData *HTTP2TLSCreateClientCertificate(NSData *privateKeyDER,
                                        NSError **error) {
    EVP_PKEY *key = h2_parse_private_key(privateKeyDER);
    if (!key) {
        if (error) {
            *error = H2TLSError(HTTP2TLSErrorConfig,
                                @"private-key 不是 SEC1/PKCS8 EC 私钥");
        }
        return nil;
    }
    NSData *certificate = h2_make_self_signed_certificate(key, error);
    EVP_PKEY_free(key);
    return certificate;
}

/// 阻塞的 TCP 连接 + TLS 握手结果。跨队列传递，所有权交给 ObjC 对象。
struct H2TLSHandshakeResult {
    bool ok = false;
    int fd = -1;
    SSL_CTX *ctx = nullptr;
    SSL *ssl = nullptr;
    EVP_PKEY *pinnedKey = nullptr;
    NSInteger errorCode = HTTP2TLSErrorHandshake;
    NSString *errorMessage = nil;
    double milliseconds = 0;

    void release() {
        if (ssl) { SSL_free(ssl); ssl = nullptr; }
        if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }
        if (pinnedKey) { EVP_PKEY_free(pinnedKey); pinnedKey = nullptr; }
        if (fd >= 0) { close(fd); fd = -1; }
    }
};

static void h2_connect_and_handshake(const std::string &host, uint16_t port,
                                     const std::string &sni,
                                     NSData *privateKeyDER,
                                     NSData *certificateDER,
                                     NSData *pinnedKeyDER, bool skipVerify,
                                     bool allowMissingALPN,
                                     H2TLSHandshakeResult *result) {
    auto failWith = [&](NSInteger code, NSString *message) {
        result->ok = false;
        result->errorCode = code;
        result->errorMessage = message;
    };

    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    char service[16];
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    struct addrinfo *res = nullptr;
    int gai = getaddrinfo(host.c_str(), service, &hints, &res);
    if (gai != 0 || res == nullptr) {
        if (res) { freeaddrinfo(res); }
        failWith(HTTP2TLSErrorResolve,
                 [NSString stringWithFormat:@"解析 %s 失败: %s", host.c_str(),
                                            gai_strerror(gai)]);
        return;
    }

    int foundFD = -1;
    int lastErrno = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int candidate = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (candidate < 0) {
            lastErrno = errno;
            continue;
        }
        int one = 1;
        setsockopt(candidate, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        fcntl(candidate, F_SETFL, fcntl(candidate, F_GETFL, 0) | O_NONBLOCK);
        int rc = connect(candidate, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) {
            lastErrno = errno;
            close(candidate);
            continue;
        }
        if (rc != 0) {
            auto remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (remainingMs <= 0) {
                lastErrno = ETIMEDOUT;
                close(candidate);
                continue;
            }
            struct pollfd pfd = {};
            pfd.fd = candidate;
            pfd.events = POLLOUT;
            int timeoutMs = remainingMs > INT_MAX ? INT_MAX : (int)remainingMs;
            int ready = poll(&pfd, 1, timeoutMs);
            if (ready <= 0) {
                lastErrno = ready == 0 ? ETIMEDOUT : errno;
                close(candidate);
                continue;
            }
            int soError = 0;
            socklen_t soLength = sizeof(soError);
            if (getsockopt(candidate, SOL_SOCKET, SO_ERROR, &soError,
                           &soLength) != 0 ||
                soError != 0) {
                lastErrno = soError != 0 ? soError : errno;
                close(candidate);
                continue;
            }
        }
        foundFD = candidate;
        break;
    }
    freeaddrinfo(res);
    if (foundFD < 0) {
        failWith(HTTP2TLSErrorSocket,
                 [NSString stringWithFormat:@"连接 %s:%u 失败: %s", host.c_str(),
                                            (unsigned)port, strerror(lastErrno)]);
        return;
    }
    result->fd = foundFD;

    // 握手阶段用阻塞 socket + 收发超时；完成后切回非阻塞交给 dispatch。
    fcntl(foundFD, F_SETFL, fcntl(foundFD, F_GETFL, 0) & ~O_NONBLOCK);
    struct timeval timeout = {};
    timeout.tv_sec = 15;
    setsockopt(foundFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(foundFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        failWith(HTTP2TLSErrorHandshake, @"SSL_CTX_new 失败");
        return;
    }
    result->ctx = ctx;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (skipVerify) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else if (pinnedKeyDER.length > 0) {
        // pin 在握手后比对；endpoint 证书本来就不是可信链（WARP 的做法）。
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        const uint8_t *bytes = (const uint8_t *)pinnedKeyDER.bytes;
        result->pinnedKey = d2i_PUBKEY(nullptr, &bytes,
                                       (long)pinnedKeyDER.length);
        if (!result->pinnedKey) {
            failWith(HTTP2TLSErrorConfig, @"public-key 不是 PKIX DER 公钥");
            return;
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_default_verify_paths(ctx);
    }

    if (privateKeyDER.length > 0) {
        EVP_PKEY *key = h2_parse_private_key(privateKeyDER);
        if (!key) {
            failWith(HTTP2TLSErrorConfig,
                     @"private-key 不是 SEC1/PKCS8 EC 私钥");
            return;
        }
        X509 *certificate = nullptr;
        if (certificateDER.length > 0) {
            const uint8_t *bytes = (const uint8_t *)certificateDER.bytes;
            certificate = d2i_X509(nullptr, &bytes, (long)certificateDER.length);
        }
        if (!certificate) {
            NSError *error = nil;
            NSData *generated = HTTP2TLSCreateClientCertificate(privateKeyDER,
                                                                &error);
            if (generated.length > 0) {
                const uint8_t *bytes = (const uint8_t *)generated.bytes;
                certificate = d2i_X509(nullptr, &bytes,
                                       (long)generated.length);
            }
        }
        bool loaded = certificate != nullptr &&
                      SSL_CTX_use_certificate(ctx, certificate) == 1 &&
                      SSL_CTX_use_PrivateKey(ctx, key) == 1;
        if (certificate) { X509_free(certificate); }
        EVP_PKEY_free(key);
        if (!loaded) {
            failWith(HTTP2TLSErrorHandshake, @"装载客户端证书失败");
            return;
        }
    }

    static const unsigned char kH2ALPN[] = {2, 'h', '2'};
    if (SSL_CTX_set_alpn_protos(ctx, kH2ALPN, sizeof(kH2ALPN)) != 0) {
        failWith(HTTP2TLSErrorHandshake, @"设置 ALPN 失败");
        return;
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        failWith(HTTP2TLSErrorHandshake, @"SSL_new 失败");
        return;
    }
    result->ssl = ssl;
    SSL_set_connect_state(ssl);
    if (!sni.empty() && !h2_is_ip_literal(sni)) {
        SSL_set_tlsext_host_name(ssl, sni.c_str());
    }
    // BoringSSL 的 SSL_VERIFY_PEER 只验证书链，不会自动比对主机名；
    // 不显式设置时 skip-cert-verify=false 依然接受任意可信 CA 签发的证书。
    // sni 为空表示调用方没有主机名可校（此时只能靠 pin 或显式 skip 保证安全）。
    if (!skipVerify && result->pinnedKey == nullptr && !sni.empty()) {
        int rc = h2_is_ip_literal(sni)
            ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), sni.c_str())
            : SSL_set1_host(ssl, sni.c_str());
        if (rc != 1) {
            failWith(HTTP2TLSErrorHandshake, @"设置主机名校验失败");
            return;
        }
    }
    SSL_set_fd(ssl, foundFD);

    auto started = std::chrono::steady_clock::now();
    for (;;) {
        if (std::chrono::steady_clock::now() - started >
            std::chrono::seconds(15)) {
            failWith(HTTP2TLSErrorHandshake, @"TLS 握手超时");
            return;
        }
        int rc = SSL_do_handshake(ssl);
        if (rc == 1) { break; }
        int sslError = SSL_get_error(ssl, rc);
        if (sslError == SSL_ERROR_WANT_READ ||
            sslError == SSL_ERROR_WANT_WRITE) {
            continue;
        }
        unsigned long code = ERR_get_error();
        char message[256] = {};
        if (code != 0) { ERR_error_string_n(code, message, sizeof(message)); }
        failWith(HTTP2TLSErrorHandshake,
                 [NSString stringWithFormat:@"TLS 握手失败: %s",
                                            message[0] ? message
                                                       : "对端关闭或证书被拒"]);
        return;
    }
    result->milliseconds = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - started).count();

    const unsigned char *proto = nullptr;
    unsigned int protoLength = 0;
    SSL_get0_alpn_selected(ssl, &proto, &protoLength);
    BOOL negotiatedH2 = proto != nullptr && protoLength == 2
        && memcmp(proto, "h2", 2) == 0;
    if (!negotiatedH2) {
        BOOL noALPN = proto == nullptr || protoLength == 0;
        if (noALPN && allowMissingALPN) {
            // mihomo trusttunnel inbound（Go net/http + tls.NewListener，服务端
            // NextProtos 为空）不协商 ALPN，但只会说 h2；仅 TrustTunnel 显式
            // 允许时按 h2 继续。官方 endpoint 会协商 h2，走不到这里。
        } else if (allowMissingALPN && !noALPN) {
            NSString *negotiated = [[NSString alloc]
                initWithBytes:proto length:protoLength
                     encoding:NSUTF8StringEncoding];
            failWith(HTTP2TLSErrorHandshake,
                     [NSString stringWithFormat:@"服务端显式协商了非 h2 ALPN"
                                                @"（%@），HTTP/2 无法继续",
                                                negotiated ?: @"?"]);
            return;
        } else {
            failWith(HTTP2TLSErrorHandshake, @"服务端没有协商 h2 ALPN");
            return;
        }
    }
    if (result->pinnedKey) {
        X509 *peer = SSL_get_peer_certificate(ssl);
        if (!peer) {
            failWith(HTTP2TLSErrorHandshake, @"服务端没有提供证书");
            return;
        }
        EVP_PKEY *key = X509_get_pubkey(peer);
        bool match = key && EVP_PKEY_eq(key, result->pinnedKey) == 1;
        if (key) { EVP_PKEY_free(key); }
        X509_free(peer);
        if (!match) {
            failWith(HTTP2TLSErrorHandshake,
                     @"服务端证书公钥与 public-key 不匹配");
            return;
        }
    }
    result->ok = true;
}

@implementation HTTP2TLSStream {
    dispatch_queue_t _tlsQueue;
    std::string _host;
    uint16_t _port;
    std::string _sni;
    NSData *_privateKeyDER;
    NSData *_certificateDER;
    NSData *_pinnedKeyDER;
    BOOL _skipVerify;
    BOOL _allowMissingALPN;
    int _fd;
    SSL_CTX *_sslCtx;
    SSL *_ssl;
    EVP_PKEY *_pinnedKey;
    dispatch_source_t _readSource;
    dispatch_source_t _writeSource;
    NSMutableData *_outbound;
    NSUInteger _outOffset;
    BOOL _started;
    BOOL _closed;
    BOOL _handshakeDone;
    double _handshakeMilliseconds;
}

- (instancetype)initWithHost:(NSString *)host
                                 port:(uint16_t)port
                                  sni:(nullable NSString *)sni
                        privateKeyDER:(nullable NSData *)privateKeyDER
                      certificateDER:(nullable NSData *)certificateDER
                 pinnedServerKeyDER:(nullable NSData *)pinnedServerKeyDER
                           skipVerify:(BOOL)skipVerify
                     allowMissingALPN:(BOOL)allowMissingALPN
                                queue:(dispatch_queue_t)queue {
    self = [super init];
    if (self) {
        _tlsQueue = queue;
        _allowMissingALPN = allowMissingALPN;
        _host = host.UTF8String ?: "";
        _port = port;
        _sni = sni.UTF8String ?: "";
        _privateKeyDER = [privateKeyDER copy];
        _certificateDER = [certificateDER copy];
        _pinnedKeyDER = [pinnedServerKeyDER copy];
        _skipVerify = skipVerify;
        _fd = -1;
        _outbound = [NSMutableData data];
    }
    return self;
}

- (void)dealloc {
    [self teardown];
}

- (double)handshakeMilliseconds {
    return _handshakeMilliseconds;
}

- (void)teardown {
    int fdToClose = _fd;
    _fd = -1;
    dispatch_source_t readSrc = _readSource;
    dispatch_source_t writeSrc = _writeSource;
    _readSource = nil;
    _writeSource = nil;

    __block int remaining = (readSrc ? 1 : 0) + (writeSrc ? 1 : 0);
    void (^onSourceCancelled)(void) = ^{
        if (--remaining == 0 && fdToClose >= 0) {
            close(fdToClose);
        }
    };
    if (readSrc) {
        dispatch_source_set_cancel_handler(readSrc, onSourceCancelled);
        dispatch_source_cancel(readSrc);
    }
    if (writeSrc) {
        dispatch_source_set_cancel_handler(writeSrc, onSourceCancelled);
        dispatch_source_cancel(writeSrc);
    }
    if (remaining == 0 && fdToClose >= 0) {
        close(fdToClose);
    }
    if (_ssl) {
        SSL_free(_ssl);
        _ssl = nullptr;
    }
    if (_sslCtx) {
        SSL_CTX_free(_sslCtx);
        _sslCtx = nullptr;
    }
    if (_pinnedKey) {
        EVP_PKEY_free(_pinnedKey);
        _pinnedKey = nullptr;
    }
}

- (void)start {
    if (_started || _closed) { return; }
    _started = YES;
    __weak HTTP2TLSStream *weakSelf = self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        __block H2TLSHandshakeResult *result = new H2TLSHandshakeResult();
        h2_connect_and_handshake(_host, _port, _sni, _privateKeyDER,
                                 _certificateDER, _pinnedKeyDER, _skipVerify,
                                 _allowMissingALPN, result);
        dispatch_async(_tlsQueue, ^{
            HTTP2TLSStream *strongSelf = weakSelf;
            if (!strongSelf) {
                result->release();
                delete result;
                return;
            }
            if (strongSelf->_closed) {
                result->release();
                delete result;
                return;
            }
            if (!result->ok) {
                NSError *error = H2TLSError(result->errorCode,
                                            result->errorMessage
                                                ?: @"TLS 握手失败");
                result->release();
                delete result;
                [strongSelf failWith:error];
                return;
            }
            strongSelf->_fd = result->fd;
            strongSelf->_ssl = result->ssl;
            strongSelf->_sslCtx = result->ctx;
            strongSelf->_pinnedKey = result->pinnedKey;
            strongSelf->_handshakeMilliseconds = result->milliseconds;
            result->fd = -1;
            result->ssl = nullptr;
            result->ctx = nullptr;
            result->pinnedKey = nullptr;
            delete result;

            fcntl(strongSelf->_fd, F_SETFL,
                  fcntl(strongSelf->_fd, F_GETFL, 0) | O_NONBLOCK);
            int one = 1;
            setsockopt(strongSelf->_fd, SOL_SOCKET, SO_NOSIGPIPE, &one,
                       sizeof(one));
            [strongSelf setupReadSource];
            strongSelf->_handshakeDone = YES;
            void (^handler)(NSError *) = strongSelf.handshakeHandler;
            strongSelf.handshakeHandler = nil;
            if (handler) { handler(nil); }
        });
    });
}

- (void)setupReadSource {
    __weak HTTP2TLSStream *weakSelf = self;
    _readSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                         (uintptr_t)_fd, 0, _tlsQueue);
    dispatch_source_set_event_handler(_readSource, ^{
        [weakSelf readAvailable];
    });
    dispatch_resume(_readSource);
}

- (void)ensureWriteSource {
    if (_writeSource || _closed) { return; }
    __weak HTTP2TLSStream *weakSelf = self;
    _writeSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_WRITE,
                                          (uintptr_t)_fd, 0, _tlsQueue);
    dispatch_source_set_event_handler(_writeSource, ^{
        [weakSelf flushWrites];
    });
    dispatch_resume(_writeSource);
}

- (void)cancelWriteSource {
    if (!_writeSource) { return; }
    dispatch_source_cancel(_writeSource);
    _writeSource = nil;
}

- (void)readAvailable {
    if (_closed || !_ssl) { return; }
    uint8_t buffer[65536];
    for (;;) {
        int count = SSL_read(_ssl, buffer, (int)sizeof(buffer));
        if (count > 0) {
            NSData *data = [NSData dataWithBytes:buffer
                                          length:(NSUInteger)count];
            void (^handler)(NSData *) = self.dataHandler;
            if (handler) { handler(data); }
            if (_closed) { return; }
            continue;
        }
        int sslError = SSL_get_error(_ssl, count);
        if (sslError == SSL_ERROR_WANT_READ) { return; }
        if (sslError == SSL_ERROR_WANT_WRITE) {
            [self ensureWriteSource];
            return;
        }
        if (sslError == SSL_ERROR_ZERO_RETURN) {
            [self failWith:H2TLSError(HTTP2TLSErrorClosed, @"TLS 连接已关闭")];
            return;
        }
        unsigned long code = ERR_get_error();
        char message[256] = {};
        if (code != 0) { ERR_error_string_n(code, message, sizeof(message)); }
        [self failWith:H2TLSError(
                           HTTP2TLSErrorClosed,
                           [NSString stringWithFormat:@"TLS 读取失败: %s",
                                                      message[0] ? message
                                                                 : "对端关闭"])];
        return;
    }
}

- (void)writeData:(NSData *)data
       completion:(void (^ _Nullable)(NSError * _Nullable))completion {
    dispatch_async(_tlsQueue, ^{
        if (self->_closed || !self->_ssl) {
            if (completion) {
                completion(H2TLSError(HTTP2TLSErrorClosed, @"TLS 连接已关闭"));
            }
            return;
        }
        if (data.length > 0) {
            [self->_outbound appendData:data];
        }
        if (completion) { completion(nil); }
        [self flushWrites];
    });
}

- (void)flushWrites {
    if (_closed || !_ssl || !_handshakeDone) { return; }
    while (_outOffset < _outbound.length) {
        const uint8_t *bytes = (const uint8_t *)_outbound.bytes + _outOffset;
        NSUInteger remaining = _outbound.length - _outOffset;
        int count = SSL_write(_ssl, bytes,
                              (int)MIN(remaining, (NSUInteger)INT_MAX));
        if (count > 0) {
            _outOffset += (NSUInteger)count;
            continue;
        }
        int sslError = SSL_get_error(_ssl, count);
        if (sslError == SSL_ERROR_WANT_WRITE) {
            [self ensureWriteSource];
            return;
        }
        if (sslError == SSL_ERROR_WANT_READ) {
            // 读事件会重新驱动；不要在写源里空转。
            return;
        }
        unsigned long code = ERR_get_error();
        char message[256] = {};
        if (code != 0) { ERR_error_string_n(code, message, sizeof(message)); }
        [self failWith:H2TLSError(
                           HTTP2TLSErrorClosed,
                           [NSString stringWithFormat:@"TLS 写入失败: %s",
                                                      message[0] ? message
                                                                 : "对端关闭"])];
        return;
    }
    [_outbound setLength:0];
    _outOffset = 0;
    [self cancelWriteSource];
}

- (void)failWith:(NSError *)error {
    if (_closed) { return; }
    _closed = YES;
    [self teardown];
    void (^handler)(NSError *) = self.failureHandler;
    self.failureHandler = nil;
    if (handler) { handler(error); }
}

- (void)close {
    if (_closed) { return; }
    _closed = YES;
    [self teardown];
}

@end
