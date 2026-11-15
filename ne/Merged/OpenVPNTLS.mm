#import "OpenVPNTLS.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <string>

static NSString *const OVPNTLSErrorDomain = @"OVPNTLS";

enum {
    OVPNTLSErrorConfig = 1,
    OVPNTLSErrorHandshake,
    OVPNTLSErrorRead,
    OVPNTLSErrorWrite,
    OVPNTLSErrorClosed,
    OVPNTLSErrorTimeout,
    OVPNTLSErrorCertificate,
};

static NSError *OVPNMakeError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:OVPNTLSErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

/// 把 OpenVPN 的 tls-version-min 字符串转成 BoringSSL 的版本号。
/// 配置层已经把非法值挡掉，这里仍然明确报错，避免静默退回 TLS 1.2。
static int OVPNTLSVersionFromString(NSString *raw) {
    NSArray<NSString *> *parts = [[raw stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]] componentsSeparatedByString:@" "];
    NSMutableArray<NSString *> *tokens = [NSMutableArray array];
    for (NSString *part in parts) {
        if (part.length > 0) { [tokens addObject:part]; }
    }
    NSString *version = tokens.firstObject ?: @"1.2";
    if ([version isEqualToString:@"1.0"]) { return TLS1_VERSION; }
    if ([version isEqualToString:@"1.1"]) { return TLS1_1_VERSION; }
    if ([version isEqualToString:@"1.2"]) { return TLS1_2_VERSION; }
    if ([version isEqualToString:@"1.3"]) { return TLS1_3_VERSION; }
    // `tls-version-min 1.3 or-highest` 的第二段只是「版本不可用时取最高」，
    // BoringSSL 本身支持到 1.3，因此直接用最高版本。
    if (tokens.count >= 2 && [tokens[1] isEqualToString:@"or-highest"]) {
        return TLS1_3_VERSION;
    }
    return 0;
}

/// 生成 OpenVPN 同款的 subject 字符串：
/// XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN | ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL
/// （见 OpenVPN ssl_verify_openssl.c:x509_get_subject）。
static std::string OVPNSubjectString(X509 *cert) {
    if (cert == NULL) { return std::string(); }
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL) { return std::string(); }
    X509_NAME_print_ex(bio, X509_get_subject_name(cert), 0,
                       XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN |
                           ASN1_STRFLGS_UTF8_CONVERT | ASN1_STRFLGS_ESC_CTRL);
    BUF_MEM *mem = NULL;
    std::string out;
    if (BIO_get_mem_ptr(bio, &mem) == 1 && mem != NULL && mem->data != NULL) {
        out.assign(mem->data, mem->length);
    }
    BIO_free(bio);
    return out;
}

/// 取 subject 里最后一个 CN，与 OpenVPN 的 extract_x509_field_ssl 一致
/// （OpenVPN 循环到 lastpos，重复 CN 时取最后一个）。
static BOOL OVPNCommonName(X509 *cert, std::string *out) {
    if (cert == NULL || out == NULL) { return NO; }
    X509_NAME *name = X509_get_subject_name(cert);
    if (name == NULL) { return NO; }
    int last = -1;
    int next = -1;
    while ((next = X509_NAME_get_index_by_NID(name, NID_commonName, last)) >= 0) {
        last = next;
    }
    if (last < 0) { return NO; }
    X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, last);
    if (entry == NULL) { return NO; }
    ASN1_STRING *value = X509_NAME_ENTRY_get_data(entry);
    if (value == NULL) { return NO; }
    unsigned char *utf8 = NULL;
    int len = ASN1_STRING_to_UTF8(&utf8, value);
    if (len < 0 || utf8 == NULL) { return NO; }
    out->assign(reinterpret_cast<const char *>(utf8), static_cast<size_t>(len));
    OPENSSL_free(utf8);
    return YES;
}

static BOOL OVPNAddCACertificates(SSL_CTX *ctx, NSString *pem, NSError **error) {
    BIO *bio = BIO_new_mem_buf(pem.UTF8String, -1);
    if (bio == NULL) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"创建 CA PEM BIO 失败");
        return NO;
    }
    int count = 0;
    X509 *cert = NULL;
    while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
        int ok = X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), cert);
        X509_free(cert);
        if (ok != 1) {
            ERR_clear_error();
            BIO_free(bio);
            if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"把 CA 证书加入信任库失败");
            return NO;
        }
        count += 1;
    }
    ERR_clear_error();
    BIO_free(bio);
    if (count == 0) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"ca 里没有可解析的 X509 证书");
        return NO;
    }
    return YES;
}

static BOOL OVPNConfigureClientCertificate(SSL_CTX *ctx, NSString *certPEM,
                                           NSString *keyPEM, NSError **error) {
    BIO *certBIO = BIO_new_mem_buf(certPEM.UTF8String, -1);
    if (certBIO == NULL) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"创建客户端证书 PEM BIO 失败");
        return NO;
    }
    X509 *leaf = PEM_read_bio_X509(certBIO, NULL, NULL, NULL);
    if (leaf == NULL) {
        ERR_clear_error();
        BIO_free(certBIO);
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"客户端证书 PEM 无法解析");
        return NO;
    }
    if (SSL_CTX_use_certificate(ctx, leaf) != 1) {
        X509_free(leaf);
        ERR_clear_error();
        BIO_free(certBIO);
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"设置客户端证书失败");
        return NO;
    }
    X509_free(leaf);

    X509 *chain = NULL;
    while ((chain = PEM_read_bio_X509(certBIO, NULL, NULL, NULL)) != NULL) {
        int ok = SSL_CTX_add1_chain_cert(ctx, chain);
        X509_free(chain);
        if (ok != 1) {
            ERR_clear_error();
            BIO_free(certBIO);
            if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"设置客户端证书链失败");
            return NO;
        }
    }
    ERR_clear_error();
    BIO_free(certBIO);

    BIO *keyBIO = BIO_new_mem_buf(keyPEM.UTF8String, -1);
    if (keyBIO == NULL) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"创建客户端私钥 PEM BIO 失败");
        return NO;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(keyBIO, NULL, NULL, NULL);
    if (key == NULL) {
        ERR_clear_error();
        BIO_free(keyBIO);
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"客户端私钥 PEM 无法解析");
        return NO;
    }
    int ok = SSL_CTX_use_PrivateKey(ctx, key);
    EVP_PKEY_free(key);
    BIO_free(keyBIO);
    if (ok != 1) {
        ERR_clear_error();
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"设置客户端私钥失败");
        return NO;
    }
    // cert 先于 key 配置，文档保证此时不会静默丢弃不匹配的私钥；
    // 这里再显式检查一次，错误要暴露出来。
    if (SSL_CTX_check_private_key(ctx) != 1) {
        ERR_clear_error();
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"客户端证书与私钥不匹配");
        return NO;
    }
    return YES;
}

@interface OVPNTLSReadResult ()
@property (nonatomic, readwrite) OVPNTLSReadStatus status;
@property (nonatomic, readwrite, copy, nullable) NSData *data;
@property (nonatomic, readwrite, copy, nullable) NSError *error;
@end

@implementation OVPNTLSReadResult
- (instancetype)initWithStatus:(OVPNTLSReadStatus)status
                          data:(nullable NSData *)data
                         error:(nullable NSError *)error {
    self = [super init];
    if (self) {
        _status = status;
        _data = [data copy];
        _error = [error copy];
    }
    return self;
}
@end

@interface OVPNTLSClient ()
- (BOOL)verifyPeerCertificate:(X509 *)cert
                   preverified:(int)preverified
                      storeCtx:(X509_STORE_CTX *)storeCtx;
- (BOOL)flushOutputWithError:(NSError **)error;
- (BOOL)feedInput:(NSData *)data error:(NSError **)error;
- (BOOL)fillError:(int)sslError error:(NSError **)error;
- (void)captureHandshakeInfo;
@end

static int OVPNTLSExDataIndex(void) {
    static int index = -1;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    });
    return index;
}

/// 从 X509_STORE_CTX 反查当前 SSL 对象，再取出 OVPNTLSClient。
static OVPNTLSClient *OVPNClientFromStoreCtx(X509_STORE_CTX *storeCtx) {
    int sslIndex = SSL_get_ex_data_X509_STORE_CTX_idx();
    SSL *ssl = (SSL *)X509_STORE_CTX_get_ex_data(storeCtx, sslIndex);
    if (ssl == NULL) { return nil; }
    void *ptr = SSL_get_ex_data(ssl, OVPNTLSExDataIndex());
    if (ptr == NULL) { return nil; }
    return (__bridge OVPNTLSClient *)ptr;
}

/// SSL_CTX_set_verify 的回调。只做「在默认链验证通过的基础上再收紧」：
/// 默认验证失败时直接拒绝；链验证通过后对 leaf 做 EKU/KU/name pin 检查。
static int OVPNTLSVerifyCallback(int preverify_ok, X509_STORE_CTX *storeCtx) {
    OVPNTLSClient *client = OVPNClientFromStoreCtx(storeCtx);
    if (client == nil) { return 0; }
    X509 *cert = X509_STORE_CTX_get_current_cert(storeCtx);
    return [client verifyPeerCertificate:cert preverified:preverify_ok storeCtx:storeCtx] ? 1 : 0;
}

@implementation OVPNTLSClient {
    SSL_CTX *_ctx;
    SSL *_ssl;
    BIO *_rbio;
    BIO *_wbio;
    id<OVPNTLSIO> _io;

    BOOL _handshakeComplete;
    BOOL _closed;
    BOOL _remoteCertTLSConfigured;
    BOOL _remoteCertIsServer;
    std::string _verifyError;

    std::string _verifyName;
    /// 0 = subject（OpenVPN 默认）, 1 = name, 2 = name-prefix。
    NSInteger _verifyNameType;
}

- (nullable instancetype)initWithIO:(id<OVPNTLSIO>)io
                              caPEM:(NSString *)caPEM
                         clientCert:(nullable NSString *)clientCertPEM
                          clientKey:(nullable NSString *)clientKeyPEM
                     minimumVersion:(nullable NSString *)minimumVersion
                      remoteCertTLS:(nullable NSString *)remoteCertTLS
                     verifyX509Name:(nullable NSString *)verifyX509Name
                 verifyX509NameType:(nullable NSString *)verifyX509NameType
                              error:(NSError **)error {
    self = [super init];
    if (self == nil) { return nil; }

    _io = io;

    _ctx = SSL_CTX_new(TLS_client_method());
    if (_ctx == NULL) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"SSL_CTX_new 失败");
        return nil;
    }

    int minVersion = OVPNTLSVersionFromString(minimumVersion ?: @"1.2");
    if (minVersion == 0) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig,
                                          [NSString stringWithFormat:@"不支持的 tls-version-min「%@」", minimumVersion]);
        return nil;
    }
    if (SSL_CTX_set_min_proto_version(_ctx, minVersion) != 1 ||
        SSL_CTX_set_max_proto_version(_ctx, TLS1_3_VERSION) != 1) {
        ERR_clear_error();
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"设置 TLS 版本范围失败");
        return nil;
    }

    if (!OVPNAddCACertificates(_ctx, caPEM, error)) { return nil; }

    // 默认链验证走我们自己的 CA；remote-cert-tls / verify-x509-name 在回调里收紧。
    SSL_CTX_set_verify(_ctx, SSL_VERIFY_PEER, OVPNTLSVerifyCallback);

    if (remoteCertTLS.length > 0) {
        _remoteCertTLSConfigured = YES;
        NSString *value = remoteCertTLS.lowercaseString;
        if ([value isEqualToString:@"server"]) {
            _remoteCertIsServer = YES;
        } else if ([value isEqualToString:@"client"]) {
            _remoteCertIsServer = NO;
        } else {
            if (error) *error = OVPNMakeError(OVPNTLSErrorConfig,
                                              @"remote-cert-tls 只能是 server 或 client");
            return nil;
        }
    }

    if (verifyX509Name.length > 0) {
        NSString *type = (verifyX509NameType.length > 0 ? verifyX509NameType : @"subject").lowercaseString;
        if ([type isEqualToString:@"subject"]) {
            _verifyNameType = 0;
        } else if ([type isEqualToString:@"name"]) {
            _verifyNameType = 1;
        } else if ([type isEqualToString:@"name-prefix"]) {
            _verifyNameType = 2;
        } else {
            if (error) *error = OVPNMakeError(OVPNTLSErrorConfig,
                                              [NSString stringWithFormat:@"不支持的 verify-x509-name 类型「%@」", type]);
            return nil;
        }
        _verifyName = std::string(verifyX509Name.UTF8String);
    } else if (verifyX509NameType.length > 0) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig,
                                          @"verify-x509-name-type 需要同时配置 verify-x509-name");
        return nil;
    }

    if (clientCertPEM.length > 0 && clientKeyPEM.length > 0) {
        if (!OVPNConfigureClientCertificate(_ctx, clientCertPEM, clientKeyPEM, error)) {
            return nil;
        }
    } else if (clientCertPEM.length > 0 || clientKeyPEM.length > 0) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"cert 与 key 必须成对配置");
        return nil;
    }

    _ssl = SSL_new(_ctx);
    if (_ssl == NULL) {
        ERR_clear_error();
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"SSL_new 失败");
        return nil;
    }
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (rbio == NULL || wbio == NULL) {
        BIO_free(rbio);
        BIO_free(wbio);
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"创建 BoringSSL memory BIO 失败");
        return nil;
    }
    // SSL_set_bio 接管两个 BIO 的所有权，之后只能通过 SSL_free 释放。
    SSL_set_bio(_ssl, rbio, wbio);
    _rbio = rbio;
    _wbio = wbio;
    SSL_set_connect_state(_ssl);
    if (SSL_set_ex_data(_ssl, OVPNTLSExDataIndex(), (__bridge void *)self) != 1) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorConfig, @"设置 SSL ex_data 失败");
        return nil;
    }
    return self;
}

- (void)dealloc {
    // SSL_free 会释放 SSL_set_bio 接管的 rbio/wbio，不能重复 free。
    if (_ssl != NULL) { SSL_free(_ssl); }
    if (_ctx != NULL) { SSL_CTX_free(_ctx); }
}

- (BOOL)isHandshakeComplete {
    return _handshakeComplete;
}

- (nullable NSString *)negotiatedVersion {
    if (!_handshakeComplete || _ssl == NULL) { return nil; }
    switch (SSL_version(_ssl)) {
        case TLS1_VERSION: return @"TLSv1";
        case TLS1_1_VERSION: return @"TLSv1.1";
        case TLS1_2_VERSION: return @"TLSv1.2";
        case TLS1_3_VERSION: return @"TLSv1.3";
        default: return @"unknown";
    }
}

- (nullable NSString *)negotiatedCipher {
    if (!_handshakeComplete || _ssl == NULL) { return nil; }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(_ssl);
    if (cipher == NULL) { return nil; }
    return [NSString stringWithUTF8String:SSL_CIPHER_get_name(cipher)];
}

- (nullable NSString *)peerSubject {
    if (!_handshakeComplete || _ssl == NULL) { return nil; }
    X509 *peer = SSL_get_peer_certificate(_ssl);
    if (peer == NULL) { return nil; }
    std::string subject = OVPNSubjectString(peer);
    X509_free(peer);
    return [NSString stringWithUTF8String:subject.c_str()];
}

- (void)close {
    _closed = YES;
}

#if defined(OVPN_TLS_SELFTEST)
- (BOOL)sendKeyUpdateForTesting:(NSError **)error {
    if (!_handshakeComplete || _ssl == NULL) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorHandshake, @"TLS 未完成握手，不能发 KeyUpdate");
        return NO;
    }
    if (SSL_version(_ssl) != TLS1_3_VERSION) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorHandshake, @"KeyUpdate 只适用于 TLS 1.3");
        return NO;
    }
    ERR_clear_error();
    if (SSL_key_update(_ssl, SSL_KEY_UPDATE_REQUESTED) != 1) {
        [self fillError:SSL_ERROR_SSL error:error];
        return NO;
    }
    return [self flushOutputWithError:error];
}
#endif

// MARK: - 握手与读写

- (BOOL)handshakeWithDeadline:(NSDate *)deadline error:(NSError **)error {
    if (_closed) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorClosed, @"TLS 已关闭");
        return NO;
    }
    if (_handshakeComplete) { return YES; }
    while (YES) {
        if (!_verifyError.empty()) {
            if (error) *error = OVPNMakeError(OVPNTLSErrorCertificate,
                                              [NSString stringWithUTF8String:_verifyError.c_str()]);
            return NO;
        }
        ERR_clear_error();
        int ret = SSL_do_handshake(_ssl);
        // 每次 SSL 调用后都要把 wbio 里的记录发走：ClientHello / Finished /
        // TLS 1.3 的 KeyUpdate 响应都走这里。
        if (![self flushOutputWithError:error]) { return NO; }
        if (ret == 1) {
            [self captureHandshakeInfo];
            return YES;
        }
        int sslError = SSL_get_error(_ssl, ret);
        if (![self handleWouldBlock:sslError deadline:deadline error:error]) {
            return NO;
        }
    }
}

- (OVPNTLSReadResult *)readMax:(NSUInteger)max deadline:(NSDate *)deadline {
    if (_closed) {
        return [[OVPNTLSReadResult alloc]
                initWithStatus:OVPNTLSReadStatusClosed data:nil
                         error:OVPNMakeError(OVPNTLSErrorClosed, @"TLS 已关闭")];
    }
    if (!_handshakeComplete) {
        return [[OVPNTLSReadResult alloc]
                initWithStatus:OVPNTLSReadStatusError data:nil
                         error:OVPNMakeError(OVPNTLSErrorRead, @"TLS 未完成握手")];
    }
    while (YES) {
        uint8_t buffer[16384];
        NSUInteger capacity = MIN(max, sizeof(buffer));
        if (capacity == 0) {
            return [[OVPNTLSReadResult alloc]
                    initWithStatus:OVPNTLSReadStatusOK data:[NSData data] error:nil];
        }
        ERR_clear_error();
        int ret = SSL_read(_ssl, buffer, (int)capacity);
        // TLS 1.3 的 NewSessionTicket / KeyUpdate 会被 SSL_read 内部消费；
        // 需要回 KeyUpdate 时这里把响应发出去。它们不会变成 OpenVPN 控制消息。
        NSError *writeError = nil;
        if (![self flushOutputWithError:&writeError]) {
            return [[OVPNTLSReadResult alloc]
                    initWithStatus:OVPNTLSReadStatusError data:nil error:writeError];
        }
        if (ret > 0) {
            NSData *data = [NSData dataWithBytes:buffer length:(NSUInteger)ret];
            return [[OVPNTLSReadResult alloc]
                    initWithStatus:OVPNTLSReadStatusOK data:data error:nil];
        }
        int sslError = SSL_get_error(_ssl, ret);
        if (sslError == SSL_ERROR_WANT_READ) {
            if ([deadline timeIntervalSinceNow] <= 0) {
                return [[OVPNTLSReadResult alloc]
                        initWithStatus:OVPNTLSReadStatusTimeout data:nil error:nil];
            }
            NSData *input = [_io readTLS:16384 deadline:deadline];
            if (input == nil) {
                if ([_io isTLSClosed]) {
                    return [[OVPNTLSReadResult alloc]
                            initWithStatus:OVPNTLSReadStatusClosed data:nil
                                     error:OVPNMakeError(OVPNTLSErrorClosed, @"TLS 控制通道已关闭")];
                }
                return [[OVPNTLSReadResult alloc]
                        initWithStatus:OVPNTLSReadStatusTimeout data:nil error:nil];
            }
            NSError *feedError = nil;
            if (![self feedInput:input error:&feedError]) {
                return [[OVPNTLSReadResult alloc]
                        initWithStatus:OVPNTLSReadStatusError data:nil error:feedError];
            }
            continue;
        }
        if (sslError == SSL_ERROR_WANT_WRITE) { continue; }
        if (sslError == SSL_ERROR_ZERO_RETURN) {
            return [[OVPNTLSReadResult alloc]
                    initWithStatus:OVPNTLSReadStatusClosed data:nil
                             error:OVPNMakeError(OVPNTLSErrorClosed, @"TLS 收到 close_notify")];
        }
        NSError *sslErrorValue = nil;
        [self fillError:sslError error:&sslErrorValue];
        return [[OVPNTLSReadResult alloc]
                initWithStatus:OVPNTLSReadStatusError data:nil error:sslErrorValue];
    }
}

- (BOOL)write:(NSData *)data deadline:(NSDate *)deadline error:(NSError **)error {
    if (_closed) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorClosed, @"TLS 已关闭");
        return NO;
    }
    if (!_handshakeComplete) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorWrite, @"TLS 未完成握手");
        return NO;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger total = data.length;
    NSUInteger offset = 0;
    while (offset < total) {
        NSUInteger remaining = total - offset;
        int chunk = (int)MIN(remaining, (NSUInteger)INT_MAX);
        ERR_clear_error();
        int ret = SSL_write(_ssl, bytes + offset, chunk);
        if (![self flushOutputWithError:error]) { return NO; }
        if (ret > 0) {
            offset += (NSUInteger)ret;
            continue;
        }
        int sslError = SSL_get_error(_ssl, ret);
        if (sslError == SSL_ERROR_WANT_READ) {
            if ([deadline timeIntervalSinceNow] <= 0) {
                if (error) *error = OVPNMakeError(OVPNTLSErrorTimeout, @"TLS 写入超时");
                return NO;
            }
            NSData *input = [_io readTLS:16384 deadline:deadline];
            if (input == nil) {
                if ([_io isTLSClosed]) {
                    if (error) *error = OVPNMakeError(OVPNTLSErrorClosed, @"TLS 控制通道已关闭");
                } else if (error) {
                    *error = OVPNMakeError(OVPNTLSErrorTimeout, @"TLS 写入超时");
                }
                return NO;
            }
            if (![self feedInput:input error:error]) { return NO; }
            continue;
        }
        if (sslError == SSL_ERROR_WANT_WRITE) { continue; }
        if (sslError == SSL_ERROR_ZERO_RETURN) {
            if (error) *error = OVPNMakeError(OVPNTLSErrorClosed, @"TLS 收到 close_notify");
            return NO;
        }
        [self fillError:sslError error:error];
        return NO;
    }
    return YES;
}

/// 处理 handshake/read 里 WANT_READ / WANT_WRITE 的共同部分。
/// 返回 NO 表示已经写入 error，调用方应结束。
- (BOOL)handleWouldBlock:(int)sslError deadline:(NSDate *)deadline error:(NSError **)error {
    if (sslError == SSL_ERROR_WANT_WRITE) { return YES; }
    if (sslError != SSL_ERROR_WANT_READ) {
        if (sslError == SSL_ERROR_ZERO_RETURN) {
            if (error) *error = OVPNMakeError(OVPNTLSErrorClosed, @"TLS 收到 close_notify");
        } else {
            [self fillError:sslError error:error];
        }
        return NO;
    }
    if ([deadline timeIntervalSinceNow] <= 0) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorTimeout, @"TLS 握手超时");
        return NO;
    }
    NSData *input = [_io readTLS:16384 deadline:deadline];
    if (input == nil) {
        if ([_io isTLSClosed]) {
            if (error) *error = OVPNMakeError(OVPNTLSErrorClosed, @"TLS 控制通道已关闭");
        } else if (error) {
            *error = OVPNMakeError(OVPNTLSErrorTimeout, @"TLS 握手超时");
        }
        return NO;
    }
    return [self feedInput:input error:error];
}

- (BOOL)flushOutputWithError:(NSError **)error {
    while (BIO_ctrl_pending(_wbio) > 0) {
        size_t pending = BIO_ctrl_pending(_wbio);
        NSMutableData *out = [NSMutableData dataWithLength:pending];
        int got = BIO_read(_wbio, out.mutableBytes, (int)pending);
        if (got <= 0) {
            ERR_clear_error();
            if (error) *error = OVPNMakeError(OVPNTLSErrorWrite, @"读取 BoringSSL 输出 BIO 失败");
            return NO;
        }
        out.length = (NSUInteger)got;
        if (![_io writeTLS:out error:error]) { return NO; }
    }
    return YES;
}

- (BOOL)feedInput:(NSData *)data error:(NSError **)error {
    if (data.length == 0) { return YES; }
    if (data.length > (NSUInteger)INT_MAX) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorRead, @"TLS 输入过大");
        return NO;
    }
    int written = BIO_write(_rbio, data.bytes, (int)data.length);
    if (written != (int)data.length) {
        ERR_clear_error();
        if (error) *error = OVPNMakeError(OVPNTLSErrorRead, @"写入 BoringSSL 输入 BIO 失败");
        return NO;
    }
    return YES;
}

- (BOOL)fillError:(int)sslError error:(NSError **)error {
    if (!_verifyError.empty()) {
        if (error) *error = OVPNMakeError(OVPNTLSErrorCertificate,
                                          [NSString stringWithUTF8String:_verifyError.c_str()]);
        return NO;
    }
    std::string detail;
    uint32_t packed = 0;
    while ((packed = ERR_get_error()) != 0) {
        char buffer[256] = {0};
        ERR_error_string_n(packed, buffer, sizeof(buffer));
        if (!detail.empty()) { detail += "; "; }
        detail += buffer;
    }
    NSString *message;
    if (detail.empty()) {
        message = [NSString stringWithFormat:@"TLS 操作失败（SSL_get_error=%d）", sslError];
    } else {
        message = [NSString stringWithFormat:@"TLS 操作失败（SSL_get_error=%d）：%s",
                   sslError, detail.c_str()];
    }
    if (error) *error = OVPNMakeError(OVPNTLSErrorHandshake, message);
    return NO;
}

- (void)captureHandshakeInfo {
    _handshakeComplete = YES;
    // 清掉可能残留的握手期错误，避免影响后续 SSL_read/SSL_write 的
    // SSL_get_error 判断。
    ERR_clear_error();
}

// MARK: - 证书校验

- (BOOL)verifyPeerCertificate:(X509 *)cert
                   preverified:(int)preverified
                      storeCtx:(X509_STORE_CTX *)storeCtx {
    if (preverified != 1) {
        long code = X509_STORE_CTX_get_error(storeCtx);
        std::string subject = cert != NULL ? OVPNSubjectString(cert) : std::string();
        _verifyError = "服务端证书校验失败：" +
            std::string(X509_verify_cert_error_string(code));
        if (!subject.empty()) {
            _verifyError += "（" + subject + "）";
        }
        return NO;
    }

    // 链上的中间证书不重复做 leaf 检查。
    int depth = X509_STORE_CTX_get_error_depth(storeCtx);
    if (depth != 0 || cert == NULL) { return YES; }

    if (_remoteCertTLSConfigured) {
        // OpenVPN 的 --remote-cert-tls 宏会展开成 remote-cert-ku + remote-cert-eku；
        // 这里按同样语义要求 KU 扩展存在，并要求 leaf 带对应的 EKU。
        ASN1_BIT_STRING *keyUsage = (ASN1_BIT_STRING *)X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
        if (keyUsage == NULL) {
            _verifyError = _remoteCertIsServer
                ? "服务端证书不满足 remote-cert-tls server：证书没有 keyUsage 扩展"
                : "服务端证书不满足 remote-cert-tls client：证书没有 keyUsage 扩展";
            return NO;
        }
        ASN1_BIT_STRING_free(keyUsage);

        uint32_t extended = X509_get_extended_key_usage(cert);
        if (extended == UINT32_MAX) {
            _verifyError = _remoteCertIsServer
                ? "服务端证书不满足 remote-cert-tls server：证书没有 extendedKeyUsage 扩展"
                : "服务端证书不满足 remote-cert-tls client：证书没有 extendedKeyUsage 扩展";
            return NO;
        }
        uint32_t wanted = _remoteCertIsServer ? XKU_SSL_SERVER : XKU_SSL_CLIENT;
        if ((extended & wanted) == 0) {
            _verifyError = _remoteCertIsServer
                ? "服务端证书不满足 remote-cert-tls server：缺少 TLS Web Server Authentication EKU"
                : "服务端证书不满足 remote-cert-tls client：缺少 TLS Web Client Authentication EKU";
            return NO;
        }
    }

    if (!_verifyName.empty()) {
        std::string actual;
        if (_verifyNameType == 0) {
            actual = OVPNSubjectString(cert);
        } else if (!OVPNCommonName(cert, &actual)) {
            _verifyError = "服务端证书不满足 verify-x509-name：subject 里没有 CN";
            return NO;
        }

        BOOL matches = NO;
        if (_verifyNameType == 2) {
            matches = actual.compare(0, _verifyName.size(), _verifyName) == 0;
        } else {
            matches = actual == _verifyName;
        }
        if (!matches) {
            const char *typeName = _verifyNameType == 0 ? "subject"
                                   : _verifyNameType == 1 ? "name" : "name-prefix";
            _verifyError = std::string("服务端证书不满足 verify-x509-name（类型 ") + typeName +
                "，实际「" + actual + "」，期望「" + _verifyName + "」）";
            return NO;
        }
    }

    return YES;
}

@end
