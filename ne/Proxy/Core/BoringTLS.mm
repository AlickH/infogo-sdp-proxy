//
// BoringTLS.mm
// 通用 TLS 客户端的 BoringSSL 实现。设计说明见 BoringTLS.h。
//

#import "BoringTLS.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <string>

NSErrorDomain const BoringTLSErrorDomain = @"BoringTLS";

BOOL BoringTLSIsConfigurationError(NSError * _Nullable error) {
    if (error == nil) { return NO; }
    return [error.domain isEqualToString:BoringTLSErrorDomain]
        && error.code == BoringTLSErrorConfig;
}

static NSError *BTLError(BoringTLSErrorCode code, NSString *message) {
    return [NSError errorWithDomain:BoringTLSErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"TLS"}];
}

/// 把 BoringSSL 错误队列里的内容拼成一行，并报告其中是否有指定 reason。
/// 调用方负责在 SSL 调用前 ERR_clear_error。
static NSString *BTLDrainErrorQueue(BOOL *hasECHRejected) {
    NSMutableString *text = [NSMutableString string];
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        if (ERR_GET_REASON(e) == SSL_R_ECH_REJECTED) {
            if (hasECHRejected != NULL) { *hasECHRejected = YES; }
        }
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        if (text.length > 0) { [text appendString:@"; "]; }
        [text appendString:[NSString stringWithUTF8String:buf]];
    }
    return text;
}

static BOOL BTLIsIPLiteral(NSString *name) {
    if (name.length == 0) { return NO; }
    unsigned char buf[16];
    if (inet_pton(AF_INET, name.UTF8String, buf) == 1) { return YES; }
    if (inet_pton(AF_INET6, name.UTF8String, buf) == 1) { return YES; }
    return NO;
}

/// 证书 DER 的 SHA-256（小写十六进制）。与 mihomo 的 CalculateFingerprint 同语义：
/// 对整张证书 DER 求哈希，不是对 SPKI。
static NSString *BTLCertificateSHA256Hex(X509 *cert) {
    unsigned char *der = NULL;
    int len = i2d_X509(cert, &der);
    if (len <= 0 || der == NULL) { return nil; }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    NSString *hex = nil;
    if (EVP_Digest(der, (size_t)len, digest, &digestLen, EVP_sha256(), NULL) == 1) {
        NSMutableString *s = [NSMutableString stringWithCapacity:digestLen * 2];
        for (unsigned int i = 0; i < digestLen; i++) {
            [s appendFormat:@"%02x", digest[i]];
        }
        hex = s;
    }
    OPENSSL_free(der);
    return hex;
}

static NSData *BTLDataFromHex(NSString *hex) {
    NSString *s = [hex stringByReplacingOccurrencesOfString:@":" withString:@""];
    s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length % 2 != 0) { return nil; }
    NSMutableData *data = [NSMutableData dataWithCapacity:s.length / 2];
    for (NSUInteger i = 0; i + 1 < s.length; i += 2) {
        unsigned int byte = 0;
        if ([[NSScanner scannerWithString:[s substringWithRange:NSMakeRange(i, 2)]]
                scanHexInt:&byte] == NO) {
            return nil;
        }
        uint8_t b = (uint8_t)byte;
        [data appendBytes:&b length:1];
    }
    return data;
}

/// 配置 X509_VERIFY_PARAM 里的主机名/IP。返回 NO 表示设置失败。
static BOOL BTLSetVerifyName(X509_VERIFY_PARAM *param, NSString *name) {
    if (name.length == 0) { return YES; }
    if (BTLIsIPLiteral(name)) {
        return X509_VERIFY_PARAM_set1_ip_asc(param, name.UTF8String) == 1;
    }
    const char *utf8 = name.UTF8String;
    return X509_VERIFY_PARAM_set1_host(param, utf8, utf8 ? strlen(utf8) : 0) == 1;
}

/// 校验链：链首是 leaf；rootOverride 非空时用它作为唯一信任根（fingerprint
/// 命中非叶证书的语义），否则用系统信任库。name 为空表示只验链不验名。
static BOOL BTLVerifyChain(STACK_OF(X509) *certs, X509 *rootOverride,
                           NSString *name, NSString **errorOut) {
    if (certs == NULL || sk_X509_num(certs) <= 0) {
        if (errorOut) { *errorOut = @"服务端没有提供证书链"; }
        return NO;
    }
    X509 *leaf = sk_X509_value(certs, 0);
    X509_STORE *store = X509_STORE_new();
    if (store == NULL) {
        if (errorOut) { *errorOut = @"X509_STORE_new 失败"; }
        return NO;
    }
    BOOL ok = NO;
    X509_STORE_CTX *ctx = NULL;
    STACK_OF(X509) *untrusted = NULL;
    do {
        if (rootOverride != NULL) {
            if (X509_STORE_add_cert(store, rootOverride) != 1) {
                if (errorOut) { *errorOut = @"把 pin 命中的证书加入信任根失败"; }
                break;
            }
        } else if (X509_STORE_set_default_paths(store) != 1) {
            if (errorOut) { *errorOut = @"无法加载系统信任库"; }
            break;
        }
        untrusted = sk_X509_new_null();
        if (untrusted == NULL) {
            if (errorOut) { *errorOut = @"sk_X509_new_null 失败"; }
            break;
        }
        for (int i = 1; i < sk_X509_num(certs); i++) {
            sk_X509_push(untrusted, sk_X509_value(certs, i));
        }
        ctx = X509_STORE_CTX_new();
        if (ctx == NULL) {
            if (errorOut) { *errorOut = @"X509_STORE_CTX_new 失败"; }
            break;
        }
        if (X509_STORE_CTX_init(ctx, store, leaf, untrusted) != 1) {
            if (errorOut) { *errorOut = @"X509_STORE_CTX_init 失败"; }
            break;
        }
        if (rootOverride != NULL) {
            // 允许 pin 非自签名的中间 CA 作为信任锚（与 Go crypto/x509 Roots 语义一致）
            X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx),
                                        X509_V_FLAG_PARTIAL_CHAIN);
        }
        if (!BTLSetVerifyName(X509_STORE_CTX_get0_param(ctx), name)) {
            if (errorOut) { *errorOut = @"设置证书名字校验参数失败"; }
            break;
        }
        if (X509_verify_cert(ctx) == 1) {
            ok = YES;
        } else if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"%s",
                         X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx))];
        }
    } while (0);
    if (ctx != NULL) { X509_STORE_CTX_free(ctx); }
    if (untrusted != NULL) { sk_X509_free(untrusted); }
    X509_STORE_free(store);
    return ok;
}

/// 把 PEM 里的第一张证书作为 leaf 装进 ctx，后续证书作为链。
static BOOL BTLUseCertificateChain(SSL_CTX *ctx, NSString *pem, NSString **errorOut) {
    const char *utf8 = pem.UTF8String;
    BIO *bio = BIO_new_mem_buf(utf8, utf8 ? (int)strlen(utf8) : 0);
    if (bio == NULL) {
        if (errorOut) { *errorOut = @"创建证书 PEM BIO 失败"; }
        return NO;
    }
    X509 *leaf = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    if (leaf == NULL) {
        ERR_clear_error();
        BIO_free(bio);
        if (errorOut) { *errorOut = @"certificate 里没有可解析的 PEM 证书"; }
        return NO;
    }
    BOOL ok = NO;
    do {
        if (SSL_CTX_use_certificate(ctx, leaf) != 1) {
            if (errorOut) { *errorOut = @"设置客户端证书失败"; }
            break;
        }
        BOOL chainOk = YES;
        for (;;) {
            X509 *chainCert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
            if (chainCert == NULL) {
                ERR_clear_error();
                break;
            }
            int rc = SSL_CTX_add1_chain_cert(ctx, chainCert);
            X509_free(chainCert);
            if (rc != 1) {
                if (errorOut) { *errorOut = @"设置客户端证书链失败"; }
                chainOk = NO;
                break;
            }
        }
        ok = chainOk;
    } while (0);
    X509_free(leaf);
    BIO_free(bio);
    return ok;
}

static BOOL BTLUsePrivateKey(SSL_CTX *ctx, NSString *pem, NSString **errorOut) {
    const char *utf8 = pem.UTF8String;
    BIO *bio = BIO_new_mem_buf(utf8, utf8 ? (int)strlen(utf8) : 0);
    if (bio == NULL) {
        if (errorOut) { *errorOut = @"创建私钥 PEM BIO 失败"; }
        return NO;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (key == NULL) {
        ERR_clear_error();
        if (errorOut) { *errorOut = @"private-key 里没有可解析的 PEM 私钥"; }
        return NO;
    }
    int rc = SSL_CTX_use_PrivateKey(ctx, key);
    EVP_PKEY_free(key);
    if (rc != 1) {
        ERR_clear_error();
        // BoringSSL 在 use_PrivateKey 阶段就会比对公钥：失败通常意味着
        // certificate 与 private-key 不是同一对。
        if (errorOut) {
            *errorOut = @"客户端证书与私钥不匹配（SSL_CTX_use_PrivateKey 失败）";
        }
        return NO;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        ERR_clear_error();
        if (errorOut) { *errorOut = @"客户端证书与私钥不匹配"; }
        return NO;
    }
    return YES;
}

/// fingerprint/name-cert-verify 路径用：先让链构建走完（不因默认验证失败中断），
/// 握手后再按 mihomo 语义自己校验。
static int BTLAcceptAllVerifyCallback(int preverifyOK, X509_STORE_CTX *ctx) {
    (void)preverifyOK;
    (void)ctx;
    return 1;
}

@implementation BoringTLSOptions
- (instancetype)init {
    self = [super init];
    if (self) {
        _serverName = @"";
        _alpn = @[];
    }
    return self;
}
@end

@implementation BoringTLSClient {
    SSL_CTX *_ctx;
    SSL *_ssl;
    BIO *_rbio;
    BIO *_wbio;
    NSMutableData *_pendingOutput;

    BOOL _handshakeComplete;
    BOOL _echRequested;
    BOOL _shutdownSent;
    NSString *_fingerprintHex;
    NSString *_nameCertVerify;
    NSString *_serverName;
    X509 *_rootCA;
}

- (nullable instancetype)initWithOptions:(BoringTLSOptions *)options
                                   error:(NSError **)error {
    self = [super init];
    if (self == nil) { return nil; }

    _serverName = [options.serverName copy] ?: @"";
    _fingerprintHex = [[options.fingerprintHex
        stringByReplacingOccurrencesOfString:@":" withString:@""] lowercaseString];
    _nameCertVerify = [options.nameCertVerify copy];
    _echRequested = options.echConfigList.length > 0;
    _pendingOutput = [NSMutableData data];

    _ctx = SSL_CTX_new(TLS_client_method());
    if (_ctx == NULL) {
        if (error) { *error = BTLError(BoringTLSErrorConfig, @"SSL_CTX_new 失败"); }
        return nil;
    }

    BOOL hasPin = _fingerprintHex.length > 0;
    BOOL hasNameVerify = _nameCertVerify.length > 0;
    if (options.rootCADER.length > 0) {
        const unsigned char *cursor = (const unsigned char *)options.rootCADER.bytes;
        _rootCA = d2i_X509(NULL, &cursor, (long)options.rootCADER.length);
        if (_rootCA == NULL) {
            ERR_clear_error();
            if (error) {
                *error = BTLError(BoringTLSErrorConfig, @"自定义上游根证书解析失败");
            }
            return nil;
        }
    }
    if (_fingerprintHex.length > 0) {
        NSData *pin = BTLDataFromHex(_fingerprintHex);
        if (pin.length != 32) {
            if (error) {
                *error = BTLError(BoringTLSErrorConfig,
                                  @"fingerprint 必须是 32 字节（sha256）的十六进制");
            }
            return nil;
        }
    }

    if (hasPin || hasNameVerify) {
        // 显式 pin / name-cert-verify 优先于 skip-cert-verify（mihomo 的
        // GetTLSConfig 同样会覆盖 InsecureSkipVerify）。这两者都要在握手后
        // 自行校验；默认验证只负责把链建出来，不能提前因为「不在系统信任库」
        // 之类的原因掐断握手。
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_PEER, BTLAcceptAllVerifyCallback);
    } else if (options.skipVerify) {
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_NONE, NULL);
    } else if (_rootCA != NULL) {
        // 自定义根：先让链建立（不因「不在系统信任库」提前掐断），
        // 握手后再用 _rootCA 做完整链校验 + 主机名校验。
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_PEER, BTLAcceptAllVerifyCallback);
    } else {
        SSL_CTX_set_verify(_ctx, SSL_VERIFY_PEER, NULL);
        if (SSL_CTX_set_default_verify_paths(_ctx) != 1) {
            ERR_clear_error();
            if (error) {
                *error = BTLError(BoringTLSErrorConfig, @"加载系统信任库失败");
            }
            return nil;
        }
    }

    if (options.echConfigList.length > 0) {
        // ECH 只存在于 TLS 1.3。mihomo 的语义是：开了 ECH 就把最低版本抬到 1.3。
        if (SSL_CTX_set_min_proto_version(_ctx, TLS1_3_VERSION) != 1) {
            ERR_clear_error();
            if (error) { *error = BTLError(BoringTLSErrorConfig, @"设置 TLS 1.3 失败"); }
            return nil;
        }
    } else {
        if (SSL_CTX_set_min_proto_version(_ctx, TLS1_2_VERSION) != 1) {
            ERR_clear_error();
            if (error) { *error = BTLError(BoringTLSErrorConfig, @"设置 TLS 最低版本失败"); }
            return nil;
        }
    }

    if (options.maxTLSVersion.length > 0) {
        int maxVersion = 0;
        if ([options.maxTLSVersion isEqualToString:@"1.2"]) {
            maxVersion = TLS1_2_VERSION;
        } else if ([options.maxTLSVersion isEqualToString:@"1.3"]) {
            maxVersion = TLS1_3_VERSION;
        } else {
            if (error) {
                *error = BTLError(BoringTLSErrorConfig,
                                  @"maxTLSVersion 只支持 1.2 / 1.3");
            }
            return nil;
        }
        if (SSL_CTX_set_max_proto_version(_ctx, maxVersion) != 1) {
            ERR_clear_error();
            if (error) { *error = BTLError(BoringTLSErrorConfig, @"设置 TLS 最高版本失败"); }
            return nil;
        }
    }

    BOOL hasCert = options.clientCertificatePEM.length > 0;
    BOOL hasKey = options.clientPrivateKeyPEM.length > 0;
    if (hasCert != hasKey) {
        if (error) {
            *error = BTLError(BoringTLSErrorConfig,
                              @"certificate 与 private-key 必须成对配置");
        }
        return nil;
    }
    if (hasCert) {
        NSString *reason = nil;
        if (!BTLUseCertificateChain(_ctx, options.clientCertificatePEM, &reason)) {
            if (error) { *error = BTLError(BoringTLSErrorConfig, reason); }
            return nil;
        }
        if (!BTLUsePrivateKey(_ctx, options.clientPrivateKeyPEM, &reason)) {
            if (error) { *error = BTLError(BoringTLSErrorConfig, reason); }
            return nil;
        }
    }

    if (options.alpn.count > 0) {
        std::string wire;
        for (NSString *proto in options.alpn) {
            const char *utf8 = proto.UTF8String;
            size_t len = utf8 ? strlen(utf8) : 0;
            if (len == 0 || len > 255) {
                if (error) {
                    *error = BTLError(BoringTLSErrorConfig,
                                      [NSString stringWithFormat:@"ALPN 长度非法「%@」", proto]);
                }
                return nil;
            }
            wire.push_back((char)len);
            wire.append(utf8, len);
        }
        if (SSL_CTX_set_alpn_protos(_ctx, (const uint8_t *)wire.data(),
                                    (unsigned)wire.size()) != 0) {
            ERR_clear_error();
            if (error) { *error = BTLError(BoringTLSErrorConfig, @"设置 ALPN 失败"); }
            return nil;
        }
    }

    _ssl = SSL_new(_ctx);
    if (_ssl == NULL) {
        ERR_clear_error();
        if (error) { *error = BTLError(BoringTLSErrorConfig, @"SSL_new 失败"); }
        return nil;
    }

    if (_serverName.length > 0 && !BTLIsIPLiteral(_serverName)) {
        if (SSL_set_tlsext_host_name(_ssl, _serverName.UTF8String) != 1) {
            ERR_clear_error();
            if (error) { *error = BTLError(BoringTLSErrorConfig, @"设置 SNI 失败"); }
            return nil;
        }
    }

    // 名字校验交给 SSL 内建验证的两种情况：普通系统信任链路径，或显式
    // name-cert-verify（改用显式名字）。fingerprint 路径按 mihomo 语义只 pin
    // （除非还配了 name-cert-verify），所以这里跳过名字检查。
    if (!options.skipVerify && !hasPin) {
        NSString *name = hasNameVerify ? _nameCertVerify : _serverName;
        if (name.length > 0) {
            int rc = BTLIsIPLiteral(name)
                ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(_ssl), name.UTF8String)
                : SSL_set1_host(_ssl, name.UTF8String);
            if (rc != 1) {
                ERR_clear_error();
                if (error) { *error = BTLError(BoringTLSErrorConfig, @"设置主机名校验失败"); }
                return nil;
            }
        }
    }

    if (options.echConfigList.length > 0) {
        if (SSL_set1_ech_config_list(_ssl,
                                     (const uint8_t *)options.echConfigList.bytes,
                                     (size_t)options.echConfigList.length) != 1) {
            ERR_clear_error();
            if (error) {
                *error = BTLError(BoringTLSErrorConfig,
                                  @"ECHConfigList 无法解析（ech-opts.config 不是合法 base64 ECHConfigList）");
            }
            return nil;
        }
        // 配置不合法（比如里面没有本实现支持的 HPKE 套件）时不要悄悄退化成
        // 明文 ClientHello，直接失败。
        SSL_set_reject_unusable_ech_config(_ssl, 1);
    }

    _rbio = BIO_new(BIO_s_mem());
    _wbio = BIO_new(BIO_s_mem());
    if (_rbio == NULL || _wbio == NULL) {
        BIO_free(_rbio);
        BIO_free(_wbio);
        _rbio = NULL;
        _wbio = NULL;
        if (error) { *error = BTLError(BoringTLSErrorConfig, @"创建 memory BIO 失败"); }
        return nil;
    }
    // SSL_set_bio 接管两个 BIO 的所有权。
    SSL_set_bio(_ssl, _rbio, _wbio);
    SSL_set_connect_state(_ssl);
    SSL_set_mode(_ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    return self;
}

- (void)dealloc {
    if (_rootCA != NULL) { X509_free(_rootCA); }
    if (_ssl != NULL) { SSL_free(_ssl); }
    if (_ctx != NULL) { SSL_CTX_free(_ctx); }
}

- (BOOL)isHandshakeComplete { return _handshakeComplete; }

- (BOOL)echAccepted {
    if (!_handshakeComplete || _ssl == NULL) { return NO; }
    return SSL_ech_accepted(_ssl) == 1;
}

- (NSString *)negotiatedVersion {
    if (!_handshakeComplete || _ssl == NULL) { return nil; }
    switch (SSL_version(_ssl)) {
        case TLS1_VERSION: return @"TLSv1";
        case TLS1_1_VERSION: return @"TLSv1.1";
        case TLS1_2_VERSION: return @"TLSv1.2";
        case TLS1_3_VERSION: return @"TLSv1.3";
        default: return @"unknown";
    }
}

- (NSString *)negotiatedCipher {
    if (!_handshakeComplete || _ssl == NULL) { return nil; }
    const SSL_CIPHER *cipher = SSL_get_current_cipher(_ssl);
    if (cipher == NULL) { return nil; }
    return [NSString stringWithUTF8String:SSL_CIPHER_get_name(cipher)];
}

- (NSString *)peerSubject {
    if (_ssl == NULL) { return nil; }
    X509 *peer = SSL_get_peer_certificate(_ssl);
    if (peer == NULL) { return nil; }
    BIO *bio = BIO_new(BIO_s_mem());
    NSString *result = nil;
    if (bio != NULL) {
        X509_NAME_print_ex(bio, X509_get_subject_name(peer), 0,
                           XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN |
                               ASN1_STRFLGS_UTF8_CONVERT);
        BUF_MEM *mem = NULL;
        if (BIO_get_mem_ptr(bio, &mem) == 1 && mem != NULL && mem->data != NULL) {
            result = [[NSString alloc] initWithBytes:mem->data
                                              length:mem->length
                                            encoding:NSUTF8StringEncoding];
        }
        BIO_free(bio);
    }
    X509_free(peer);
    return result;
}

- (NSString *)negotiatedALPN {
    if (!_handshakeComplete || _ssl == NULL) { return nil; }
    const uint8_t *proto = NULL;
    unsigned int len = 0;
    SSL_get0_alpn_selected(_ssl, &proto, &len);
    if (proto == NULL || len == 0) { return nil; }
    return [[NSString alloc] initWithBytes:proto length:len encoding:NSUTF8StringEncoding];
}

// MARK: - 输出缓冲

- (void)drainOutput {
    if (_wbio == NULL) { return; }
    size_t pending = BIO_ctrl_pending(_wbio);
    if (pending == 0) { return; }
    NSUInteger oldLen = _pendingOutput.length;
    [_pendingOutput setLength:oldLen + pending];
    uint8_t *dst = (uint8_t *)_pendingOutput.mutableBytes + oldLen;
    size_t got = 0;
    while (got < pending) {
        int n = BIO_read(_wbio, dst + got, (int)(pending - got));
        if (n <= 0) { break; }
        got += (size_t)n;
    }
    if (got < pending) {
        [_pendingOutput setLength:oldLen + got];
    }
}

- (NSData *)takeOutput {
    if (_pendingOutput.length == 0) { return nil; }
    // 直接移交 _pendingOutput 所有权，省掉整块密文拷贝。
    NSData *out = _pendingOutput;
    _pendingOutput = [NSMutableData data];
    return out;
}

- (void)feedInput:(NSData *)data {
    if (_rbio == NULL || data.length == 0) { return; }
    BIO_write(_rbio, data.bytes, (int)data.length);
}

// MARK: - 证书校验

/// 握手后的自定义校验（fingerprint / name-cert-verify）。返回 NO 时 error 已填。
- (BOOL)verifyPeerAfterHandshake:(NSError **)error {
    STACK_OF(X509) *certs = SSL_get_peer_full_cert_chain(_ssl);
    if (certs == NULL || sk_X509_num(certs) == 0) {
        if (error) {
            *error = BTLError(BoringTLSErrorCertificate,
                              @"CERTIFICATE_VERIFY_FAILED：服务端没有提供证书");
        }
        return NO;
    }

    if (_rootCA != NULL) {
        NSString *reason = nil;
        NSString *name = _nameCertVerify.length > 0
            ? _nameCertVerify
            : (_serverName.length > 0 ? _serverName : nil);
        if (!BTLVerifyChain(certs, _rootCA, name, &reason)) {
            if (error) {
                *error = BTLError(BoringTLSErrorCertificate,
                                  [NSString stringWithFormat:
                                      @"CERTIFICATE_VERIFY_FAILED：自定义上游根校验失败（%@）",
                                      reason ?: @"未知原因"]);
            }
            return NO;
        }
        if (_fingerprintHex.length == 0) { return YES; }
    }

    if (_fingerprintHex.length > 0) {
        int matched = -1;
        for (int i = 0; i < sk_X509_num(certs); i++) {
            NSString *actual = BTLCertificateSHA256Hex(sk_X509_value(certs, i));
            if (actual == nil) { continue; }
            if ([actual isEqualToString:_fingerprintHex]) { matched = i; break; }
        }
        if (matched < 0) {
            if (error) {
                *error = BTLError(BoringTLSErrorCertificate,
                                  [NSString stringWithFormat:
                                      @"CERTIFICATE_VERIFY_FAILED：证书指纹不匹配（期望 sha256 %@）",
                                      _fingerprintHex]);
            }
            return NO;
        }
        if (matched == 0) {
            if (_nameCertVerify.length > 0) {
                NSString *reason = nil;
                if (!BTLVerifyChain(certs, sk_X509_value(certs, 0), _nameCertVerify, &reason)) {
                    if (error) {
                        *error = BTLError(BoringTLSErrorCertificate,
                                          [NSString stringWithFormat:
                                              @"CERTIFICATE_VERIFY_FAILED：name-cert-verify「%@」校验失败（%@）",
                                              _nameCertVerify, reason ?: @"未知原因"]);
                    }
                    return NO;
                }
            }
            return YES;
        }
        // 命中中间/根证书：以它为信任根再验一次链（mihomo 同语义：未设 name-cert-verify 时回退 _serverName）。
        NSString *reason = nil;
        NSString *name = _nameCertVerify.length > 0
            ? _nameCertVerify
            : (_serverName.length > 0 ? _serverName : nil);
        if (!BTLVerifyChain(certs, sk_X509_value(certs, matched), name, &reason)) {
            if (error) {
                *error = BTLError(BoringTLSErrorCertificate,
                                  [NSString stringWithFormat:
                                      @"CERTIFICATE_VERIFY_FAILED：pin 命中的证书无法作为信任根完成链校验（%@）",
                                      reason ?: @"未知原因"]);
            }
            return NO;
        }
        return YES;
    }

    if (_nameCertVerify.length > 0) {
        NSString *reason = nil;
        if (!BTLVerifyChain(certs, NULL, _nameCertVerify, &reason)) {
            if (error) {
                *error = BTLError(BoringTLSErrorCertificate,
                                  [NSString stringWithFormat:
                                      @"CERTIFICATE_VERIFY_FAILED：name-cert-verify「%@」校验失败（%@）",
                                      _nameCertVerify, reason ?: @"未知原因"]);
            }
            return NO;
        }
    }
    return YES;
}

// MARK: - 握手与读写

- (NSError *)handshakeError:(int)sslError {
    BOOL echRejected = NO;
    NSString *queue = BTLDrainErrorQueue(&echRejected);
    if (echRejected) {
        // 服务端拒绝 ECH：BoringSSL 已经用 public name 完成过一次恢复握手。
        // 不允许降级成明文 SNI 继续用，必须失败；retry configs 也不自动重试。
        const uint8_t *retry = NULL;
        size_t retryLen = 0;
        SSL_get0_ech_retry_configs(_ssl, &retry, &retryLen);
        NSString *hint = retryLen > 0
            ? @"服务端提供了 retry configs（本实现不支持自动重试）"
            : @"服务端不接受 ECH";
        return BTLError(BoringTLSErrorECH,
                        [NSString stringWithFormat:@"ECH_REJECTED：%@%@",
                         hint, queue.length > 0
                             ? [NSString stringWithFormat:@"（%@）", queue] : @""]);
    }
    long verifyResult = SSL_get_verify_result(_ssl);
    if (verifyResult != X509_V_OK) {
        return BTLError(BoringTLSErrorCertificate,
                        [NSString stringWithFormat:@"CERTIFICATE_VERIFY_FAILED：%s%@",
                         X509_verify_cert_error_string(verifyResult),
                         queue.length > 0
                             ? [NSString stringWithFormat:@"（%@）", queue] : @""]);
    }
    return BTLError(BoringTLSErrorHandshake,
                    queue.length > 0 ? queue : [NSString stringWithFormat:@"TLS 错误 %d", sslError]);
}

- (BoringTLSStatus)handshake:(NSError **)error {
    if (_handshakeComplete) { return BoringTLSStatusOK; }
    for (;;) {
        ERR_clear_error();
        int ret = SSL_do_handshake(_ssl);
        [self drainOutput];
        if (ret == 1) {
            if (_echRequested && SSL_ech_accepted(_ssl) != 1) {
                if (error) { *error = [self handshakeError:0]; }
                return BoringTLSStatusError;
            }
            if (![self verifyPeerAfterHandshake:error]) {
                return BoringTLSStatusError;
            }
            _handshakeComplete = YES;
            return BoringTLSStatusOK;
        }
        int sslError = SSL_get_error(_ssl, ret);
        switch (sslError) {
            case SSL_ERROR_WANT_READ: return BoringTLSStatusWantRead;
            case SSL_ERROR_WANT_WRITE: return BoringTLSStatusWantWrite;
            case SSL_ERROR_ZERO_RETURN: return BoringTLSStatusClosed;
            case SSL_ERROR_SYSCALL: {
                // memory BIO 不走 syscall；到这里说明是内部错误。
                if (error) { *error = [self handshakeError:sslError]; }
                return BoringTLSStatusError;
            }
            default: {
                if (error) { *error = [self handshakeError:sslError]; }
                return BoringTLSStatusError;
            }
        }
    }
}

- (BoringTLSStatus)readMax:(NSUInteger)maxLength
                      data:(NSData **)data
                     error:(NSError **)error {
    if (!_handshakeComplete) {
        if (error) { *error = BTLError(BoringTLSErrorRead, @"TLS 未完成握手"); }
        return BoringTLSStatusError;
    }
    if (maxLength == 0) {
        *data = [NSData data];
        return BoringTLSStatusOK;
    }
    // 单次最多批量排空 64 KiB（最多 4 个 16 KiB TLS 记录），直接解密进
    // NSMutableData 避免栈缓冲二次拷贝，同时把上层队列切换频次降为 1/4。
    NSUInteger targetCap = MIN(maxLength, (NSUInteger)65536);
    NSMutableData *out = [NSMutableData dataWithLength:targetCap];
    uint8_t *dst = (uint8_t *)out.mutableBytes;
    NSUInteger total = 0;
    for (;;) {
        ERR_clear_error();
        int ret = SSL_read(_ssl, dst + total, (int)(targetCap - total));
        if (ret > 0) {
            total += (NSUInteger)ret;
            if (total >= targetCap) {
                [self drainOutput];
                *data = out;
                return BoringTLSStatusOK;
            }
            continue;
        }
        [self drainOutput];
        if (total > 0) {
            // 已经解出部分明文：立即返回给上层，下一次 readMax 再处理 WANT_READ/EOF/错误。
            [out setLength:total];
            *data = out;
            return BoringTLSStatusOK;
        }
        int sslError = SSL_get_error(_ssl, ret);
        switch (sslError) {
            case SSL_ERROR_WANT_READ: return BoringTLSStatusWantRead;
            case SSL_ERROR_WANT_WRITE: return BoringTLSStatusWantWrite;
            case SSL_ERROR_ZERO_RETURN: return BoringTLSStatusClosed;
            default: {
                NSString *queue = BTLDrainErrorQueue(NULL);
                if (error) {
                    *error = BTLError(BoringTLSErrorRead,
                                      queue.length > 0
                                          ? [NSString stringWithFormat:
                                                @"TLS 读取失败：%@", queue]
                                          : @"TLS 截断：对端未发 close_notify 就关闭");
                }
                return BoringTLSStatusError;
            }
        }
    }
}

- (BoringTLSStatus)write:(NSData *)data
                consumed:(NSUInteger *)consumed
                   error:(NSError **)error {
    *consumed = 0;
    if (!_handshakeComplete) {
        if (error) { *error = BTLError(BoringTLSErrorWrite, @"TLS 未完成握手"); }
        return BoringTLSStatusError;
    }
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger total = data.length;
    while (*consumed < total) {
        NSUInteger remaining = total - *consumed;
        int chunk = (int)MIN(remaining, (NSUInteger)INT_MAX);
        ERR_clear_error();
        int ret = SSL_write(_ssl, bytes + *consumed, chunk);
        [self drainOutput];
        if (ret > 0) {
            *consumed += (NSUInteger)ret;
            continue;
        }
        int sslError = SSL_get_error(_ssl, ret);
        switch (sslError) {
            case SSL_ERROR_WANT_READ: return BoringTLSStatusWantRead;
            case SSL_ERROR_WANT_WRITE: return BoringTLSStatusWantWrite;
            case SSL_ERROR_ZERO_RETURN: return BoringTLSStatusClosed;
            default: {
                NSString *queue = BTLDrainErrorQueue(NULL);
                if (error) {
                    *error = BTLError(BoringTLSErrorWrite,
                                      queue.length > 0
                                          ? [NSString stringWithFormat:
                                                @"TLS 写入失败：%@", queue]
                                          : @"TLS 写入失败");
                }
                return BoringTLSStatusError;
            }
        }
    }
    return BoringTLSStatusOK;
}

- (BoringTLSStatus)sendCloseNotify:(NSError **)error {
    if (_ssl == NULL || !_handshakeComplete || _shutdownSent) {
        return BoringTLSStatusOK;
    }
    _shutdownSent = YES;
    ERR_clear_error();
    int ret = SSL_shutdown(_ssl);
    [self drainOutput];
    if (ret >= 0) { return BoringTLSStatusOK; }
    int sslError = SSL_get_error(_ssl, ret);
    if (sslError == SSL_ERROR_WANT_READ || sslError == SSL_ERROR_WANT_WRITE) {
        return BoringTLSStatusOK;
    }
    if (error) {
        NSString *queue = BTLDrainErrorQueue(NULL);
        *error = BTLError(BoringTLSErrorWrite,
                          queue.length > 0 ? queue : @"发送 close_notify 失败");
    }
    return BoringTLSStatusError;
}

@end
