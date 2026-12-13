#import "MITMTLSServer.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <ctype.h>
#include <cerrno>

#include <atomic>
#include <chrono>
#include <list>
#include <memory>
#include <vector>
#include <mutex>
#include <string>
#include <unordered_map>

#import <Foundation/Foundation.h>

NSErrorDomain const MITMTLSErrorDomain = @"MITMTLSErrorDomain";

enum {
    MITMTLSErrorConfig = 1,
    MITMTLSErrorCertificate = 2,
    MITMTLSErrorHandshake = 3,
    MITMTLSErrorIO = 4,
};

static NSError *MITMError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:MITMTLSErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

/// 最近一次 BoringSSL 错误，拼成可读字符串。没有错误时返回空串。
static NSString *MITMLastSSLError(void) {
    std::string text;
    unsigned long code = ERR_get_error();
    while (code != 0) {
        char buffer[256];
        ERR_error_string_n(code, buffer, sizeof(buffer));
        if (!text.empty()) { text += "; "; }
        text += buffer;
        code = ERR_get_error();
    }
    return text.empty() ? @"" : [NSString stringWithUTF8String:text.c_str()];
}

// MARK: - 证书

/// 生成一把 EC P-256 私钥。所有权转移给调用方。
static EVP_PKEY *MITMNewECKey(void) {
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (ec == nullptr) { return nullptr; }
    if (EC_KEY_generate_key(ec) != 1) {
        EC_KEY_free(ec);
        return nullptr;
    }
    EC_KEY_set_asn1_flag(ec, OPENSSL_EC_NAMED_CURVE);
    EVP_PKEY *key = EVP_PKEY_new();
    if (key == nullptr || EVP_PKEY_assign_EC_KEY(key, ec) != 1) {
        if (key) { EVP_PKEY_free(key); }
        EC_KEY_free(ec);
        return nullptr;
    }
    return key;
}

/// 随机 16 字节序列号。序列号必须唯一——同一 CA 下重复的序列号会让
/// 撤销与缓存都失去意义。
static void MITMSetRandomSerial(X509 *cert) {
    unsigned char bytes[16];
    RAND_bytes(bytes, sizeof(bytes));
    bytes[0] &= 0x7f;                     // 保证是正数
    ASN1_INTEGER *serial = ASN1_INTEGER_new();
    BIGNUM *bn = BN_bin2bn(bytes, sizeof(bytes), nullptr);
    BN_to_ASN1_INTEGER(bn, serial);
    X509_set_serialNumber(cert, serial);
    ASN1_INTEGER_free(serial);
    BN_free(bn);
}

/// 追加一段 DER 的 TLV（支持短格式与 1/2/3 字节长格式，避免长域名扩展超过 255 字节时截断）。
static void MITMPushTLV(std::vector<unsigned char> &out, unsigned char tag,
                        const std::vector<unsigned char> &body) {
    out.push_back(tag);
    const size_t n = body.size();
    if (n < 0x80) {
        out.push_back((unsigned char)n);
    } else if (n <= 0xFF) {
        out.push_back(0x81);
        out.push_back((unsigned char)n);
    } else if (n <= 0xFFFF) {
        out.push_back(0x82);
        out.push_back((unsigned char)((n >> 8) & 0xFF));
        out.push_back((unsigned char)(n & 0xFF));
    } else {
        out.push_back(0x83);
        out.push_back((unsigned char)((n >> 16) & 0xFF));
        out.push_back((unsigned char)((n >> 8) & 0xFF));
        out.push_back((unsigned char)(n & 0xFF));
    }
    out.insert(out.end(), body.begin(), body.end());
}

/// 用「已编码的 DER」建立 X509 扩展。
///
/// 为什么不走 `X509V3_EXT_conf_nid("DNS:...")` 那套：这个 BoringSSL 构建里
/// 头文件声明了它，但**符号没有导出**，链接直接失败。
///
/// 也不走 `X509_EXTENSION_create_by_NID`：它对传入的 OCTET STRING 的**所有权
/// 语义没有写清楚**，实测「创建 + add_ext + 两边都 free」会造成 double free，
/// 表现为 malloc 在几十毫秒后报 heap corruption，栈已经离现场很远。
/// 这里按 RFC 5280 的 Extension 结构自己拼 DER 再用 `d2i_X509_EXTENSION` 解析，
/// 所有权完全可控：DER 缓冲由我们管，解析出的对象由 `X509_EXTENSION_free` 管。
static bool MITMAddRawExtension(X509 *cert, int nid,
                                const std::vector<unsigned char> &der,
                                bool critical) {
    const ASN1_OBJECT *oid = OBJ_nid2obj(nid);
    if (oid == nullptr) {
        NSLog(@"MITM: 未知扩展 nid=%d", nid);
        return false;
    }
    unsigned char *oidDER = nullptr;
    int oidLength = i2d_ASN1_OBJECT((ASN1_OBJECT *)oid, &oidDER);
    if (oidLength <= 0 || oidDER == nullptr) { return false; }

    // Extension ::= SEQUENCE {
    //   extnID    OBJECT IDENTIFIER,
    //   critical  BOOLEAN DEFAULT FALSE,
    //   extnValue OCTET STRING }
    std::vector<unsigned char> body(oidDER, oidDER + oidLength);
    OPENSSL_free(oidDER);
    if (critical) {
        body.push_back(0x01);   // BOOLEAN
        body.push_back(0x01);
        body.push_back(0xFF);
    }
    std::vector<unsigned char> octets;
    MITMPushTLV(octets, 0x04, der);          // OCTET STRING
    body.insert(body.end(), octets.begin(), octets.end());

    std::vector<unsigned char> extensionDER;
    MITMPushTLV(extensionDER, 0x30, body);   // SEQUENCE

    const unsigned char *cursor = extensionDER.data();
    X509_EXTENSION *ext = d2i_X509_EXTENSION(nullptr, &cursor,
                                             (long)extensionDER.size());
    if (ext == nullptr) {
        NSLog(@"MITM: 扩展 nid=%d 的 DER 解析失败：%@", nid, MITMLastSSLError());
        return false;
    }
    int ok = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return ok == 1;
}

/// subjectAltName：DNS 用 [2] IA5String，IP 用 [7] 4/16 字节二进制网络序（RFC 5280 §4.2.1.6）。
///
/// 没有 SAN 的证书在现代客户端上会被直接拒绝——Common Name 早就不参与
/// 主机名校验了。
static bool MITMAddSANList(X509 *cert, const std::vector<std::string> &hosts) {
    if (hosts.empty()) { return false; }
    std::vector<unsigned char> generalNames;
    for (const auto &host : hosts) {
        if (host.empty()) { continue; }
        struct in_addr v4;
        struct in6_addr v6;
        std::vector<unsigned char> value;
        unsigned char tag = 0x82; // dNSName [2]
        if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
            const auto *bytes = reinterpret_cast<const unsigned char *>(&v4);
            value.assign(bytes, bytes + sizeof(v4));
            tag = 0x87; // iPAddress [7] (4 bytes)
        } else if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
            const auto *bytes = reinterpret_cast<const unsigned char *>(&v6);
            value.assign(bytes, bytes + sizeof(v6));
            tag = 0x87; // iPAddress [7] (16 bytes)
        } else {
            value.assign(host.begin(), host.end());
        }
        MITMPushTLV(generalNames, tag, value);
    }
    if (generalNames.empty()) { return false; }
    std::vector<unsigned char> san;
    MITMPushTLV(san, 0x30, generalNames);
    return MITMAddRawExtension(cert, NID_subject_alt_name, san, false);
}

static bool MITMAddSAN(X509 *cert, const std::string &host) {
    return MITMAddSANList(cert, {host});
}

/// basicConstraints。CA 用 `SEQUENCE { BOOLEAN TRUE }`，叶子用空 SEQUENCE
/// （RFC 5280 规定空的 basicConstraints 即 CA:FALSE）。
static bool MITMAddBasicConstraints(X509 *cert, bool isCA) {
    std::vector<unsigned char> body;
    if (isCA) {
        body = {0x01, 0x01, 0xFF};        // BOOLEAN TRUE
    }
    std::vector<unsigned char> der;
    MITMPushTLV(der, 0x30, body);
    return MITMAddRawExtension(cert, NID_basic_constraints, der, true);
}

/// keyUsage 的 BIT STRING。`digitalSignature` = 第 0 位，`keyCertSign` = 第 5 位，
/// `cRLSign` = 第 6 位。
static bool MITMAddKeyUsage(X509 *cert, unsigned char bits, int unusedBits) {
    std::vector<unsigned char> der = {0x03, 0x02, (unsigned char)unusedBits, bits};
    return MITMAddRawExtension(cert, NID_key_usage, der, true);
}

/// 取证书的 key identifier：
/// 1. 若证书已带 SubjectKeyIdentifier 扩展（例如用户导入的 Surge / Charles 等外部 CA，
///    或已落盘的旧 Flame CA），直接原样复用其 SKI 字节，确保叶子证书的 AKI 与 CA 的 SKI
///    字节级一致（否则 macOS SecTrust / Safari 会直接报 -67610 SubjectKeyID/AuthorityKeyID mismatch）。
/// 2. 否则按 RFC 5280 §4.2.1.2 方法 1：对 subjectPublicKey BIT STRING 的原始值字节
///    （不含 ASN.1 tag / length / unused-bits）取 SHA-1。
static bool MITMKeyIdentifier(X509 *cert, std::vector<unsigned char> &out) {
    if (ASN1_OCTET_STRING *ski = static_cast<ASN1_OCTET_STRING *>(
            X509_get_ext_d2i(cert, NID_subject_key_identifier, nullptr, nullptr))) {
        const unsigned char *data = ASN1_STRING_get0_data(ski);
        const int length = ASN1_STRING_length(ski);
        if (data != nullptr && length > 0) {
            out.assign(data, data + length);
            ASN1_OCTET_STRING_free(ski);
            return true;
        }
        ASN1_OCTET_STRING_free(ski);
    }
    ASN1_BIT_STRING *bit = X509_get0_pubkey_bitstr(cert);
    if (bit == nullptr || bit->data == nullptr || bit->length <= 0) { return false; }
    unsigned char digest[20];
    if (SHA1(bit->data, (size_t)bit->length, digest) == nullptr) { return false; }
    out.assign(digest, digest + sizeof(digest));
    return true;
}

/// subjectKeyIdentifier：OCTET STRING(keyid)。
static bool MITMAddSubjectKeyIdentifier(X509 *cert) {
    std::vector<unsigned char> keyid;
    if (!MITMKeyIdentifier(cert, keyid)) { return false; }
    std::vector<unsigned char> der = {0x04, (unsigned char)keyid.size()};
    der.insert(der.end(), keyid.begin(), keyid.end());
    return MITMAddRawExtension(cert, NID_subject_key_identifier, der, false);
}

/// authorityKeyIdentifier：SEQUENCE { [0] keyid }。
static bool MITMAddAuthorityKeyIdentifier(X509 *cert, X509 *issuer) {
    std::vector<unsigned char> keyid;
    if (!MITMKeyIdentifier(issuer, keyid)) { return false; }
    std::vector<unsigned char> inner = {0x80, (unsigned char)keyid.size()};
    inner.insert(inner.end(), keyid.begin(), keyid.end());
    std::vector<unsigned char> der;
    MITMPushTLV(der, 0x30, inner);
    return MITMAddRawExtension(cert, NID_authority_key_identifier, der, false);
}

/// extendedKeyUsage = serverAuth（OID 1.3.6.1.5.5.7.3.1）。
static bool MITMAddServerAuthEKU(X509 *cert) {
    static const unsigned char kOID[] = {0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01};
    std::vector<unsigned char> oid = {0x06, (unsigned char)sizeof(kOID)};
    oid.insert(oid.end(), kOID, kOID + sizeof(kOID));
    std::vector<unsigned char> der;
    MITMPushTLV(der, 0x30, oid);
    return MITMAddRawExtension(cert, NID_ext_key_usage, der, false);
}

static NSData *MITMCertDER(X509 *cert) {
    unsigned char *buffer = nullptr;
    int length = i2d_X509(cert, &buffer);
    if (length <= 0 || buffer == nullptr) { return nil; }
    NSData *data = [NSData dataWithBytes:buffer length:(NSUInteger)length];
    OPENSSL_free(buffer);
    return data;
}

static NSData *MITMKeyDER(EVP_PKEY *key) {
    unsigned char *buffer = nullptr;
    int length = i2d_PrivateKey(key, &buffer);
    if (length <= 0 || buffer == nullptr) { return nil; }
    NSData *data = [NSData dataWithBytes:buffer length:(NSUInteger)length];
    OPENSSL_free(buffer);
    return data;
}

static NSData *MITMCertPEM(X509 *cert) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == nullptr) { return nil; }
    NSData *out = nil;
    if (PEM_write_bio_X509(bio, cert) == 1) {
        char *ptr = nullptr;
        long size = BIO_get_mem_data(bio, &ptr);
        if (size > 0 && ptr != nullptr) {
            out = [NSData dataWithBytes:ptr length:(NSUInteger)size];
        }
    }
    BIO_free(bio);
    return out;
}

static NSData *MITMKeyPEM(EVP_PKEY *key) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == nullptr) { return nil; }
    NSData *out = nil;
    if (PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr) == 1) {
        char *ptr = nullptr;
        long size = BIO_get_mem_data(bio, &ptr);
        if (size > 0 && ptr != nullptr) {
            out = [NSData dataWithBytes:ptr length:(NSUInteger)size];
        }
    }
    BIO_free(bio);
    return out;
}

NSDictionary * _Nullable MITMTLSGenerateCA(NSError **error) {
    EVP_PKEY *key = MITMNewECKey();
    if (key == nullptr) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"生成 CA 私钥失败"); }
        return nil;
    }
    X509 *cert = X509_new();
    if (cert == nullptr) {
        EVP_PKEY_free(key);
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"X509_new 失败"); }
        return nil;
    }

    X509_set_version(cert, 2);            // v3
    MITMSetRandomSerial(cert);
    X509_gmtime_adj(X509_getm_notBefore(cert), -3600);            // 留一小时时钟偏差
    X509_gmtime_adj(X509_getm_notAfter(cert), 60LL * 60 * 24 * 365 * 5);
    X509_set_pubkey(cert, key);

    X509_NAME *subject = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subject, "O", MBSTRING_ASC,
                               (const unsigned char *)"SDP MITM", -1, -1, 0);
    X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                               (const unsigned char *)"SDP MITM CA", -1, -1, 0);
    X509_set_issuer_name(cert, subject);

    // keyCertSign(bit5) + cRLSign(bit6) = 0b00000110，末字节 1 位未用
    bool ok = MITMAddBasicConstraints(cert, true)
           && MITMAddKeyUsage(cert, 0x06, 1)
           && MITMAddSubjectKeyIdentifier(cert);
    if (!ok || X509_sign(cert, key, EVP_sha256()) <= 0) {
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"CA 自签失败：%@", MITMLastSSLError()]);
        }
        X509_free(cert);
        EVP_PKEY_free(key);
        return nil;
    }

    NSData *certDER = MITMCertDER(cert);
    NSData *keyDER = MITMKeyDER(key);
    NSData *certPEM = MITMCertPEM(cert);
    X509_free(cert);
    EVP_PKEY_free(key);
    if (certDER == nil || keyDER == nil || certPEM == nil) {
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"CA 编码失败"); }
        return nil;
    }
    return @{ @"certDER": certDER, @"keyDER": keyDER, @"certPEM": certPEM };
}

// MARK: - 服务端上下文

/// 通配符主机名匹配（不区分大小写，支持 * 与 ?；*.example.com 匹配子域但不匹配裸域）。
static bool MITMHostPatternMatches(const std::string &pattern, const std::string &host) {
    size_t p = 0, h = 0;
    size_t starIdx = std::string::npos;
    size_t matchIdx = 0;
    while (h < host.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == host[h])) {
            ++p; ++h;
        } else if (p < pattern.size() && pattern[p] == '*') {
            starIdx = p++;
            matchIdx = h;
        } else if (starIdx != std::string::npos) {
            p = starIdx + 1;
            h = ++matchIdx;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') { ++p; }
    return p == pattern.size();
}

struct MITMCustomCert {
    std::string pattern;
    X509 *cert = nullptr;
    std::vector<X509 *> chain;
    EVP_PKEY *key = nullptr;
};

struct MITMServer {
    SSL_CTX *ctx = nullptr;
    X509 *caCert = nullptr;
    EVP_PKEY *caKey = nullptr;
    std::atomic<bool> enableH2{true};

    /// 叶子私钥全局只有一把，证书按域名缓存。
    ///
    /// 这是明确的取舍：换证书只换证书，不换 key，省掉每次握手都生成密钥的
    /// CPU；代价是这一把 key 泄露后可以伪造所有站点的证书。CA 私钥泄露本来
    /// 也一样致命，所以安全边界实际上由 CA 决定。
    EVP_PKEY *leafKey = nullptr;
    /// 预计算 CA 的 AuthorityKeyIdentifier DER，避免每次签叶子证书重算 SHA-1。
    std::vector<unsigned char> caAKIDER;
    /// 自定义服务器证书表（仅在初始化阶段写入，握手时只读，按注册顺序首条命中）。
    std::vector<MITMCustomCert> customCerts;

    struct LeafEntry {
        X509 *cert = nullptr;
        std::chrono::steady_clock::time_point refreshAt;
        std::list<std::string>::iterator orderIt;
    };

    static constexpr size_t kMaxLeafCacheEntries = 2048;
    /// 叶子有效期 30 天，缓存 28 天后自动续签，防止长期运行的隧道下发过期证书。
    static constexpr auto kLeafCacheTTL = std::chrono::hours(24 * 28);
    std::mutex lock;
    std::unordered_map<std::string, LeafEntry> leafCache;
    std::list<std::string> leafOrder;

    ~MITMServer() {
        for (auto &c : customCerts) {
            if (c.cert) { X509_free(c.cert); }
            for (X509 *extra : c.chain) { X509_free(extra); }
            if (c.key) { EVP_PKEY_free(c.key); }
        }
        customCerts.clear();
        for (auto &entry : leafCache) { X509_free(entry.second.cert); }
        leafCache.clear();
        leafOrder.clear();
        if (leafKey) { EVP_PKEY_free(leafKey); }
        if (caKey) { EVP_PKEY_free(caKey); }
        if (caCert) { X509_free(caCert); }
        if (ctx) { SSL_CTX_free(ctx); }
    }

    /// 取（或签发）某个域名的叶子证书，返回带 +1 引用计数的 X509*（调用方负责 X509_free）。
    /// 缓存上限 2048 条 LRU 淘汰并带过期续签，避免热点域名频繁重签与长连过期。
    X509 *leafRetained(const std::string &host) {
        const auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> guard(lock);
            auto it = leafCache.find(host);
            if (it != leafCache.end() && now < it->second.refreshAt) {
                leafOrder.splice(leafOrder.begin(), leafOrder, it->second.orderIt);
                X509_up_ref(it->second.cert);
                return it->second.cert;
            }
        }
        X509 *cert = nullptr;
        if (!issueLeaf(host, &cert)) { return nullptr; }
        const auto refreshAt = std::chrono::steady_clock::now() + kLeafCacheTTL;
        std::lock_guard<std::mutex> guard(lock);
        auto it = leafCache.find(host);
        if (it != leafCache.end()) {
            if (now < it->second.refreshAt) {
                // 并发下已有未过期缓存：复用已有项，释放本次重复签发的证书。
                X509_free(cert);
                leafOrder.splice(leafOrder.begin(), leafOrder, it->second.orderIt);
                X509_up_ref(it->second.cert);
                return it->second.cert;
            }
            // 替换已过期的旧缓存项。
            X509_free(it->second.cert);
            it->second.cert = cert;
            it->second.refreshAt = refreshAt;
            leafOrder.splice(leafOrder.begin(), leafOrder, it->second.orderIt);
            X509_up_ref(cert);
            return cert;
        }
        while (leafCache.size() >= kMaxLeafCacheEntries && !leafOrder.empty()) {
            const std::string &lruHost = leafOrder.back();
            auto oldIt = leafCache.find(lruHost);
            if (oldIt != leafCache.end()) {
                X509_free(oldIt->second.cert);
                leafCache.erase(oldIt);
            }
            leafOrder.pop_back();
        }
        leafOrder.push_front(host);
        leafCache.emplace(host, LeafEntry{cert, refreshAt, leafOrder.begin()});
        X509_up_ref(cert);
        return cert;
    }

    bool issueLeaf(const std::string &host, X509 **out) {
        X509 *cert = X509_new();
        if (cert == nullptr) { return false; }
        bool ok = false;
        do {
            X509_set_version(cert, 2);
            MITMSetRandomSerial(cert);
            X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
            X509_gmtime_adj(X509_getm_notAfter(cert), 60LL * 60 * 24 * 30);
            X509_set_pubkey(cert, leafKey);

            // RFC 5280 ub-common-name 上限 64 字节；完整主机名由 SAN 承载。
            const std::string cn = host.size() > 64 ? host.substr(0, 64) : host;
            X509_NAME *subject = X509_get_subject_name(cert);
            if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                           (const unsigned char *)cn.c_str(),
                                           -1, -1, 0) != 1) { break; }
            if (X509_set_issuer_name(cert, X509_get_subject_name(caCert)) != 1) { break; }
            if (!MITMAddSAN(cert, host)) { break; }
            if (!MITMAddBasicConstraints(cert, false)) { break; }
            // digitalSignature = bit0，无未用位
            if (!MITMAddKeyUsage(cert, 0x80, 0)) { break; }
            if (!MITMAddServerAuthEKU(cert)) { break; }
            if (!caAKIDER.empty()) {
                if (!MITMAddRawExtension(cert, NID_authority_key_identifier, caAKIDER, false)) { break; }
            } else if (!MITMAddAuthorityKeyIdentifier(cert, caCert)) {
                break;
            }
            if (X509_sign(cert, caKey, EVP_sha256()) <= 0) { break; }
            ok = true;
        } while (false);

        if (!ok) {
            NSLog(@"MITM: 签发 %s 的证书失败：%@", host.c_str(), MITMLastSSLError());
            X509_free(cert);
            return false;
        }
        *out = cert;
        return true;
    }
};

/// SNI 回调：按客户端请求的域名换证书。
///
/// 返回 `SSL_TLSEXT_ERR_ALERT_FATAL` 而不是用默认证书兜底：拿着一张
/// 域名不匹配的证书继续握手，客户端只会报 cert error，更难排查。
static int MITMServerNameCallback(SSL *ssl, int *alert, void *arg) {
    auto *server = static_cast<MITMServer *>(arg);
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (name == nullptr || name[0] == '\0') {
        // 没有 SNI：无法决定签哪个域名。交给调用方把它当透传处理。
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    std::string host(name);
    for (auto &c : host) { c = (char)tolower((unsigned char)c); }
    if (!host.empty() && host.back() == '.') { host.pop_back(); }
    if (host.empty() || host.size() > 253) { return SSL_TLSEXT_ERR_ALERT_FATAL; }

    // 优先匹配用户配置的自定义服务器证书（按配置顺序使用第一条匹配项）。
    for (const auto &custom : server->customCerts) {
        if (!MITMHostPatternMatches(custom.pattern, host)) { continue; }
        if (SSL_use_certificate(ssl, custom.cert) != 1 ||
            SSL_use_PrivateKey(ssl, custom.key) != 1) {
            NSLog(@"MITM: 安装 %s 的自定义证书失败：%@", host.c_str(), MITMLastSSLError());
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        SSL_clear_chain_certs(ssl);
        for (X509 *extra : custom.chain) {
            SSL_add1_chain_cert(ssl, extra);
        }
        return SSL_TLSEXT_ERR_OK;
    }

    X509 *cert = server->leafRetained(host);
    if (cert == nullptr) { return SSL_TLSEXT_ERR_ALERT_FATAL; }
    int ok = (SSL_use_certificate(ssl, cert) == 1 && SSL_use_PrivateKey(ssl, server->leafKey) == 1);
    X509_free(cert);
    if (!ok) {
        NSLog(@"MITM: 安装 %s 的证书失败：%@", host.c_str(), MITMLastSSLError());
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

/// 用 BoringSSL 的 ALPN 选择回调决定协议。
///
/// 开启 h2 时支持 `h2` 与 `http/1.1`；关闭 h2 时仅接受 `http/1.1`。
/// 两者都不支持时握手失败，让上层回落成透传——不假装能处理。
static int MITMALPNCallback(SSL *ssl, const unsigned char **out,
                            unsigned char *outLen,
                            const unsigned char *in, unsigned int inLen,
                            void *arg) {
    (void)ssl;
    auto *server = static_cast<MITMServer *>(arg);
    const bool allowH2 = (server == nullptr) ? true : server->enableH2.load(std::memory_order_relaxed);
    // ALPN/NPN 的列表是「长度前缀」的线格式，不是裸字符串。
    static const unsigned char kSupportedH2Wire[] = {
        2, 'h', '2',
        8, 'h', 't', 't', 'p', '/', '1', '.', '1',
    };
    static const unsigned char kSupportedH1Wire[] = {
        8, 'h', 't', 't', 'p', '/', '1', '.', '1',
    };
    const unsigned char *wire = allowH2 ? kSupportedH2Wire : kSupportedH1Wire;
    unsigned int wireLen = allowH2 ? (unsigned int)sizeof(kSupportedH2Wire)
                                   : (unsigned int)sizeof(kSupportedH1Wire);
    const unsigned char *selected = nullptr;
    unsigned char selectedLen = 0;
    // peer = 客户端提供的列表，supported = 我们支持的列表。
    if (SSL_select_next_proto((unsigned char **)&selected, &selectedLen,
                              in, inLen,
                              wire, wireLen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    *out = selected;
    *outLen = selectedLen;
    return SSL_TLSEXT_ERR_OK;
}

void * MITMTLSCreateServer(NSData *caCertDER, NSData *caKeyDER, NSError **error) {
    if (caCertDER.length == 0 || caKeyDER.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"CA 证书或私钥为空"); }
        return nullptr;
    }
    const unsigned char *certBytes = (const unsigned char *)caCertDER.bytes;
    X509 *caCert = d2i_X509(nullptr, &certBytes, (long)caCertDER.length);
    if (caCert == nullptr) {
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"CA 证书 DER 解析失败"); }
        return nullptr;
    }
    const unsigned char *keyBytes = (const unsigned char *)caKeyDER.bytes;
    EVP_PKEY *caKey = d2i_AutoPrivateKey(nullptr, &keyBytes, (long)caKeyDER.length);
    if (caKey == nullptr) {
        X509_free(caCert);
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"CA 私钥 DER 解析失败"); }
        return nullptr;
    }
    EVP_PKEY *leafKey = MITMNewECKey();
    if (leafKey == nullptr) {
        EVP_PKEY_free(caKey);
        X509_free(caCert);
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"生成叶子私钥失败"); }
        return nullptr;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == nullptr) {
        EVP_PKEY_free(leafKey);
        EVP_PKEY_free(caKey);
        X509_free(caCert);
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"SSL_CTX_new 失败"); }
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    // MITM 不得要求客户端证书：我们只是中间人，不参与双向认证。
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);

    auto *server = new MITMServer();
    server->ctx = ctx;
    server->caCert = caCert;
    server->caKey = caKey;
    server->leafKey = leafKey;
    {
        std::vector<unsigned char> keyid;
        if (MITMKeyIdentifier(caCert, keyid)) {
            std::vector<unsigned char> inner = {0x80, (unsigned char)keyid.size()};
            inner.insert(inner.end(), keyid.begin(), keyid.end());
            MITMPushTLV(server->caAKIDER, 0x30, inner);
        }
    }

    SSL_CTX_set_tlsext_servername_callback(ctx, MITMServerNameCallback);
    SSL_CTX_set_tlsext_servername_arg(ctx, server);
    SSL_CTX_set_alpn_select_cb(ctx, MITMALPNCallback, server);
    return server;
}

void MITMTLSSetEnableH2(void *raw, BOOL enable) {
    if (raw == nullptr) { return; }
    static_cast<MITMServer *>(raw)->enableH2.store(enable == YES, std::memory_order_relaxed);
}

BOOL MITMTLSAddCustomCertificatePEM(void *raw,
                                    NSString *hostPattern,
                                    NSData *certPEM,
                                    NSData *keyPEM,
                                    NSError **error) {
    auto *server = static_cast<MITMServer *>(raw);
    if (server == nullptr || hostPattern.length == 0 || certPEM.length == 0 || keyPEM.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"自定义证书参数无效"); }
        return NO;
    }
    BIO *certBIO = BIO_new_mem_buf(certPEM.bytes, (int)certPEM.length);
    BIO *keyBIO = BIO_new_mem_buf(keyPEM.bytes, (int)keyPEM.length);
    if (certBIO == nullptr || keyBIO == nullptr) {
        if (certBIO) { BIO_free(certBIO); }
        if (keyBIO) { BIO_free(keyBIO); }
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"BIO 创建失败"); }
        return NO;
    }
    X509 *leaf = PEM_read_bio_X509(certBIO, nullptr, nullptr, nullptr);
    std::vector<X509 *> chain;
    if (leaf != nullptr) {
        while (X509 *extra = PEM_read_bio_X509(certBIO, nullptr, nullptr, nullptr)) {
            chain.push_back(extra);
        }
        ERR_clear_error();
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(keyBIO, nullptr, nullptr, nullptr);
    BIO_free(certBIO);
    BIO_free(keyBIO);
    if (leaf == nullptr || key == nullptr) {
        if (leaf) { X509_free(leaf); }
        for (X509 *extra : chain) { X509_free(extra); }
        if (key) { EVP_PKEY_free(key); }
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"自定义证书或私钥 PEM 解析失败：%@", MITMLastSSLError()]);
        }
        return NO;
    }
    if (X509_check_private_key(leaf, key) != 1) {
        X509_free(leaf);
        for (X509 *extra : chain) { X509_free(extra); }
        EVP_PKEY_free(key);
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate, @"自定义服务器证书与私钥不匹配");
        }
        return NO;
    }
    std::string pattern(hostPattern.UTF8String ?: "");
    for (auto &c : pattern) { c = (char)tolower((unsigned char)c); }
    MITMCustomCert entry;
    entry.pattern = std::move(pattern);
    entry.cert = leaf;
    entry.chain = std::move(chain);
    entry.key = key;
    server->customCerts.push_back(std::move(entry));
    return YES;
}

NSData * MITMTLSExportPKCS12(NSData *certPEM,
                             NSData *keyPEM,
                             NSString *password,
                             NSString * _Nullable friendlyName,
                             NSError **error) {
    if (certPEM.length == 0 || keyPEM.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"CA 证书或私钥为空"); }
        return nil;
    }
    BIO *certBIO = BIO_new_mem_buf(certPEM.bytes, (int)certPEM.length);
    BIO *keyBIO = BIO_new_mem_buf(keyPEM.bytes, (int)keyPEM.length);
    if (certBIO == nullptr || keyBIO == nullptr) {
        if (certBIO) { BIO_free(certBIO); }
        if (keyBIO) { BIO_free(keyBIO); }
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"BIO 创建失败"); }
        return nil;
    }
    X509 *cert = PEM_read_bio_X509(certBIO, nullptr, nullptr, nullptr);
    EVP_PKEY *key = PEM_read_bio_PrivateKey(keyBIO, nullptr, nullptr, nullptr);
    BIO_free(certBIO);
    BIO_free(keyBIO);
    if (cert == nullptr || key == nullptr) {
        if (cert) { X509_free(cert); }
        if (key) { EVP_PKEY_free(key); }
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"CA PEM 解析失败：%@", MITMLastSSLError()]);
        }
        return nil;
    }
    const char *pass = password.UTF8String ?: "";
    const char *name = friendlyName.UTF8String ?: "Flame MITM CA";
    PKCS12 *p12 = PKCS12_create(pass, name, key, cert, nullptr, 0, 0, 0, 0, 0);
    X509_free(cert);
    EVP_PKEY_free(key);
    if (p12 == nullptr) {
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"生成 PKCS#12 失败：%@", MITMLastSSLError()]);
        }
        return nil;
    }
    BIO *outBIO = BIO_new(BIO_s_mem());
    if (outBIO == nullptr) {
        PKCS12_free(p12);
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"输出 BIO 创建失败"); }
        return nil;
    }
    NSData *result = nil;
    if (i2d_PKCS12_bio(outBIO, p12) == 1) {
        char *ptr = nullptr;
        long size = BIO_get_mem_data(outBIO, &ptr);
        if (size > 0 && ptr != nullptr) {
            result = [NSData dataWithBytes:ptr length:(NSUInteger)size];
        }
    }
    BIO_free(outBIO);
    PKCS12_free(p12);
    if (result == nil && error) {
        *error = MITMError(MITMTLSErrorCertificate,
                           [NSString stringWithFormat:@"序列化 PKCS#12 失败：%@", MITMLastSSLError()]);
    }
    return result;
}

NSDictionary * _Nullable MITMTLSImportPKCS12(NSData *p12Data,
                                             NSString *password,
                                             NSError **error) {
    if (p12Data.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"PKCS#12 数据为空"); }
        return nil;
    }
    const unsigned char *bytes = (const unsigned char *)p12Data.bytes;
    PKCS12 *p12 = d2i_PKCS12(nullptr, &bytes, (long)p12Data.length);
    if (p12 == nullptr) {
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"PKCS#12 格式无效：%@", MITMLastSSLError()]);
        }
        return nil;
    }
    EVP_PKEY *key = nullptr;
    X509 *cert = nullptr;
    STACK_OF(X509) *ca = nullptr;
    const char *pass = password.UTF8String ?: "";
    int parsed = PKCS12_parse(p12, pass, &key, &cert, &ca);
    PKCS12_free(p12);
    if (ca != nullptr) {
        sk_X509_pop_free(ca, X509_free);
    }
    if (parsed != 1 || cert == nullptr || key == nullptr) {
        if (cert) { X509_free(cert); }
        if (key) { EVP_PKEY_free(key); }
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"解析 PKCS#12 失败（请检查 ca-passphrase 是否正确）：%@", MITMLastSSLError()]);
        }
        return nil;
    }
    NSData *certPEM = MITMCertPEM(cert);
    NSData *keyPEM = MITMKeyPEM(key);
    X509_free(cert);
    EVP_PKEY_free(key);
    if (certPEM == nil || keyPEM == nil) {
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"PKCS#12 证书或私钥转为 PEM 失败"); }
        return nil;
    }
    return @{ @"certPEM": certPEM, @"keyPEM": keyPEM };
}

NSData * MITMTLSExportLeafPKCS12(NSData *caCertPEM,
                                 NSData *caKeyPEM,
                                 NSArray<NSString *> *hosts,
                                 NSString *password,
                                 NSString * _Nullable friendlyName,
                                 NSError **error) {
    if (caCertPEM.length == 0 || caKeyPEM.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"CA 证书或私钥为空"); }
        return nil;
    }
    BIO *certBIO = BIO_new_mem_buf(caCertPEM.bytes, (int)caCertPEM.length);
    BIO *keyBIO = BIO_new_mem_buf(caKeyPEM.bytes, (int)caKeyPEM.length);
    if (certBIO == nullptr || keyBIO == nullptr) {
        if (certBIO) { BIO_free(certBIO); }
        if (keyBIO) { BIO_free(keyBIO); }
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"BIO 创建失败"); }
        return nil;
    }
    X509 *caCert = PEM_read_bio_X509(certBIO, nullptr, nullptr, nullptr);
    EVP_PKEY *caKey = PEM_read_bio_PrivateKey(keyBIO, nullptr, nullptr, nullptr);
    BIO_free(certBIO);
    BIO_free(keyBIO);
    if (caCert == nullptr || caKey == nullptr) {
        if (caCert) { X509_free(caCert); }
        if (caKey) { EVP_PKEY_free(caKey); }
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"CA PEM 解析失败：%@", MITMLastSSLError()]);
        }
        return nil;
    }

    std::vector<std::string> sanHosts;
    for (NSString *h in hosts) {
        NSString *trimmed = [h stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (trimmed.length > 0 && trimmed.UTF8String != nullptr) {
            sanHosts.emplace_back(trimmed.UTF8String);
        }
    }
    if (sanHosts.empty()) {
        sanHosts.emplace_back("127.0.0.1");
        sanHosts.emplace_back("localhost");
    }

    EVP_PKEY *leafKey = MITMNewECKey();
    X509 *leafCert = X509_new();
    if (leafKey == nullptr || leafCert == nullptr) {
        if (leafKey) { EVP_PKEY_free(leafKey); }
        if (leafCert) { X509_free(leafCert); }
        X509_free(caCert);
        EVP_PKEY_free(caKey);
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"生成叶子证书密钥失败"); }
        return nil;
    }

    bool ok = false;
    do {
        X509_set_version(leafCert, 2);
        MITMSetRandomSerial(leafCert);
        X509_gmtime_adj(X509_getm_notBefore(leafCert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(leafCert), 60LL * 60 * 24 * 365);
        X509_set_pubkey(leafCert, leafKey);

        std::string cn = sanHosts.front();
        if (cn.size() > 64) { cn = cn.substr(0, 64); }
        X509_NAME *subject = X509_get_subject_name(leafCert);
        if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                       (const unsigned char *)cn.c_str(),
                                       -1, -1, 0) != 1) { break; }
        if (X509_set_issuer_name(leafCert, X509_get_subject_name(caCert)) != 1) { break; }
        if (!MITMAddSANList(leafCert, sanHosts)) { break; }
        if (!MITMAddBasicConstraints(leafCert, false)) { break; }
        if (!MITMAddKeyUsage(leafCert, 0x80, 0)) { break; }
        if (!MITMAddServerAuthEKU(leafCert)) { break; }
        if (!MITMAddAuthorityKeyIdentifier(leafCert, caCert)) { break; }
        if (X509_sign(leafCert, caKey, EVP_sha256()) <= 0) { break; }
        ok = true;
    } while (false);

    EVP_PKEY_free(caKey);
    if (!ok) {
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"签发本地 TLS 证书失败：%@", MITMLastSSLError()]);
        }
        X509_free(leafCert);
        EVP_PKEY_free(leafKey);
        X509_free(caCert);
        return nil;
    }

    STACK_OF(X509) *caStack = sk_X509_new_null();
    if (caStack != nullptr) {
        sk_X509_push(caStack, caCert);
    }
    const char *pass = password.UTF8String ?: "";
    const char *name = friendlyName.UTF8String ?: "Flame HTTP API";
    PKCS12 *p12 = PKCS12_create(pass, name, leafKey, leafCert, caStack, 0, 0, 0, 0, 0);
    if (caStack != nullptr) {
        sk_X509_free(caStack);
    }
    X509_free(caCert);
    X509_free(leafCert);
    EVP_PKEY_free(leafKey);

    if (p12 == nullptr) {
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"生成本地 TLS PKCS#12 失败：%@", MITMLastSSLError()]);
        }
        return nil;
    }
    BIO *outBIO = BIO_new(BIO_s_mem());
    if (outBIO == nullptr) {
        PKCS12_free(p12);
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"输出 BIO 创建失败"); }
        return nil;
    }
    NSData *result = nil;
    if (i2d_PKCS12_bio(outBIO, p12) == 1) {
        char *ptr = nullptr;
        long size = BIO_get_mem_data(outBIO, &ptr);
        if (size > 0 && ptr != nullptr) {
            result = [NSData dataWithBytes:ptr length:(NSUInteger)size];
        }
    }
    BIO_free(outBIO);
    PKCS12_free(p12);
    if (result == nil && error) {
        *error = MITMError(MITMTLSErrorCertificate,
                           [NSString stringWithFormat:@"序列化本地 TLS PKCS#12 失败：%@", MITMLastSSLError()]);
    }
    return result;
}

NSData * MITMTLSCertificateDERFromPEM(NSData *pem, NSError **error) {
    if (pem.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"PEM 为空"); }
        return nil;
    }
    BIO *bio = BIO_new_mem_buf(pem.bytes, (int)pem.length);
    if (bio == nullptr) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"BIO 创建失败"); }
        return nil;
    }
    X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (cert == nullptr) {
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"PEM 解析失败：%@",
                                                          MITMLastSSLError()]);
        }
        return nil;
    }
    NSData *der = MITMCertDER(cert);
    X509_free(cert);
    if (der == nil && error) {
        *error = MITMError(MITMTLSErrorCertificate, @"证书编码失败");
    }
    return der;
}

void * MITMTLSCreateServerFromPEM(NSData *caCertPEM, NSData *caKeyPEM,
                                  NSError **error) {
    if (caCertPEM.length == 0 || caKeyPEM.length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"CA PEM 为空"); }
        return nullptr;
    }
    BIO *certBIO = BIO_new_mem_buf(caCertPEM.bytes, (int)caCertPEM.length);
    BIO *keyBIO = BIO_new_mem_buf(caKeyPEM.bytes, (int)caKeyPEM.length);
    if (certBIO == nullptr || keyBIO == nullptr) {
        if (certBIO) { BIO_free(certBIO); }
        if (keyBIO) { BIO_free(keyBIO); }
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"BIO 创建失败"); }
        return nullptr;
    }
    X509 *caCert = PEM_read_bio_X509(certBIO, nullptr, nullptr, nullptr);
    EVP_PKEY *caKey = PEM_read_bio_PrivateKey(keyBIO, nullptr, nullptr, nullptr);
    BIO_free(certBIO);
    BIO_free(keyBIO);
    if (caCert == nullptr || caKey == nullptr) {
        if (caCert) { X509_free(caCert); }
        if (caKey) { EVP_PKEY_free(caKey); }
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               [NSString stringWithFormat:@"CA PEM 解析失败：%@",
                                                          MITMLastSSLError()]);
        }
        return nullptr;
    }
    // 证书与私钥必须匹配。不校验的话，错配要等到第一次握手签证书时才失败，
    // 现象是「MITM 打开了但所有 HTTPS 都握手失败」，排查成本高得多。
    if (X509_check_private_key(caCert, caKey) != 1) {
        X509_free(caCert);
        EVP_PKEY_free(caKey);
        if (error) {
            *error = MITMError(MITMTLSErrorCertificate,
                               @"CA 证书与私钥不匹配");
        }
        return nullptr;
    }

    // 转成 DER 后复用 DER 入口，避免两份上下文初始化逻辑。
    NSData *certDER = MITMCertDER(caCert);
    NSData *keyDER = MITMKeyDER(caKey);
    X509_free(caCert);
    EVP_PKEY_free(caKey);
    if (certDER == nil || keyDER == nil) {
        if (error) { *error = MITMError(MITMTLSErrorCertificate, @"CA 编码失败"); }
        return nullptr;
    }
    return MITMTLSCreateServer(certDER, keyDER, error);
}

void MITMTLSFreeServer(void *raw) {
    if (raw == nullptr) { return; }
    delete static_cast<MITMServer *>(raw);
}

// MARK: - 连接

struct MITMConnection {
    SSL *ssl = nullptr;
    int fd = -1;
    bool handshakeDone = false;
    /// 复用读缓冲：避免 WANT_READ 轮询时反复分配/清零 64 KiB NSMutableData。
    std::vector<unsigned char> readBuf;
    ~MITMConnection() {
        if (ssl) { SSL_free(ssl); }
    }
};

static bool MITMSetNonBlocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) { return false; }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/// 等 fd 就绪。返回 1 = 就绪，0 = 超时，-1 = 出错。
static int MITMWaitFD(int fd, bool wantWrite, int timeoutMilliseconds) {
    struct pollfd descriptor = {};
    descriptor.fd = fd;
    descriptor.events = (short)(wantWrite ? POLLOUT : POLLIN);
    int rc;
    do {
        rc = poll(&descriptor, 1, timeoutMilliseconds);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0) { return rc; }
    if ((descriptor.revents & (POLLERR | POLLNVAL)) != 0) { return -1; }
    return 1;
}

void * MITMTLSAcceptStart(void *rawServer, int fd, NSError **error) {
    auto *server = static_cast<MITMServer *>(rawServer);
    if (server == nullptr || fd < 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"参数无效"); }
        return nullptr;
    }
    if (!MITMSetNonBlocking(fd)) {
        if (error) {
            *error = MITMError(MITMTLSErrorConfig,
                               [NSString stringWithFormat:@"设置非阻塞失败：%s",
                                                          strerror(errno)]);
        }
        return nullptr;
    }
    SSL *ssl = SSL_new(server->ctx);
    if (ssl == nullptr) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"SSL_new 失败"); }
        return nullptr;
    }
    if (SSL_set_fd(ssl, fd) != 1) {
        SSL_free(ssl);
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"SSL_set_fd 失败"); }
        return nullptr;
    }
    auto *conn = new MITMConnection();
    conn->ssl = ssl;
    conn->fd = fd;
    return conn;
}

MITMTLSIOStatus MITMTLSHandshakeStep(void *raw, NSError **error) {
    auto *conn = static_cast<MITMConnection *>(raw);
    if (conn == nullptr) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"参数无效"); }
        return MITMTLSIOStatusError;
    }
    if (conn->handshakeDone) { return MITMTLSIOStatusOK; }
    ERR_clear_error();
    int rc = SSL_accept(conn->ssl);
    if (rc == 1) {
        conn->handshakeDone = true;
        return MITMTLSIOStatusOK;
    }
    int reason = SSL_get_error(conn->ssl, rc);
    switch (reason) {
        case SSL_ERROR_WANT_READ: return MITMTLSIOStatusWantRead;
        case SSL_ERROR_WANT_WRITE: return MITMTLSIOStatusWantWrite;
        case SSL_ERROR_ZERO_RETURN: return MITMTLSIOStatusClosed;
        case SSL_ERROR_SYSCALL:
            // 非阻塞 fd 上 WANT_READ 有时以 SYSCALL + EAGAIN 的形态出现；
            // 把它当「再等等」而不是失败，否则偶发握手失败极难复现。
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return MITMTLSIOStatusWantRead;
            }
            break;
        default:
            break;
    }
    // 走到这里才是真的失败：包括客户端只给 h2 时我们返回的
    // no_application_protocol alert，以及客户端拒绝了我们的证书。
    long verify = SSL_get_verify_result(conn->ssl);
    NSString *detail = MITMLastSSLError();
    if (error) {
        *error = MITMError(MITMTLSErrorHandshake,
                           [NSString stringWithFormat:@"TLS 握手失败（%d，verify=%ld）：%@",
                                                      reason, verify, detail]);
    }
    return MITMTLSIOStatusError;
}

void * MITMTLSAccept(void *rawServer, int fd, NSTimeInterval timeout, NSError **error) {
    void *conn = MITMTLSAcceptStart(rawServer, fd, error);
    if (conn == nullptr) { return nullptr; }
    auto *connection = static_cast<MITMConnection *>(conn);
    auto deadline = std::chrono::steady_clock::now()
                  + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                        std::chrono::duration<double>(timeout));
    while (true) {
        NSError *stepError = nil;
        MITMTLSIOStatus status = MITMTLSHandshakeStep(conn, &stepError);
        if (status == MITMTLSIOStatusOK) { return conn; }
        if (status == MITMTLSIOStatusError || status == MITMTLSIOStatusClosed) {
            if (error) {
                *error = stepError ?: MITMError(MITMTLSErrorHandshake,
                                                @"握手期间连接关闭");
            }
            MITMTLSCloseConnection(conn);
            return nullptr;
        }
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            if (error) { *error = MITMError(MITMTLSErrorHandshake, @"TLS 握手超时"); }
            MITMTLSCloseConnection(conn);
            return nullptr;
        }
        int ready = MITMWaitFD(connection->fd,
                               status == MITMTLSIOStatusWantWrite,
                               (int)remaining);
        if (ready < 0) {
            if (error) {
                *error = MITMError(MITMTLSErrorHandshake,
                                   [NSString stringWithFormat:@"等待握手数据失败：%s",
                                                              strerror(errno)]);
            }
            MITMTLSCloseConnection(conn);
            return nullptr;
        }
        if (ready == 0) {
            if (error) { *error = MITMError(MITMTLSErrorHandshake, @"TLS 握手超时"); }
            MITMTLSCloseConnection(conn);
            return nullptr;
        }
    }
}

NSString * MITMTLSConnectionSNI(void *raw) {
    auto *conn = static_cast<MITMConnection *>(raw);
    if (conn == nullptr) { return nil; }
    const char *name = SSL_get_servername(conn->ssl, TLSEXT_NAMETYPE_host_name);
    if (name == nullptr || name[0] == '\0') { return nil; }
    return [NSString stringWithUTF8String:name];
}

NSString * MITMTLSConnectionALPN(void *raw) {
    auto *conn = static_cast<MITMConnection *>(raw);
    if (conn == nullptr) { return nil; }
    const unsigned char *proto = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(conn->ssl, &proto, &length);
    if (proto == nullptr || length == 0) { return nil; }
    return [[NSString alloc] initWithBytes:proto length:length encoding:NSUTF8StringEncoding];
}

MITMTLSIOStatus MITMTLSReadTry(void *raw, NSUInteger maxLength,
                               NSData **outData, NSError **error) {
    auto *conn = static_cast<MITMConnection *>(raw);
    if (outData) { *outData = nil; }
    if (conn == nullptr || maxLength == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"参数无效"); }
        return MITMTLSIOStatusError;
    }
    if (conn->readBuf.size() < maxLength) {
        conn->readBuf.resize(maxLength);
    }
    ERR_clear_error();
    int rc = SSL_read(conn->ssl, conn->readBuf.data(), (int)maxLength);
    if (rc > 0) {
        NSUInteger total = (NSUInteger)rc;
        // 若同一 TLS 记录或 SSL 内部缓冲还有就绪明文，合并到同一次返回，减少锁与桥接次数。
        while (total < maxLength && SSL_pending(conn->ssl) > 0) {
            int more = SSL_read(conn->ssl, conn->readBuf.data() + total, (int)(maxLength - total));
            if (more <= 0) { break; }
            total += (NSUInteger)more;
        }
        if (outData) {
            *outData = [NSData dataWithBytes:conn->readBuf.data() length:total];
        }
        return MITMTLSIOStatusOK;
    }
    int reason = SSL_get_error(conn->ssl, rc);
    switch (reason) {
        case SSL_ERROR_WANT_READ: return MITMTLSIOStatusWantRead;
        case SSL_ERROR_WANT_WRITE: return MITMTLSIOStatusWantWrite;
        case SSL_ERROR_ZERO_RETURN: return MITMTLSIOStatusClosed;
        case SSL_ERROR_SYSCALL:
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return MITMTLSIOStatusWantRead;
            }
            if (rc == 0) { return MITMTLSIOStatusClosed; }   // EOF
            break;
        default:
            break;
    }
    if (error) {
        *error = MITMError(MITMTLSErrorIO,
                           [NSString stringWithFormat:@"SSL_read 失败（%d）：%@",
                                                      reason, MITMLastSSLError()]);
    }
    return MITMTLSIOStatusError;
}

MITMTLSIOStatus MITMTLSWriteBytesTry(void *raw, const void *bytes,
                                     NSUInteger length,
                                     NSUInteger *written, NSError **error) {
    auto *conn = static_cast<MITMConnection *>(raw);
    if (written) { *written = 0; }
    if (conn == nullptr || bytes == nullptr || length == 0) {
        if (error) { *error = MITMError(MITMTLSErrorConfig, @"参数无效"); }
        return MITMTLSIOStatusError;
    }
    ERR_clear_error();
    int rc = SSL_write(conn->ssl, bytes, (int)length);
    if (rc > 0) {
        if (written) { *written = (NSUInteger)rc; }
        return MITMTLSIOStatusOK;
    }
    int reason = SSL_get_error(conn->ssl, rc);
    switch (reason) {
        case SSL_ERROR_WANT_READ: return MITMTLSIOStatusWantRead;
        case SSL_ERROR_WANT_WRITE: return MITMTLSIOStatusWantWrite;
        case SSL_ERROR_ZERO_RETURN: return MITMTLSIOStatusClosed;
        case SSL_ERROR_SYSCALL:
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return MITMTLSIOStatusWantWrite;
            }
            break;
        default:
            break;
    }
    if (error) {
        *error = MITMError(MITMTLSErrorIO,
                           [NSString stringWithFormat:@"SSL_write 失败：%@",
                                                      MITMLastSSLError()]);
    }
    return MITMTLSIOStatusError;
}

MITMTLSIOStatus MITMTLSWriteTry(void *raw, NSData *data,
                                NSUInteger *written, NSError **error) {
    return MITMTLSWriteBytesTry(raw, data.bytes, data.length, written, error);
}

NSData * MITMTLSRead(void *conn, NSUInteger maxLength,
                     NSTimeInterval timeout, NSError **error) {
    auto deadline = std::chrono::steady_clock::now()
                  + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                        std::chrono::duration<double>(timeout));
    auto *connection = static_cast<MITMConnection *>(conn);
    while (true) {
        NSData *data = nil;
        NSError *stepError = nil;
        MITMTLSIOStatus status = MITMTLSReadTry(conn, maxLength, &data, &stepError);
        switch (status) {
            case MITMTLSIOStatusOK: return data;
            case MITMTLSIOStatusClosed: return [NSData data];
            case MITMTLSIOStatusError:
                if (error) { *error = stepError; }
                return nil;
            default: break;
        }
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            if (error) { *error = MITMError(MITMTLSErrorIO, @"TLS 读超时"); }
            return nil;
        }
        int ready = MITMWaitFD(connection->fd,
                               status == MITMTLSIOStatusWantWrite,
                               (int)remaining);
        if (ready <= 0) {
            if (error) {
                *error = MITMError(MITMTLSErrorIO,
                                   ready == 0 ? @"TLS 读超时"
                                              : @"等待可读失败");
            }
            return nil;
        }
    }
}

BOOL MITMTLSWrite(void *conn, NSData *data,
                  NSTimeInterval timeout, NSError **error) {
    auto *connection = static_cast<MITMConnection *>(conn);
    auto deadline = std::chrono::steady_clock::now()
                  + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                        std::chrono::duration<double>(timeout));
    NSUInteger offset = 0;
    const uint8_t *baseBytes = (const uint8_t *)data.bytes;
    while (offset < data.length) {
        // 单次 SSL_write 限制在 16 KiB：一次塞几十 MB 会让 WANT_WRITE 之后
        // 的重试语义更难处理，也没有性能收益。剩余部分由循环继续写。
        NSUInteger chunkLength = MIN(data.length - offset, (NSUInteger)(16 * 1024));
        NSUInteger written = 0;
        NSError *stepError = nil;
        MITMTLSIOStatus status = MITMTLSWriteBytesTry(conn, baseBytes + offset, chunkLength, &written, &stepError);
        if (status == MITMTLSIOStatusOK) {
            offset += written;
            continue;
        }
        if (status == MITMTLSIOStatusError || status == MITMTLSIOStatusClosed) {
            if (error) {
                *error = stepError ?: MITMError(MITMTLSErrorIO, @"写期间连接关闭");
            }
            return NO;
        }
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) {
            if (error) { *error = MITMError(MITMTLSErrorIO, @"TLS 写超时"); }
            return NO;
        }
        int ready = MITMWaitFD(connection->fd,
                               status == MITMTLSIOStatusWantWrite,
                               (int)remaining);
        if (ready <= 0) {
            if (error) {
                *error = MITMError(MITMTLSErrorIO,
                                   ready == 0 ? @"TLS 写超时"
                                              : @"等待可写失败");
            }
            return NO;
        }
    }
    return YES;
}

void MITMTLSShutdownWrite(void *raw) {
    auto *conn = static_cast<MITMConnection *>(raw);
    if (conn == nullptr || conn->ssl == nullptr) { return; }
    SSL_shutdown(conn->ssl);              // 非阻塞下可能返回 0/WANT_*，尽力而为
    if (conn->fd >= 0) { shutdown(conn->fd, SHUT_WR); }
}

void MITMTLSCloseConnection(void *raw) {
    if (raw == nullptr) { return; }
    delete static_cast<MITMConnection *>(raw);
}
