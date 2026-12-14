// REALITY 的外层传输：自己实现的 TLS 1.3 客户端（BoringSSL 只提供密码学原语）。
//
// ── 为什么不用 SSL 状态机 ──────────────────────────────────────────────────
//
// REALITY 认证需要客户端知道 ClientHello 里 key_share 的**私钥**：
//
//     AuthKey = HKDF-SHA256(salt=random[:20], ikm=X25519(临时私钥, 服务端静态公钥))
//
// BoringSSL 的 SSL 对象在内部生成并持有临时私钥，不暴露；也没有注入 key_share
// 的 API（`SSL_set1_client_key_shares` 只能选组）。所以外层 TLS 自己实现，
// 与 uTLS 的做法一致；BoringSSL 提供 X25519 / HKDF / AES-GCM / SHA / HMAC /
// X509 / Ed25519 这些原语。
//
// ── 与 xray-core 的对齐（transport/internet/reality/reality.go）────────────
//
//   session_id[0..3]  = 26,3,27,0                （core.Version_x/y/z + 保留）
//   session_id[4..8]  = BE unix 时间
//   session_id[8..16] = shortId（不足补零）
//   AAD               = 整个 ClientHello 握手消息（session_id 位置清零）
//   nonce             = random[20:32]
//   AES-256-GCM(AuthKey) 加密 session_id[:16] → 16B 密文 + 16B tag，写回
//                       ClientHello 的 session_id 字段（偏移 39）
//   服务端临时证书：叶证书公钥必须是 Ed25519，且 certificate.signature
//   == HMAC-SHA512(AuthKey, 公钥 32 字节)
//
// ── ClientHello 指纹 ──────────────────────────────────────────────────────
//
// Chrome 形态（无 profile 时的缺省 builder）：GREASE、Chrome 的 cipher suite
// 列表、扩展集合与顺序、supported_groups、signature_algorithms、ALPN
// h2+http/1.1、X25519 key_share，不带 X25519MLKEM768。
//
// REALITY 模式默认走 chrome-133 混合形态（init 时 enableChrome133Profile）：
// 当前版 XTLS REALITY 服务端要求 ClientHello 先带 X25519MLKEM768 share 才肯
// 走 REALITY 认证路径，只带 X25519 会被整单拒绝并回落真实站点。混合组的
// 封装/解封与密钥调度已在本文件实现（hybrid_client_generate 与解封路径）。
// preferHybridKeyShare=NO 时退回上面这个缺省 builder，供对老版本服务端
// 认证失败时回退一次使用（选择面不在本文件，由 Swift 层缓存与触发）。
//
// ── vision "Direct" 与外层 TLS ────────────────────────────────────────────
//
// xtls-rprx-vision 检测到内层 TLS 1.3 后，客户端在内层第一个完整应用数据记录
// 上发 CommandPaddingDirect(0x02)；服务端看到后用同样的方式回 0x02。**双方从
// 交接点起直接写/读 TCP 裸字节，外层 TLS 到此为止**（xtls 的 splice 思路：
// 内层本身已是 TLS，去掉外层的双份加密）。所以本类必须能：
//
//   - switchToRawWrite     之后写入的字节直接进 socket
//   - switchToRawReadAndTakeLeftover
//                          之后直接从 socket 读；把外层 TLS 已解密但上层还没
//                          读走的明文、以及 socket 里已读入但未被记录层消费的
//                          原始字节一并交回（顺序不能丢）
//
// 握手与记录层都按「一次只消费一条记录」实现，切换点正好落在记录边界上。

#import "RealityTLS.h"
#import <Security/Security.h>

#include <openssl/aead.h>
#include <openssl/asn1.h>
#include <openssl/curve25519.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include "HybridKEM.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <os/lock.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <deque>
#include <memory>
#include <string>
#include <vector>

NSErrorDomain const RTLErrorDomain = @"RTLErrorDomain";

static NSError *RTLError(RTLErrorCode code, NSString *message) {
    return [NSError errorWithDomain:RTLErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"reality"}];
}

static void RTLLog(NSString *format, ...) {
    static NSString *path = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *override = getenv("FLAME_REALITY_LOG");
        if (override && *override) {
            path = [NSString stringWithUTF8String:override];
        }
    });
    if (!path) { return; }

    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSString *line = [NSString stringWithFormat:@"%@ [reality] %@\n",
                      [NSDate date], message];
    FILE *f = fopen(path.fileSystemRepresentation, "a");
    if (f) { fputs(line.UTF8String, f); fclose(f); }
}

static os_unfair_lock gPhysicalIfLock = OS_UNFAIR_LOCK_INIT;
static uint32_t (^gPhysicalIfProvider)(void) = nil;

static uint32_t RTLDefaultPhysicalIfIndex(void) {
    uint32_t (^provider)(void) = nil;
    os_unfair_lock_lock(&gPhysicalIfLock);
    provider = gPhysicalIfProvider;
    os_unfair_lock_unlock(&gPhysicalIfLock);
    return provider ? provider() : 0;
}

namespace {

bool is_public_sockaddr(const struct sockaddr *sa) {
    if (!sa) { return false; }
    if (sa->sa_family == AF_INET) {
        const auto *sin = reinterpret_cast<const struct sockaddr_in *>(sa);
        uint32_t v = ntohl(sin->sin_addr.s_addr);
        uint32_t a = (v >> 24) & 0xFF;
        uint32_t b = (v >> 16) & 0xFF;
        if (a == 0 || a == 10 || a == 127) { return false; }
        if (a == 100 && (b >= 64 && b <= 127)) { return false; }
        if (a == 169 && b == 254) { return false; }
        if (a == 172 && (b >= 16 && b <= 31)) { return false; }
        if (a == 192 && b == 168) { return false; }
        if (a >= 224) { return false; }
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        const auto *sin6 = reinterpret_cast<const struct sockaddr_in6 *>(sa);
        const uint8_t *b = sin6->sin6_addr.s6_addr;
        bool allZero = true;
        for (int i = 0; i < 15; ++i) {
            if (b[i] != 0) { allZero = false; break; }
        }
        if (allZero && (b[15] == 0 || b[15] == 1)) { return false; }
        if ((b[0] & 0xFE) == 0xFC) { return false; }
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) { return false; }
        if (b[0] == 0xFF) { return false; }
        return true;
    }
    return false;
}

// ── 基础工具 ──────────────────────────────────────────────────────────────

using Bytes = std::vector<uint8_t>;

static inline void shrink_bytes(Bytes &b) {
    Bytes().swap(b);
}

void put8(Bytes &b, uint8_t v) { b.push_back(v); }
void put16(Bytes &b, uint16_t v) {
    b.push_back(uint8_t(v >> 8));
    b.push_back(uint8_t(v));
}
void put24(Bytes &b, uint32_t v) {
    b.push_back(uint8_t(v >> 16));
    b.push_back(uint8_t(v >> 8));
    b.push_back(uint8_t(v));
}

uint16_t get16(const uint8_t *p) { return uint16_t(p[0]) << 8 | p[1]; }
uint32_t get24(const uint8_t *p) {
    return uint32_t(p[0]) << 16 | uint32_t(p[1]) << 8 | p[2];
}

Bytes random_bytes(size_t n) {
    Bytes out(n);
    if (RAND_bytes(out.data(), (int)n) != 1) { out.clear(); }
    return out;
}

std::string hex_string(const Bytes &b) {
    static const char *digits = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (uint8_t c : b) {
        s.push_back(digits[c >> 4]);
        s.push_back(digits[c & 0xf]);
    }
    return s;
}

const EVP_MD *md_for(uint16_t suite) {
    switch (suite) {
        case 0x1301:  // TLS_AES_128_GCM_SHA256
        case 0x1303:  // TLS_CHACHA20_POLY1305_SHA256
            return EVP_sha256();
        case 0x1302:  // TLS_AES_256_GCM_SHA384
            return EVP_sha384();
        default:
            return nullptr;
    }
}

const EVP_AEAD *aead_for(uint16_t suite) {
    switch (suite) {
        case 0x1301: return EVP_aead_aes_128_gcm();
        case 0x1302: return EVP_aead_aes_256_gcm();
        case 0x1303: return EVP_aead_chacha20_poly1305();
        default: return nullptr;
    }
}

Bytes hmac_digest(const EVP_MD *md, const Bytes &key, const uint8_t *data, size_t len) {
    unsigned int outLen = 0;
    Bytes out(EVP_MAX_MD_SIZE);
    if (HMAC(md, key.empty() ? nullptr : key.data(), (int)key.size(), data, len,
             out.data(), &outLen) == nullptr) {
        return {};
    }
    out.resize(outLen);
    return out;
}

Bytes sha_digest(const EVP_MD *md, const uint8_t *data, size_t len) {
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int outLen = 0;
    if (EVP_Digest(data, len, out.data(), &outLen, md, nullptr) != 1) { return {}; }
    out.resize(outLen);
    return out;
}

Bytes hkdf_extract(const EVP_MD *md, const Bytes &salt, const Bytes &ikm) {
    return hmac_digest(md, salt, ikm.data(), ikm.size());
}

Bytes hkdf_expand(const EVP_MD *md, const Bytes &prk, const Bytes &info, size_t length) {
    Bytes out;
    Bytes block;
    uint8_t counter = 1;
    while (out.size() < length) {
        Bytes input = block;
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(counter);
        block = hmac_digest(md, prk, input.data(), input.size());
        if (block.empty()) { return {}; }
        out.insert(out.end(), block.begin(), block.end());
        counter++;
    }
    out.resize(length);
    return out;
}

/// RFC 8446 HKDF-Expand-Label。
Bytes expand_label(const EVP_MD *md, const Bytes &secret, const char *label,
                   const Bytes &context, size_t length) {
    Bytes info;
    put16(info, (uint16_t)length);
    std::string full = std::string("tls13 ") + label;
    put8(info, (uint8_t)full.size());
    info.insert(info.end(), full.begin(), full.end());
    put8(info, (uint8_t)context.size());
    info.insert(info.end(), context.begin(), context.end());
    return hkdf_expand(md, secret, info, length);
}

/// TLS 1.3 的 AEAD：nonce = iv XOR seq（seq 放在末 8 字节）。
bool aead_seal(const EVP_AEAD *aead, const Bytes &key, const Bytes &iv, uint64_t seq,
               const uint8_t *aad, size_t aadLen, const uint8_t *in, size_t inLen, Bytes &out) {
    if (!aead || iv.size() != 12 || key.size() != EVP_AEAD_key_length(aead)) { return false; }
    uint8_t nonce[12];
    memcpy(nonce, iv.data(), 12);
    for (int i = 0; i < 8; i++) {
        nonce[11 - i] ^= uint8_t(seq >> (8 * i));
    }
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, aead, key.data(), key.size(), 16, nullptr) != 1) {
        return false;
    }
    out.resize(inLen + 16);
    size_t outLen = 0;
    bool ok = EVP_AEAD_CTX_seal(&ctx, out.data(), &outLen, out.size(), nonce, 12,
                                in, inLen, aad, aadLen) == 1;
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok || outLen != inLen + 16) { return false; }
    return true;
}

bool aead_open(const EVP_AEAD *aead, const Bytes &key, const Bytes &iv, uint64_t seq,
               const uint8_t *aad, size_t aadLen, const uint8_t *in, size_t inLen, Bytes &out) {
    if (!aead || iv.size() != 12 || key.size() != EVP_AEAD_key_length(aead) || inLen < 16) {
        return false;
    }
    uint8_t nonce[12];
    memcpy(nonce, iv.data(), 12);
    for (int i = 0; i < 8; i++) {
        nonce[11 - i] ^= uint8_t(seq >> (8 * i));
    }
    size_t plainLen = inLen - 16;
    EVP_AEAD_CTX ctx;
    if (EVP_AEAD_CTX_init(&ctx, aead, key.data(), key.size(), 16, nullptr) != 1) {
        return false;
    }
    out.resize(plainLen);
    size_t outLen = 0;
    bool ok = EVP_AEAD_CTX_open(&ctx, out.data(), &outLen, out.size(), nonce, 12,
                                in, inLen, aad, aadLen) == 1;
    EVP_AEAD_CTX_cleanup(&ctx);
    if (!ok || outLen != plainLen) { return false; }
    return true;
}

// ── REALITY 认证 ──────────────────────────────────────────────────────────

/// 上报给服务端的 Xray 版本号，格式与 core.Version_x/y/z 一致。
///
/// 服务端可用 `minClientVer` / `maxClientVer` 限制客户端版本范围。原先写
/// 26.3.27（2026-03-27）——比现役服务端的 maxClientVer 还新，会被判定为
/// 不认识的客户端，于是走 fallback 转发到伪装站点、返回真实证书（表现为
/// 「REALITY 认证失败：收到真实证书」）。
///
/// 用 1.8.24（Xray 广泛部署的稳定版本）落在这个区间内。
const uint8_t kClientVersion[4] = {1, 8, 24, 0};  // 只用前 3 字节

/// 计算 32 字节的 REALITY session_id（16B 密文 + 16B tag）。
/// `hello` 是完整 ClientHello 握手消息，session_id 字段必须已清零（偏移 39）。
bool reality_seal_session_id(const Bytes &serverPublicKey, const Bytes &shortId,
                             const Bytes &clientPrivateKey, const Bytes &random,
                             Bytes &hello, Bytes &authKeyOut) {
    if (hello.size() < 71 || serverPublicKey.size() != 32 || clientPrivateKey.size() != 32) {
        return false;
    }
    // 服务端按零化的 session_id 字段做 AEAD AAD（xtls/reality tls.go 先把
    // sessionId 覆盖为零再 Open），客户端必须以同样的零占位密封；混合模板
    // 的 builder 写的是随机占位，不能依赖调用方的占位内容，这里统一清零。
    memset(hello.data() + 39, 0, 32);
    Bytes shared(32);
    if (X25519(shared.data(), clientPrivateKey.data(), serverPublicKey.data()) != 1) {
        return false;
    }

    Bytes salt(random.begin(), random.begin() + 20);
    Bytes info = {'R', 'E', 'A', 'L', 'I', 'T', 'Y'};
    Bytes prk = hkdf_extract(EVP_sha256(), salt, shared);
    if (prk.empty()) { return false; }
    authKeyOut = hkdf_expand(EVP_sha256(), prk, info, 32);
    if (authKeyOut.size() != 32) { return false; }

    Bytes plain(16, 0);

    // session_id 前 16 字节的布局（对齐 mihomo component/tls/reality.go）：
    //
    //   ① 先写 8 字节大端 unix 时间戳：plain[0..8]
    //   ② 再用版本号覆盖 plain[0..3]
    //   ③ plain[8..16] 放 shortId
    //
    // 关键是 ① 之后 plain[3] 保留着时间戳的最高字节，② 只覆盖 [0][1][2]。
    // 之前是先写 4 字节版本、再从 plain[4] 写时间戳，等于把 plain[3] 固定为 0，
    // 服务端校验时间戳时对不上 → 认证失败 → 走 fallback 返回真实证书。
    uint64_t now = (uint64_t)time(nullptr);
    for (int i = 0; i < 8; i++) {
        plain[i] = uint8_t(now >> (8 * (7 - i)));   // 大端
    }
    // 版本号覆盖前 3 字节（第 4 字节保留自时间戳，与 mihomo 一致）
    memcpy(plain.data(), kClientVersion, 3);
    size_t sidLen = std::min<size_t>(shortId.size(), 8);
    if (sidLen > 0) { memcpy(plain.data() + 8, shortId.data(), sidLen); }

    Bytes iv(random.begin() + 20, random.begin() + 32);
    Bytes sealed;
    if (!aead_seal(EVP_aead_aes_256_gcm(), authKeyOut, iv, 0, hello.data(), hello.size(),
                   plain.data(), plain.size(), sealed) ||
        sealed.size() != 32) {
        return false;
    }
    memcpy(hello.data() + 39, sealed.data(), 32);
    return true;
}

/// 校验服务端临时证书，并取出 Ed25519 公钥用于 CertificateVerify。
/// 返回 0=是 REALITY 临时证书；1=拿到了真实证书（认证失败）；-1=解析失败。
int reality_verify_cert(const uint8_t *der, size_t derLen, const Bytes &authKey,
                        Bytes &edPublicKey) {
    const uint8_t *p = der;
    X509 *cert = d2i_X509(nullptr, &p, (long)derLen);
    if (!cert) { return -1; }
    int result = -1;
    do {
        EVP_PKEY *pub = X509_get0_pubkey(cert);
        if (!pub || EVP_PKEY_id(pub) != EVP_PKEY_ED25519) { result = 1; break; }
        uint8_t raw[32];
        size_t rawLen = sizeof(raw);
        if (EVP_PKEY_get_raw_public_key(pub, raw, &rawLen) != 1 || rawLen != 32) { break; }
        const ASN1_BIT_STRING *sig = nullptr;
        const X509_ALGOR *alg = nullptr;
        X509_get0_signature(&sig, &alg, cert);
        if (!sig) { break; }
        const unsigned char *sigData = ASN1_STRING_get0_data(sig);
        int sigLen = ASN1_STRING_length(sig);
        if (!sigData || sigLen != 64) { result = 1; break; }
        Bytes expected = hmac_digest(EVP_sha512(), authKey, raw, sizeof(raw));
        if (expected.size() != 64) { break; }
        result = CRYPTO_memcmp(expected.data(), sigData, 64) == 0 ? 0 : 1;
        if (result == 0) { edPublicKey.assign(raw, raw + 32); }
    } while (false);
    X509_free(cert);
    return result;
}

/// ShadowTLS（plain TLS）的目标站点证书链 + 主机名校验。
///
/// REALITY 校验的是服务端临时证书（Ed25519 + HMAC 签名，见 reality_verify_cert）；
/// ShadowTLS 的握手对象是真实站点，证书链要用系统信任链校验，主机名按
/// ClientHello 里的 SNI 比对——不能只 skip-cert-verify 了事。
bool plain_verify_chain(const std::vector<Bytes> &ders, const std::string &hostname,
                        std::string &reason) {
    if (ders.empty()) { reason = "服务端没有证书"; return false; }
    CFMutableArrayRef certs = CFArrayCreateMutable(kCFAllocatorDefault,
                                                   (CFIndex)ders.size(),
                                                   &kCFTypeArrayCallBacks);
    if (!certs) { reason = "创建证书数组失败"; return false; }
    for (const auto &der : ders) {
        CFDataRef data = CFDataCreate(kCFAllocatorDefault, der.data(), (CFIndex)der.size());
        if (!data) {
            CFRelease(certs);
            reason = "创建证书数据失败";
            return false;
        }
        SecCertificateRef cert = SecCertificateCreateWithData(kCFAllocatorDefault, data);
        CFRelease(data);
        if (!cert) {
            CFRelease(certs);
            reason = "证书 DER 解析失败";
            return false;
        }
        CFArrayAppendValue(certs, cert);
        CFRelease(cert);
    }
    CFStringRef host = hostname.empty()
        ? nullptr
        : CFStringCreateWithCString(kCFAllocatorDefault, hostname.c_str(),
                                    kCFStringEncodingUTF8);
    SecPolicyRef policy = SecPolicyCreateSSL(true, host);
    if (host) { CFRelease(host); }
    SecTrustRef trust = nullptr;
    OSStatus status = SecTrustCreateWithCertificates(certs, policy, &trust);
    CFRelease(certs);
    CFRelease(policy);
    if (status != errSecSuccess || !trust) {
        reason = "SecTrust 创建失败";
        return false;
    }
    // 明确禁止评估器联网取 OCSP/CRL：代理握手在数据面上，联网校验会
    // 卡住握手（公网 CA 证书默认可能触发网络抓取）。吊销状态交给系统缓存。
    SecTrustSetNetworkFetchAllowed(trust, false);
    CFErrorRef error = nullptr;
    bool ok = SecTrustEvaluateWithError(trust, &error);
    if (!ok) {
        if (error) {
            CFStringRef desc = CFErrorCopyDescription(error);
            if (desc) {
                char buf[512] = {0};
                CFStringGetCString(desc, buf, sizeof(buf), kCFStringEncodingUTF8);
                reason = buf;
                CFRelease(desc);
            }
            CFRelease(error);
        }
        if (reason.empty()) { reason = "证书链/主机名校验失败"; }
    }
    CFRelease(trust);
    return ok;
}

/// 校验 TLS 1.3 CertificateVerify 的签名（ShadowTLS 的 plain 模式）。
///
/// 只支持 Chrome 形态 ClientHello 里会出现的方案：ECDSA P-256/P-384、
/// RSA-PSS（sha256/384/512）、Ed25519。不认识的方案明确失败，不能放行。
bool plain_verify_signature(X509 *cert, uint16_t scheme, const Bytes &content,
                            const uint8_t *sig, size_t sigLen, std::string &reason) {
    EVP_PKEY *key = X509_get0_pubkey(cert);
    if (!key) { reason = "证书没有公钥"; return false; }
    const EVP_MD *md = nullptr;
    bool pss = false;
    const int keyType = EVP_PKEY_id(key);
    switch (scheme) {
    case 0x0403:  // ecdsa_secp256r1_sha256
        if (keyType != EVP_PKEY_EC) { reason = "证书不是 ECDSA"; return false; }
        md = EVP_sha256();
        break;
    case 0x0503:  // ecdsa_secp384r1_sha384
        if (keyType != EVP_PKEY_EC) { reason = "证书不是 ECDSA"; return false; }
        md = EVP_sha384();
        break;
    case 0x0603:  // ecdsa_secp521r1_sha512
        if (keyType != EVP_PKEY_EC) { reason = "证书不是 ECDSA"; return false; }
        md = EVP_sha512();
        break;
    case 0x0804:  // rsa_pss_rsae_sha256
        if (keyType != EVP_PKEY_RSA) { reason = "证书不是 RSA"; return false; }
        md = EVP_sha256();
        pss = true;
        break;
    case 0x0805:  // rsa_pss_rsae_sha384
        if (keyType != EVP_PKEY_RSA) { reason = "证书不是 RSA"; return false; }
        md = EVP_sha384();
        pss = true;
        break;
    case 0x0806:  // rsa_pss_rsae_sha512
        if (keyType != EVP_PKEY_RSA) { reason = "证书不是 RSA"; return false; }
        md = EVP_sha512();
        pss = true;
        break;
    case 0x0807:  // ed25519
        if (keyType != EVP_PKEY_ED25519) { reason = "证书不是 Ed25519"; return false; }
        break;
    default:
        reason = "不支持的 CertificateVerify 签名方案";
        return false;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { reason = "EVP_MD_CTX_new 失败"; return false; }
    EVP_PKEY_CTX *pctx = nullptr;
    bool ok = EVP_DigestVerifyInit(ctx, &pctx, md, nullptr, key) == 1;
    if (ok && pss) {
        ok = pctx != nullptr
            && EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1
            && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) == 1;
    }
    if (ok) {
        ok = EVP_DigestVerify(ctx, sig, sigLen, content.data(), content.size()) == 1;
    }
    EVP_MD_CTX_free(ctx);
    if (!ok) { reason = "CertificateVerify 签名校验失败"; }
    return ok;
}

// ── ClientHello ───────────────────────────────────────────────────────────

struct HelloPlan {
    Bytes message;     // 握手消息（4 字节头 + body），session_id 已清零
    Bytes random;
    Bytes publicKey;
    Bytes privateKey;
    // Chrome 133（PQ）：X25519MLKEM768 的客户端 key pair 与 1216B share。
    bool hybrid = false;
    std::vector<uint8_t> hybridShare;
    HybridKEMKeyPair hybridKeyPair{};
};

/// Chrome 形态的扩展表。顺序取自 uTLS `HelloChrome_120`（Chrome 会随机打乱
/// 一部分扩展，这里保持固定顺序——固定顺序同样常见，且便于逐字节复现）。
///
/// `chromeProfile` 为通用 client-fingerprint 路径打开两处 Chrome 120 也有、
/// 但 REALITY/ShadowTLS/Restls/JLS 历史路径里故意没加的扩展：
///   - encrypted_client_hello 的 GREASE 形态（0xfe0d，Chrome 在不知道服务端
///     ECHConfig 时也会发；服务端不认识就直接忽略）；
///   - padding（0x0015，BoringSSL/Chrome 的 `BoringPaddingStyle`：把整条
///     ClientHello 握手消息补到 512 字节）。
/// 默认（false）时输出与改动前逐字节一致，既有四种 TLS 层行为不变。
void build_extensions(Bytes &ext, uint16_t grease, uint16_t greaseLast,
                      const std::string &sni,
                      const std::vector<std::string> &alpn, const Bytes &clientPub,
                      bool chromeProfile) {
    Bytes list;

    // GREASE（空）
    put16(list, grease);
    put16(list, 0);

    // server_name
    if (!sni.empty()) {
        Bytes name(1, 0);  // host_name
        put16(name, (uint16_t)sni.size());
        name.insert(name.end(), sni.begin(), sni.end());
        put16(list, 0x0000);
        put16(list, (uint16_t)(name.size() + 2));
        put16(list, (uint16_t)name.size());
        list.insert(list.end(), name.begin(), name.end());
    }

    // extended_master_secret（空）
    put16(list, 0x0017);
    put16(list, 0);

    // renegotiation_info
    put16(list, 0xff01);
    put16(list, 1);
    put8(list, 0);

    // supported_groups：GREASE, x25519, secp256r1, secp384r1
    {
        Bytes groups;
        put16(groups, grease);
        put16(groups, 0x001d);
        put16(groups, 0x0017);
        put16(groups, 0x0018);
        put16(list, 0x000a);
        put16(list, (uint16_t)(groups.size() + 2));
        put16(list, (uint16_t)groups.size());
        list.insert(list.end(), groups.begin(), groups.end());
    }

    // ec_point_formats
    put16(list, 0x000b);
    put16(list, 2);
    put8(list, 1);
    put8(list, 0);

    // session_ticket（空）
    put16(list, 0x0023);
    put16(list, 0);

    // ALPN
    if (!alpn.empty()) {
        Bytes protos;
        for (const auto &proto : alpn) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(list, 0x0010);
        put16(list, (uint16_t)(protos.size() + 2));
        put16(list, (uint16_t)protos.size());
        list.insert(list.end(), protos.begin(), protos.end());
    }

    // status_request（OCSP）
    put16(list, 0x0005);
    put16(list, 5);
    put8(list, 1);
    put16(list, 0);
    put16(list, 0);

    // signature_algorithms：Chrome 的列表
    {
        static const uint16_t schemes[] = {0x0403, 0x0804, 0x0401, 0x0503,
                                           0x0805, 0x0501, 0x0806, 0x0601};
        Bytes sigs;
        for (uint16_t s : schemes) { put16(sigs, s); }
        put16(list, 0x000d);
        put16(list, (uint16_t)(sigs.size() + 2));
        put16(list, (uint16_t)sigs.size());
        list.insert(list.end(), sigs.begin(), sigs.end());
    }

    // signed_certificate_timestamp（空）
    put16(list, 0x0012);
    put16(list, 0);

    // key_share：GREASE 组 + X25519（32 字节公钥）
    //
    // 结构（RFC 8446 §4.2.8）：
    //   client_shares_len(2) | group(2) + key_exchange_len(2) + key(N)
    //
    // 之前多写了一个 put16(1) + put8(0)，等于给 GREASE 组声明
    // key_exchange_len=1 却写了 36 字节内容，服务端按声明长度解析后面
    // 全部错位，直接回 alert decode_error(50)——表现就是所有 Reality 节点
    // 握手失败、「握手前收到非握手记录」。
    {
        Bytes shares;
        // GREASE 组 + x25519 两组。与 mihomo 实际发出的结构逐字节对齐：
        //   group=GREASE keylen=1  key=00        （RFC 8701 要求 GREASE 组的
        //                                          key 必须是单字节 0）
        //   group=x25519 keylen=32 key=<32 字节>
        // 总 list_len = 41、扩展体 = 43。
        put16(shares, grease);
        put16(shares, 1);
        put8(shares, 0);
        put16(shares, 0x001d);
        put16(shares, 32);
        shares.insert(shares.end(), clientPub.begin(), clientPub.end());
        put16(list, 0x0033);
        put16(list, (uint16_t)(shares.size() + 2));
        put16(list, (uint16_t)shares.size());
        list.insert(list.end(), shares.begin(), shares.end());
    }

    // psk_key_exchange_modes（psk_dhe_ke）
    put16(list, 0x002d);
    put16(list, 2);
    put8(list, 1);
    put8(list, 1);

    // supported_versions：GREASE + TLS1.3 + TLS1.2
    {
        Bytes versions;
        put16(versions, grease);
        put16(versions, 0x0304);
        put16(versions, 0x0303);
        put16(list, 0x002b);
        put16(list, (uint16_t)(versions.size() + 1));
        put8(list, (uint8_t)versions.size());
        list.insert(list.end(), versions.begin(), versions.end());
    }

    // compress_certificate（brotli，RFC 8879 §3.1.1）
    //
    // 结构：algorithms_length(1 字节) + algorithms(每个 2 字节)
    //
    // 之前用 put16 写长度，等于 `00 02 00 02`——服务端读 1 字节长度得到 0，
    // 剩下 3 字节成了垃圾，整条 ClientHello 解析失败，回 alert
    // decode_error(50)。这是 Reality 节点全部握手失败的主因。
    {
        Bytes algos;
        put16(algos, 2);                    // brotli
        put16(list, 0x001b);
        put16(list, (uint16_t)(algos.size() + 1));
        put8(list, (uint8_t)algos.size());
        list.insert(list.end(), algos.begin(), algos.end());
    }

    // application_settings（ALPS，Chrome 的 h2 设置）
    {
        Bytes protos;
        put8(protos, 2);
        protos.insert(protos.end(), {'h', '2'});
        put16(list, 0x4469);
        put16(list, (uint16_t)(protos.size() + 2));
        put16(list, (uint16_t)protos.size());
        list.insert(list.end(), protos.begin(), protos.end());
    }

    // encrypted_client_hello 的 GREASE（Chrome 120 的 BoringGREASEECH）。
    //
    // 形态（draft-ietf-tls-esni-17 outer ClientHello）：
    //   type=0xfe0d | ClientHelloType(1=outer,0) | kdf_id(2) | aead_id(2) |
    //   config_id(1) | encap_key_len(2)+encap_key | payload_len(2)+payload
    //
    // Chrome/uTLS 每次连接在这些"随机"上取值：config_id 随机、encap_key 是
    // 一次性的 X25519 公钥、payload 长度从 {144,176,208,240} 里随机选
    // （uTLS CandidatePayloadLens {128,160,192,224} + AES-128-GCM 的 16 字节
    // tag）。我们照做，从而不会成为固定长度的可识别特征。
    if (chromeProfile) {
        static const uint16_t kGreaseEchPayloadLens[] = {144, 176, 208, 240};
        uint8_t pick = 0;
        if (RAND_bytes(&pick, 1) != 1) { pick = 0; }
        uint16_t payloadLen =
            kGreaseEchPayloadLens[pick & (sizeof(kGreaseEchPayloadLens) /
                                          sizeof(kGreaseEchPayloadLens[0]) - 1)];
        Bytes ech;
        put8(ech, 0x00);      // ClientHelloType = outer
        put16(ech, 0x0001);   // KDF = HKDF-SHA256
        put16(ech, 0x0001);   // AEAD = AES-128-GCM
        uint8_t configId = 0;
        if (RAND_bytes(&configId, 1) != 1) { configId = 0; }
        put8(ech, configId);
        uint8_t encapPub[32];
        uint8_t encapPriv[32];
        X25519_keypair(encapPub, encapPriv);
        put16(ech, 32);
        ech.insert(ech.end(), encapPub, encapPub + 32);
        put16(ech, payloadLen);
        Bytes payload = random_bytes(payloadLen);
        if (payload.size() != payloadLen) {
            // RAND_bytes 失败是致命环境问题；这里明确按全零发（长度保持
            // 与声明一致，不能发畸形扩展让服务端解析错位）。
            payload.assign(payloadLen, 0);
        }
        ech.insert(ech.end(), payload.begin(), payload.end());
        put16(list, 0xfe0d);
        put16(list, (uint16_t)ech.size());
        list.insert(list.end(), ech.begin(), ech.end());
    }

    // 末尾 GREASE——**必须与开头那个取不同的值**：
    // 服务端（Go/xtls-reality）会拒绝重复扩展（decode_error）。
    //
    // Chrome/BoringSSL 的两个 GREASE 扩展并非同形：第一个 body 为空，第二个
    // body 是单字节 0（uTLS UtlsGREASEExtension 注释与 ApplyPreset 逐行一致）。
    // 通用 Chrome 指纹路径按此发；既有 REALITY/ShadowTLS/Restls/JLS 保持原来的
    // 空 body，字节不变。
    put16(list, greaseLast);
    if (chromeProfile) {
        put16(list, 1);
        put8(list, 0);
    } else {
        put16(list, 0);
    }

    ext.insert(ext.end(), list.begin(), list.end());
}

/// BoringSSL/Chrome 的 padding 规则（uTLS `BoringPaddingStyle` 逐行对应）：
/// 未打 padding 的 **ClientHello 握手消息长度**（含 4 字节握手头，不含 TLS
/// 记录头）在 (255, 512) 之间时，补一条 padding 扩展让握手消息正好 512 字节；
/// 不在这个区间就完全不发 padding 扩展。uTLS 的 unpaddedLen 是
/// `headerLength + 4 + extensionsLen + 2`，其中 4 是握手消息头，不是记录头，
/// 这里必须逐位对齐——否则 padding 长度会差 4，ClientHello 长度就不再是 Chrome
/// 的形态。
///
/// 必须在**所有扩展（含 ECH GREASE）定稿之后**才能算，所以放在
/// build_client_hello 里扩展表长度已知的位置。
void append_chrome_padding(Bytes &ext, size_t fixedBodyLen) {
    // 握手头(4) + body + 扩展长度字段(2) + 扩展表
    const size_t unpaddedHelloLen = 4 + fixedBodyLen + 2 + ext.size();
    if (unpaddedHelloLen <= 0xff || unpaddedHelloLen >= 0x200) { return; }
    size_t paddingLen = 0x200 - unpaddedHelloLen;
    if (paddingLen >= 4 + 1) {
        paddingLen -= 4;
    } else {
        paddingLen = 1;
    }
    put16(ext, 0x0015);
    put16(ext, (uint16_t)paddingLen);
    ext.insert(ext.end(), paddingLen, 0);
}

bool p256_public_key(Bytes &out) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!key) { return false; }
    if (EC_KEY_generate_key(key) != 1) { EC_KEY_free(key); return false; }
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const EC_POINT *point = EC_KEY_get0_public_key(key);
    const size_t len = EC_POINT_point2oct(group, point,
                                           POINT_CONVERSION_UNCOMPRESSED,
                                           nullptr, 0, nullptr);
    if (len == 0) { EC_KEY_free(key); return false; }
    out.resize(len);
    const size_t written = EC_POINT_point2oct(group, point,
                                               POINT_CONVERSION_UNCOMPRESSED,
                                               out.data(), len, nullptr);
    EC_KEY_free(key);
    if (written != len) { out.clear(); return false; }
    return true;
}

void append_grease_ech(Bytes &list) {
    static const uint16_t kPayloadLens[] = {144, 176, 208, 240};
    uint8_t pick = 0;
    if (RAND_bytes(&pick, 1) != 1) { pick = 0; }
    const uint16_t payloadLen =
        kPayloadLens[pick & (sizeof(kPayloadLens) / sizeof(kPayloadLens[0]) - 1)];
    Bytes ech;
    put8(ech, 0x00);
    put16(ech, 0x0001);
    put16(ech, 0x0001);
    uint8_t configId = 0;
    if (RAND_bytes(&configId, 1) != 1) { configId = 0; }
    put8(ech, configId);
    uint8_t encapPub[32];
    uint8_t encapPriv[32];
    X25519_keypair(encapPub, encapPriv);
    put16(ech, 32);
    ech.insert(ech.end(), encapPub, encapPub + 32);
    put16(ech, payloadLen);
    Bytes payload = random_bytes(payloadLen);
    if (payload.size() != payloadLen) { payload.assign(payloadLen, 0); }
    ech.insert(ech.end(), payload.begin(), payload.end());
    put16(list, 0xfe0d);
    put16(list, (uint16_t)ech.size());
    list.insert(list.end(), ech.begin(), ech.end());
}

/// Firefox 120（uTLS `HelloFirefox_120`）形态的 ClientHello。
///
/// 与 Chrome 的关键差别：没有 GREASE cipher/扩展、没有 ALPS/padding/
/// compress_certificate；带 P256 的第二个 key share、delegated_credentials、
/// record_size_limit；扩展顺序按 uTLS 规格。
bool build_firefox_client_hello(const std::string &sni,
                                const std::vector<std::string> &alpn,
                                HelloPlan &plan) {
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), plan.random.begin(), plan.random.end());
    Bytes sessionId = random_bytes(32);
    if (sessionId.size() != 32) { return false; }
    put8(body, 32);
    body.insert(body.end(), sessionId.begin(), sessionId.end());

    static const uint16_t suites[] = {
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c,
        0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035,
    };
    put16(body, (uint16_t)(sizeof(suites) / sizeof(suites[0]) * 2));
    for (uint16_t suite : suites) { put16(body, suite); }
    put8(body, 1);
    put8(body, 0);

    Bytes ext;
    // server_name
    if (!sni.empty()) {
        Bytes name(1, 0);
        put16(name, (uint16_t)sni.size());
        name.insert(name.end(), sni.begin(), sni.end());
        put16(ext, 0x0000);
        put16(ext, (uint16_t)(name.size() + 2));
        put16(ext, (uint16_t)name.size());
        ext.insert(ext.end(), name.begin(), name.end());
    }
    // extended_master_secret
    put16(ext, 0x0017);
    put16(ext, 0);
    // renegotiation_info
    put16(ext, 0xff01);
    put16(ext, 1);
    put8(ext, 0);
    // supported_groups: X25519, P256, P384, P521, ffdhe2048, ffdhe3072
    {
        static const uint16_t groups[] = {0x001d, 0x0017, 0x0018, 0x0019,
                                          0x0100, 0x0101};
        Bytes list;
        for (uint16_t group : groups) { put16(list, group); }
        put16(ext, 0x000a);
        put16(ext, (uint16_t)(list.size() + 2));
        put16(ext, (uint16_t)list.size());
        ext.insert(ext.end(), list.begin(), list.end());
    }
    // ec_point_formats
    put16(ext, 0x000b);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 0);
    // session_ticket（空）
    put16(ext, 0x0023);
    put16(ext, 0);
    // ALPN
    {
        Bytes protos;
        for (const auto &proto : alpn) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(ext, 0x0010);
        put16(ext, (uint16_t)(protos.size() + 2));
        put16(ext, (uint16_t)protos.size());
        ext.insert(ext.end(), protos.begin(), protos.end());
    }
    // status_request
    put16(ext, 0x0005);
    put16(ext, 5);
    put8(ext, 1);
    put16(ext, 0);
    put16(ext, 0);
    // delegated_credentials（fake）：ECDSA P256/P384/P521/SHA1
    {
        Bytes sigs;
        for (uint16_t scheme : {0x0403, 0x0503, 0x0603, 0x0203}) {
            put16(sigs, scheme);
        }
        put16(ext, 0x0022);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // key_share: X25519 + P256
    {
        Bytes shares;
        put16(shares, 0x001d);
        put16(shares, 32);
        shares.insert(shares.end(), plan.publicKey.begin(), plan.publicKey.end());
        Bytes p256;
        if (!p256_public_key(p256)) { return false; }
        put16(shares, 0x0017);
        put16(shares, (uint16_t)p256.size());
        shares.insert(shares.end(), p256.begin(), p256.end());
        put16(ext, 0x0033);
        put16(ext, (uint16_t)(shares.size() + 2));
        put16(ext, (uint16_t)shares.size());
        ext.insert(ext.end(), shares.begin(), shares.end());
    }
    // supported_versions: TLS1.3, TLS1.2
    put16(ext, 0x002b);
    put16(ext, 5);
    put8(ext, 4);
    put16(ext, 0x0304);
    put16(ext, 0x0303);
    // signature_algorithms
    {
        static const uint16_t schemes[] = {
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805,
            0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        };
        Bytes sigs;
        for (uint16_t scheme : schemes) { put16(sigs, scheme); }
        put16(ext, 0x000d);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // psk_key_exchange_modes（psk_dhe_ke）
    put16(ext, 0x002d);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 1);
    // record_size_limit
    put16(ext, 0x001c);
    put16(ext, 2);
    put16(ext, 16385);
    // ECH GREASE
    append_grease_ech(ext);

    put16(body, (uint16_t)ext.size());
    body.insert(body.end(), ext.begin(), ext.end());

    Bytes message;
    put8(message, 0x01);
    put24(message, (uint32_t)body.size());
    message.insert(message.end(), body.begin(), body.end());
    plan.message = message;
    return true;
}

/// Safari 16（uTLS `HelloSafari_16_0`）形态的 ClientHello。
///
/// 特点：GREASE cipher/扩展/groups/versions/key_share；AES256 在 AES128 前；
/// sigalgs 有重复的 PSS384；带 SCT、compress_certificate(zlib)、padding。
bool build_safari_client_hello(const std::string &sni,
                               const std::vector<std::string> &alpn,
                               uint16_t grease, uint16_t greaseExt,
                               uint16_t greaseExtLast, HelloPlan &plan) {
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), plan.random.begin(), plan.random.end());
    Bytes sessionId = random_bytes(32);
    if (sessionId.size() != 32) { return false; }
    put8(body, 32);
    body.insert(body.end(), sessionId.begin(), sessionId.end());

    static const uint16_t suites[] = {
        0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f,
        0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035,
        0x002f, 0xc008, 0xc012, 0x000a,
    };
    put16(body, (uint16_t)((1 + sizeof(suites) / sizeof(suites[0])) * 2));
    put16(body, grease);
    for (uint16_t suite : suites) { put16(body, suite); }
    put8(body, 1);
    put8(body, 0);

    Bytes ext;
    // 第一个 GREASE 扩展（空 body）
    put16(ext, greaseExt);
    put16(ext, 0);
    // SNI
    if (!sni.empty()) {
        Bytes name(1, 0);
        put16(name, (uint16_t)sni.size());
        name.insert(name.end(), sni.begin(), sni.end());
        put16(ext, 0x0000);
        put16(ext, (uint16_t)(name.size() + 2));
        put16(ext, (uint16_t)name.size());
        ext.insert(ext.end(), name.begin(), name.end());
    }
    // EMS
    put16(ext, 0x0017);
    put16(ext, 0);
    // reneg
    put16(ext, 0xff01);
    put16(ext, 1);
    put8(ext, 0);
    // groups: GREASE, X25519, P256, P384, P521
    {
        Bytes groups;
        for (uint16_t group : {grease, (uint16_t)0x001d, (uint16_t)0x0017,
                               (uint16_t)0x0018, (uint16_t)0x0019}) {
            put16(groups, group);
        }
        put16(ext, 0x000a);
        put16(ext, (uint16_t)(groups.size() + 2));
        put16(ext, (uint16_t)groups.size());
        ext.insert(ext.end(), groups.begin(), groups.end());
    }
    // points
    put16(ext, 0x000b);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 0);
    // ALPN
    {
        Bytes protos;
        for (const auto &proto : alpn) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(ext, 0x0010);
        put16(ext, (uint16_t)(protos.size() + 2));
        put16(ext, (uint16_t)protos.size());
        ext.insert(ext.end(), protos.begin(), protos.end());
    }
    // status_request
    put16(ext, 0x0005);
    put16(ext, 5);
    put8(ext, 1);
    put16(ext, 0);
    put16(ext, 0);
    // signature_algorithms（Safari 的 11 项，含重复 PSS384）
    {
        static const uint16_t schemes[] = {
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805,
            0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        };
        Bytes sigs;
        for (uint16_t scheme : schemes) { put16(sigs, scheme); }
        put16(ext, 0x000d);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // SCT
    put16(ext, 0x0012);
    put16(ext, 0);
    // key_share: GREASE(1 字节 0) + X25519
    {
        Bytes shares;
        put16(shares, grease);
        put16(shares, 1);
        put8(shares, 0);
        put16(shares, 0x001d);
        put16(shares, 32);
        shares.insert(shares.end(), plan.publicKey.begin(), plan.publicKey.end());
        put16(ext, 0x0033);
        put16(ext, (uint16_t)(shares.size() + 2));
        put16(ext, (uint16_t)shares.size());
        ext.insert(ext.end(), shares.begin(), shares.end());
    }
    // psk_modes
    put16(ext, 0x002d);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 1);
    // supported_versions: GREASE, 1.3, 1.2, 1.1, 1.0
    {
        Bytes versions;
        for (uint16_t version : {grease, (uint16_t)0x0304, (uint16_t)0x0303,
                                 (uint16_t)0x0302, (uint16_t)0x0301}) {
            put16(versions, version);
        }
        put16(ext, 0x002b);
        put16(ext, (uint16_t)(versions.size() + 1));
        put8(ext, (uint8_t)versions.size());
        ext.insert(ext.end(), versions.begin(), versions.end());
    }
    // compress_certificate: zlib (1)
    {
        Bytes algos;
        put16(algos, 1);  // zlib
        put16(ext, 0x001b);
        put16(ext, (uint16_t)(algos.size() + 1));
        put8(ext, (uint8_t)algos.size());
        ext.insert(ext.end(), algos.begin(), algos.end());
    }
    // 第二个 GREASE 扩展：uTLS 的最后一个 GREASE 扩展 body 是单字节 0
    // （与 Chrome 的 BoringGREASEECH 收尾一致）。
    put16(ext, greaseExtLast);
    put16(ext, 1);
    put8(ext, 0);
    // padding
    append_chrome_padding(ext, body.size());

    put16(body, (uint16_t)ext.size());
    body.insert(body.end(), ext.begin(), ext.end());
    Bytes message;
    put8(message, 0x01);
    put24(message, (uint32_t)body.size());
    message.insert(message.end(), body.begin(), body.end());
    plan.message = message;
    return true;
}

/// Safari 26.3（uTLS `HelloSafari_26_3`）形态：PQ 版 Safari。
///
/// 特点：GREASE cipher/扩展/groups/versions/key_share；AES256 在 AES128 前；
/// key_share 带 X25519MLKEM768(1216) + X25519(32)；无 padding、无 ECH。
bool build_safari26_client_hello(const std::string &sni,
                                 const std::vector<std::string> &alpn,
                                 HelloPlan &plan) {
    plan.hybrid = true;
    if (!hybrid_client_generate(plan.hybridKeyPair, plan.hybridShare)) {
        return false;
    }
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), plan.random.begin(), plan.random.end());
    Bytes sessionId = random_bytes(32);
    if (sessionId.size() != 32) { return false; }
    put8(body, 32);
    body.insert(body.end(), sessionId.begin(), sessionId.end());

    uint8_t pick[3] = {0, 0, 0};
    if (RAND_bytes(pick, 3) != 1) { return false; }
    auto greaseValue = [](uint8_t k) -> uint16_t {
        return (uint16_t)(0x0a0a + 0x1010 * (k & 0x0f));
    };
    uint16_t grease = greaseValue(pick[0]);
    uint16_t greaseExt = greaseValue(pick[1]);
    uint16_t greaseExtLast = greaseValue(pick[2]);
    if (greaseExtLast == greaseExt) {
        greaseExtLast = greaseValue((uint8_t)(pick[2] + 1));
    }

    static const uint16_t suites[] = {
        0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f,
        0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035,
        0x002f, 0xc008, 0xc012, 0x000a,
    };
    put16(body, (uint16_t)((1 + sizeof(suites) / sizeof(suites[0])) * 2));
    put16(body, grease);
    for (uint16_t suite : suites) { put16(body, suite); }
    put8(body, 1);
    put8(body, 0);

    Bytes ext;
    // GREASE
    put16(ext, greaseExt);
    put16(ext, 0);
    // SNI
    if (!sni.empty()) {
        Bytes name(1, 0);
        put16(name, (uint16_t)sni.size());
        name.insert(name.end(), sni.begin(), sni.end());
        put16(ext, 0x0000);
        put16(ext, (uint16_t)(name.size() + 2));
        put16(ext, (uint16_t)name.size());
        ext.insert(ext.end(), name.begin(), name.end());
    }
    // EMS
    put16(ext, 0x0017);
    put16(ext, 0);
    // reneg
    put16(ext, 0xff01);
    put16(ext, 1);
    put8(ext, 0);
    // groups: GREASE, X25519MLKEM768, X25519, P256, P384, P521
    {
        Bytes groups;
        for (uint16_t group : {grease, (uint16_t)0x11ec, (uint16_t)0x001d,
                               (uint16_t)0x0017, (uint16_t)0x0018,
                               (uint16_t)0x0019}) {
            put16(groups, group);
        }
        put16(ext, 0x000a);
        put16(ext, (uint16_t)(groups.size() + 2));
        put16(ext, (uint16_t)groups.size());
        ext.insert(ext.end(), groups.begin(), groups.end());
    }
    // points
    put16(ext, 0x000b);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 0);
    // ALPN
    {
        Bytes protos;
        for (const auto &proto : alpn) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(ext, 0x0010);
        put16(ext, (uint16_t)(protos.size() + 2));
        put16(ext, (uint16_t)protos.size());
        ext.insert(ext.end(), protos.begin(), protos.end());
    }
    // status_request
    put16(ext, 0x0005);
    put16(ext, 5);
    put8(ext, 1);
    put16(ext, 0);
    put16(ext, 0);
    // sigalgs（10 项）
    {
        static const uint16_t schemes[] = {
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805,
            0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        };
        Bytes sigs;
        for (uint16_t scheme : schemes) { put16(sigs, scheme); }
        put16(ext, 0x000d);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // SCT
    put16(ext, 0x0012);
    put16(ext, 0);
    // key_share: GREASE(1B0), hybrid(1216), X25519(32)
    {
        Bytes shares;
        put16(shares, grease);
        put16(shares, 1);
        put8(shares, 0);
        put16(shares, 0x11ec);
        put16(shares, (uint16_t)plan.hybridShare.size());
        shares.insert(shares.end(), plan.hybridShare.begin(), plan.hybridShare.end());
        put16(shares, 0x001d);
        put16(shares, 32);
        shares.insert(shares.end(), plan.publicKey.begin(), plan.publicKey.end());
        put16(ext, 0x0033);
        put16(ext, (uint16_t)(shares.size() + 2));
        put16(ext, (uint16_t)shares.size());
        ext.insert(ext.end(), shares.begin(), shares.end());
    }
    // psk_modes
    put16(ext, 0x002d);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 1);
    // versions: GREASE, 1.3, 1.2
    {
        Bytes versions;
        for (uint16_t version : {grease, (uint16_t)0x0304, (uint16_t)0x0303}) {
            put16(versions, version);
        }
        put16(ext, 0x002b);
        put16(ext, (uint16_t)(versions.size() + 1));
        put8(ext, (uint8_t)versions.size());
        ext.insert(ext.end(), versions.begin(), versions.end());
    }
    // compress_certificate: zlib
    {
        Bytes algos;
        put16(algos, 1);
        put16(ext, 0x001b);
        put16(ext, (uint16_t)(algos.size() + 1));
        put8(ext, (uint8_t)algos.size());
        ext.insert(ext.end(), algos.begin(), algos.end());
    }
    // GREASE 收尾（单字节 0）
    put16(ext, greaseExtLast);
    put16(ext, 1);
    put8(ext, 0);

    put16(body, (uint16_t)ext.size());
    body.insert(body.end(), ext.begin(), ext.end());
    Bytes message;
    put8(message, 0x01);
    put24(message, (uint32_t)body.size());
    message.insert(message.end(), body.begin(), body.end());
    plan.message = message;
    return true;
}

/// Firefox 148（uTLS `HelloFirefox_148`）形态：PQ 版 Firefox。
///
/// 与 Firefox 120 的差别：groups/key_share 加 X25519MLKEM768（P256 第三
/// share）、去掉 session_ticket、加 SCT、compress_cert 支持 zlib/brotli/zstd、
/// sigalgs 11 项。
bool build_firefox148_client_hello(const std::string &sni,
                                   const std::vector<std::string> &alpn,
                                   HelloPlan &plan) {
    plan.hybrid = true;
    if (!hybrid_client_generate(plan.hybridKeyPair, plan.hybridShare)) {
        return false;
    }
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), plan.random.begin(), plan.random.end());
    Bytes sessionId = random_bytes(32);
    if (sessionId.size() != 32) { return false; }
    put8(body, 32);
    body.insert(body.end(), sessionId.begin(), sessionId.end());

    static const uint16_t suites[] = {
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c,
        0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
        0x0035,
    };
    put16(body, (uint16_t)(sizeof(suites) / sizeof(suites[0]) * 2));
    for (uint16_t suite : suites) { put16(body, suite); }
    put8(body, 1);
    put8(body, 0);

    Bytes ext;
    // SNI
    if (!sni.empty()) {
        Bytes name(1, 0);
        put16(name, (uint16_t)sni.size());
        name.insert(name.end(), sni.begin(), sni.end());
        put16(ext, 0x0000);
        put16(ext, (uint16_t)(name.size() + 2));
        put16(ext, (uint16_t)name.size());
        ext.insert(ext.end(), name.begin(), name.end());
    }
    // EMS
    put16(ext, 0x0017);
    put16(ext, 0);
    // reneg
    put16(ext, 0xff01);
    put16(ext, 1);
    put8(ext, 0);
    // groups: hybrid, X25519, P256, P384, P521, ffdhe2048, ffdhe3072
    {
        Bytes groups;
        for (uint16_t group : {(uint16_t)0x11ec, (uint16_t)0x001d,
                               (uint16_t)0x0017, (uint16_t)0x0018,
                               (uint16_t)0x0019, (uint16_t)0x0100,
                               (uint16_t)0x0101}) {
            put16(groups, group);
        }
        put16(ext, 0x000a);
        put16(ext, (uint16_t)(groups.size() + 2));
        put16(ext, (uint16_t)groups.size());
        ext.insert(ext.end(), groups.begin(), groups.end());
    }
    // points
    put16(ext, 0x000b);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 0);
    // ALPN
    {
        Bytes protos;
        for (const auto &proto : alpn) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(ext, 0x0010);
        put16(ext, (uint16_t)(protos.size() + 2));
        put16(ext, (uint16_t)protos.size());
        ext.insert(ext.end(), protos.begin(), protos.end());
    }
    // status_request
    put16(ext, 0x0005);
    put16(ext, 5);
    put8(ext, 1);
    put16(ext, 0);
    put16(ext, 0);
    // delegated_credentials
    {
        Bytes sigs;
        for (uint16_t scheme : {0x0403, 0x0503, 0x0603, 0x0203}) {
            put16(sigs, scheme);
        }
        put16(ext, 0x0022);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // SCT
    put16(ext, 0x0012);
    put16(ext, 0);
    // key_share: hybrid(1216), X25519(32), P256(65)
    {
        Bytes shares;
        put16(shares, 0x11ec);
        put16(shares, (uint16_t)plan.hybridShare.size());
        shares.insert(shares.end(), plan.hybridShare.begin(), plan.hybridShare.end());
        put16(shares, 0x001d);
        put16(shares, 32);
        shares.insert(shares.end(), plan.publicKey.begin(), plan.publicKey.end());
        Bytes p256;
        if (!p256_public_key(p256)) { return false; }
        put16(shares, 0x0017);
        put16(shares, (uint16_t)p256.size());
        shares.insert(shares.end(), p256.begin(), p256.end());
        put16(ext, 0x0033);
        put16(ext, (uint16_t)(shares.size() + 2));
        put16(ext, (uint16_t)shares.size());
        ext.insert(ext.end(), shares.begin(), shares.end());
    }
    // supported_versions
    put16(ext, 0x002b);
    put16(ext, 5);
    put8(ext, 4);
    put16(ext, 0x0304);
    put16(ext, 0x0303);
    // sigalgs（11 项）
    {
        static const uint16_t schemes[] = {
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
            0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        };
        Bytes sigs;
        for (uint16_t scheme : schemes) { put16(sigs, scheme); }
        put16(ext, 0x000d);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // record_size_limit
    put16(ext, 0x001c);
    put16(ext, 2);
    put16(ext, 16385);
    // compress_certificate: zlib(1), brotli(2), zstd(3)
    {
        Bytes algos;
        for (uint16_t algo : {1, 2, 3}) { put16(algos, algo); }
        put16(ext, 0x001b);
        put16(ext, (uint16_t)(algos.size() + 1));
        put8(ext, (uint8_t)algos.size());
        ext.insert(ext.end(), algos.begin(), algos.end());
    }
    // ECH GREASE
    append_grease_ech(ext);

    put16(body, (uint16_t)ext.size());
    body.insert(body.end(), ext.begin(), ext.end());
    Bytes message;
    put8(message, 0x01);
    put24(message, (uint32_t)body.size());
    message.insert(message.end(), body.begin(), body.end());
    plan.message = message;
    return true;
}

/// Chrome 133（uTLS `HelloChrome_133`）形态：带 X25519MLKEM768 混合
/// key share。扩展顺序与 Chrome 120 不同，ALPS 用新的 0x44cd codepoint。
bool build_chrome133_client_hello(const std::string &sni,
                                  const std::vector<std::string> &alpn,
                                  HelloPlan &plan) {
    plan.hybrid = true;
    if (!hybrid_client_generate(plan.hybridKeyPair, plan.hybridShare)) {
        return false;
    }
    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), plan.random.begin(), plan.random.end());
    Bytes sessionId = random_bytes(32);
    if (sessionId.size() != 32) { return false; }
    put8(body, 32);
    body.insert(body.end(), sessionId.begin(), sessionId.end());

    uint8_t pick[3] = {0, 0, 0};
    if (RAND_bytes(pick, 3) != 1) { return false; }
    auto greaseValue = [](uint8_t k) -> uint16_t {
        return (uint16_t)(0x0a0a + 0x1010 * (k & 0x0f));
    };
    uint16_t grease = greaseValue(pick[0]);
    uint16_t greaseExt = greaseValue(pick[1]);
    uint16_t greaseExtLast = greaseValue(pick[2]);
    if (greaseExtLast == greaseExt) {
        greaseExtLast = greaseValue((uint8_t)(pick[2] + 1));
    }

    static const uint16_t suites[] = {
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
        0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    };
    put16(body, (uint16_t)((1 + sizeof(suites) / sizeof(suites[0])) * 2));
    put16(body, grease);
    for (uint16_t suite : suites) { put16(body, suite); }
    put8(body, 1);
    put8(body, 0);

    Bytes ext;
    // 1. GREASE 扩展
    put16(ext, greaseExt);
    put16(ext, 0);
    // 2. ALPS（新 codepoint 0x44cd）：protocols ["h2"]
    {
        Bytes protos;
        for (const std::string &proto : {"h2"}) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(ext, 0x44cd);
        put16(ext, (uint16_t)(protos.size() + 2));
        put16(ext, (uint16_t)protos.size());
        ext.insert(ext.end(), protos.begin(), protos.end());
    }
    // 3. ALPN
    {
        Bytes protos;
        for (const auto &proto : alpn) {
            put8(protos, (uint8_t)proto.size());
            protos.insert(protos.end(), proto.begin(), proto.end());
        }
        put16(ext, 0x0010);
        put16(ext, (uint16_t)(protos.size() + 2));
        put16(ext, (uint16_t)protos.size());
        ext.insert(ext.end(), protos.begin(), protos.end());
    }
    // 4. supported_groups: GREASE, X25519MLKEM768, X25519, P256, P384
    {
        Bytes groups;
        for (uint16_t group : {grease, (uint16_t)0x11ec, (uint16_t)0x001d,
                               (uint16_t)0x0017, (uint16_t)0x0018}) {
            put16(groups, group);
        }
        put16(ext, 0x000a);
        put16(ext, (uint16_t)(groups.size() + 2));
        put16(ext, (uint16_t)groups.size());
        ext.insert(ext.end(), groups.begin(), groups.end());
    }
    // 5. EMS
    put16(ext, 0x0017);
    put16(ext, 0);
    // 6. reneg
    put16(ext, 0xff01);
    put16(ext, 1);
    put8(ext, 0);
    // 7. key_share: GREASE(1B0), X25519MLKEM768(1216), X25519(32)
    {
        Bytes shares;
        put16(shares, grease);
        put16(shares, 1);
        put8(shares, 0);
        put16(shares, 0x11ec);
        put16(shares, (uint16_t)plan.hybridShare.size());
        shares.insert(shares.end(), plan.hybridShare.begin(), plan.hybridShare.end());
        put16(shares, 0x001d);
        put16(shares, 32);
        shares.insert(shares.end(), plan.publicKey.begin(), plan.publicKey.end());
        put16(ext, 0x0033);
        put16(ext, (uint16_t)(shares.size() + 2));
        put16(ext, (uint16_t)shares.size());
        ext.insert(ext.end(), shares.begin(), shares.end());
    }
    // 8. SNI
    if (!sni.empty()) {
        Bytes name(1, 0);
        put16(name, (uint16_t)sni.size());
        name.insert(name.end(), sni.begin(), sni.end());
        put16(ext, 0x0000);
        put16(ext, (uint16_t)(name.size() + 2));
        put16(ext, (uint16_t)name.size());
        ext.insert(ext.end(), name.begin(), name.end());
    }
    // 9. status_request
    put16(ext, 0x0005);
    put16(ext, 5);
    put8(ext, 1);
    put16(ext, 0);
    put16(ext, 0);
    // 10. ECH GREASE
    append_grease_ech(ext);
    // 11. session_ticket
    put16(ext, 0x0023);
    put16(ext, 0);
    // 12. points
    put16(ext, 0x000b);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 0);
    // 13. supported_versions: GREASE, 1.3, 1.2
    {
        Bytes versions;
        for (uint16_t version : {grease, (uint16_t)0x0304, (uint16_t)0x0303}) {
            put16(versions, version);
        }
        put16(ext, 0x002b);
        put16(ext, (uint16_t)(versions.size() + 1));
        put8(ext, (uint8_t)versions.size());
        ext.insert(ext.end(), versions.begin(), versions.end());
    }
    // 14. sigalgs（8 项）
    {
        static const uint16_t schemes[] = {0x0403, 0x0804, 0x0401, 0x0503,
                                           0x0805, 0x0501, 0x0806, 0x0601};
        Bytes sigs;
        for (uint16_t scheme : schemes) { put16(sigs, scheme); }
        put16(ext, 0x000d);
        put16(ext, (uint16_t)(sigs.size() + 2));
        put16(ext, (uint16_t)sigs.size());
        ext.insert(ext.end(), sigs.begin(), sigs.end());
    }
    // 15. SCT
    put16(ext, 0x0012);
    put16(ext, 0);
    // 16. compress_certificate（brotli）
    {
        Bytes algos;
        put16(algos, 2);
        put16(ext, 0x001b);
        put16(ext, (uint16_t)(algos.size() + 1));
        put8(ext, (uint8_t)algos.size());
        ext.insert(ext.end(), algos.begin(), algos.end());
    }
    // 17. psk_modes
    put16(ext, 0x002d);
    put16(ext, 2);
    put8(ext, 1);
    put8(ext, 1);
    // 18. GREASE 收尾（单字节 0）
    put16(ext, greaseExtLast);
    put16(ext, 1);
    put8(ext, 0);

    put16(body, (uint16_t)ext.size());
    body.insert(body.end(), ext.begin(), ext.end());
    Bytes message;
    put8(message, 0x01);
    put24(message, (uint32_t)body.size());
    message.insert(message.end(), body.begin(), body.end());
    plan.message = message;
    return true;
}

bool build_client_hello(const std::string &sni, const std::vector<std::string> &alpn,
                        bool chromeProfile, bool firefoxProfile,
                        bool safariProfile, bool chrome133Profile,
                        bool firefox148Profile, bool safari26Profile,
                        HelloPlan &plan) {
    uint8_t publicKey[32];
    uint8_t privateKey[32];
    X25519_keypair(publicKey, privateKey);
    plan.publicKey.assign(publicKey, publicKey + 32);
    plan.privateKey.assign(privateKey, privateKey + 32);
    plan.random = random_bytes(32);
    if (plan.random.size() != 32) { return false; }
    if (firefoxProfile) {
        return build_firefox_client_hello(sni, alpn, plan);
    }
    if (firefox148Profile) {
        return build_firefox148_client_hello(sni, alpn, plan);
    }
    if (safari26Profile) {
        return build_safari26_client_hello(sni, alpn, plan);
    }
    if (chrome133Profile) {
        return build_chrome133_client_hello(sni, alpn, plan);
    }
    if (safariProfile) {
        uint8_t pick[3] = {0, 0, 0};
        if (RAND_bytes(pick, 3) != 1) { return false; }
        auto greaseValue = [](uint8_t k) -> uint16_t {
            return (uint16_t)(0x0a0a + 0x1010 * (k & 0x0f));
        };
        uint16_t grease = greaseValue(pick[0]);
        uint16_t greaseExt = greaseValue(pick[1]);
        uint16_t greaseExtLast = greaseValue(pick[2]);
        if (greaseExtLast == greaseExt) {
            greaseExtLast = greaseValue((uint8_t)(pick[2] + 1));
        }
        return build_safari_client_hello(sni, alpn, grease, greaseExt,
                                         greaseExtLast, plan);
    }

    // GREASE 值：0x0a0a + 0x1010 * k（RFC 8701）。
    // 两个 GREASE **扩展**必须是不同值，否则会与"拒绝重复扩展"的解析器冲突。
    uint8_t pick[3] = {0, 0, 0};
    if (RAND_bytes(pick, 3) != 1) { return false; }
    auto greaseValue = [](uint8_t k) -> uint16_t {
        return (uint16_t)(0x0a0a + 0x1010 * (k & 0x0f));
    };
    uint16_t grease = greaseValue(pick[0]);
    uint16_t greaseExt = greaseValue(pick[1]);
    uint16_t greaseExtLast = greaseValue(pick[2]);
    if (greaseExtLast == greaseExt) {
        greaseExtLast = greaseValue((uint8_t)(pick[2] + 1));
    }

    Bytes body;
    put16(body, 0x0303);                   // legacy_version
    body.insert(body.end(), plan.random.begin(), plan.random.end());
    put8(body, 32);                        // legacy_session_id 长度（REALITY 用满 32）
    body.insert(body.end(), 32, 0);        // 占位：稍后写入 REALITY auth
    // Chrome profile 同样是 32 字节随机 legacy_session_id（Chrome/uTLS 为
    // TLS 1.3 middlebox 兼容保留它），由 beginHandshake 的 plain 分支写入。

    // cipher suites：GREASE + Chrome 的列表
    static const uint16_t suites[] = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c,
                                      0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
                                      0x009d, 0x002f, 0x0035};
    put16(body, (uint16_t)((1 + sizeof(suites) / sizeof(suites[0])) * 2));
    put16(body, grease);
    for (uint16_t s : suites) { put16(body, s); }

    put8(body, 1);  // compression_methods
    put8(body, 0);

    Bytes ext;
    build_extensions(ext, greaseExt, greaseExtLast, sni, alpn, plan.publicKey,
                     chromeProfile);
    // Chrome 的 padding 要在扩展表定稿后按"整条握手消息长度"算；默认路径不加，
    // 既有 REALITY/ShadowTLS/Restls/JLS 的 ClientHello 字节保持不变。
    if (chromeProfile) { append_chrome_padding(ext, body.size()); }
    put16(body, (uint16_t)ext.size());
    body.insert(body.end(), ext.begin(), ext.end());

    Bytes message;
    put8(message, 0x01);
    put24(message, (uint32_t)body.size());
    message.insert(message.end(), body.begin(), body.end());
    plan.message = message;
    return true;
}

// ── TLS 1.3 连接 ──────────────────────────────────────────────────────────

enum class Phase {
    WaitingServerHello,
    WaitingFlight,
    Ready,
    Failed,
};

struct Keys {
    Bytes key;
    Bytes iv;
    uint64_t seq = 0;
    bool valid = false;
};

struct SendRequest {
    uint64_t end;
    RTLCompletion completion;
};

struct PendingPayload {
    Bytes data;
    RTLCompletion completion;
};

/// 把一批「已入队但还没写进发送缓冲」的 payload 完成回调以 error 全部回调一次，
/// 并清空队列。
///
/// 握手完成前 `sendBytes` 会把数据排在 pendingPayloads（等握手完成后才开始
/// 加密/写出），这些 completion 不在 `sends` 里。因此 fail()/cancel() 在
/// teardown 之前**必须**用本函数把它们结掉；否则调用方（ShadowTLS / Restls /
/// JLS 适配器、VLESS 请求头）永远等不到 completion。
static void completePendingPayloads(std::deque<PendingPayload> &payloads, NSError *error) {
    // 先整体摘出队列再回调：completion 里可能重入 sendBytes/cancel（都只是
    // dispatch_async 回本队列），不能一边遍历一边让回调看到未清空的队列。
    std::deque<PendingPayload> done;
    done.swap(payloads);
    for (auto &payload : done) {
        if (payload.completion) { payload.completion(error); }
    }
}

const size_t kMaxRecord = 16384;

char kQueueKeyStorage;  // dispatch_queue_set_specific 的键（同进程内唯一）

class RTLSClient : public std::enable_shared_from_this<RTLSClient> {
public:
    // 配置
    std::string host;
    uint16_t port = 0;
    std::string sni;
    Bytes serverPublicKey;
    Bytes shortId;
    std::vector<std::string> alpn;

    dispatch_queue_t queue = nullptr;
    int fd = -1;
    dispatch_source_t readSource = nullptr;
    /// 写侧：socket 发送缓冲满（EAGAIN）时挂起的事件源，可写后继续 flush。
    /// 没有它时只能等下一次读事件触发 flush，遇到「只写不读」的场景会卡死。
    dispatch_source_t writeSource = nullptr;
    /// writeSource 是否处于「已 resume」状态。dispatch source 创建即挂起，
    /// 释放前必须先 resume（否则 libdispatch 报 Release of a suspended object）。
    bool writeSourceSuspended = true;
    bool writeSourceActive = false;
    dispatch_source_t timer = nullptr;
    /// 读侧背压：未消费字节超过高水位就挂起读事件源，降下来再恢复
    bool readsPaused = false;

    // 状态
    bool started = false;
    bool ready = false;
    bool failed = false;
    bool shuttingDown = false;
    bool rawRead = false;
    bool rawWrite = false;
    Phase phase = Phase::WaitingServerHello;
    NSError *failure = nil;
    std::string negotiatedALPN;

    // 收发缓冲
    Bytes rxRaw;      // 从 socket 读入、尚未被记录层消费的原始字节
    size_t rxRawOff = 0;
    // ShadowTLS v3：握手期间服务端把 target 的 applicationData 记录做了
    // XOR + HMAC 包装。socket 原始字节先进入 shadowSocketRaw，解开后再进 rxRaw。
    Bytes shadowSocketRaw;
    size_t shadowSocketRawOff = 0;
    Bytes shadowHMACInput;
    Bytes rxPlain;    // 待交付的明文
    size_t rxPlainOff = 0;
    Bytes txRaw;      // 待写 socket（已封好记录或裸字节）
    size_t txRawOff = 0;
    uint64_t txEnqueued = 0;  // 已入 txRaw 的累计字节
    uint64_t txWritten = 0;   // 已写进 socket 的累计字节
    std::deque<SendRequest> sends;
    std::deque<PendingPayload> pendingPayloads;
    /// 握手完成/失败要通知的一方（ws / grpc 要先看协商出的 ALPN）
    std::vector<RTLCompletion> readyCompletions;

    RTLReadCompletion pendingRead = nil;
    NSUInteger pendingReadMax = 0;
    bool rxEOF = false;
    bool pendingFinishSend = false;
    bool closeNotifySent = false;
    bool writeShutDown = false;
    void (^failureHandler)(NSError *) = nil;

    // 握手
    bool gotEncryptedExtensions = false;
    bool gotCertificate = false;
    bool gotCertificateVerify = false;
    Bytes hello;
    Bytes helloRandom;
    Bytes clientPrivateKey;
    Bytes authKey;
    Bytes transcript;
    Bytes hsBuffer;
    uint16_t suite = 0;
    const EVP_MD *md = nullptr;
    Keys clientHs, serverHs, clientApp, serverApp;
    Bytes clientFinishedKey, serverFinishedKey;
    Bytes handshakeSecret;
    Bytes serverEd25519;
    // ShadowTLS plain-mode（不跑 REALITY 认证，只做普通 TLS 1.3 握手）
    bool plainMode = false;
    bool plainSkipVerify = false;
    std::string plainPassword;
    /// ShadowTLS 目标站点叶证书（plain 模式下证书链校验通过后保留，
    /// 用于校验后续 CertificateVerify 的签名）。
    X509 *plainLeaf = nullptr;
    Bytes serverRandom;
    /// plain 模式握手期间从 socket 读到的全部原始字节（ShadowTLS v2 用它
    /// 计算第一段 payload 的 8 字节 HMAC-SHA1 前缀）。
    Bytes plainHandshakeReceived;

    /// 通用 client-fingerprint 路径（opt-in）：plain 模式自建 ClientHello 之上
    /// 补齐 Chrome 120 的 ECH GREASE + padding 两条扩展，握手后**保留 TLS
    /// 记录层**（不像 ShadowTLS/Restls 切裸流）。默认 false 时既有四种 TLS
    /// 层（REALITY/ShadowTLS/Restls/JLS）的 ClientHello 与行为逐字节不变。
    bool chromeProfile = false;
    /// Firefox 120 指纹（opt-in，`client-fingerprint: firefox-120`）。
    bool firefoxProfile = false;
    /// Safari 16 指纹（opt-in，`client-fingerprint: safari-16`）。
    bool safariProfile = false;
    /// Chrome 133 指纹（PQ，`client-fingerprint: chrome-133`）。
    bool chrome133Profile = false;
    /// Firefox 148（PQ，`client-fingerprint: firefox-148`）。
    bool firefox148Profile = false;
    /// Safari 26.3（PQ，`client-fingerprint: safari-26`）。
    bool safari26Profile = false;
    HybridKEMKeyPair hybridKeyPair{};
    bool hybridKeyShare = false;

    // ── Restls 客户端（可选；三个 block 都为 nil 时与原来逐字节一致）──
    /// Restls 模式：握手前用 provider 算并写回 session_id；第一条服务端加密
    /// 记录按 mask provider 做 XOR；client Finished 原始字节交给 observer；
    /// 握手完成后自动切裸字节流。
    bool restlsMode = false;
    NSData *(^restlsSessionIdProvider)(NSData *hello, NSData *helloRandom) = nil;
    NSData *(^restlsFirstRecordMaskProvider)(NSData *serverRandom) = nil;
    void (^restlsClientFinishedObserver)(NSData *record) = nil;
    bool restlsMaskApplied = false;

    // ── JLS 客户端（可选；未启用时与原来逐字节一致）──
    /// JLS 模式：ClientHello.random 换成调用方算好的派生值；ServerHello 的
    /// random 由调用方校验（解不开直接失败）；认证成功后跳过伪装证书校验，
    /// 但握手完成后仍走 TLS 记录层（不切裸流）。
    bool jlsMode = false;
    bool jlsAuthenticated = false;
    NSData *(^jlsClientHelloRandomProvider)(NSData *helloWithZeroRandom) = nil;
    BOOL (^jlsServerHelloAuthenticator)(NSData *serverHello) = nil;

    /// 打开 Restls 模式。必须在 start() 之前、在构造线程上调用（此后队列才开始跑）。
    void enableRestls(NSData *(^sessionIdProvider)(NSData *, NSData *),
                      NSData *(^firstRecordMaskProvider)(NSData *),
                      void (^clientFinishedObserver)(NSData *)) {
        restlsMode = true;
        restlsSessionIdProvider = [sessionIdProvider copy];
        restlsFirstRecordMaskProvider = [firstRecordMaskProvider copy];
        restlsClientFinishedObserver = [clientFinishedObserver copy];
    }

    /// 打开 JLS 模式。必须在 start() 之前、在构造线程上调用。
    void enableJLS(NSData *(^clientHelloRandomProvider)(NSData *),
                   BOOL (^serverHelloAuthenticator)(NSData *)) {
        jlsMode = true;
        jlsClientHelloRandomProvider = [clientHelloRandomProvider copy];
        jlsServerHelloAuthenticator = [serverHelloAuthenticator copy];
        plainMode = true;
        plainPassword.clear();
    }

    /// 打开通用 Chrome 指纹模式（client-fingerprint: chrome）。
    /// 必须在 start() 之前、在构造线程上调用（此后队列才开始跑）。
    /// 使用方必须已经让构造参数 plainMode=true（普通 TLS 1.3 证书校验路径）。
    void enableChromeProfile() {
        chromeProfile = true;
        plainMode = true;
        plainPassword.clear();
    }

    /// 打开 Firefox 120 指纹模式。
    void enableFirefoxProfile() {
        firefoxProfile = true;
        plainMode = true;
        plainPassword.clear();
    }

    void enableSafariProfile() {
        safariProfile = true;
        plainMode = true;
        plainPassword.clear();
    }

    void enableChrome133Profile() {
        chrome133Profile = true;
        plainMode = true;
        plainPassword.clear();
    }

    /// REALITY 模式专用：只把 ClientHello 模板切到 chrome-133 混合形态，
    /// 不置 plainMode（置位会跳过 REALITY session_id 密封与临时证书校验，
    /// 整条认证路径被 plain 分支取代）。仅供 REALITY 的两个入口在 start 前调用。
    void enableHybridKeyShare() {
        chrome133Profile = true;
    }

    void enableFirefox148Profile() {
        firefox148Profile = true;
        plainMode = true;
        plainPassword.clear();
    }

    void enableSafari26Profile() {
        safari26Profile = true;
        plainMode = true;
        plainPassword.clear();
    }

    RTLSClient(std::string hostValue, uint16_t portValue, std::string sniValue,
               Bytes publicKey, Bytes shortIdValue, std::vector<std::string> alpnValue,
               bool plainModeValue = false, std::string plainPasswordValue = "",
               bool plainSkipVerifyValue = false)
        : host(std::move(hostValue)), port(portValue), sni(std::move(sniValue)),
          serverPublicKey(std::move(publicKey)), shortId(std::move(shortIdValue)),
          alpn(std::move(alpnValue)), plainMode(plainModeValue),
          plainSkipVerify(plainSkipVerifyValue),
          plainPassword(std::move(plainPasswordValue)) {
        queue = dispatch_queue_create("com.alick.flame.reality", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(queue, &kQueueKeyStorage, this, nullptr);
    }

    ~RTLSClient() {
        teardown();
        hybrid_keypair_free(hybridKeyPair);
        if (plainLeaf) {
            X509_free(plainLeaf);
            plainLeaf = nullptr;
        }
    }

    void start();
    /// 在一条**已经建立好**的双向字节流（fd 由本对象接管）上开始 REALITY 握手。
    /// 与 start() 的唯一区别是不做域名解析与 connect：链路（可能是链式前置、
    /// socketpair 桥）由调用方准备好。fd 生命周期、记录层、TLS 状态机完全一致。
    void startWithConnectedFD(int connectedFD);
    void setupTransport();
    void beginHandshake();

    void fail(RTLErrorCode code, NSString *message);
    void cancel();
    void teardown();

    void onReadable();
    void onTimer();
    size_t unconsumedBytes() const {
        return (rxRaw.size() - rxRawOff) + (rxPlain.size() - rxPlainOff);
    }
    void updateReadBackpressure();
    void processHandshake();
    bool shadowUnwrapOneServerRecord();
    void producePlaintext();
    bool processRecord(bool &progress);
    void onHandshakeMessage(uint8_t type, const Bytes &body, const Bytes &raw);
    void onServerHello(const Bytes &body, const Bytes &raw);
    void onEncryptedExtensions(const Bytes &body);
    void onCertificate(const Bytes &body);
    void onCertificateVerify(const Bytes &body, const Bytes &raw);
    void onFinished(const Bytes &body, const Bytes &raw);
    void deriveApplicationKeys(const Bytes &transcriptHash);

    void sendPlainRecord(uint8_t type, const uint8_t *data, size_t len);
    void sendEncryptedRecord(uint8_t contentType, Keys &keys, const uint8_t *data, size_t len);
    void appendPayload(const Bytes &data, RTLCompletion completion);
    void flush();
    void maybeFinishSend();
    void drainRead();
    void compactBuffers();
    void completeSends(NSError *error, bool onlyWritten);

    bool onQueue() const {
        return dispatch_get_specific(&kQueueKeyStorage) == this;
    }
};

void RTLSClient::start() {
    if (started || failed || shuttingDown) { return; }
    started = true;
    auto self = shared_from_this();
    std::string hostCopy = host;
    uint16_t portCopy = port;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        struct addrinfo hints = {};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        std::string portText = std::to_string(portCopy);
        struct addrinfo *res = nullptr;
        int rc = getaddrinfo(hostCopy.c_str(), portText.c_str(), &hints, &res);
        int foundFD = -1;
        int lastErrno = 0;
        if (rc == 0) {
            uint32_t physIf = RTLDefaultPhysicalIfIndex();
            for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
                if (self->shuttingDown || self->failed) { break; }
                int candidate = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
                if (candidate < 0) {
                    lastErrno = errno;
                    continue;
                }
                int flags = fcntl(candidate, F_GETFL, 0);
                if (flags >= 0) { fcntl(candidate, F_SETFL, flags | O_NONBLOCK); }
                if (physIf > 0 && is_public_sockaddr(ai->ai_addr)) {
                    if (ai->ai_family == AF_INET) {
                        setsockopt(candidate, IPPROTO_IP, IP_BOUND_IF, &physIf, sizeof(physIf));
                    } else if (ai->ai_family == AF_INET6) {
                        setsockopt(candidate, IPPROTO_IPV6, IPV6_BOUND_IF, &physIf, sizeof(physIf));
                    }
                }
                int cr = connect(candidate, ai->ai_addr, ai->ai_addrlen);
                if (cr == 0) {
                    foundFD = candidate;
                    break;
                }
                if (errno == EINPROGRESS) {
                    constexpr int kConnectTimeoutMs = 10000;
                    constexpr int kPollStepMs = 200;
                    int elapsedMs = 0;
                    bool connected = false;
                    while (elapsedMs < kConnectTimeoutMs) {
                        if (self->shuttingDown || self->failed) {
                            lastErrno = ECANCELED;
                            break;
                        }
                        struct pollfd pfd = {};
                        pfd.fd = candidate;
                        pfd.events = POLLOUT;
                        int pr = poll(&pfd, 1, kPollStepMs);
                        if (pr > 0) {
                            int soErr = 0;
                            socklen_t soLen = sizeof(soErr);
                            if (getsockopt(candidate, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 && soErr == 0) {
                                connected = true;
                            } else {
                                lastErrno = soErr != 0 ? soErr : ECONNREFUSED;
                            }
                            break;
                        } else if (pr < 0) {
                            if (errno == EINTR) { continue; }
                            lastErrno = errno;
                            break;
                        }
                        elapsedMs += kPollStepMs;
                    }
                    if (connected) {
                        foundFD = candidate;
                        break;
                    }
                    if (elapsedMs >= kConnectTimeoutMs) {
                        lastErrno = ETIMEDOUT;
                    }
                } else {
                    lastErrno = errno;
                }
                close(candidate);
            }
            freeaddrinfo(res);
        }
        dispatch_async(self->queue, ^{
            if (self->shuttingDown || self->failed) {
                if (foundFD >= 0) { close(foundFD); }
                return;
            }
            if (foundFD < 0) {
                NSString *reason =
                    rc != 0 ? @"域名解析失败"
                            : [NSString stringWithFormat:@"连接 %s:%u 失败: %s",
                                                         self->host.c_str(), (unsigned)self->port,
                                                         strerror(lastErrno)];
                self->fail(rc != 0 ? RTLErrorResolve : RTLErrorSocket, reason);
                return;
            }
            self->fd = foundFD;
            self->setupTransport();
        });
    });
}

void RTLSClient::startWithConnectedFD(int connectedFD) {
    if (started || failed || shuttingDown) {
        if (connectedFD >= 0) { close(connectedFD); }
        return;
    }
    started = true;
    if (connectedFD < 0) {
        fail(RTLErrorConfig, @"已连接字节流 fd 无效");
        return;
    }
    fd = connectedFD;
    setupTransport();
}

void RTLSClient::setupTransport() {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    // TCP_NODELAY 只对 INET 套接字有意义。链式模式传进来的是 socketpair 的
    // AF_UNIX fd，对它 setsockopt 会返回 EOPNOTSUPP（无害但不干净），按
    // 套接字族判断，而不是按协议类型分支。
    struct sockaddr_storage addr = {};
    socklen_t addrLen = sizeof(addr);
    bool inetSocket = getsockname(fd, (struct sockaddr *)&addr, &addrLen) == 0 &&
                      (addr.ss_family == AF_INET || addr.ss_family == AF_INET6);
    int one = 1;
    if (inetSocket) {
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    // 裸 send 在 macOS 上没有 MSG_NOSIGNAL；不设这个，对端关闭时
    // EPIPE 会先触发 SIGPIPE，把整个 NE 进程带走。
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int bufSize = 2 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, sizeof(bufSize));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, sizeof(bufSize));

    auto weak = weak_from_this();
    readSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, queue);
    if (!readSource) {
        fail(RTLErrorSocket, @"创建读事件源失败");
        return;
    }
    dispatch_source_set_event_handler(readSource, ^{
        auto self = weak.lock();
        if (self) { self->onReadable(); }
    });
    dispatch_resume(readSource);

    // 写事件源：创建后保持挂起，首次遇到 EAGAIN 才恢复；flush 排空后再次挂起。
    writeSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_WRITE, (uintptr_t)fd, 0, queue);
    if (writeSource) {
        dispatch_source_set_event_handler(writeSource, ^{
            auto self = weak.lock();
            if (!self) { return; }
            self->flush();
            if (!self->failed && !self->shuttingDown &&
                self->writeSourceActive && self->txRawOff == self->txRaw.size()) {
                self->writeSourceActive = false;
                self->writeSourceSuspended = true;
                dispatch_suspend(self->writeSource);
            }
        });
    }

    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (timer) {
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 15ull * NSEC_PER_SEC),
                                  DISPATCH_TIME_FOREVER, 0);
        dispatch_source_set_event_handler(timer, ^{
            auto self = weak.lock();
            if (self) { self->onTimer(); }
        });
        dispatch_resume(timer);
    }

    beginHandshake();
}

void RTLSClient::beginHandshake() {
    HelloPlan plan;
    if (!build_client_hello(sni, alpn, chromeProfile, firefoxProfile,
                            safariProfile, chrome133Profile,
                            firefox148Profile, safari26Profile, plan)) {
        fail(RTLErrorHandshake, @"生成 ClientHello 失败");
        return;
    }
    hello = plan.message;
    helloRandom = plan.random;
    clientPrivateKey = plan.privateKey;
    if (plan.hybrid) {
        hybridKeyPair = plan.hybridKeyPair;
        plan.hybridKeyPair.mlkemPrivate = nullptr;
        hybridKeyShare = true;
    }
    if (restlsMode) {
        // Restls 客户端认证：session_id 前 16 字节 = BLAKE3 派生密钥对 key_share
        // 列表的 keyed hash。由调用方（Swift 侧）算好后写回；写回后的 hello 才是
        // 实际发送字节，因此 transcript（onServerHello 里 insert）与发送一致。
        // 偏移固定：4 字节握手头 + legacy_version(2) + random(32) = 38 是
        // session_id 长度字节，39 起是 32 字节 session_id（build_client_hello 固定写）。
        const size_t sidLenOffset = 4 + 2 + 32;
        const size_t sidOffset = sidLenOffset + 1;
        if (!restlsSessionIdProvider || hello.size() < sidOffset + 32 ||
            hello[sidLenOffset] != 32) {
            fail(RTLErrorConfig, @"Restls session_id 回调缺失或 ClientHello 结构异常");
            return;
        }
        NSData *helloData = [NSData dataWithBytes:hello.data() length:hello.size()];
        NSData *randomData = [NSData dataWithBytes:helloRandom.data()
                                            length:helloRandom.size()];
        NSData *sid = restlsSessionIdProvider(helloData, randomData);
        if (sid.length != 32) {
            fail(RTLErrorConfig, @"Restls session_id 必须是 32 字节");
            return;
        }
        memcpy(hello.data() + sidOffset, sid.bytes, 32);
    } else if (plainMode) {
        const size_t sidOffset = 4 + 2 + 32 + 1;
        if (hello.size() < sidOffset + 32) {
            fail(RTLErrorHandshake, @"ShadowTLS ClientHello session_id 长度不足");
            return;
        }
        uint8_t sid[32];
        if (plainPassword.empty()) {
            // ShadowTLS v1/v2：session_id 只是普通随机值，服务端不校验。
            if (RAND_bytes(sid, 32) != 1) {
                fail(RTLErrorHandshake, @"ShadowTLS session_id 随机失败");
                return;
            }
            memcpy(hello.data() + sidOffset, sid, 32);
        } else {
            // ShadowTLS v3：session_id = random28 + HMAC-SHA1(password, ClientHello)[:4]。
            // HMAC 覆盖握手消息本身（不含 TLS record header），最后 4 字节按 0 参与。
            if (RAND_bytes(sid, 28) != 1) {
                fail(RTLErrorHandshake, @"ShadowTLS session_id 随机失败");
                return;
            }
            memset(sid + 28, 0, 4);
            memcpy(hello.data() + sidOffset, sid, 32);
            unsigned char mac[EVP_MAX_MD_SIZE];
            unsigned int macLen = 0;
            HMAC(EVP_sha1(), plainPassword.data(), (int)plainPassword.size(),
                 hello.data(), hello.size(), mac, &macLen);
            if (macLen < 4) {
                fail(RTLErrorHandshake, @"ShadowTLS session_id HMAC 失败");
                return;
            }
            memcpy(hello.data() + sidOffset + 28, mac, 4);
        }
    } else if (!reality_seal_session_id(serverPublicKey, shortId, clientPrivateKey, helloRandom,
                                        hello, authKey)) {
        fail(RTLErrorHandshake, @"REALITY 认证参数计算失败");
        return;
    }
    if (jlsMode) {
        // JLS 客户端认证：把 random 32 字节清零后的整条 ClientHello 握手消息
        // （含 4 字节握手头）交给调用方，由它用 username/password 派生
        // AES-256-GCM 的 fakeRandom 写回。写回后的 hello 才是实际发送字节，
        // transcript（onServerHello 里 insert）与发送逐字节一致。
        // 这一步必须在 session_id / 扩展全部定稿之后，authData 才与线上相同。
        const size_t randomOffset = 4 + 2;  // 握手头(4) + legacy_version(2)
        if (!jlsClientHelloRandomProvider || hello.size() < randomOffset + 32) {
            fail(RTLErrorConfig, @"JLS ClientHello random 回调缺失或 ClientHello 结构异常");
            return;
        }
        Bytes authHello = hello;
        memset(authHello.data() + randomOffset, 0, 32);
        NSData *authData = [NSData dataWithBytes:authHello.data()
                                          length:authHello.size()];
        NSData *fakeRandom = jlsClientHelloRandomProvider(authData);
        if (fakeRandom.length != 32) {
            fail(RTLErrorConfig, @"JLS ClientHello random 必须是 32 字节");
            return;
        }
        memcpy(hello.data() + randomOffset, fakeRandom.bytes, 32);
        helloRandom.assign((const uint8_t *)fakeRandom.bytes,
                           (const uint8_t *)fakeRandom.bytes + 32);
    }
    // AuthKey 是 REALITY 认证的核心中间量：它与服务端用同一对 key_share
    // 算出来的值逐字节相同，任何一处（X25519 输入、HKDF salt/info、版本号、
    // shortId 布局）错了都表现为「收到真实证书」。留着这行是为了让自检能把
    // 两端的值直接比出来——没有它，认证失败只能靠猜。
    RTLLog(@"authKey %s", hex_string(authKey).c_str());
    RTLLog(@"shortId %s", hex_string(shortId).c_str());
    RTLLog(@"ClientHello %zu bytes", hello.size());
    {
        NSMutableString *hex = [NSMutableString string];
        for (size_t i = 0; i < hello.size(); i++) { [hex appendFormat:@"%02x", hello[i]]; }
        RTLLog(@"chhex %@", hex);
    }

    // 记录层：ClientHello（明文）+ Chrome 的兼容 CCS
    sendPlainRecord(0x16, hello.data(), hello.size());
    uint8_t ccs = 0x01;
    sendPlainRecord(0x14, &ccs, 1);
    flush();
}

void RTLSClient::fail(RTLErrorCode code, NSString *message) {
    if (failed) { return; }
    failed = true;
    phase = Phase::Failed;
    failure = RTLError(code, message);
    RTLLog(@"failed: %@", failure.localizedDescription);
    RTLReadCompletion block = pendingRead;
    pendingRead = nil;
    if (block) { block(nil, YES, failure); }
    if (failureHandler) {
        void (^handler)(NSError *) = failureHandler;
        failureHandler = nil;
        handler(failure);
    }
    std::vector<RTLCompletion> ready;
    ready.swap(readyCompletions);
    for (auto &completion : ready) {
        if (completion) { completion(failure); }
    }
    // 握手前排队、还没开始写出的 payload 也要以同一个错误结掉（见 helper 注释）。
    completePendingPayloads(pendingPayloads, failure);
    completeSends(failure, false);
    teardown();
}

void RTLSClient::cancel() {
    if (shuttingDown) { return; }
    shuttingDown = true;
    NSError *error = RTLError(RTLErrorCanceled, @"连接已取消");
    RTLReadCompletion block = pendingRead;
    pendingRead = nil;
    if (block) { block(nil, YES, error); }
    std::vector<RTLCompletion> ready;
    ready.swap(readyCompletions);
    for (auto &completion : ready) {
        if (completion) { completion(error); }
    }
    completePendingPayloads(pendingPayloads, error);
    completeSends(error, false);
    teardown();
}

void RTLSClient::teardown() {
    if (readSource && readsPaused) {
        readsPaused = false;
        dispatch_resume(readSource);
    }
    if (timer) {
        dispatch_source_cancel(timer);
        timer = nullptr;
    }
    if (readSource) {
        dispatch_source_cancel(readSource);
        readSource = nullptr;
    }
    if (writeSource) {
        // 释放前把挂起计数归零：从未 resume 过的 source 也要先 resume 再 cancel。
        if (writeSourceSuspended) {
            writeSourceSuspended = false;
            dispatch_resume(writeSource);
        }
        writeSourceActive = false;
        dispatch_source_cancel(writeSource);
        writeSource = nullptr;
    }
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
    shrink_bytes(txRaw);
    txRawOff = 0;
    shrink_bytes(rxRaw);
    rxRawOff = 0;
    shrink_bytes(rxPlain);
    rxPlainOff = 0;
    shrink_bytes(shadowSocketRaw);
    shadowSocketRawOff = 0;
    shrink_bytes(plainHandshakeReceived);
    shrink_bytes(hsBuffer);
    shrink_bytes(transcript);
}

void RTLSClient::onTimer() {
    if (failed || shuttingDown) { return; }
    if (!ready) { fail(RTLErrorHandshakeTimeout, @"TLS 握手超时"); }
}

// ── 读 ────────────────────────────────────────────────────────────────────

void RTLSClient::onReadable() {
    if (failed || shuttingDown || fd < 0) { return; }
    uint8_t buf[65536];
    for (;;) {
        // 背压：应用层消费速度跟不上时先别把 socket 抽干（内存有界）
        if (phase == Phase::Ready && !rawRead && unconsumedBytes() > (1u << 20)) { break; }
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
            if (plainMode && !ready) {
                if (!jlsMode && !chromeProfile && !firefoxProfile && !safariProfile
                    && !chrome133Profile && !firefox148Profile && !safari26Profile && !restlsMode) {
                    plainHandshakeReceived.insert(plainHandshakeReceived.end(), buf, buf + n);
                }
                // v3 的服务端握手记录被 XOR+HMAC 包过一层，要先解包再交给
                // TLS 状态机；v1/v2 服务端原样转发真实站点的 TLS 记录，直接进
                // rxRaw。用 plainPassword 是否为空区分（v1/v2 没有 session_id
                // HMAC，构造时传空密码）。
                if (plainPassword.empty()) {
                    rxRaw.insert(rxRaw.end(), buf, buf + n);
                } else {
                    shadowSocketRaw.insert(shadowSocketRaw.end(), buf, buf + n);
                }
            } else {
                rxRaw.insert(rxRaw.end(), buf, buf + n);
            }
            if (n < (ssize_t)sizeof(buf)) { break; }
            continue;
        }
        if (n == 0) {
            rxEOF = true;
            break;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) { break; }
        fail(RTLErrorSocket, [NSString stringWithFormat:@"读取失败: %s", strerror(errno)]);
        return;
    }
    if (rawRead) {
        if (rxRawOff < rxRaw.size()) {
            rxPlain.insert(rxPlain.end(), rxRaw.begin() + rxRawOff, rxRaw.end());
            rxRaw.clear();
            rxRawOff = 0;
        }
    } else if (phase != Phase::Ready) {
        processHandshake();
    }
    if (failed) { return; }
    // 握手完成前对端就 EOF：剩余字节已经消费完，握手不可能再推进。必须立刻
    // 以错误结束（而不是干等 15s 握手超时），否则握手前排队在 pendingPayloads
    // 里的 send completion 也要跟着拖到超时才有结果。
    if (!ready && rxEOF) {
        fail(RTLErrorConnectionClosed, @"对端在 TLS 握手完成前关闭了连接");
        return;
    }
    flush();
    drainRead();
    updateReadBackpressure();
}

void RTLSClient::updateReadBackpressure() {
    if (!readSource) { return; }
    if (!readsPaused && unconsumedBytes() > (2u << 20)) {
        readsPaused = true;
        dispatch_suspend(readSource);
    } else if (readsPaused && unconsumedBytes() < (512u << 10)) {
        readsPaused = false;
        dispatch_resume(readSource);
    }
}

/// 握手阶段：仅从 shadowSocketRaw 解包「一条」完整 TLS 记录到 rxRaw，
/// 避免与 Finished 同段到达的 NewSessionTicket / 应用数据被提前剥去 4B HMAC。
bool RTLSClient::shadowUnwrapOneServerRecord() {
    size_t off = shadowSocketRawOff;
    if (off + 5 > shadowSocketRaw.size()) { return false; }
    uint8_t type = shadowSocketRaw[off];
    size_t len = get16(shadowSocketRaw.data() + off + 3);
    if (off + 5 + len > shadowSocketRaw.size()) { return false; }
    const uint8_t *body = shadowSocketRaw.data() + off + 5;
    if (type != 0x17 || len <= 9) {
        // ServerHello / CCS / 明文握手记录原样交给 TLS 状态机。
        rxRaw.insert(rxRaw.end(), shadowSocketRaw.begin() + off,
                     shadowSocketRaw.begin() + off + 5 + len);
        shadowSocketRawOff = off + 5 + len;
        if (shadowSocketRawOff == shadowSocketRaw.size()) {
            shadowSocketRaw.clear();
            shadowSocketRawOff = 0;
        }
        return true;
    }
    if (serverRandom.size() != 32) { return false; }  // 等 ServerHello 解析
    Bytes key(32);
    unsigned int keyLen = 0;
    // SHA256(password || serverRandom)，与 mihomo shadowtls.kdf 一致。
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) { return false; }
    if (EVP_DigestInit_ex(mdctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(mdctx, plainPassword.data(), plainPassword.size()) != 1 ||
        EVP_DigestUpdate(mdctx, serverRandom.data(), serverRandom.size()) != 1 ||
        EVP_DigestFinal_ex(mdctx, key.data(), &keyLen) != 1 || keyLen != 32) {
        EVP_MD_CTX_free(mdctx);
        return false;
    }
    EVP_MD_CTX_free(mdctx);

    Bytes payload(body + 4, body + len);  // 去掉 4 字节 HMAC
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int macLen = 0;
    HMAC_CTX *hctx = HMAC_CTX_new();
    if (!hctx) { return false; }
    HMAC_Init_ex(hctx, plainPassword.data(), (int)plainPassword.size(),
                 EVP_sha1(), nullptr);
    HMAC_Update(hctx, serverRandom.data(), serverRandom.size());
    HMAC_Update(hctx, shadowHMACInput.data(), shadowHMACInput.size());
    HMAC_Update(hctx, payload.data(), payload.size());
    HMAC_Final(hctx, mac, &macLen);
    HMAC_CTX_free(hctx);
    bool matches = macLen >= 4 && CRYPTO_memcmp(mac, body, 4) == 0;
    if (!matches) {
        fail(RTLErrorHandshake, @"ShadowTLS v3 握手记录 HMAC 校验失败");
        return false;
    }
    shadowHMACInput.insert(shadowHMACInput.end(), payload.begin(), payload.end());
    for (size_t i = 0; i < payload.size(); i++) {
        payload[i] ^= key[i % key.size()];
    }
    uint8_t hdr[5] = {0x17, 0x03, 0x03,
                      (uint8_t)(payload.size() >> 8),
                      (uint8_t)(payload.size() & 0xff)};
    rxRaw.insert(rxRaw.end(), hdr, hdr + 5);
    rxRaw.insert(rxRaw.end(), payload.begin(), payload.end());
    shadowSocketRawOff = off + 5 + len;
    if (shadowSocketRawOff == shadowSocketRaw.size()) {
        shadowSocketRaw.clear();
        shadowSocketRawOff = 0;
    }
    return true;
}

void RTLSClient::processHandshake() {
    while (!failed && phase != Phase::Ready) {
        if (plainMode && !plainPassword.empty() && rxRawOff == rxRaw.size()) {
            if (!shadowUnwrapOneServerRecord()) { break; }
        }
        bool progress = false;
        if (!processRecord(progress)) { break; }
        if (!progress) {
            if (plainMode && !plainPassword.empty() && shadowUnwrapOneServerRecord()) {
                continue;
            }
            break;
        }
    }
    compactBuffers();
}

/// 业务数据：**只在有在途 receive 时、按需**解密记录。
///
/// 这一点是 vision Direct 的关键：Direct 之后服务端直接在 TCP 上写裸字节。
/// 如果这里像读 socket 那样「能解多少解多少」，就会把 Direct 块之后尚未被
/// 上层解析的裸字节当成 TLS 记录去解密（报记录解密失败）。xray 的客户端是
/// 读一次解一次（Go 的 tls.Conn 是惰性的），这里保持同样的语义：
/// 每次只解到够交付一次 receive 为止，给上层切换 raw 的机会。
void RTLSClient::producePlaintext() {
    while (!failed && phase == Phase::Ready && !rawRead &&
           rxPlain.size() == rxPlainOff) {
        bool progress = false;
        if (!processRecord(progress)) { break; }
        if (!progress) { break; }
    }
    compactBuffers();
}

bool RTLSClient::processRecord(bool &progress) {
    progress = false;
    size_t available = rxRaw.size() - rxRawOff;
    if (available < 5) { return false; }
    const uint8_t *p = rxRaw.data() + rxRawOff;
    uint8_t type = p[0];
    uint16_t length = get16(p + 3);
    if (length > kMaxRecord + 256) {
        fail(RTLErrorProtocol, @"记录过长");
        return false;
    }
    if (available < 5u + length) { return false; }
    const uint8_t *body = p + 5;

    if (type == 0x14) {  // ChangeCipherSpec：握手期间允许出现，忽略
        rxRawOff += 5 + length;
        progress = true;
        return true;
    }

    RTLLog(@"record type=%u len=%u phase=%d", type, length, (int)phase);
    if (phase == Phase::Ready || phase == Phase::WaitingFlight) {
        Keys &keys = phase == Phase::Ready ? serverApp : serverHs;
        if (!keys.valid) {
            fail(RTLErrorProtocol, @"记录层密钥未就绪");
            return false;
        }
        const uint8_t *cipherBody = body;
        Bytes restlsUnmaskedBody;
        if (restlsMode && phase == Phase::WaitingFlight && !restlsMaskApplied &&
            type == 0x17) {
            // Restls 服务端（mihomo 的 restls listener）把 target 第一条加密
            // 记录（EncryptedExtensions）的**密文** XOR 了
            // BLAKE3(restls-traffic-key, serverRandom)[:16]。客户端用同一 mask
            // 还原后再走正常的 TLS 记录解密（对应 restls-client-go
            // conn.go:readRecordOrCCS 的 expectServerAuth 分支）。
            if (!restlsFirstRecordMaskProvider || serverRandom.size() != 32) {
                fail(RTLErrorHandshake, @"Restls 首条记录 mask 回调缺失或 server random 异常");
                return false;
            }
            NSData *randomData = [NSData dataWithBytes:serverRandom.data()
                                                length:serverRandom.size()];
            NSData *mask = restlsFirstRecordMaskProvider(randomData);
            if (mask.length < 16) {
                fail(RTLErrorConfig, @"Restls 首条记录 mask 必须是 16 字节");
                return false;
            }
            restlsUnmaskedBody.assign(body, body + length);
            const size_t maskLen = std::min<size_t>(16, (size_t)length);
            const uint8_t *maskBytes = (const uint8_t *)mask.bytes;
            for (size_t i = 0; i < maskLen; i++) { restlsUnmaskedBody[i] ^= maskBytes[i]; }
            cipherBody = restlsUnmaskedBody.data();
            restlsMaskApplied = true;
        }
        Bytes plain;
        if (!aead_open(aead_for(suite), keys.key, keys.iv, keys.seq, p, 5, cipherBody,
                       length, plain)) {
            fail(RTLErrorHandshake, @"外层 TLS 记录解密失败");
            return false;
        }
        keys.seq++;
        size_t end = plain.size();
        while (end > 0 && plain[end - 1] == 0) { end--; }
        if (end == 0) {
            fail(RTLErrorProtocol, @"记录内容为空");
            return false;
        }
        uint8_t innerType = plain[end - 1];
        plain.resize(end - 1);
        rxRawOff += 5 + length;
        progress = true;
        if (innerType == 0x16) {
            hsBuffer.insert(hsBuffer.end(), plain.begin(), plain.end());
        } else if (innerType == 0x17) {
            if (phase == Phase::Ready) {
                rxPlain.insert(rxPlain.end(), plain.begin(), plain.end());
            } else {
                fail(RTLErrorProtocol, @"握手期间收到应用数据");
                return false;
            }
        } else if (innerType == 0x15) {
            uint8_t level = plain.size() > 0 ? plain[0] : 0;
            uint8_t desc = plain.size() > 1 ? plain[1] : 0;
            RTLLog(@"alert level=%u desc=%u", level, desc);
            // close_notify(0) 是**正常的关闭握手**，不是错误：服务端传完数据
            // 主动结束。之前一律按失败处理，导致每次正常结束都被记成
            // 「服务端发送了 alert」，把正常 EOF 变成上层看到的连接错误
            // （表现为访问某些站点必定失败）。
            if (desc == 0) {
                rxEOF = true;
                return false;
            }
            fail(RTLErrorConnectionClosed,
                 [NSString stringWithFormat:@"服务端 alert level=%u desc=%u", level, desc]);
            return false;
        } else {
            fail(RTLErrorProtocol, @"未知的内层记录类型");
            return false;
        }
    } else {
        // 明文阶段的 alert：服务端拒绝握手时就是它。
        //
        // 之前这里只放行 0x16（handshake），把 alert 当成「非握手记录」
        // 直接判失败，于是报出误导性的「握手前收到非握手记录」，而真正的
        // 拒绝原因（alert 的 level/desc）被丢掉了。
        //
        // alert 的记录体是两字节：level(1=warning,2=fatal) + description。
        if (type == 0x15) {
            uint8_t level = length > 0 ? body[0] : 0;
            uint8_t desc = length > 1 ? body[1] : 0;
            RTLLog(@"握手阶段收到 alert level=%u desc=%u", level, desc);
            fail(RTLErrorHandshake,
                 [NSString stringWithFormat:@"服务端拒绝握手：alert level=%u desc=%u",
                                            level, desc]);
            return false;
        }
        if (type != 0x16) {
            RTLLog(@"首条记录 type=%u len=%u first=%02x%02x%02x%02x", type, length,
                   length > 0 ? body[0] : 0, length > 1 ? body[1] : 0,
                   length > 2 ? body[2] : 0, length > 3 ? body[3] : 0);
            fail(RTLErrorProtocol, @"握手前收到非握手记录");
            return false;
        }
        hsBuffer.insert(hsBuffer.end(), body, body + length);
        rxRawOff += 5 + length;
        progress = true;
    }

    while (hsBuffer.size() >= 4) {
        uint8_t msgType = hsBuffer[0];
        if (phase == Phase::WaitingServerHello && msgType != 0x02) {
            fail(RTLErrorProtocol, @"ServerHello 之前收到非法握手消息");
            return false;
        }
        uint32_t msgLen = get24(hsBuffer.data() + 1);
        if (hsBuffer.size() < 4u + msgLen) { break; }
        Bytes raw(hsBuffer.begin(), hsBuffer.begin() + 4 + msgLen);
        Bytes bodyOnly(hsBuffer.begin() + 4, hsBuffer.begin() + 4 + msgLen);
        hsBuffer.erase(hsBuffer.begin(), hsBuffer.begin() + 4 + msgLen);
        onHandshakeMessage(msgType, bodyOnly, raw);
        if (failed) { return false; }
    }
    return true;
}

void RTLSClient::onHandshakeMessage(uint8_t type, const Bytes &body, const Bytes &raw) {
    RTLLog(@"handshake message type=%u len=%zu", type, body.size());
    // 除 Finished 外，消息在"处理完"之后进 transcript（CertificateVerify 的
    // 签名与 Finished 的 verify_data 都按"之前"的 transcript 计算）。
    switch (type) {
        case 0x02: onServerHello(body, raw); break;  // 内部自行追加 CH+SH
        case 0x08:
            onEncryptedExtensions(body);
            transcript.insert(transcript.end(), raw.begin(), raw.end());
            break;
        case 0x0b:
            onCertificate(body);
            if (failed) { break; }
            transcript.insert(transcript.end(), raw.begin(), raw.end());
            break;
        case 0x0d: fail(RTLErrorHandshake, @"服务端请求客户端证书（不支持）"); break;
        case 0x0f:
            onCertificateVerify(body, raw);
            if (failed) { break; }
            transcript.insert(transcript.end(), raw.begin(), raw.end());
            break;
        case 0x14: onFinished(body, raw); break;
        case 0x04: break;  // NewSessionTicket：不在 transcript 里，忽略
        default:
            fail(RTLErrorProtocol, [NSString stringWithFormat:@"未预期的握手消息 %u", type]);
            break;
    }
}

void RTLSClient::onServerHello(const Bytes &body, const Bytes &raw) {
    if (phase != Phase::WaitingServerHello) {
        fail(RTLErrorProtocol, @"重复的 ServerHello");
        return;
    }
    if (body.size() < 38) {
        fail(RTLErrorProtocol, @"ServerHello 过短");
        return;
    }
    const uint8_t *p = body.data();
    if (get16(p) != 0x0303) {
        fail(RTLErrorProtocol, @"ServerHello legacy_version 错误");
        return;
    }
    static const uint8_t hrr[32] = {0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
                                    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
                                    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
                                    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};
    if (memcmp(p + 2, hrr, 32) == 0) {
        fail(RTLErrorHandshake, @"服务端要求 HelloRetryRequest（不受支持）");
        return;
    }
    if (jlsMode) {
        // JLS 服务端认证：ServerHello.random 必须能用 username/password 解开
        // （authData 是 ServerHello 握手消息本身、random 清零；与 Go 客户端
        // jls.go:authenticateJLSServerHello 一致）。解不开说明对端不是 JLS、
        // 密码错或 SNI 与服务端 jls-config.sni 不一致——明确失败，不继续按
        // 普通 TLS 握手（那会把伪装证书当成真证书去校验）。
        if (!jlsServerHelloAuthenticator) {
            fail(RTLErrorConfig, @"JLS ServerHello 认证回调缺失");
            return;
        }
        NSData *serverHelloRaw = [NSData dataWithBytes:raw.data() length:raw.size()];
        if (!jlsServerHelloAuthenticator(serverHelloRaw)) {
            fail(RTLErrorJlsAuth,
                 @"JLS 认证失败：ServerHello.random 无法用 username/password 解开"
                 @"（密码错误、SNI 与服务端 jls-config.sni 不一致，或对端不是 JLS）");
            return;
        }
        jlsAuthenticated = true;
        RTLLog(@"JLS ServerHello 认证通过");
    }
    size_t sidLen = p[34];
    if (35 + sidLen + 3 > body.size()) {
        fail(RTLErrorProtocol, @"ServerHello 长度错误");
        return;
    }
    if (sidLen != 32 || memcmp(p + 35, hello.data() + 39, 32) != 0) {
        fail(RTLErrorHandshake, @"ServerHello session_id 回显不匹配");
        return;
    }
    serverRandom.assign(p + 2, p + 34);
    const uint8_t *cs = p + 35 + sidLen;
    suite = get16(cs);
    if (cs[2] != 0) {
        fail(RTLErrorProtocol, @"ServerHello compression 非法");
        return;
    }
    md = md_for(suite);
    if (!md || !aead_for(suite)) {
        fail(RTLErrorHandshake,
             [NSString stringWithFormat:@"服务端选了不支持的 cipher suite 0x%04x", suite]);
        return;
    }
    size_t extOff = 35 + sidLen + 3;
    if (extOff + 2 > body.size()) {
        fail(RTLErrorProtocol, @"ServerHello 扩展缺失");
        return;
    }
    size_t extLen = get16(body.data() + extOff);
    extOff += 2;
    if (extOff + extLen > body.size()) {
        fail(RTLErrorProtocol, @"ServerHello 扩展长度错误");
        return;
    }
    Bytes serverShare;
    Bytes serverHybridShare;
    bool versionOk = false;
    size_t end = extOff + extLen;
    while (extOff + 4 <= end) {
        uint16_t extType = get16(body.data() + extOff);
        size_t len = get16(body.data() + extOff + 2);
        extOff += 4;
        if (extOff + len > end) { break; }
        if (extType == 0x002b && len == 2) {
            versionOk = get16(body.data() + extOff) == 0x0304;
        } else if (extType == 0x0033 && len >= 4) {
            const uint16_t group = get16(body.data() + extOff);
            const size_t shareLen = get16(body.data() + extOff + 2);
            if (extOff + 4 + shareLen <= end) {
                if (group == 0x001d && shareLen == 32) {
                    serverShare.assign(body.data() + extOff + 4,
                                       body.data() + extOff + 4 + 32);
                } else if (group == 0x11ec && shareLen == 1120) {
                    serverHybridShare.assign(body.data() + extOff + 4,
                                             body.data() + extOff + 4 + 1120);
                }
            }
        }
        extOff += len;
    }
    if (!versionOk) {
        fail(RTLErrorHandshake, @"服务端未选择 TLS 1.3");
        return;
    }
    Bytes shared;
    if (hybridKeyShare && serverHybridShare.size() == 1120) {
        if (!hybrid_client_shared(hybridKeyPair, serverHybridShare.data(),
                                  serverHybridShare.size(), shared)) {
            fail(RTLErrorHandshake, @"X25519MLKEM768 解封失败");
            return;
        }
    } else {
        if (serverShare.size() != 32) {
            fail(RTLErrorHandshake, hybridKeyShare
                 ? @"服务端未提供 X25519MLKEM768 或 X25519 key share"
                 : @"服务端未提供 X25519 key share");
            return;
        }
        shared.resize(32);
        if (X25519(shared.data(), clientPrivateKey.data(), serverShare.data()) != 1) {
            fail(RTLErrorHandshake, @"X25519 计算失败");
            return;
        }
    }
    transcript.insert(transcript.end(), hello.begin(), hello.end());
    transcript.insert(transcript.end(), raw.begin(), raw.end());

    size_t hashLen = (size_t)EVP_MD_size(md);
    Bytes zero(hashLen, 0);
    Bytes early = hkdf_extract(md, zero, zero);
    Bytes emptyHash = sha_digest(md, nullptr, 0);
    Bytes derived = expand_label(md, early, "derived", emptyHash, hashLen);
    handshakeSecret = hkdf_extract(md, derived, shared);
    Bytes chHash = sha_digest(md, transcript.data(), transcript.size());
    Bytes clientHsSecret = expand_label(md, handshakeSecret, "c hs traffic", chHash, hashLen);
    Bytes serverHsSecret = expand_label(md, handshakeSecret, "s hs traffic", chHash, hashLen);
    clientFinishedKey = expand_label(md, clientHsSecret, "finished", {}, hashLen);
    serverFinishedKey = expand_label(md, serverHsSecret, "finished", {}, hashLen);
    size_t keyLen = EVP_AEAD_key_length(aead_for(suite));
    clientHs.key = expand_label(md, clientHsSecret, "key", {}, keyLen);
    clientHs.iv = expand_label(md, clientHsSecret, "iv", {}, 12);
    serverHs.key = expand_label(md, serverHsSecret, "key", {}, keyLen);
    serverHs.iv = expand_label(md, serverHsSecret, "iv", {}, 12);
    clientHs.valid = serverHs.valid = true;
    phase = Phase::WaitingFlight;
    RTLLog(@"ServerHello ok suite=0x%04x", suite);
}

void RTLSClient::onEncryptedExtensions(const Bytes &body) {
    if (phase != Phase::WaitingFlight || gotEncryptedExtensions) {
        fail(RTLErrorProtocol, @"未预期的 EncryptedExtensions");
        return;
    }
    if (body.size() < 2) {
        fail(RTLErrorProtocol, @"EncryptedExtensions 过短");
        return;
    }
    size_t total = get16(body.data());
    size_t off = 2;
    size_t end = std::min(body.size(), off + total);
    while (off + 4 <= end) {
        uint16_t type = get16(body.data() + off);
        size_t len = get16(body.data() + off + 2);
        off += 4;
        if (off + len > end) { break; }
        if (type == 0x0010 && len >= 2) {
            size_t listLen = get16(body.data() + off);
            size_t q = off + 2;
            if (listLen > 0 && q + listLen <= off + len) {
                size_t nameLen = body[q];
                if (q + 1 + nameLen <= off + len) {
                    negotiatedALPN.assign((const char *)body.data() + q + 1, nameLen);
                }
            }
        }
        off += len;
    }
    gotEncryptedExtensions = true;
    RTLLog(@"EncryptedExtensions alpn=%s", negotiatedALPN.c_str());
}

void RTLSClient::onCertificate(const Bytes &body) {
    if (phase != Phase::WaitingFlight || !gotEncryptedExtensions || gotCertificate) {
        fail(RTLErrorProtocol, @"未预期的 Certificate");
        return;
    }
    if (body.size() < 4) {
        fail(RTLErrorProtocol, @"Certificate 过短");
        return;
    }
    size_t ctxLen = body[0];
    size_t off = 1 + ctxLen;
    if (off + 3 > body.size()) {
        fail(RTLErrorProtocol, @"Certificate 长度错误");
        return;
    }
    size_t listLen = get24(body.data() + off);
    off += 3;
    if (off + listLen > body.size()) {
        fail(RTLErrorProtocol, @"Certificate 列表越界");
        return;
    }
    if (listLen < 3) {
        fail(RTLErrorHandshake, @"服务端没有证书");
        return;
    }
    size_t certLen = get24(body.data() + off);
    off += 3;
    if (off + certLen > body.size()) {
        fail(RTLErrorProtocol, @"证书越界");
        return;
    }
    if (plainMode) {
        if (jlsMode) {
            if (!jlsAuthenticated) {
                fail(RTLErrorJlsAuth, @"JLS 未认证却收到证书");
                return;
            }
            // JLS 认证通过后服务端证书是现场生成的自签伪装证书
            // （mihomo jls.NewServerConfig 用随机 P-256 密钥对），与 Go 客户端
            // 一致跳过证书链校验；TLS Finished 仍逐字节校验握手完整性。
            gotCertificate = true;
            RTLLog(@"JLS 跳过伪装证书校验（JLS 已认证）");
            return;
        }
        const char *purposeLabel = (chromeProfile || firefoxProfile
                                    || safariProfile || chrome133Profile
                                    || firefox148Profile)
            ? (chromeProfile ? "client-fingerprint(chrome)"
               : firefoxProfile ? "client-fingerprint(firefox-120)"
               : safariProfile ? "client-fingerprint(safari-16)"
               : chrome133Profile ? "client-fingerprint(chrome-133)"
               : firefox148Profile ? "client-fingerprint(firefox-148)"
                                  : "client-fingerprint(safari-26)")
            : (restlsMode ? "Restls" : "ShadowTLS");
        if (plainSkipVerify) {
            gotCertificate = true;
            RTLLog(@"%s 跳过目标证书校验（skip-cert-verify）", purposeLabel);
            return;
        }
        // 证书列表（RFC 8446 §4.4.2）：
        //   list_len(3) | { cert_len(3) DER extensions_len(2) extensions }...
        // 调用方在上面已经把 off 推进到第一张证书的 DER 起始（+3 是列表长度），
        // 所以列表起点是 off - 3。每张证书后面的 extensions 必须跳过，
        // 否则第二张起会错位。
        std::vector<Bytes> ders;
        size_t cursor = off - 3;
        const size_t listEnd = cursor + listLen;
        while (cursor + 3 <= listEnd) {
            const size_t derLen = get24(body.data() + cursor);
            cursor += 3;
            if (cursor + derLen + 2 > listEnd) {
                fail(RTLErrorProtocol, @"ShadowTLS 证书列表越界");
                return;
            }
            ders.emplace_back(body.begin() + (long)cursor,
                              body.begin() + (long)(cursor + derLen));
            cursor += derLen;
            const size_t extLen = get16(body.data() + cursor);
            cursor += 2;
            if (cursor + extLen > listEnd) {
                fail(RTLErrorProtocol, @"ShadowTLS 证书扩展越界");
                return;
            }
            cursor += extLen;
        }
        // 主机名校验：普通 TLS 语义下 SNI 为空（节点 server 是 IP 字面量）时
        // 仍要按 IP SAN 校验，不能退化成"只验链、不验名字"。ShadowTLS/Restls
        // 的既有语义保持不变（它们只有掩蔽站点 SNI）；Chrome 指纹路径是真正的
        // 普通 TLS，所以用 server 补上。
        std::string verifyHost = sni;
        if ((chromeProfile || firefoxProfile || safariProfile || chrome133Profile
             || firefox148Profile || safari26Profile)
            && verifyHost.empty()) { verifyHost = host; }
        std::string reason;
        if (!plain_verify_chain(ders, verifyHost, reason)) {
            fail(RTLErrorHandshake,
                 [NSString stringWithFormat:@"%s 目标站点证书校验失败：%s",
                                            purposeLabel, reason.c_str()]);
            return;
        }
        const uint8_t *leafPtr = ders[0].data();
        X509 *leaf = d2i_X509(nullptr, &leafPtr, (long)ders[0].size());
        if (!leaf) {
            fail(RTLErrorHandshake, @"ShadowTLS 叶证书解析失败");
            return;
        }
        if (plainLeaf) { X509_free(plainLeaf); }
        plainLeaf = leaf;
        gotCertificate = true;
        RTLLog(@"%s 目标站点证书链校验通过 host=%s", purposeLabel, sni.c_str());
        return;
    }
    int rc = reality_verify_cert(body.data() + off, certLen, authKey, serverEd25519);
    if (rc < 0) {
        fail(RTLErrorHandshake, @"临时证书解析失败");
        return;
    }
    if (rc > 0) {
        fail(RTLErrorRealityAuth,
             @"REALITY 认证失败：收到真实证书（可能是中间人、被重放或 shortId/公钥不匹配）");
        return;
    }
    gotCertificate = true;
    RTLLog(@"REALITY 临时证书校验通过");
}

void RTLSClient::onCertificateVerify(const Bytes &body, const Bytes &raw) {
    if (phase != Phase::WaitingFlight || !gotCertificate || gotCertificateVerify) {
        fail(RTLErrorProtocol, @"未预期的 CertificateVerify");
        return;
    }
    if (plainMode) {
        if (jlsMode) {
            if (!jlsAuthenticated) {
                fail(RTLErrorJlsAuth, @"JLS 未认证却收到 CertificateVerify");
                return;
            }
            // 与 Go 客户端一致：JLS 认证后伪装证书的签名不再校验，只把消息
            // 计入 transcript（Finished 校验覆盖它）。
            gotCertificateVerify = true;
            RTLLog(@"JLS 跳过 CertificateVerify 签名校验（JLS 已认证）");
            return;
        }
        if (plainSkipVerify) {
            // skip-cert-verify 下不校验目标站点签名；TLS Finished 仍会校验握手完整性。
            (void)body; (void)raw;
            gotCertificateVerify = true;
            return;
        }
        if (!plainLeaf) {
            fail(RTLErrorHandshake, @"没有叶证书，无法校验 CertificateVerify");
            return;
        }
        if (body.size() < 4) {
            fail(RTLErrorProtocol, @"CertificateVerify 过短");
            return;
        }
        const uint16_t scheme = get16(body.data());
        const size_t sigLen = get16(body.data() + 2);
        if (body.size() < 4 + sigLen) {
            fail(RTLErrorProtocol, @"CertificateVerify 越界");
            return;
        }
        Bytes content(64, 0x20);
        const char *context = "TLS 1.3, server CertificateVerify";
        content.insert(content.end(), context, context + strlen(context));
        content.push_back(0);
        Bytes hash = sha_digest(md, transcript.data(), transcript.size());
        content.insert(content.end(), hash.begin(), hash.end());
        std::string reason;
        if (!plain_verify_signature(plainLeaf, scheme, content,
                                    body.data() + 4, sigLen, reason)) {
            fail(RTLErrorHandshake,
                 [NSString stringWithFormat:@"CertificateVerify 失败：%s",
                                            reason.c_str()]);
            return;
        }
        gotCertificateVerify = true;
        RTLLog(@"CertificateVerify 签名校验通过 scheme=0x%04x", scheme);
        return;
    }
    if (body.size() < 4 || serverEd25519.size() != 32) {
        fail(RTLErrorProtocol, @"CertificateVerify 格式错误");
        return;
    }
    uint16_t scheme = get16(body.data());
    size_t sigLen = get16(body.data() + 2);
    if (sigLen != 64 || body.size() != 4 + 64) {
        fail(RTLErrorProtocol, @"CertificateVerify 签名长度非法");
        return;
    }
    if (scheme != 0x0807) {
        fail(RTLErrorHandshake, [NSString stringWithFormat:@"不支持的签名算法 0x%04x", scheme]);
        return;
    }
    Bytes content(64, 0x20);
    const char *context = "TLS 1.3, server CertificateVerify";
    content.insert(content.end(), context, context + strlen(context));
    content.push_back(0);
    Bytes hash = sha_digest(md, transcript.data(), transcript.size());
    content.insert(content.end(), hash.begin(), hash.end());
    if (ED25519_verify(content.data(), content.size(), body.data() + 4, serverEd25519.data()) != 1) {
        fail(RTLErrorHandshake, @"CertificateVerify 签名校验失败");
        return;
    }
    (void)raw;
    gotCertificateVerify = true;
    RTLLog(@"CertificateVerify ok");
}

void RTLSClient::onFinished(const Bytes &body, const Bytes &raw) {
    if (phase != Phase::WaitingFlight) {
        fail(RTLErrorProtocol, @"未预期的 Finished");
        return;
    }
    if (!gotEncryptedExtensions || !gotCertificate || !gotCertificateVerify) {
        fail(RTLErrorHandshake, @"握手消息序列不完整（缺少证书或签名校验）");
        return;
    }
    size_t hashLen = (size_t)EVP_MD_size(md);
    if (body.size() != hashLen) {
        fail(RTLErrorHandshake, @"Finished 长度错误");
        return;
    }
    Bytes hash = sha_digest(md, transcript.data(), transcript.size());
    Bytes expected = hmac_digest(md, serverFinishedKey, hash.data(), hash.size());
    if (expected.size() != body.size() ||
        CRYPTO_memcmp(expected.data(), body.data(), body.size()) != 0) {
        fail(RTLErrorHandshake, @"服务端 Finished 校验失败");
        return;
    }
    transcript.insert(transcript.end(), raw.begin(), raw.end());

    // 应用密钥用「到服务端 Finished 为止」的 transcript
    Bytes hashAp = sha_digest(md, transcript.data(), transcript.size());
    Bytes clientVerify = hmac_digest(md, clientFinishedKey, hashAp.data(), hashAp.size());
    Bytes finished;
    put8(finished, 0x14);
    put24(finished, (uint32_t)clientVerify.size());
    finished.insert(finished.end(), clientVerify.begin(), clientVerify.end());
    const size_t finishedRecordStart = txRaw.size();
    sendEncryptedRecord(0x16, clientHs, finished.data(), finished.size());
    if (restlsMode && restlsClientFinishedObserver && txRaw.size() > finishedRecordStart) {
        // Restls 第一条应用数据记录的 HMAC 要算进 client Finished 记录的**线上
        // 原始字节**（对应 restls-client-go conn.go:captureClientFinished）。只读。
        NSData *record = [NSData dataWithBytes:txRaw.data() + finishedRecordStart
                                        length:txRaw.size() - finishedRecordStart];
        restlsClientFinishedObserver(record);
    }
    transcript.insert(transcript.end(), finished.begin(), finished.end());

    deriveApplicationKeys(hashAp);
    if (failed) { return; }
    phase = Phase::Ready;
    ready = true;
    if (plainMode || restlsMode) {
        // ShadowTLS v3 / Restls 在 TLS 握手后立即切到自己的记录层；
        // 不能再把这些记录交给 TLS 解密，否则会报 record 解密失败。
        // JLS / 通用 Chrome 指纹例外：它们的记录层就是普通 TLS 1.3，
        // 继续留在 TLS 记录层（业务数据照常加解密）。
        if (!jlsMode && !chromeProfile && !firefoxProfile && !safariProfile
            && !chrome133Profile && !firefox148Profile && !safari26Profile) {
            rawRead = true;
            rawWrite = true;
        }
    }
    if (timer) {
        dispatch_source_cancel(timer);
        timer = nullptr;
    }
    // 握手结束后释放握手期临时缓冲与密钥材料（plainHandshakeReceived 留给 ShadowTLS 读取）。
    shrink_bytes(hello);
    shrink_bytes(helloRandom);
    shrink_bytes(clientPrivateKey);
    shrink_bytes(authKey);
    shrink_bytes(transcript);
    shrink_bytes(hsBuffer);
    shrink_bytes(handshakeSecret);
    shrink_bytes(clientFinishedKey);
    shrink_bytes(serverFinishedKey);
    shrink_bytes(serverEd25519);
    shrink_bytes(shadowHMACInput);
    hybrid_keypair_free(hybridKeyPair);
    if (plainLeaf) {
        X509_free(plainLeaf);
        plainLeaf = nullptr;
    }
    RTLLog(@"handshake complete");

    // ws / grpc 要在这里先确认协商出的 ALPN，再开始自己的握手
    std::vector<RTLCompletion> ready;
    ready.swap(readyCompletions);
    for (auto &completion : ready) {
        if (completion) { completion(nil); }
    }

    // 握手前排队的数据（VLESS 请求头）现在发出去
    std::deque<PendingPayload> queued;
    queued.swap(pendingPayloads);
    while (!queued.empty()) {
        PendingPayload payload = std::move(queued.front());
        queued.pop_front();
        appendPayload(payload.data, payload.completion);
        if (failed) {
            // appendPayload 失败时只回调了**它自己这一条**；剩余 queued 里的
            // completion 还在本局部队列里（fail() 已经看不到它们），必须在这里
            // 以同一个 failure 结掉，否则调用方永远等不到 completion。
            completePendingPayloads(queued, failure);
            return;
        }
    }
    flush();
}

void RTLSClient::deriveApplicationKeys(const Bytes &transcriptHash) {
    size_t hashLen = (size_t)EVP_MD_size(md);
    Bytes zero(hashLen, 0);
    Bytes emptyHash = sha_digest(md, nullptr, 0);
    Bytes derived = expand_label(md, handshakeSecret, "derived", emptyHash, hashLen);
    Bytes master = hkdf_extract(md, derived, zero);
    Bytes clientAppSecret = expand_label(md, master, "c ap traffic", transcriptHash, hashLen);
    Bytes serverAppSecret = expand_label(md, master, "s ap traffic", transcriptHash, hashLen);
    size_t keyLen = EVP_AEAD_key_length(aead_for(suite));
    clientApp.key = expand_label(md, clientAppSecret, "key", {}, keyLen);
    clientApp.iv = expand_label(md, clientAppSecret, "iv", {}, 12);
    serverApp.key = expand_label(md, serverAppSecret, "key", {}, keyLen);
    serverApp.iv = expand_label(md, serverAppSecret, "iv", {}, 12);
    clientApp.valid = serverApp.valid = true;
}

// ── 写 ────────────────────────────────────────────────────────────────────

void RTLSClient::sendPlainRecord(uint8_t type, const uint8_t *data, size_t len) {
    size_t off = 0;
    do {
        size_t chunk = std::min(len - off, kMaxRecord);
        put8(txRaw, type);
        put16(txRaw, 0x0303);
        put16(txRaw, (uint16_t)chunk);
        txRaw.insert(txRaw.end(), data + off, data + off + chunk);
        txEnqueued += 5 + chunk;
        off += chunk;
    } while (off < len);
}

void RTLSClient::sendEncryptedRecord(uint8_t contentType, Keys &keys, const uint8_t *data,
                                     size_t len) {
    size_t off = 0;
    do {
        size_t chunk = std::min(len - off, kMaxRecord);
        Bytes inner(data + off, data + off + chunk);
        inner.push_back(contentType);
        uint8_t header[5] = {0x17, 0x03, 0x03, uint8_t((inner.size() + 16) >> 8),
                             uint8_t(inner.size() + 16)};
        Bytes sealed;
        if (!aead_seal(aead_for(suite), keys.key, keys.iv, keys.seq, header, 5, inner.data(),
                       inner.size(), sealed)) {
            fail(RTLErrorHandshake, @"记录加密失败");
            return;
        }
        keys.seq++;
        txRaw.insert(txRaw.end(), header, header + 5);
        txRaw.insert(txRaw.end(), sealed.begin(), sealed.end());
        txEnqueued += 5 + sealed.size();
        off += chunk;
    } while (off < len);
}

/// 把已就绪的业务数据写进发送缓冲，并登记完成回调。
void RTLSClient::appendPayload(const Bytes &data, RTLCompletion completion) {
    if (failed) {
        if (completion) { completion(failure); }
        return;
    }
    if (rawWrite) {
        txRaw.insert(txRaw.end(), data.begin(), data.end());
        txEnqueued += data.size();
    } else {
        sendEncryptedRecord(0x17, clientApp, data.data(), data.size());
        if (failed) {
            if (completion) { completion(failure); }
            return;
        }
    }
    SendRequest request;
    request.end = txEnqueued;
    request.completion = completion;
    sends.push_back(request);
}

void RTLSClient::flush() {
    if (failed || shuttingDown || fd < 0) { return; }
    while (txRawOff < txRaw.size()) {
        ssize_t n = send(fd, txRaw.data() + txRawOff, txRaw.size() - txRawOff, 0);
        if (n > 0) {
            txRawOff += (size_t)n;
            txWritten = txRawOff;
            completeSends(nil, true);
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            // 发送缓冲满：挂起写事件源，可写时继续（否则只能等下一次读事件）。
            if (writeSource && !writeSourceActive) {
                writeSourceActive = true;
                dispatch_resume(writeSource);
            }
            return;
        }
        fail(RTLErrorSocket, [NSString stringWithFormat:@"写入失败: %s", strerror(errno)]);
        return;
    }
    compactBuffers();
    maybeFinishSend();
}

void RTLSClient::maybeFinishSend() {
    if (!pendingFinishSend || writeShutDown || failed || shuttingDown || fd < 0) { return; }
    if (phase != Phase::Ready || !pendingPayloads.empty() || txRawOff < txRaw.size()) { return; }
    if (!rawWrite && !closeNotifySent && clientApp.valid) {
        closeNotifySent = true;
        const uint8_t alert[2] = {1, 0};  // warning, close_notify
        sendEncryptedRecord(0x15, clientApp, alert, sizeof(alert));
        if (!failed) {
            flush();
        }
        return;
    }
    writeShutDown = true;
    shutdown(fd, SHUT_WR);
}

void RTLSClient::compactBuffers() {
    if (txRawOff == txRaw.size()) {
        txRaw.clear();
        if (txRaw.capacity() > (64u << 10)) { shrink_bytes(txRaw); }
        txRawOff = 0;
        if (sends.empty()) {
            txWritten = 0;
            txEnqueued = 0;
        }
    }
    if (rxRawOff == rxRaw.size()) {
        rxRaw.clear();
        if (rxRaw.capacity() > (64u << 10)) { shrink_bytes(rxRaw); }
        rxRawOff = 0;
    } else if (rxRawOff > (256u << 10)) {
        rxRaw.erase(rxRaw.begin(), rxRaw.begin() + rxRawOff);
        rxRawOff = 0;
    }
    if (rxPlainOff == rxPlain.size()) {
        rxPlain.clear();
        if (rxPlain.capacity() > (64u << 10)) { shrink_bytes(rxPlain); }
        rxPlainOff = 0;
    } else if (rxPlainOff > (256u << 10)) {
        rxPlain.erase(rxPlain.begin(), rxPlain.begin() + rxPlainOff);
        rxPlainOff = 0;
    }
}

void RTLSClient::completeSends(NSError *error, bool onlyWritten) {
    std::deque<SendRequest> done;
    for (auto it = sends.begin(); it != sends.end();) {
        if (error || !onlyWritten || it->end <= txWritten) {
            done.push_back(*it);
            it = sends.erase(it);
        } else {
            ++it;
        }
    }
    for (auto &req : done) {
        if (req.completion) { req.completion(error); }
    }
}

void RTLSClient::drainRead() {
    if (!pendingRead) { return; }
    if (rxPlain.size() == rxPlainOff && phase == Phase::Ready && !rawRead) {
        producePlaintext();
    }
    RTLReadCompletion block = pendingRead;
    NSUInteger maxLength = pendingReadMax;
    size_t available = rxPlain.size() - rxPlainOff;
    if (available > 0) {
        size_t take = std::min<size_t>(available, maxLength);
        if (take == 0) { return; }
        NSData *data = [NSData dataWithBytes:rxPlain.data() + rxPlainOff length:take];
        rxPlainOff += take;
        compactBuffers();
        pendingRead = nil;
        pendingReadMax = 0;
        bool hasPendingRaw = !rawRead && rxRawOff < rxRaw.size();
        bool eof = rxPlain.empty() && !hasPendingRaw && rxEOF;
        updateReadBackpressure();
        block(data, eof, nil);
        return;
    }
    if (failed) {
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, failure);
        return;
    }
    if (rxEOF) {
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, nil);
    }
}


}  // namespace

// ── ObjC 包装 ─────────────────────────────────────────────────────────────

@interface RealityTLSStream () {
    std::shared_ptr<RTLSClient> _impl;
}
@end

@implementation RealityTLSStream

+ (void)setDefaultPhysicalInterfaceProvider:(uint32_t (^ _Nullable)(void))provider {
    os_unfair_lock_lock(&gPhysicalIfLock);
    gPhysicalIfProvider = [provider copy];
    os_unfair_lock_unlock(&gPhysicalIfLock);
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                   publicKey:(NSData *)publicKey
                     shortId:(nullable NSData *)shortId
                        alpn:(nullable NSArray<NSString *> *)alpn {
    // 默认带 X25519MLKEM768 混合 key_share（chrome-133 形态）：当前版 XTLS
    // REALITY 服务端要求 ClientHello 先有混合组才肯走 REALITY 认证路径，
    // 只带 X25519 会被整单拒绝并回落真实站点。老服务端（< Xray 25.5.16）
    // 对混合组不友好时由 Swift 层凭 RTLErrorRealityAuth 回退本入口的 NO 变体。
    return [self initWithHost:host port:port sni:sni publicKey:publicKey
                      shortId:shortId alpn:alpn preferHybridKeyShare:YES];
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                   publicKey:(NSData *)publicKey
                     shortId:(nullable NSData *)shortId
                        alpn:(nullable NSArray<NSString *> *)alpn
        preferHybridKeyShare:(BOOL)preferHybridKeyShare {
    self = [super init];
    if (self) {
        Bytes pk((const uint8_t *)publicKey.bytes,
                 (const uint8_t *)publicKey.bytes + publicKey.length);
        Bytes sid;
        if (shortId.length > 0) {
            sid.assign((const uint8_t *)shortId.bytes,
                       (const uint8_t *)shortId.bytes + shortId.length);
        }
        std::vector<std::string> protos;
        for (NSString *item in alpn) {
            if (item.length > 0 && item.length <= 255) { protos.push_back(item.UTF8String); }
        }
        if (protos.empty()) {
            protos.push_back("h2");
            protos.push_back("http/1.1");
        }
        _impl = std::make_shared<RTLSClient>(host.UTF8String ?: "", port, sni.UTF8String ?: "", pk,
                                             sid, protos);
        if (preferHybridKeyShare) { _impl->enableHybridKeyShare(); }
        auto impl = _impl;
        dispatch_async(impl->queue, ^{ impl->start(); });
    }
    return self;
}

- (instancetype)initWithConnectedFD:(int)connectedFD
                                sni:(nullable NSString *)sni
                          publicKey:(NSData *)publicKey
                            shortId:(nullable NSData *)shortId
                               alpn:(nullable NSArray<NSString *> *)alpn {
    self = [super init];
    if (self) {
        Bytes pk((const uint8_t *)publicKey.bytes,
                 (const uint8_t *)publicKey.bytes + publicKey.length);
        Bytes sid;
        if (shortId.length > 0) {
            sid.assign((const uint8_t *)shortId.bytes,
                       (const uint8_t *)shortId.bytes + shortId.length);
        }
        std::vector<std::string> protos;
        for (NSString *item in alpn) {
            if (item.length > 0 && item.length <= 255) { protos.push_back(item.UTF8String); }
        }
        if (protos.empty()) {
            protos.push_back("h2");
            protos.push_back("http/1.1");
        }
        // host/port 只用于错误信息；建连由调用方完成（fd 已经是连好的字节流）。
        _impl = std::make_shared<RTLSClient>("", 0, sni.UTF8String ?: "", pk, sid, protos);
        // 与直连入口一致默认带混合 key_share；链式路径无法在本层重拨，
        // 老服务端不兼容时由上层整链路重试（本入口无法回退）。
        _impl->enableHybridKeyShare();
        auto impl = _impl;
        dispatch_async(impl->queue, ^{ impl->startWithConnectedFD(connectedFD); });
    }
    return self;
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
             shadowTLSPassword:(NSString *)password
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify {
    self = [super init];
    if (self) {
        std::vector<std::string> protos;
        for (NSString *item in alpn) {
            if (item.length > 0 && item.length <= 255) { protos.push_back(item.UTF8String); }
        }
        if (protos.empty()) {
            protos.push_back("h2");
            protos.push_back("http/1.1");
        }
        _impl = std::make_shared<RTLSClient>(
            host.UTF8String ?: "", port, sni.UTF8String ?: "",
            Bytes(), Bytes(), protos, true, password.UTF8String ?: "",
            skipVerify ? true : false);
        auto impl = _impl;
        dispatch_async(impl->queue, ^{ impl->start(); });
    }
    return self;
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify {
    return [self initWithHost:host port:port sni:sni alpn:alpn
                   skipVerify:skipVerify profile:@"chrome"];
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify
                     profile:(NSString *)profile {
    const bool firefox = [profile.lowercaseString isEqualToString:@"firefox-120"];
    const bool safari = [profile.lowercaseString isEqualToString:@"safari-16"];
    const bool firefox148 = [profile.lowercaseString isEqualToString:@"firefox-148"];
    const bool safari26 = [profile.lowercaseString isEqualToString:@"safari-26"];
    const bool chrome133 = [profile.lowercaseString isEqualToString:@"chrome-133"];
    const bool chrome = [profile.lowercaseString isEqualToString:@"chrome"];
    if (!firefox && !firefox148 && !safari && !safari26 && !chrome133 && !chrome) {
        return nil;
    }
    self = [super init];
    if (self) {
        std::vector<std::string> protos;
        for (NSString *item in alpn) {
            if (item.length > 0 && item.length <= 255) { protos.push_back(item.UTF8String); }
        }
        if (protos.empty()) {
            protos.push_back("h2");
            protos.push_back("http/1.1");
        }
        // plain TLS 1.3 路径（无密码 = 随机 session_id、普通证书校验）；
        // 按 profile 选 Chrome 120 或 Firefox 120 的 ClientHello 形态，
        // 握手后都继续走 TLS 记录层。
        _impl = std::make_shared<RTLSClient>(
            host.UTF8String ?: "", port, sni.UTF8String ?: "",
            Bytes(), Bytes(), protos, true, "", skipVerify ? true : false);
        if (firefox) { _impl->enableFirefoxProfile(); }
        else if (firefox148) { _impl->enableFirefox148Profile(); }
        else if (safari) { _impl->enableSafariProfile(); }
        else if (safari26) { _impl->enableSafari26Profile(); }
        else if (chrome133) { _impl->enableChrome133Profile(); }
        else { _impl->enableChromeProfile(); }
        auto impl = _impl;
        dispatch_async(impl->queue, ^{ impl->start(); });
    }
    return self;
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
                  skipVerify:(BOOL)skipVerify
      restlsSessionIdProvider:(NSData * (^)(NSData *, NSData *))sessionIdProvider
    restlsFirstRecordMaskProvider:(NSData * (^)(NSData *))maskProvider
        restlsClientFinishedObserver:(void (^)(NSData *))finishedObserver {
    self = [super init];
    if (self) {
        std::vector<std::string> protos;
        for (NSString *item in alpn) {
            if (item.length > 0 && item.length <= 255) { protos.push_back(item.UTF8String); }
        }
        if (protos.empty()) {
            protos.push_back("h2");
            protos.push_back("http/1.1");
        }
        _impl = std::make_shared<RTLSClient>(
            host.UTF8String ?: "", port, sni.UTF8String ?: "",
            Bytes(), Bytes(), protos, true, "", skipVerify ? true : false);
        // 配置错误（回调缺失）明确失败；不启动握手，whenReady/failureHandler
        // 会拿到这条错误。
        if (sessionIdProvider == nil || maskProvider == nil || finishedObserver == nil) {
            auto impl = _impl;
            RTLErrorCode code = RTLErrorConfig;
            dispatch_async(impl->queue, ^{
                impl->fail(code, @"Restls 初始化缺少必须的回调");
            });
            return self;
        }
        _impl->enableRestls(sessionIdProvider, maskProvider, finishedObserver);
        auto impl = _impl;
        dispatch_async(impl->queue, ^{ impl->start(); });
    }
    return self;
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSArray<NSString *> *)alpn
      jlsClientHelloRandomProvider:(NSData * _Nullable (^)(NSData *))randomProvider
        jlsServerHelloAuthenticator:(BOOL (^)(NSData *))serverHelloAuthenticator {
    self = [super init];
    if (self) {
        std::vector<std::string> protos;
        for (NSString *item in alpn) {
            if (item.length > 0 && item.length <= 255) { protos.push_back(item.UTF8String); }
        }
        if (protos.empty()) {
            protos.push_back("h2");
            protos.push_back("http/1.1");
        }
        // JLS 的 TLS 握手走 plain 模式（自建 ClientHello、跳过真实站点证书
        // 校验的既有路径），再由 enableJLS 打开 JLS 专属的两处回调。
        _impl = std::make_shared<RTLSClient>(
            host.UTF8String ?: "", port, sni.UTF8String ?: "",
            Bytes(), Bytes(), protos, true, "", false);
        if (randomProvider == nil || serverHelloAuthenticator == nil) {
            auto impl = _impl;
            dispatch_async(impl->queue, ^{
                impl->fail(RTLErrorConfig, @"JLS 初始化缺少必须的回调");
            });
            return self;
        }
        _impl->enableJLS(randomProvider, serverHelloAuthenticator);
        auto impl = _impl;
        dispatch_async(impl->queue, ^{ impl->start(); });
    }
    return self;
}

- (NSData *)plainHandshakeReceivedBytes {
    auto impl = _impl;
    if (!impl) { return nil; }
    __block NSData *value = nil;
    void (^work)(void) = ^{
        if (!impl->plainHandshakeReceived.empty()) {
            value = [NSData dataWithBytes:impl->plainHandshakeReceived.data()
                                   length:impl->plainHandshakeReceived.size()];
        }
    };
    if (impl->onQueue()) { work(); } else { dispatch_sync(impl->queue, work); }
    return value;
}

- (NSData *)shadowHandshakeHMACInput {
    auto impl = _impl;
    if (!impl) { return nil; }
    __block NSData *value = nil;
    void (^work)(void) = ^{
        if (!impl->shadowHMACInput.empty()) {
            value = [NSData dataWithBytes:impl->shadowHMACInput.data()
                                   length:impl->shadowHMACInput.size()];
        }
    };
    if (impl->onQueue()) { work(); } else { dispatch_sync(impl->queue, work); }
    return value;
}

- (nullable NSData *)decryptServerAppRecord:(NSData *)record innerType:(uint8_t *)innerType {
    auto impl = _impl;
    if (!impl || record.length < 5) { return nil; }
    const uint8_t *raw = (const uint8_t *)record.bytes;
    size_t totalLen = record.length;
    uint16_t payloadLen = get16(raw + 3);
    if (totalLen != (size_t)5 + payloadLen) { return nil; }
    __block NSData *result = nil;
    __block uint8_t outType = 0;
    void (^work)(void) = ^{
        if (!impl->serverApp.valid) { return; }
        Bytes plain;
        if (!aead_open(aead_for(impl->suite), impl->serverApp.key, impl->serverApp.iv,
                       impl->serverApp.seq, raw, 5, raw + 5, payloadLen, plain)) {
            return;
        }
        impl->serverApp.seq++;
        size_t end = plain.size();
        while (end > 0 && plain[end - 1] == 0) { end--; }
        if (end == 0) { return; }
        outType = plain[end - 1];
        result = [NSData dataWithBytes:plain.data() length:end - 1];
    };
    if (impl->onQueue()) { work(); } else { dispatch_sync(impl->queue, work); }
    if (result && innerType) { *innerType = outType; }
    return result;
}

- (NSData *)serverRandom {
    auto impl = _impl;
    if (!impl) { return nil; }
    __block NSData *value = nil;
    void (^work)(void) = ^{
        if (!impl->serverRandom.empty()) {
            value = [NSData dataWithBytes:impl->serverRandom.data()
                                   length:impl->serverRandom.size()];
        }
    };
    if (impl->onQueue()) { work(); } else { dispatch_sync(impl->queue, work); }
    return value;
}

- (BOOL)ready {
    auto impl = _impl;
    if (!impl) { return NO; }
    if (impl->onQueue()) { return impl->ready; }
    __block BOOL value = NO;
    dispatch_sync(impl->queue, ^{ value = impl->ready; });
    return value;
}

- (NSString *)negotiatedALPN {
    auto impl = _impl;
    if (!impl) { return @""; }
    if (impl->onQueue()) {
        return [NSString stringWithUTF8String:impl->negotiatedALPN.c_str()] ?: @"";
    }
    __block NSString *value = @"";
    dispatch_sync(impl->queue, ^{
        value = [NSString stringWithUTF8String:impl->negotiatedALPN.c_str()] ?: @"";
    });
    return value;
}

- (void)sendBytes:(NSData *)data completion:(RTLCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(RTLError(RTLErrorCanceled, @"连接已释放"));
        return;
    }
    Bytes copy((const uint8_t *)data.bytes, (const uint8_t *)data.bytes + data.length);
    dispatch_async(impl->queue, ^{
        if (impl->failed || impl->shuttingDown) {
            completion(impl->failure ?: RTLError(RTLErrorConnectionClosed, @"连接已关闭"));
            return;
        }
        if (!impl->ready) {
            impl->pendingPayloads.push_back({std::move(copy), completion});
            return;
        }
        impl->appendPayload(copy, completion);
        if (impl->failed) { return; }
        impl->flush();
    });
}

- (void)whenReady:(RTLCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(RTLError(RTLErrorCanceled, @"连接已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        if (impl->failed) {
            completion(impl->failure ?: RTLError(RTLErrorConnectionClosed, @"连接已关闭"));
            return;
        }
        if (impl->shuttingDown) {
            completion(RTLError(RTLErrorCanceled, @"连接已取消"));
            return;
        }
        if (impl->ready) {
            completion(nil);
            return;
        }
        impl->readyCompletions.push_back(completion);
    });
}

- (void)receiveMaximumLength:(NSUInteger)length completion:(RTLReadCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, YES, RTLError(RTLErrorCanceled, @"连接已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        if (impl->pendingRead) {
            completion(nil, YES, RTLError(RTLErrorProtocol, @"另一个 receive 还在途"));
            return;
        }
        if (impl->failed) {
            completion(nil, YES, impl->failure ?: RTLError(RTLErrorConnectionClosed, @"连接已关闭"));
            return;
        }
        if (impl->shuttingDown) {
            completion(nil, YES, RTLError(RTLErrorCanceled, @"连接已取消"));
            return;
        }
        impl->pendingRead = completion;
        impl->pendingReadMax = length;
        impl->drainRead();
    });
}

- (void)finishSend {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{
        if (impl->failed || impl->shuttingDown) { return; }
        impl->pendingFinishSend = true;
        impl->flush();
        impl->maybeFinishSend();
    });
}

- (void)cancel {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{ impl->cancel(); });
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{ impl->failureHandler = failureHandler; });
}

- (NSData *)switchToRawReadAndTakeLeftover {
    auto impl = _impl;
    if (!impl) { return [NSData data]; }
    __block NSData *result = [NSData data];
    void (^work)(void) = ^{
        NSMutableData *leftover = [NSMutableData data];
        if (impl->rxPlainOff < impl->rxPlain.size()) {
            [leftover appendBytes:impl->rxPlain.data() + impl->rxPlainOff
                           length:impl->rxPlain.size() - impl->rxPlainOff];
            impl->rxPlain.clear();
            impl->rxPlainOff = 0;
        }
        if (impl->rxRawOff < impl->rxRaw.size()) {
            [leftover appendBytes:impl->rxRaw.data() + impl->rxRawOff
                           length:impl->rxRaw.size() - impl->rxRawOff];
            impl->rxRaw.clear();
            impl->rxRawOff = 0;
        }
        if (impl->shadowSocketRawOff < impl->shadowSocketRaw.size()) {
            [leftover appendBytes:impl->shadowSocketRaw.data() + impl->shadowSocketRawOff
                           length:impl->shadowSocketRaw.size() - impl->shadowSocketRawOff];
            impl->shadowSocketRaw.clear();
            impl->shadowSocketRawOff = 0;
        }
        impl->rawRead = true;
        result = [leftover copy];
    };
    if (impl->onQueue()) {
        work();
    } else {
        dispatch_sync(impl->queue, work);
    }
    return result;
}

- (void)switchToRawWrite {
    auto impl = _impl;
    if (!impl) { return; }
    void (^work)(void) = ^{ impl->rawWrite = true; };
    if (impl->onQueue()) {
        work();
    } else {
        dispatch_sync(impl->queue, work);
    }
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (impl) {
        dispatch_async(impl->queue, ^{ impl->cancel(); });
    }
}

@end
