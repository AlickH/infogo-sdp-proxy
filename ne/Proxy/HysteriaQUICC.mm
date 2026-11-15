// Hysteria2 / Hysteria v1 原生客户端：ngtcp2 QUIC + nghttp3（仅 HY2 认证）
// + BoringSSL TLS1.3。协议事实以上游源码为准：
//
//   Hysteria2（apernet/hysteria core/v2）：
//     - 认证是 HTTP/3 POST https://hysteria/auth。请求头：
//         :method=POST  :scheme=https  :authority=hysteria  :path=/auth
//         Hysteria-Auth: <auth>
//         Hysteria-CC-RX: <客户端下行 bytes/s>（0 = 让服务端自选）
//         Hysteria-Padding: <256..2047 随机字母数字>
//       响应 233 = 成功，Hysteria-UDP: true/false，Hysteria-CC-RX: 服务端下行上限。
//     - TCP 流：QUIC varint 0x401 + varint(addrLen) + "host:port" +
//       varint(paddingLen) + padding；服务端回 status(1) + varint(msgLen) +
//       msg + varint(paddingLen) + padding，之后是裸字节。
//     - UDP：QUIC DATAGRAM。udpMessage =
//         u32 sessionID | u16 packetID | u8 fragID | u8 fragCount |
//         varint(addrLen) | addr("host:port") | data
//       超过 1200 字节按 fragID/fragCount 分片；sessionID 由客户端分配。
//     - 混淆 salamander：out = salt(8) || (payload XOR BLAKE2b256(PSK||salt))。
//       gecko 在 salamander 之上把 QUIC 长头包（首字节 bit7=1）拆成 2..8 片，
//       每片加 5 字节头 + 随机 padding，使最终 UDP 包落在 [min,max]。
//     - 端口跳跃：定时新建本地 UDP 端口、切换目标端口，然后用
//       ngtcp2_conn_initiate_immediate_migration 做 QUIC 连接迁移。
//
//   Hysteria v1（apernet/hysteria app/v1.3.5，core/cs/protocol.go）：
//     - 控制流（客户端开的第一条双向流）：
//         u8 version=3 | u64 sendBPS | u64 recvBPS | u16 authLen | auth
//         ← u8 ok | u64 sendBPS | u64 recvBPS | u16 msgLen | msg
//     - TCP：新开一条双向流，写 clientRequest{u8 UDP=0, u16 hostLen, host,
//       u16 port}，读 serverResponse{u8 ok, u32 udpSessionID, u16 msgLen, msg}；
//       之后裸字节。fast-open 时首个 Read 才等响应。
//     - UDP：新开双向流写 {1,0,0,0,0}，读 serverResponse 拿 sessionID；
//       载荷走 DATAGRAM，udpMessage =
//         u32 sessionID | u16 hostLen | host | u16 port | u16 msgID |
//         u8 fragID | u8 fragCount | u16 dataLen | data
//     - 混淆（core/pktconns/obfs、core/pktconns/wechat）：
//         XPlus（obfs 密码）：out = salt(16) || (payload XOR
//           SHA256(PSK||salt))；
//         wechat / wechat-video（protocol）：13 字节视频通话头
//           a1 08 | u32 sn | 00 10 11 18 30 22 30，配 obfs 密码时头之后
//           再做 XPlus。
//     - 端口跳跃（core/pktconns/udp/hop.go）：ports 列表来自 config
//       （逗号/连字符范围），默认 hop-interval 10 秒；每次跳跃新建本地
//       UDP 端口并随机换一个服务端端口，再用 ngtcp2 immediate migration
//       迁移 QUIC 连接。
//
// ── 已知边界（明确实现/不实现）──────────────────────────────────────────
//
// * Brutal 拥塞控制：ngtcp2 只提供 Reno/CUBIC/BBR v2，没有 Brutal。HY2 的
//   下行由服务端按 Hysteria-CC-RX 用 Brutal 发送，本端只需及时 ACK；上行
//   用 BBR v2。配置里的 up 值不做发送端 Brutal 限速（HQLog 会记录）。
// * HY2 的 salamander/gecko 与端口跳跃、v1 的 XPlus/wechat 与端口跳跃均已
//   实现。v1 的 faketcp 在官方 macOS 构建里不存在（tcp_stub.go 对 !linux
//   返回 not supported），Swift 层明确报错。
//
// 线程：所有 ngtcp2/nghttp3 调用都在内部串行队列。ObjC 方法可从任意线程
// 调用；回调（completion / failureHandler）在该队列执行。
// `receiveWithAddress:` 是阻塞调用，不能从回调里调用。

#import "HysteriaQUICC.h"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <nghttp3/nghttp3.h>

#include <openssl/blake2.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#import <Security/Security.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

NSErrorDomain const HQErrorDomain = @"HQErrorDomain";

static NSError *HQError(HQErrorCode code, NSString *message) {
    return [NSError errorWithDomain:HQErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"hysteria"}];
}

static NSError *HQErrorF(HQErrorCode code, NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    return HQError(code, message);
}

static void HQLog(NSString *format, ...) {
    static const BOOL enabled = getenv("HQ_DEBUG") != nullptr;
    if (!enabled) { return; }
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"[hysteria] %@", message);
}

static uint64_t hq_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static bool hq_is_ip_literal(const std::string &host) {
    struct in_addr v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

/// BoringSSL 的 `SSL_CTX_set_default_verify_paths` 在 macOS 上只读
/// `/etc/ssl/cert.pem`（通常不存在）和 SSL_CERT_FILE，不会用系统钥匙串。
/// Hysteria 节点绝大多数用的是公共 CA 证书，skip-cert-verify=false 时必须
/// 把系统锚点装进 X509_STORE，否则所有正常节点都会握手失败。
static void hq_load_system_roots(SSL_CTX *ctx) {
    CFArrayRef anchors = nullptr;
    if (SecTrustCopyAnchorCertificates(&anchors) != errSecSuccess || !anchors) {
        HQLog(@"无法读取系统根证书");
        return;
    }
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    CFIndex count = CFArrayGetCount(anchors);
    for (CFIndex i = 0; i < count; i++) {
        SecCertificateRef cert =
            (SecCertificateRef)CFArrayGetValueAtIndex(anchors, i);
        CFDataRef der = SecCertificateCopyData(cert);
        if (!der) { continue; }
        const uint8_t *p = CFDataGetBytePtr(der);
        X509 *x509 = d2i_X509(nullptr, &p, CFDataGetLength(der));
        if (x509) {
            X509_STORE_add_cert(store, x509);
            X509_free(x509);
        }
        CFRelease(der);
    }
    CFRelease(anchors);
    HQLog(@"已装载 %ld 个系统根证书", (long)count);
}

// ── QUIC varint（RFC 9000 §16）────────────────────────────────────────────

static size_t hq_varint_len(uint64_t value) {
    if (value < 0x40ull) { return 1; }
    if (value < 0x4000ull) { return 2; }
    if (value < 0x40000000ull) { return 4; }
    return 8;
}

static void hq_varint_put(std::vector<uint8_t> &out, uint64_t value) {
    if (value < 0x40ull) {
        out.push_back((uint8_t)value);
    } else if (value < 0x4000ull) {
        out.push_back((uint8_t)(0x40 | (value >> 8)));
        out.push_back((uint8_t)(value & 0xff));
    } else if (value < 0x40000000ull) {
        out.push_back((uint8_t)(0x80 | (value >> 24)));
        out.push_back((uint8_t)((value >> 16) & 0xff));
        out.push_back((uint8_t)((value >> 8) & 0xff));
        out.push_back((uint8_t)(value & 0xff));
    } else {
        out.push_back((uint8_t)(0xc0 | ((value >> 56) & 0x3f)));
        for (int shift = 48; shift >= 0; shift -= 8) {
            out.push_back((uint8_t)((value >> shift) & 0xff));
        }
    }
}

static bool hq_varint_read(const uint8_t *data, size_t len,
                           uint64_t *value, size_t *consumed) {
    if (len < 1) { return false; }
    size_t n = (size_t)1 << (data[0] >> 6);
    if (len < n) { return false; }
    uint64_t v = (uint64_t)(data[0] & 0x3f);
    for (size_t i = 1; i < n; i++) { v = (v << 8) | data[i]; }
    *value = v;
    *consumed = n;
    return true;
}

// ── 小工具 ────────────────────────────────────────────────────────────────

static void hq_random(uint8_t *out, size_t len) {
    if (len == 0) { return; }
    if (RAND_bytes(out, (int)len) != 1) {
        // 随机数失败没有安全的替代；直接崩溃比发可预测字节好。
        abort();
    }
}

static uint32_t hq_random_uint32(void) {
    uint32_t value = 0;
    hq_random((uint8_t *)&value, sizeof(value));
    return value;
}

static std::string hq_random_padding(int minimum, int maximum) {
    static const char *chars =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (maximum <= minimum) { maximum = minimum + 1; }
    int length = minimum + (int)(hq_random_uint32() % (uint32_t)(maximum - minimum));
    std::string out;
    out.reserve((size_t)length);
    for (int i = 0; i < length; i++) {
        out.push_back(chars[hq_random_uint32() % 62]);
    }
    return out;
}

static std::string hq_join_host_port(const std::string &host, uint16_t port) {
    bool v6 = host.find(':') != std::string::npos;
    std::string out = v6 ? "[" + host + "]" : host;
    out += ":";
    out += std::to_string((unsigned)port);
    return out;
}

static void hq_put_u16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back((uint8_t)(value >> 8));
    out.push_back((uint8_t)(value & 0xff));
}

static uint16_t hq_read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t hq_read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void hq_set_sockaddr_port(sockaddr_storage &addr, uint16_t port) {
    if (addr.ss_family == AF_INET) {
        ((struct sockaddr_in *)&addr)->sin_port = htons(port);
    } else if (addr.ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)&addr)->sin6_port = htons(port);
    }
}

// ── 混淆 ──────────────────────────────────────────────────────────────────

struct HQObfs {
    /// Salamander/Gecko 是 HY2 的混淆；XPlus/WeChat 是 v1 的
    /// （core/pktconns/obfs、core/pktconns/wechat）。
    enum class Kind { None, Salamander, Gecko, XPlus, WeChat };
    Kind kind = Kind::None;
    std::vector<uint8_t> psk;
    int minPacket = 512;
    int maxPacket = 1200;
    uint8_t nextMessageID = 0;
    /// wechat 头的 32 位序号：随机起点，每个包 +1（v1 源码 sn 从
    /// rand.Uint32()&0xFFFF 开始，按包自增）。
    uint32_t wechatSN = 0;

    struct GeoEntry {
        std::vector<std::vector<uint8_t>> chunks;
        std::vector<bool> received;
        int count = 0;
        uint8_t total = 0;
        uint64_t deadline = 0;
    };
    std::map<uint8_t, GeoEntry> geoEntries;

    void configure(Kind value, const std::string &password,
                   int minPkt, int maxPkt) {
        kind = value;
        psk.assign(password.begin(), password.end());
        if (minPkt <= 0) { minPkt = 512; }
        if (maxPkt <= 0) { maxPkt = 1200; }
        minPacket = minPkt;
        maxPacket = maxPkt;
        if (kind == Kind::WeChat) {
            wechatSN = hq_random_uint32() & 0xFFFF;
        }
    }

    /// v1 XPlus：out = salt(16) || (payload XOR SHA256(PSK || salt))。
    /// 每个包一份新 salt，密钥按 32 字节周期重复。
    std::vector<uint8_t> xplusWrap(const uint8_t *data, size_t len) const {
        std::vector<uint8_t> out(len + 16);
        hq_random(out.data(), 16);
        std::vector<uint8_t> keyInput(psk);
        keyInput.insert(keyInput.end(), out.begin(), out.begin() + 16);
        uint8_t key[SHA256_DIGEST_LENGTH];
        SHA256(keyInput.data(), keyInput.size(), key);
        for (size_t i = 0; i < len; i++) {
            out[16 + i] = data[i] ^ key[i % SHA256_DIGEST_LENGTH];
        }
        return out;
    }

    bool xplusUnwrap(const uint8_t *data, size_t len,
                     std::vector<uint8_t> &out) const {
        if (len <= 16) { return false; }
        std::vector<uint8_t> keyInput(psk);
        keyInput.insert(keyInput.end(), data, data + 16);
        uint8_t key[SHA256_DIGEST_LENGTH];
        SHA256(keyInput.data(), keyInput.size(), key);
        out.resize(len - 16);
        for (size_t i = 16; i < len; i++) {
            out[i - 16] = data[i] ^ key[(i - 16) % SHA256_DIGEST_LENGTH];
        }
        return true;
    }

    /// v1 wechat：13 字节视频通话头 + 可选 XPlus。
    /// 头 = a1 08 | u32 sn(大端) | 00 10 11 18 30 22 30。
    std::vector<uint8_t> wechatWrap(const uint8_t *data, size_t len) {
        std::vector<uint8_t> out(13);
        out[0] = 0xa1;
        out[1] = 0x08;
        uint32_t sn = wechatSN++;
        out[2] = (uint8_t)(sn >> 24);
        out[3] = (uint8_t)(sn >> 16);
        out[4] = (uint8_t)(sn >> 8);
        out[5] = (uint8_t)sn;
        out[6] = 0x00;
        out[7] = 0x10;
        out[8] = 0x11;
        out[9] = 0x18;
        out[10] = 0x30;
        out[11] = 0x22;
        out[12] = 0x30;
        if (psk.empty()) {
            out.insert(out.end(), data, data + len);
        } else {
            auto body = xplusWrap(data, len);
            out.insert(out.end(), body.begin(), body.end());
        }
        return out;
    }

    bool wechatUnwrap(const uint8_t *data, size_t len,
                      std::vector<uint8_t> &out) const {
        /// 服务端丢弃 <= 13 字节的包（wechat/obfs.go ReadFrom）。
        if (len <= 13) { return false; }
        if (psk.empty()) {
            out.assign(data + 13, data + len);
            return true;
        }
        return xplusUnwrap(data + 13, len - 13, out);
    }

    std::vector<uint8_t> salamanderWrap(const uint8_t *data, size_t len) const {
        std::vector<uint8_t> out(len + 8);
        hq_random(out.data(), 8);
        std::vector<uint8_t> keyInput(psk);
        keyInput.insert(keyInput.end(), out.begin(), out.begin() + 8);
        uint8_t key[32];
        BLAKE2B256(keyInput.data(), keyInput.size(), key);
        for (size_t i = 0; i < len; i++) {
            out[8 + i] = data[i] ^ key[i % 32];
        }
        return out;
    }

    bool salamanderUnwrap(const uint8_t *data, size_t len,
                          std::vector<uint8_t> &out) const {
        if (len <= 8) { return false; }
        std::vector<uint8_t> keyInput(psk);
        keyInput.insert(keyInput.end(), data, data + 8);
        uint8_t key[32];
        BLAKE2B256(keyInput.data(), keyInput.size(), key);
        out.resize(len - 8);
        for (size_t i = 8; i < len; i++) {
            out[i - 8] = data[i] ^ key[(i - 8) % 32];
        }
        return true;
    }

    void wrapOutgoing(const uint8_t *data, size_t len,
                      std::vector<std::vector<uint8_t>> &packets) {
        if (kind == Kind::None || len == 0) {
            packets.emplace_back(data, data + len);
            return;
        }
        if (kind == Kind::XPlus) {
            packets.push_back(xplusWrap(data, len));
            return;
        }
        if (kind == Kind::WeChat) {
            packets.push_back(wechatWrap(data, len));
            return;
        }
        if (kind == Kind::Salamander || (data[0] & 0x80) == 0) {
            packets.push_back(salamanderWrap(data, len));
            return;
        }
        // gecko：QUIC 长头包随机分片并 padding。
        int chunks = 2 + (int)(hq_random_uint32() % 7);   // 2..8
        size_t chunkSize = len / (size_t)chunks;
        uint8_t msgID = nextMessageID++;
        for (int i = 0; i < chunks; i++) {
            size_t start = (size_t)i * chunkSize;
            size_t end = (i == chunks - 1) ? len : start + chunkSize;
            if (start > len) { start = len; }
            if (end > len) { end = len; }
            size_t chunkLen = end > start ? end - start : 0;
            size_t base = 8 + 5 + chunkLen;
            uint16_t padLen = 0;
            if (base <= (size_t)maxPacket) {
                int lo = std::max(minPacket, (int)base);
                if (lo <= maxPacket) {
                    padLen = (uint16_t)((lo - (int)base) +
                                        (int)(hq_random_uint32() %
                                              (uint32_t)(maxPacket - lo + 1)));
                }
            }
            std::vector<uint8_t> frame(5 + padLen + chunkLen);
            frame[0] = 0x80;
            frame[1] = msgID;
            frame[2] = (uint8_t)((uint8_t)i << 4) | (uint8_t)(chunks & 0x0f);
            frame[3] = (uint8_t)(padLen >> 8);
            frame[4] = (uint8_t)(padLen & 0xff);
            if (padLen > 0) { hq_random(frame.data() + 5, padLen); }
            if (chunkLen > 0) {
                memcpy(frame.data() + 5 + padLen, data + start, chunkLen);
            }
            packets.push_back(salamanderWrap(frame.data(), frame.size()));
        }
    }

    /// 返回 true 表示 out 里有一个完整的 QUIC 包（gecko 分片会先攒着）。
    bool unwrapIncoming(const uint8_t *data, size_t len,
                        std::vector<uint8_t> &out) {
        if (kind == Kind::None) {
            out.assign(data, data + len);
            return true;
        }
        if (kind == Kind::XPlus) {
            return xplusUnwrap(data, len, out);
        }
        if (kind == Kind::WeChat) {
            return wechatUnwrap(data, len, out);
        }
        std::vector<uint8_t> plain;
        if (!salamanderUnwrap(data, len, plain) || plain.empty()) {
            return false;
        }
        if (kind == Kind::Salamander || (plain[0] & 0x80) == 0) {
            out.swap(plain);
            return true;
        }
        if (plain.size() < 5) { return false; }
        uint8_t msgID = plain[1];
        uint8_t chunkIdx = (uint8_t)(plain[2] >> 4);
        uint8_t total = (uint8_t)(plain[2] & 0x0f);
        uint16_t padLen = hq_read_u16(plain.data() + 3);
        if (total < 2 || total > 8 || chunkIdx >= total) { return false; }
        if ((size_t)5 + padLen > plain.size()) { return false; }
        const uint8_t *payload = plain.data() + 5 + padLen;
        size_t payloadLen = plain.size() - 5 - padLen;

        uint64_t now = hq_now();
        for (auto it = geoEntries.begin(); it != geoEntries.end();) {
            if (it->second.deadline < now) { it = geoEntries.erase(it); }
            else { ++it; }
        }
        auto it = geoEntries.find(msgID);
        if (it == geoEntries.end()) {
            if (geoEntries.size() >= 64) { geoEntries.erase(geoEntries.begin()); }
            GeoEntry entry;
            entry.chunks.resize(total);
            entry.received.assign(total, false);
            entry.total = total;
            entry.deadline = now + 8 * 1000000000ull;
            it = geoEntries.emplace(msgID, std::move(entry)).first;
        } else if (it->second.total != total) {
            geoEntries.erase(it);
            return false;
        }
        GeoEntry &entry = it->second;
        if (entry.received[chunkIdx]) { return false; }
        entry.chunks[chunkIdx].assign(payload, payload + payloadLen);
        entry.received[chunkIdx] = true;
        entry.count++;
        if (entry.count < (int)entry.total) { return false; }
        size_t totalLen = 0;
        for (auto &chunk : entry.chunks) { totalLen += chunk.size(); }
        out.clear();
        out.reserve(totalLen);
        for (auto &chunk : entry.chunks) {
            out.insert(out.end(), chunk.begin(), chunk.end());
        }
        geoEntries.erase(it);
        return true;
    }
};

// ── UDP 分片重组 ──────────────────────────────────────────────────────────

struct HQDefragger {
    uint16_t messageID = 0;
    uint8_t total = 0;
    bool active = false;
    std::vector<std::vector<uint8_t>> chunks;
    std::vector<bool> received;
    int count = 0;

    bool feed(uint16_t id, uint8_t fragID, uint8_t fragCount,
              const uint8_t *data, size_t len, std::vector<uint8_t> &out) {
        if (fragCount <= 1) {
            out.assign(data, data + len);
            return true;
        }
        if (fragID >= fragCount) { return false; }
        if (!active || id != messageID || total != fragCount) {
            active = true;
            messageID = id;
            total = fragCount;
            chunks.assign(total, {});
            received.assign(total, false);
            count = 0;
        }
        if (received[fragID]) { return false; }
        chunks[fragID].assign(data, data + len);
        received[fragID] = true;
        count++;
        if (count < (int)total) { return false; }
        size_t totalLen = 0;
        for (auto &chunk : chunks) { totalLen += chunk.size(); }
        out.clear();
        out.reserve(totalLen);
        for (auto &chunk : chunks) { out.insert(out.end(), chunk.begin(), chunk.end()); }
        active = false;
        total = 0;
        chunks.clear();
        received.clear();
        count = 0;
        return true;
    }
};

// ── 结构定义 ──────────────────────────────────────────────────────────────

class HQClientImpl;
struct HQStreamImpl;
struct HQUDPSessionImpl;

namespace {

struct TxChunk {
    uint8_t *data = nullptr;
    size_t len = 0;
    uint64_t start = 0;
};

struct SendRequest {
    uint64_t end = 0;
    HQCompletion completion = nil;
};

struct HQUDPMessage {
    std::string address;
    std::vector<uint8_t> data;
};

}  // namespace

enum class HQProto { Hy2, Hy1 };
enum class HQStreamRole { Data, Control, UDPAssociate };

struct HQStreamImpl : std::enable_shared_from_this<HQStreamImpl> {
    std::weak_ptr<HQClientImpl> clientWeak;
    int64_t id = -1;
    HQStreamRole role = HQStreamRole::Data;

    bool detached = false;
    bool closed = false;
    bool finRequested = false;
    bool finSent = false;

    std::deque<TxChunk> chunks;
    uint64_t txLen = 0;
    uint64_t txWritten = 0;
    std::vector<SendRequest> sends;

    std::vector<uint8_t> rx;
    size_t rxStart = 0;
    bool rxEof = false;
    bool rxFailed = false;
    NSError *rxError = nil;

    HQReadCompletion pendingRead = nil;
    NSUInteger pendingReadMax = 0;
    HQCompletion failureHandler = nil;

    void (^openCompletion)(HQStream * _Nullable, NSError * _Nullable) = nil;
    bool openCompleted = false;
    bool fastOpen = false;
    bool responseParsed = false;

    uint32_t udpSessionID = 0;

    ~HQStreamImpl();

    size_t rxAvailable() const { return rx.size() - rxStart; }
    void compactRx();
    bool appendTx(const uint8_t *data, size_t len);
    void queueSend(NSData *data, HQCompletion completion);
    void completeSends(NSError *error, bool onlyWritten);
    void dropPendingRead(NSError *error);
    void drainRead();
    void deliverFailure(NSError *error);
};

struct HQUDPSessionImpl : std::enable_shared_from_this<HQUDPSessionImpl> {
    std::weak_ptr<HQClientImpl> clientWeak;
    HQProto proto = HQProto::Hy2;
    uint32_t sessionID = 0;
    int64_t associateStreamID = -1;

    std::mutex mutex;
    std::condition_variable condition;
    bool closed = false;
    std::deque<HQUDPMessage> queue;
    HQDefragger defragger;

    void enqueue(std::vector<uint8_t> data, std::string address);
    bool receive(std::vector<uint8_t> &data, std::string &address);
    void closeFromClient();
    void close();
};

@interface HQStream () {
    std::shared_ptr<HQStreamImpl> _impl;
    HQCompletion _failureHandler;
}
- (instancetype)initWithImpl:(std::shared_ptr<HQStreamImpl>)impl;
@end

@interface Hysteria2UDPSession () {
    std::shared_ptr<HQUDPSessionImpl> _impl;
}
- (instancetype)initWithImpl:(std::shared_ptr<HQUDPSessionImpl>)impl;
@end

@interface Hysteria1UDPSession () {
    std::shared_ptr<HQUDPSessionImpl> _impl;
}
- (instancetype)initWithImpl:(std::shared_ptr<HQUDPSessionImpl>)impl;
@end

// ── HQClientImpl ──────────────────────────────────────────────────────────

class HQClientImpl : public std::enable_shared_from_this<HQClientImpl> {
public:
    HQProto proto = HQProto::Hy2;

    std::string host;
    uint16_t port = 0;
    std::string sni;
    bool insecure = false;
    std::string auth;
    std::vector<uint8_t> authBytes;
    uint64_t downBps = 0;
    uint64_t upBps = 0;
    std::vector<std::string> alpn;
    bool fastOpen = false;
    bool disableMTU = false;

    HQObfs obfs;
    std::vector<uint16_t> hopPorts;
    double hopSeconds = 0;
    uint16_t currentPort = 0;

    dispatch_queue_t queue = nullptr;
    int fd = -1;
    ngtcp2_conn *conn = nullptr;
    SSL_CTX *sslCtx = nullptr;
    SSL *ssl = nullptr;
    nghttp3_conn *h3 = nullptr;
    ngtcp2_crypto_conn_ref connRef = {};
    struct sockaddr_storage localAddr = {};
    struct sockaddr_storage remoteAddr = {};
    socklen_t localAddrLen = 0;
    socklen_t remoteAddrLen = 0;
    ngtcp2_path path = {};

    dispatch_source_t readSource = nullptr;
    /// v1 端口跳跃时上一跳的 socket 会保留一个跳跃周期，用来接收服务端
    /// 在它认识到新地址之前发往旧端口的包（v1 hop.go 的 prevConn）。
    dispatch_source_t prevReadSource = nullptr;
    int prevFD = -1;
    dispatch_source_t timer = nullptr;
    dispatch_source_t hopTimer = nullptr;

    bool started = false;
    bool handshakeDone = false;
    bool handshakeConfirmed = false;
    bool ready = false;
    bool failed = false;
    bool shuttingDown = false;
    bool h3Ready = false;
    bool authSubmitted = false;
    bool authSucceededPending = false;
    bool authComplete = false;
    bool canSendDatagrams = false;
    bool authUDP = false;
    uint64_t authRx = 0;
    int authStatus = 0;
    int authFailureStatus = 0;
    int64_t authStreamID = -1;
    std::string authPadding;
    std::string authUDPValue;
    std::string authRxValue;

    NSError *failure = nil;
    NSError *callbackFailure = nil;
    std::atomic<bool> dead{false};
    std::atomic<bool> udpEnabledFlag{false};

    std::vector<HQCompletion> connectCompletions;
    bool connectCompleted = false;

    std::unordered_map<int64_t, std::shared_ptr<HQStreamImpl>> streams;
    std::vector<int64_t> closedStreamIDs;

    struct StreamRequest {
        std::string host;
        uint16_t port = 0;
        void (^completion)(HQStream * _Nullable, NSError * _Nullable) = nil;
    };
    std::vector<StreamRequest> pendingStreams;
    struct PendingUDPSession2 {
        void (^completion)(Hysteria2UDPSession * _Nullable, NSError * _Nullable) = nil;
    };
    struct PendingUDPSession1 {
        void (^completion)(Hysteria1UDPSession * _Nullable, NSError * _Nullable) = nil;
    };
    std::vector<PendingUDPSession2> pendingHy2UDP;
    std::vector<PendingUDPSession1> pendingHy1UDP;

    struct PendingAssociate {
        void (^completion)(Hysteria1UDPSession * _Nullable, NSError * _Nullable) = nil;
        std::shared_ptr<HQUDPSessionImpl> session;
    };
    std::unordered_map<int64_t, PendingAssociate> associates;

    std::unordered_map<uint32_t, std::shared_ptr<HQUDPSessionImpl>> udpSessions;
    uint32_t nextSessionID = 1;

    std::deque<std::vector<uint8_t>> datagramQueue;
    uint64_t datagramID = 0;

    HQClientImpl() {
        queue = dispatch_queue_create("com.alick.sdp.hysteria", DISPATCH_QUEUE_SERIAL);
    }
    ~HQClientImpl() { teardown(); }

    void start();
    void setupTransport();
    bool createConn();
    bool setupHTTP3();

    void openStream(std::string targetHost, uint16_t targetPort,
                    void (^completion)(HQStream *, NSError *));
    void createUDPSession2(void (^completion)(Hysteria2UDPSession *, NSError *));
    void createUDPSession1(void (^completion)(Hysteria1UDPSession *, NSError *));
    void processPending(void);

    void openDataStream(std::string targetHost, uint16_t targetPort,
                        void (^completion)(HQStream *, NSError *));
    void openControlStream();
    void openUDPAssociate(void (^completion)(Hysteria1UDPSession *, NSError *));

    void fail(NSError *error);
    void shutdown();
    void teardown();

    void rawSend(const uint8_t *data, size_t len);
    void onReadable();
    void onReadableFrom(int sourceFD);
    dispatch_source_t createReadSource(int sourceFD);
    void onTimer();
    void onHopTimer();
    void armTimer();
    void installReadSource();
    void performHop();
    int makeSocket(uint16_t serverPort, struct sockaddr_storage *local,
                   socklen_t *localLen);

    void flush();
    bool writeStream(HQStreamImpl *stream);
    bool writeDatagrams();
    bool writeControl();
    bool writeHTTP3();
    void submitAuthRequest();

    void drainStreams();
    void processStreamResponse(HQStreamImpl *stream);
    void becomeReady();
    void completeOpen(std::shared_ptr<HQStreamImpl> stream, NSError *error);
    void failStream(HQStreamImpl *stream, NSError *error);
    void consume(HQStreamImpl *stream, size_t count);
    void extendFlow(int64_t streamID, size_t count);
    void detachStream(HQStreamImpl *stream);
    void streamClosed(int64_t streamID, bool reset, NSError *error);
    std::shared_ptr<HQStreamImpl> streamFor(int64_t streamID);

    void sendUDPPayload(std::shared_ptr<HQUDPSessionImpl> session,
                        std::string host, uint16_t port, NSData *payload,
                        HQCompletion completion);
    void closeUDPSession(HQUDPSessionImpl *session);
    void onDatagram(const uint8_t *data, size_t len);
    void onHy2Datagram(const uint8_t *data, size_t len);
    void onHy1Datagram(const uint8_t *data, size_t len);
    void startHopTimer();

    bool isHTTP3StreamID(int64_t streamID) const {
        return h3 != nullptr &&
               (streamID == authStreamID || (streamID & 0x2) != 0);
    }
};

// ── HQStreamImpl ──────────────────────────────────────────────────────────

HQStreamImpl::~HQStreamImpl() {
    for (auto &chunk : chunks) { free(chunk.data); }
}

void HQStreamImpl::compactRx() {
    if (rxStart == 0) { return; }
    if (rxStart == rx.size()) {
        rx.clear();
        rxStart = 0;
        return;
    }
    if (rxStart >= 65536 && rxStart * 2 >= rx.size()) {
        rx.erase(rx.begin(), rx.begin() + (ptrdiff_t)rxStart);
        rxStart = 0;
    }
}

bool HQStreamImpl::appendTx(const uint8_t *data, size_t len) {
    if (len == 0) { return true; }
    uint8_t *copy = (uint8_t *)malloc(len);
    if (!copy) { return false; }
    memcpy(copy, data, len);
    TxChunk chunk;
    chunk.data = copy;
    chunk.len = len;
    chunk.start = txLen;
    chunks.push_back(chunk);
    txLen += len;
    return true;
}

void HQStreamImpl::queueSend(NSData *data, HQCompletion completion) {
    if (detached || closed) {
        if (completion) { completion(HQError(HQErrorCanceled, @"流已关闭")); }
        return;
    }
    if (data.length == 0) {
        if (completion) { completion(nil); }
        return;
    }
    if (!appendTx((const uint8_t *)data.bytes, data.length)) {
        if (completion) {
            completion(HQError(HQErrorConnectionClosed, @"发送缓冲分配失败"));
        }
        return;
    }
    SendRequest request;
    request.end = txLen;
    request.completion = completion;
    sends.push_back(request);
}

void HQStreamImpl::completeSends(NSError *error, bool onlyWritten) {
    std::vector<SendRequest> completed;
    for (auto it = sends.begin(); it != sends.end();) {
        if (error || !onlyWritten || it->end <= txWritten) {
            completed.push_back(std::move(*it));
            it = sends.erase(it);
        } else {
            ++it;
        }
    }
    for (auto &request : completed) {
        if (request.completion) { request.completion(error); }
    }
}

void HQStreamImpl::dropPendingRead(NSError *error) {
    HQReadCompletion block = pendingRead;
    pendingRead = nil;
    pendingReadMax = 0;
    if (block) { block(nil, YES, error); }
}

void HQStreamImpl::drainRead() {
    if (!pendingRead) { return; }
    if (rxAvailable() > 0) {
        HQReadCompletion block = pendingRead;
        NSUInteger maximum = pendingReadMax;
        size_t take = std::min((size_t)maximum, rxAvailable());
        NSData *data = [NSData dataWithBytes:rx.data() + rxStart length:take];
        rxStart += take;
        compactRx();
        pendingRead = nil;
        pendingReadMax = 0;
        bool eof = rxAvailable() == 0 && rxEof;
        auto client = clientWeak.lock();
        if (client && client->conn && !client->failed) {
            client->extendFlow(id, take);
        }
        block(data.length > 0 ? data : nil, eof, nil);
        return;
    }
    if (rxFailed) {
        HQReadCompletion block = pendingRead;
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, rxError ?: HQError(HQErrorStreamReset, @"流已重置"));
        return;
    }
    if (rxEof) {
        HQReadCompletion block = pendingRead;
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, nil);
    }
}

void HQStreamImpl::deliverFailure(NSError *error) {
    closed = true;
    rxFailed = true;
    rxError = error;
    bool hadPendingRead = pendingRead != nil;
    dropPendingRead(error);
    completeSends(error, false);
    if (!hadPendingRead && failureHandler) {
        HQCompletion handler = failureHandler;
        failureHandler = nil;
        handler(error);
    }
}

// ── HQUDPSessionImpl ──────────────────────────────────────────────────────

void HQUDPSessionImpl::enqueue(std::vector<uint8_t> data, std::string address) {
    std::lock_guard<std::mutex> lock(mutex);
    if (closed) { return; }
    if (queue.size() >= 1024) { queue.pop_front(); }
    HQUDPMessage message;
    message.address = std::move(address);
    message.data = std::move(data);
    queue.push_back(std::move(message));
    condition.notify_one();
}

bool HQUDPSessionImpl::receive(std::vector<uint8_t> &data, std::string &address) {
    std::unique_lock<std::mutex> lock(mutex);
    condition.wait(lock, [this] { return closed || !queue.empty(); });
    if (queue.empty()) { return false; }
    HQUDPMessage message = std::move(queue.front());
    queue.pop_front();
    data = std::move(message.data);
    address = std::move(message.address);
    return true;
}

void HQUDPSessionImpl::closeFromClient() {
    {
        std::lock_guard<std::mutex> lock(mutex);
        closed = true;
        queue.clear();
    }
    condition.notify_all();
}

void HQUDPSessionImpl::close() {
    auto client = clientWeak.lock();
    if (client) {
        client->closeUDPSession(this);
    } else {
        closeFromClient();
    }
}

// ── TLS / QUIC 回调 ───────────────────────────────────────────────────────

namespace {

int hq_set_read_secret(SSL *ssl, enum ssl_encryption_level_t level,
                       const SSL_CIPHER *cipher, const uint8_t *secret,
                       size_t secretlen) {
    (void)cipher;
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (!ref || !ref->user_data) { return 0; }
    auto *impl = (HQClientImpl *)ref->user_data;
    if (!impl->conn) { return 0; }
    ngtcp2_encryption_level nlevel =
        ngtcp2_crypto_boringssl_from_ssl_encryption_level(level);
    return ngtcp2_crypto_derive_and_install_rx_key(impl->conn, nullptr, nullptr,
                                                   nullptr, nlevel, secret,
                                                   secretlen) == 0;
}

int hq_set_write_secret(SSL *ssl, enum ssl_encryption_level_t level,
                        const SSL_CIPHER *cipher, const uint8_t *secret,
                        size_t secretlen) {
    (void)cipher;
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (!ref || !ref->user_data) { return 0; }
    auto *impl = (HQClientImpl *)ref->user_data;
    if (!impl->conn) { return 0; }
    ngtcp2_encryption_level nlevel =
        ngtcp2_crypto_boringssl_from_ssl_encryption_level(level);
    return ngtcp2_crypto_derive_and_install_tx_key(impl->conn, nullptr, nullptr,
                                                   nullptr, nlevel, secret,
                                                   secretlen) == 0;
}

int hq_add_handshake_data(SSL *ssl, enum ssl_encryption_level_t level,
                          const uint8_t *data, size_t len) {
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (!ref || !ref->user_data) { return 0; }
    auto *impl = (HQClientImpl *)ref->user_data;
    if (!impl->conn) { return 0; }
    ngtcp2_encryption_level nlevel =
        ngtcp2_crypto_boringssl_from_ssl_encryption_level(level);
    int rv = ngtcp2_conn_submit_crypto_data(impl->conn, nlevel, data, len);
    if (rv != 0) {
        ngtcp2_conn_set_tls_error(impl->conn, rv);
        return 0;
    }
    return 1;
}

int hq_flush_flight(SSL *ssl) {
    (void)ssl;
    return 1;
}

int hq_send_alert(SSL *ssl, enum ssl_encryption_level_t level, uint8_t alert) {
    (void)level;
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (ref && ref->user_data) {
        auto *impl = (HQClientImpl *)ref->user_data;
        if (impl->conn) { ngtcp2_conn_set_tls_alert(impl->conn, alert); }
    }
    return 1;
}

SSL_QUIC_METHOD gHQQuicMethod = {
    hq_set_read_secret,
    hq_set_write_secret,
    hq_add_handshake_data,
    hq_flush_flight,
    hq_send_alert,
};

bool hq_alpn_selected(SSL *ssl, const std::string &expected) {
    const uint8_t *proto = nullptr;
    unsigned int protoLen = 0;
    SSL_get0_alpn_selected(ssl, &proto, &protoLen);
    if (!proto || protoLen != expected.size()) { return false; }
    return memcmp(proto, expected.data(), protoLen) == 0;
}

int hq_recv_rx_key_cb(ngtcp2_conn *conn, ngtcp2_encryption_level level,
                      void *userData) {
    (void)conn;
    if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) { return 0; }
    auto *impl = (HQClientImpl *)userData;
    if (impl->proto != HQProto::Hy2) { return 0; }
    if (impl->h3Ready) { return 0; }
    if (!impl->setupHTTP3()) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    return 0;
}

int hq_handshake_completed_cb(ngtcp2_conn *conn, void *userData) {
    (void)conn;
    auto *impl = (HQClientImpl *)userData;
    if (impl->failed) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    impl->handshakeDone = true;

    if (impl->proto == HQProto::Hy2) {
        if (!hq_alpn_selected(impl->ssl, "h3")) {
            impl->callbackFailure =
                HQError(HQErrorHandshake, @"服务端没有协商 h3 ALPN");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    } else {
        bool found = false;
        const uint8_t *proto = nullptr;
        unsigned int protoLen = 0;
        SSL_get0_alpn_selected(impl->ssl, &proto, &protoLen);
        if (proto) {
            std::string selected((const char *)proto, protoLen);
            for (const auto &item : impl->alpn) {
                if (item == selected) { found = true; break; }
            }
        }
        if (!found) {
            std::string selected = proto
                ? std::string((const char *)proto, protoLen) : std::string("none");
            impl->callbackFailure = HQErrorF(
                HQErrorHandshake, @"服务端没有协商 hysteria ALPN（alpn=%s）",
                selected.c_str());
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    const ngtcp2_transport_params *tp =
        ngtcp2_conn_get_remote_transport_params2(impl->conn);
    impl->canSendDatagrams = tp && tp->max_datagram_frame_size > 0;

    if (impl->proto == HQProto::Hy1) { impl->openControlStream(); }
    HQLog(@"QUIC 握手完成 proto=%d datagram=%d",
          (int)impl->proto, (int)impl->canSendDatagrams);
    return 0;
}

int hq_handshake_confirmed_cb(ngtcp2_conn *conn, void *userData) {
    (void)conn;
    auto *impl = (HQClientImpl *)userData;
    impl->handshakeConfirmed = true;
    return 0;
}

int hq_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t streamID,
                           uint64_t offset, const uint8_t *data, size_t datalen,
                           void *userData, void *streamUserData) {
    (void)offset;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)userData;
    auto stream = impl->streamFor(streamID);
    if (!stream) {
        if (!impl->h3 || !impl->isHTTP3StreamID(streamID)) { return 0; }
        nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(
            impl->h3, streamID, data, datalen,
            (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0, hq_now());
        if (nconsumed < 0) {
            if (!impl->callbackFailure) {
                impl->callbackFailure = HQErrorF(
                    HQErrorProtocol, @"HTTP/3 解析失败: %s",
                    nghttp3_strerror((int)nconsumed));
            }
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if (nconsumed > 0) {
            ngtcp2_conn_extend_max_stream_offset(conn, streamID, (uint64_t)nconsumed);
            ngtcp2_conn_extend_max_offset(conn, (uint64_t)nconsumed);
        }
        return 0;
    }
    if (datalen > 0) {
        stream->rx.insert(stream->rx.end(), data, data + datalen);
    }
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        stream->rxEof = true;
    }
    return 0;
}

int hq_acked_stream_data_cb(ngtcp2_conn *conn, int64_t streamID, uint64_t offset,
                            uint64_t datalen, void *userData, void *streamUserData) {
    (void)conn;
    (void)offset;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)userData;
    auto stream = impl->streamFor(streamID);
    if (!stream) {
        if (impl->h3 && impl->isHTTP3StreamID(streamID)) {
            int rv = nghttp3_conn_add_ack_offset(impl->h3, streamID, datalen);
            if (rv != 0) {
                impl->callbackFailure = HQErrorF(
                    HQErrorProtocol, @"nghttp3 add_ack_offset: %s",
                    nghttp3_strerror(rv));
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        return 0;
    }
    uint64_t acked = offset + datalen;
    while (!stream->chunks.empty()) {
        TxChunk &chunk = stream->chunks.front();
        if (chunk.start + chunk.len > acked) { break; }
        free(chunk.data);
        stream->chunks.pop_front();
    }
    stream->completeSends(nil, true);
    return 0;
}

int hq_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t streamID,
                       uint64_t rxAppErrorCode, uint64_t txAppErrorCode,
                       void *userData, void *streamUserData) {
    (void)conn;
    (void)txAppErrorCode;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)userData;
    auto stream = impl->streamFor(streamID);
    if (!stream) {
        if (impl->h3 && impl->isHTTP3StreamID(streamID)) {
            uint32_t h3flags = NGHTTP3_STREAM_CLOSE_FLAG_NONE;
            if (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) {
                h3flags |= NGHTTP3_STREAM_CLOSE_FLAG_RX_APP_ERROR_CODE_SET;
            }
            if (flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) {
                h3flags |= NGHTTP3_STREAM_CLOSE_FLAG_TX_APP_ERROR_CODE_SET;
            }
            int rv = nghttp3_conn_close_stream2(impl->h3, h3flags, streamID,
                                                rxAppErrorCode, txAppErrorCode);
            if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
                impl->callbackFailure = HQErrorF(
                    HQErrorProtocol, @"nghttp3 close_stream: %s",
                    nghttp3_strerror(rv));
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
        }
        return 0;
    }
    bool reset = (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) != 0;
    NSError *error = reset
        ? HQErrorF(HQErrorStreamReset, @"服务端 reset 流 (code=%llu)",
                   (unsigned long long)rxAppErrorCode)
        : nil;
    impl->streamClosed(streamID, reset, error);
    return 0;
}

int hq_stream_reset_cb(ngtcp2_conn *conn, int64_t streamID, uint64_t finalSize,
                       uint64_t appErrorCode, void *userData, void *streamUserData) {
    (void)conn;
    (void)finalSize;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)userData;
    auto stream = impl->streamFor(streamID);
    if (!stream) {
        if (impl->h3 && impl->isHTTP3StreamID(streamID)) {
            nghttp3_conn_shutdown_stream_read(impl->h3, streamID);
        }
        return 0;
    }
    stream->rxFailed = true;
    stream->rxEof = true;
    stream->rxError = HQErrorF(HQErrorStreamReset,
                               @"服务端 reset 流 (code=%llu)",
                               (unsigned long long)appErrorCode);
    return 0;
}

int hq_stream_stop_sending_cb(ngtcp2_conn *conn, int64_t streamID,
                              uint64_t appErrorCode, void *userData,
                              void *streamUserData) {
    (void)conn;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)userData;
    auto stream = impl->streamFor(streamID);
    if (!stream) {
        if (impl->h3 && impl->isHTTP3StreamID(streamID)) {
            nghttp3_conn_shutdown_stream_write(impl->h3, streamID);
        }
        return 0;
    }
    stream->rxFailed = true;
    stream->rxEof = true;
    stream->rxError = HQErrorF(HQErrorStreamReset,
                               @"服务端 STOP_SENDING (code=%llu)",
                               (unsigned long long)appErrorCode);
    return 0;
}

int hq_extend_max_stream_data_cb(ngtcp2_conn *conn, int64_t streamID,
                                 uint64_t maxData, void *userData,
                                 void *streamUserData) {
    (void)conn;
    (void)maxData;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)userData;
    if (impl->h3 && impl->isHTTP3StreamID(streamID)) {
        if (nghttp3_conn_unblock_stream(impl->h3, streamID) != 0) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

int hq_recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                        size_t datalen, void *userData) {
    (void)conn;
    (void)flags;
    auto *impl = (HQClientImpl *)userData;
    impl->onDatagram(data, datalen);
    return 0;
}

void hq_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *randCtx) {
    (void)randCtx;
    RAND_bytes(dest, (int)destlen);
}

int hq_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                  ngtcp2_stateless_reset_token *token, size_t cidlen,
                  void *userData) {
    (void)conn;
    (void)userData;
    if (cidlen == 0 || cidlen > sizeof(cid->data)) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (RAND_bytes(token->data, (int)sizeof(token->data)) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

// ── nghttp3 回调（仅 HY2 认证请求）────────────────────────────────────────

int hq_h3_acked_stream_data(nghttp3_conn *h3, int64_t streamID, uint64_t datalen,
                            void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (impl->h3) { nghttp3_conn_add_ack_offset(impl->h3, streamID, datalen); }
    return 0;
}

int hq_h3_recv_data(nghttp3_conn *h3, int64_t streamID, const uint8_t *data,
                    size_t datalen, void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamID;
    (void)data;
    (void)datalen;
    (void)connUserData;
    (void)streamUserData;
    return 0;
}

int hq_h3_deferred_consume(nghttp3_conn *h3, int64_t streamID, size_t nconsumed,
                           void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (impl->conn) {
        ngtcp2_conn_extend_max_stream_offset(impl->conn, streamID, nconsumed);
        ngtcp2_conn_extend_max_offset(impl->conn, nconsumed);
    }
    return 0;
}

int hq_h3_begin_headers(nghttp3_conn *h3, int64_t streamID, void *connUserData,
                        void *streamUserData) {
    (void)h3;
    (void)streamID;
    (void)connUserData;
    (void)streamUserData;
    return 0;
}

int hq_h3_recv_header(nghttp3_conn *h3, int64_t streamID, int32_t token,
                      nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                      void *connUserData, void *streamUserData) {
    (void)h3;
    (void)flags;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (streamID != impl->authStreamID) { return 0; }
    nghttp3_vec nameBuf = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec valueBuf = nghttp3_rcbuf_get_buf(value);
    std::string nameText((const char *)nameBuf.base, nameBuf.len);
    std::string valueText((const char *)valueBuf.base, valueBuf.len);
    if (token == NGHTTP3_QPACK_TOKEN__STATUS || nameText == ":status") {
        impl->authStatus = atoi(valueText.c_str());
    } else if (nameText == "hysteria-udp" || nameText == "Hysteria-UDP") {
        impl->authUDPValue = valueText;
    } else if (nameText == "hysteria-cc-rx" || nameText == "Hysteria-CC-RX") {
        impl->authRxValue = valueText;
    }
    return 0;
}

int hq_h3_end_headers(nghttp3_conn *h3, int64_t streamID, int fin,
                      void *connUserData, void *streamUserData) {
    (void)h3;
    (void)fin;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (streamID != impl->authStreamID) { return 0; }
    if (impl->authStatus == 0) { return 0; }
    if (impl->authStatus >= 100 && impl->authStatus < 200) {
        impl->authStatus = 0;
        return 0;
    }
    if (impl->authStatus != 233) {
        // 不在 nghttp3 回调里直接失败：错误码会传到 read_stream2 并被
        // 覆盖成通用的 HTTP/3 解析失败。记下状态，由 drainStreams 报明确错误。
        impl->authFailureStatus = impl->authStatus;
        return 0;
    }
    impl->authUDP = (impl->authUDPValue == "true" || impl->authUDPValue == "1");
    if (impl->authRxValue == "auto") {
        impl->authRx = 0;
    } else {
        impl->authRx = strtoull(impl->authRxValue.c_str(), nullptr, 10);
    }
    impl->authSucceededPending = true;
    HQLog(@"认证通过 udp=%d rx=%llu", (int)impl->authUDP,
          (unsigned long long)impl->authRx);
    return 0;
}

int hq_h3_end_stream(nghttp3_conn *h3, int64_t streamID, void *connUserData,
                     void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (streamID == impl->authStreamID && !impl->authComplete &&
        !impl->authSucceededPending && impl->authFailureStatus == 0) {
        // 不在 nghttp3 回调里设回调失败码；由 drainStreams 收尾。
        impl->authFailureStatus = -1;
    }
    return 0;
}

int hq_h3_stop_sending(nghttp3_conn *h3, int64_t streamID, uint64_t appErrorCode,
                       void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (impl->conn) {
        ngtcp2_conn_shutdown_stream_write(impl->conn, 0, streamID, appErrorCode);
    }
    return 0;
}

int hq_h3_reset_stream(nghttp3_conn *h3, int64_t streamID, uint64_t appErrorCode,
                       void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (HQClientImpl *)connUserData;
    if (impl->conn) {
        ngtcp2_conn_shutdown_stream_write(impl->conn, 0, streamID, appErrorCode);
    }
    return 0;
}

int hq_h3_recv_settings(nghttp3_conn *h3, const nghttp3_proto_settings *settings,
                        void *connUserData) {
    (void)h3;
    (void)settings;
    (void)connUserData;
    return 0;
}

void hq_h3_rand(uint8_t *dest, size_t destlen) {
    RAND_bytes(dest, (int)destlen);
}

}  // namespace

// ── HQClientImpl：连接建立 ────────────────────────────────────────────────

void HQClientImpl::start() {
    if (started) { return; }
    started = true;
    auto weak = weak_from_this();
    dispatch_queue_t q = queue;
    std::string hostCopy = host;
    uint16_t portCopy = currentPort;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        struct addrinfo hints = {};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        hints.ai_protocol = IPPROTO_UDP;
        char service[16];
        snprintf(service, sizeof(service), "%u", (unsigned)portCopy);
        struct addrinfo *res = nullptr;
        int gai = getaddrinfo(hostCopy.c_str(), service, &hints, &res);
        if (gai != 0 || res == nullptr) {
            int saved = gai;
            dispatch_async(q, ^{
                auto self = weak.lock();
                if (!self) { return; }
                self->fail(HQErrorF(HQErrorResolve, @"解析 %s 失败: %s",
                                    self->host.c_str(), gai_strerror(saved)));
            });
            if (res) { freeaddrinfo(res); }
            return;
        }
        int foundFD = -1;
        struct sockaddr_storage foundAddr = {};
        socklen_t foundLen = 0;
        int lastErrno = 0;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            int candidate = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (candidate < 0) { lastErrno = errno; continue; }
            if (connect(candidate, ai->ai_addr, ai->ai_addrlen) != 0) {
                lastErrno = errno;
                close(candidate);
                continue;
            }
            foundFD = candidate;
            memcpy(&foundAddr, ai->ai_addr, ai->ai_addrlen);
            foundLen = (socklen_t)ai->ai_addrlen;
            break;
        }
        freeaddrinfo(res);
        dispatch_async(q, ^{
            auto self = weak.lock();
            if (!self) {
                if (foundFD >= 0) { close(foundFD); }
                return;
            }
            if (self->shuttingDown || self->failed) {
                if (foundFD >= 0) { close(foundFD); }
                return;
            }
            if (foundFD < 0) {
                self->fail(HQErrorF(HQErrorSocket, @"连接 %s:%u 失败: %s",
                                    self->host.c_str(), (unsigned)self->port,
                                    strerror(lastErrno)));
                return;
            }
            self->fd = foundFD;
            memcpy(&self->remoteAddr, &foundAddr, foundLen);
            self->remoteAddrLen = foundLen;
            self->setupTransport();
        });
    });
}

dispatch_source_t HQClientImpl::createReadSource(int sourceFD) {
    if (sourceFD < 0) { return nullptr; }
    auto weak = weak_from_this();
    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,
                                                      (uintptr_t)sourceFD, 0, queue);
    if (!source) { return nullptr; }
    dispatch_source_set_event_handler(source, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onReadableFrom(sourceFD);
    });
    dispatch_resume(source);
    return source;
}

void HQClientImpl::installReadSource() {
    if (readSource) {
        dispatch_source_cancel(readSource);
        readSource = nullptr;
    }
    readSource = createReadSource(fd);
}

void HQClientImpl::setupTransport() {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_storage ss = {};
    socklen_t sl = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) {
        fail(HQError(HQErrorSocket, @"读取本地 UDP 地址失败"));
        return;
    }
    memcpy(&localAddr, &ss, sl);
    localAddrLen = sl;

    sslCtx = SSL_CTX_new(TLS_client_method());
    if (!sslCtx) {
        fail(HQError(HQErrorHandshake, @"SSL_CTX_new 失败"));
        return;
    }
    if (ngtcp2_crypto_boringssl_configure_client_context(sslCtx) != 0) {
        fail(HQError(HQErrorHandshake, @"配置 BoringSSL QUIC 失败"));
        return;
    }
    SSL_CTX_set_min_proto_version(sslCtx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(sslCtx, TLS1_3_VERSION);
    if (insecure) {
        SSL_CTX_set_verify(sslCtx, SSL_VERIFY_NONE, nullptr);
    } else {
        SSL_CTX_set_verify(sslCtx, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_default_verify_paths(sslCtx);
        hq_load_system_roots(sslCtx);
    }
    SSL_CTX_set_quic_method(sslCtx, &gHQQuicMethod);

    std::vector<uint8_t> alpnWire;
    for (const auto &proto : alpn) {
        if (proto.empty() || proto.size() > 255) { continue; }
        alpnWire.push_back((uint8_t)proto.size());
        alpnWire.insert(alpnWire.end(), proto.begin(), proto.end());
    }
    if (!alpnWire.empty()) {
        SSL_CTX_set_alpn_protos(sslCtx, alpnWire.data(), (unsigned)alpnWire.size());
    }

    ssl = SSL_new(sslCtx);
    if (!ssl) {
        fail(HQError(HQErrorHandshake, @"SSL_new 失败"));
        return;
    }
    SSL_set_app_data(ssl, &connRef);
    SSL_set_connect_state(ssl);
    if (!sni.empty() && !hq_is_ip_literal(sni)) {
        SSL_set_tlsext_host_name(ssl, sni.c_str());
    }
    if (!insecure && !sni.empty()) {
        if (hq_is_ip_literal(sni)) {
            X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), sni.c_str());
        } else {
            SSL_set1_host(ssl, sni.c_str());
        }
    }
    connRef.get_conn = [](ngtcp2_crypto_conn_ref *ref) -> ngtcp2_conn * {
        auto *impl = (HQClientImpl *)ref->user_data;
        return impl ? impl->conn : nullptr;
    };
    connRef.user_data = this;

    if (!createConn()) { return; }
    ngtcp2_conn_set_tls_native_handle(conn, ssl);
    ngtcp2_conn_set_keep_alive_timeout(conn, 10 * NGTCP2_SECONDS);

    installReadSource();

    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (!timer) {
        fail(HQError(HQErrorSocket, @"创建定时器失败"));
        return;
    }
    dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
    auto weak = weak_from_this();
    dispatch_source_set_event_handler(timer, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onTimer();
    });
    dispatch_resume(timer);

    flush();
    armTimer();
}

bool HQClientImpl::createConn() {
    ngtcp2_cid dcid;
    ngtcp2_cid scid;
    dcid.datalen = 8;
    scid.datalen = 8;
    if (RAND_bytes(dcid.data, (int)dcid.datalen) != 1 ||
        RAND_bytes(scid.data, (int)scid.datalen) != 1) {
        fail(HQError(HQErrorHandshake, @"生成 connection ID 失败"));
        return false;
    }

    path.local.addr = (struct sockaddr *)&localAddr;
    path.local.addrlen = localAddrLen;
    path.remote.addr = (struct sockaddr *)&remoteAddr;
    path.remote.addrlen = remoteAddrLen;
    path.user_data = nullptr;

    ngtcp2_callbacks callbacks = {};
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.handshake_completed = hq_handshake_completed_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = hq_recv_stream_data_cb;
    callbacks.acked_stream_data_offset = hq_acked_stream_data_cb;
    callbacks.stream_close2 = hq_stream_close_cb;
    callbacks.stream_reset = hq_stream_reset_cb;
    callbacks.stream_stop_sending = hq_stream_stop_sending_cb;
    callbacks.extend_max_stream_data = hq_extend_max_stream_data_cb;
    callbacks.rand = hq_rand_cb;
    callbacks.get_new_connection_id2 = hq_new_cid_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.recv_rx_key = hq_recv_rx_key_cb;
    callbacks.recv_datagram = hq_recv_datagram_cb;
    callbacks.handshake_confirmed = hq_handshake_confirmed_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = hq_now();
    settings.handshake_timeout = 10 * NGTCP2_SECONDS;
    settings.max_tx_udp_payload_size = NGTCP2_MAX_UDP_PAYLOAD_SIZE;
    // PMTUD 默认关闭：hysteria2 的混淆（尤其 gecko 的 padding）会改变线上
    // 包长，按 1500 的保守上限发送更稳。
    settings.no_pmtud = (proto == HQProto::Hy1) ? (disableMTU ? 1 : 0) : 1;
    settings.cc_algo = NGTCP2_CC_ALGO_BBR;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 16 * 1024 * 1024;
    params.initial_max_stream_data_bidi_remote = 16 * 1024 * 1024;
    params.initial_max_stream_data_uni = 1024 * 1024;
    params.initial_max_data = 32 * 1024 * 1024;
    params.initial_max_streams_bidi = 64;
    params.initial_max_streams_uni = 16;
    params.max_idle_timeout = 30 * NGTCP2_SECONDS;
    params.active_connection_id_limit = 4;
    params.max_datagram_frame_size = 1200;

    int rv = ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                    &callbacks, &settings, &params, nullptr, this);
    if (rv != 0) {
        fail(HQErrorF(HQErrorHandshake, @"ngtcp2_conn_client_new: %s",
                      ngtcp2_strerror(rv)));
        return false;
    }
    return true;
}

bool HQClientImpl::setupHTTP3() {
    if (h3Ready) { return true; }
    if (!conn) { return false; }
    if (ngtcp2_conn_get_streams_uni_left2(conn) < 3) {
        callbackFailure = HQError(HQErrorHandshake, @"服务端 uni 流配额不足 3 条");
        return false;
    }

    nghttp3_callbacks callbacks = {};
    callbacks.acked_stream_data = hq_h3_acked_stream_data;
    callbacks.recv_data = hq_h3_recv_data;
    callbacks.deferred_consume = hq_h3_deferred_consume;
    callbacks.begin_headers = hq_h3_begin_headers;
    callbacks.recv_header = hq_h3_recv_header;
    callbacks.end_headers = hq_h3_end_headers;
    callbacks.end_stream = hq_h3_end_stream;
    callbacks.stop_sending = hq_h3_stop_sending;
    callbacks.reset_stream = hq_h3_reset_stream;
    callbacks.rand = hq_h3_rand;
    callbacks.recv_settings2 = hq_h3_recv_settings;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.max_field_section_size = 64 * 1024;
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 100;

    int rv = nghttp3_conn_client_new(&h3, &callbacks, &settings,
                                     nghttp3_mem_default(), this);
    if (rv != 0) {
        callbackFailure = HQErrorF(HQErrorProtocol,
                                   @"nghttp3_conn_client_new: %s",
                                   nghttp3_strerror(rv));
        return false;
    }
    int64_t ctrl = -1, enc = -1, dec = -1;
    rv = ngtcp2_conn_open_uni_stream(conn, &ctrl, nullptr);
    if (rv == 0) { rv = nghttp3_conn_bind_control_stream(h3, ctrl); }
    if (rv == 0) { rv = ngtcp2_conn_open_uni_stream(conn, &enc, nullptr); }
    if (rv == 0) { rv = ngtcp2_conn_open_uni_stream(conn, &dec, nullptr); }
    if (rv == 0) { rv = nghttp3_conn_bind_qpack_streams(h3, enc, dec); }
    if (rv != 0) {
        callbackFailure = HQErrorF(HQErrorProtocol, @"初始化 HTTP/3 流失败: %s",
                                   nghttp3_strerror(rv));
        return false;
    }
    h3Ready = true;
    HQLog(@"HTTP/3 就绪 control=%lld enc=%lld dec=%lld",
          (long long)ctrl, (long long)enc, (long long)dec);
    return true;
}

// ── 打开流 ────────────────────────────────────────────────────────────────

std::shared_ptr<HQStreamImpl> HQClientImpl::streamFor(int64_t streamID) {
    auto it = streams.find(streamID);
    if (it == streams.end()) { return nullptr; }
    return it->second;
}

void HQClientImpl::openStream(std::string targetHost, uint16_t targetPort,
                              void (^completion)(HQStream *, NSError *)) {
    if (failed || shuttingDown) {
        completion(nil, failure ?: HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (!ready) {
        StreamRequest request;
        request.host = std::move(targetHost);
        request.port = targetPort;
        request.completion = completion;
        pendingStreams.push_back(request);
        start();
        return;
    }
    openDataStream(std::move(targetHost), targetPort, completion);
}

void HQClientImpl::createUDPSession2(void (^completion)(Hysteria2UDPSession *, NSError *)) {
    if (failed || shuttingDown) {
        completion(nil, failure ?: HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (!ready) {
        PendingUDPSession2 pending;
        pending.completion = completion;
        pendingHy2UDP.push_back(pending);
        start();
        return;
    }
    if (!authUDP || !canSendDatagrams) {
        completion(nil, HQError(HQErrorUnsupported, @"Hysteria2 服务端未启用 UDP"));
        return;
    }
    auto session = std::make_shared<HQUDPSessionImpl>();
    session->clientWeak = weak_from_this();
    session->proto = HQProto::Hy2;
    session->sessionID = nextSessionID++;
    udpSessions[session->sessionID] = session;
    udpEnabledFlag.store(true);
    Hysteria2UDPSession *wrapper = [[Hysteria2UDPSession alloc] initWithImpl:session];
    completion(wrapper, nil);
}

void HQClientImpl::createUDPSession1(void (^completion)(Hysteria1UDPSession *, NSError *)) {
    if (failed || shuttingDown) {
        completion(nil, failure ?: HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (!ready) {
        PendingUDPSession1 pending;
        pending.completion = completion;
        pendingHy1UDP.push_back(pending);
        start();
        return;
    }
    if (!canSendDatagrams) {
        completion(nil, HQError(HQErrorUnsupported, @"服务端未启用 QUIC DATAGRAM"));
        return;
    }
    openUDPAssociate(completion);
}

void HQClientImpl::openUDPAssociate(void (^completion)(Hysteria1UDPSession *, NSError *)) {
    if (!conn || failed) {
        completion(nil, failure ?: HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_bidi_stream(conn, &streamID, nullptr);
    if (rv != 0) {
        completion(nil, HQErrorF(HQErrorProtocol, @"打开 UDP 流失败: %s",
                                 ngtcp2_strerror(rv)));
        return;
    }
    auto stream = std::make_shared<HQStreamImpl>();
    stream->clientWeak = weak_from_this();
    stream->id = streamID;
    stream->role = HQStreamRole::UDPAssociate;
    streams[streamID] = stream;

    std::vector<uint8_t> request = {1, 0, 0, 0, 0};
    if (!stream->appendTx(request.data(), request.size())) {
        streams.erase(streamID);
        completion(nil, HQError(HQErrorConnectionClosed, @"发送缓冲分配失败"));
        return;
    }

    // 关联完成时由 processStreamResponse 创建 session。
    auto session = std::make_shared<HQUDPSessionImpl>();
    session->clientWeak = weak_from_this();
    session->proto = HQProto::Hy1;
    PendingAssociate pending;
    pending.completion = completion;
    pending.session = session;
    associates[streamID] = pending;
    flush();
}

void HQClientImpl::openDataStream(std::string targetHost, uint16_t targetPort,
                                  void (^completion)(HQStream *, NSError *)) {
    if (!conn || failed) {
        completion(nil, failure ?: HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (targetHost.empty() || targetHost.size() > 65535) {
        completion(nil, HQError(HQErrorProtocol, @"目标地址无法编码"));
        return;
    }
    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_bidi_stream(conn, &streamID, nullptr);
    if (rv != 0) {
        completion(nil, HQErrorF(HQErrorProtocol, @"打开流失败: %s",
                                 ngtcp2_strerror(rv)));
        return;
    }
    auto stream = std::make_shared<HQStreamImpl>();
    stream->clientWeak = weak_from_this();
    stream->id = streamID;
    stream->role = HQStreamRole::Data;
    stream->openCompletion = completion;
    stream->fastOpen = fastOpen && proto == HQProto::Hy1;
    streams[streamID] = stream;

    std::vector<uint8_t> request;
    if (proto == HQProto::Hy2) {
        std::string address = hq_join_host_port(targetHost, targetPort);
        hq_varint_put(request, 0x401);
        hq_varint_put(request, address.size());
        request.insert(request.end(), address.begin(), address.end());
        std::string padding = hq_random_padding(64, 512);
        hq_varint_put(request, padding.size());
        request.insert(request.end(), padding.begin(), padding.end());
    } else {
        request.push_back(0);  // UDP = false
        hq_put_u16(request, (uint16_t)targetHost.size());
        request.insert(request.end(), targetHost.begin(), targetHost.end());
        hq_put_u16(request, targetPort);
    }
    if (!stream->appendTx(request.data(), request.size())) {
        streams.erase(streamID);
        completion(nil, HQError(HQErrorConnectionClosed, @"发送缓冲分配失败"));
        return;
    }
    flush();
    if (failed) {
        completion(nil, failure ?: HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (stream->fastOpen) {
        completeOpen(stream, nil);
    }
}

void HQClientImpl::openControlStream() {
    if (!conn || failed || proto != HQProto::Hy1) { return; }
    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_bidi_stream(conn, &streamID, nullptr);
    if (rv != 0) {
        fail(HQErrorF(HQErrorProtocol, @"打开控制流失败: %s", ngtcp2_strerror(rv)));
        return;
    }
    auto stream = std::make_shared<HQStreamImpl>();
    stream->clientWeak = weak_from_this();
    stream->id = streamID;
    stream->role = HQStreamRole::Control;
    streams[streamID] = stream;

    std::vector<uint8_t> hello;
    hello.push_back(3);  // protocol version
    for (int shift = 56; shift >= 0; shift -= 8) {
        hello.push_back((uint8_t)((upBps >> shift) & 0xff));
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
        hello.push_back((uint8_t)((downBps >> shift) & 0xff));
    }
    hq_put_u16(hello, (uint16_t)authBytes.size());
    hello.insert(hello.end(), authBytes.begin(), authBytes.end());
    if (!stream->appendTx(hello.data(), hello.size())) {
        fail(HQError(HQErrorConnectionClosed, @"发送缓冲分配失败"));
        return;
    }
    flush();
}

void HQClientImpl::processPending(void) {
    if (!ready || failed || shuttingDown) { return; }
    auto streamsCopy = std::move(pendingStreams);
    pendingStreams.clear();
    for (auto &request : streamsCopy) {
        if (request.completion) {
            openDataStream(request.host, request.port, request.completion);
        }
    }
    auto hy2Copy = std::move(pendingHy2UDP);
    pendingHy2UDP.clear();
    for (auto &pending : hy2Copy) {
        if (pending.completion) { createUDPSession2(pending.completion); }
    }
    auto hy1Copy = std::move(pendingHy1UDP);
    pendingHy1UDP.clear();
    for (auto &pending : hy1Copy) {
        if (pending.completion) { createUDPSession1(pending.completion); }
    }
}

void HQClientImpl::becomeReady() {
    if (ready) { return; }
    ready = true;
    udpEnabledFlag.store(proto == HQProto::Hy2 ? authUDP : canSendDatagrams);
    auto completions = std::move(connectCompletions);
    connectCompletions.clear();
    connectCompleted = true;
    for (auto &completion : completions) {
        if (completion) { completion(nil); }
    }
    processPending();
    startHopTimer();
}

// ── 认证 ──────────────────────────────────────────────────────────────────

void HQClientImpl::submitAuthRequest() {
    if (authSubmitted || !h3 || !conn || failed) { return; }
    authSubmitted = true;
    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_bidi_stream(conn, &streamID, this);
    if (rv != 0) {
        fail(HQErrorF(HQErrorProtocol, @"打开认证流失败: %s", ngtcp2_strerror(rv)));
        return;
    }
    authStreamID = streamID;

    authPadding = hq_random_padding(256, 2048);
    std::vector<std::string> names;
    std::vector<std::string> values;
    auto add = [&](const char *name, const std::string &value) {
        names.push_back(name);
        values.push_back(value);
    };
    add(":method", "POST");
    add(":scheme", "https");
    add(":authority", "hysteria");
    add(":path", "/auth");
    add("hysteria-auth", auth);
    add("hysteria-cc-rx", std::to_string((unsigned long long)downBps));
    add("hysteria-padding", authPadding);

    std::vector<nghttp3_nv> nva;
    nva.reserve(names.size());
    for (size_t i = 0; i < names.size(); i++) {
        nghttp3_nv nv;
        nv.name = (const uint8_t *)names[i].data();
        nv.value = (const uint8_t *)values[i].data();
        nv.namelen = names[i].size();
        nv.valuelen = values[i].size();
        nv.flags = NGHTTP3_NV_FLAG_NONE;
        nva.push_back(nv);
    }
    rv = nghttp3_conn_submit_request(h3, streamID, nva.data(), nva.size(),
                                     nullptr, this);
    if (rv != 0) {
        fail(HQErrorF(HQErrorProtocol, @"提交认证请求失败: %s",
                      nghttp3_strerror(rv)));
        return;
    }
    HQLog(@"已提交 Hysteria2 认证请求 stream=%lld", (long long)streamID);
}

// ── 响应解析 / 读取 ───────────────────────────────────────────────────────

void HQClientImpl::extendFlow(int64_t streamID, size_t count) {
    if (!conn || failed || count == 0) { return; }
    ngtcp2_conn_extend_max_stream_offset(conn, streamID, count);
    ngtcp2_conn_extend_max_offset(conn, count);
}

void HQClientImpl::consume(HQStreamImpl *stream, size_t count) {
    if (count == 0) { return; }
    stream->rxStart += count;
    stream->compactRx();
    extendFlow(stream->id, count);
}

void HQClientImpl::completeOpen(std::shared_ptr<HQStreamImpl> stream,
                                NSError *error) {
    if (!stream || stream->openCompleted) { return; }
    stream->openCompleted = true;
    auto completion = stream->openCompletion;
    stream->openCompletion = nil;
    if (!completion) { return; }
    if (error) {
        completion(nil, error);
    } else {
        HQStream *wrapper = [[HQStream alloc] initWithImpl:stream];
        completion(wrapper, nil);
    }
}

void HQClientImpl::failStream(HQStreamImpl *stream, NSError *error) {
    if (!stream || stream->detached) { return; }
    stream->rxFailed = true;
    stream->rxEof = true;
    stream->rxError = error;
    stream->completeSends(error, false);
    if (!stream->openCompleted) {
        completeOpen(stream->shared_from_this(), error);
    }
    stream->deliverFailure(error);
}

void HQClientImpl::processStreamResponse(HQStreamImpl *stream) {
    if (!stream || stream->responseParsed || stream->detached) { return; }
    size_t avail = stream->rxAvailable();
    if (avail == 0) { return; }
    const uint8_t *p = stream->rx.data() + stream->rxStart;

    if (stream->role == HQStreamRole::Control) {
        if (avail < 19) { return; }
        bool ok = p[0] != 0;
        uint16_t msgLen = hq_read_u16(p + 17);
        if (avail < (size_t)19 + msgLen) { return; }
        std::string message((const char *)p + 19, msgLen);
        consume(stream, 19 + msgLen);
        stream->responseParsed = true;
        if (!ok) {
            fail(HQErrorF(HQErrorAuthentication, @"Hysteria v1 认证失败: %s",
                          message.c_str()));
            return;
        }
        becomeReady();
        return;
    }

    if (stream->role == HQStreamRole::UDPAssociate) {
        if (avail < 7) { return; }
        bool ok = p[0] != 0;
        uint16_t msgLen = hq_read_u16(p + 5);
        if (avail < (size_t)7 + msgLen) { return; }
        std::string message((const char *)p + 7, msgLen);
        uint32_t sessionID = hq_read_u32(p + 1);
        consume(stream, 7 + msgLen);
        stream->responseParsed = true;
        auto it = associates.find(stream->id);
        if (it == associates.end()) { return; }
        PendingAssociate pending = it->second;
        associates.erase(it);
        if (!ok) {
            NSError *error = HQErrorF(HQErrorProtocol, @"Hysteria v1 UDP 被拒绝: %s",
                                      message.c_str());
            if (pending.completion) { pending.completion(nil, error); }
            ngtcp2_conn_shutdown_stream(conn, 0, stream->id, 0);
            return;
        }
        auto session = pending.session;
        session->sessionID = sessionID;
        session->associateStreamID = stream->id;
        udpSessions[sessionID] = session;
        if (pending.completion) {
            Hysteria1UDPSession *wrapper =
                [[Hysteria1UDPSession alloc] initWithImpl:session];
            pending.completion(wrapper, nil);
        }
        return;
    }

    // 数据流
    if (proto == HQProto::Hy2) {
        if (avail < 1) { return; }
        uint8_t status = p[0];
        uint64_t msgLen = 0;
        size_t n = 0;
        if (!hq_varint_read(p + 1, avail - 1, &msgLen, &n)) { return; }
        if (msgLen > 2048) {
            failStream(stream, HQError(HQErrorProtocol, @"TCPResponse 消息过长"));
            return;
        }
        size_t afterMessage = 1 + n + (size_t)msgLen;
        if (avail < afterMessage) { return; }
        uint64_t padLen = 0;
        size_t padN = 0;
        if (!hq_varint_read(p + afterMessage, avail - afterMessage,
                            &padLen, &padN)) {
            return;
        }
        if (padLen > 4096) {
            failStream(stream, HQError(HQErrorProtocol, @"TCPResponse padding 过长"));
            return;
        }
        size_t total = afterMessage + padN + (size_t)padLen;
        if (avail < total) { return; }
        std::string message((const char *)p + 1 + n, (size_t)msgLen);
        consume(stream, total);
        stream->responseParsed = true;
        if (status != 0) {
            failStream(stream, HQErrorF(HQErrorProtocol,
                                        @"服务端拒绝: %s",
                                        message.empty() ? "no message" : message.c_str()));
            return;
        }
        completeOpen(stream->shared_from_this(), nil);
        return;
    }

    // Hysteria v1 TCP
    if (avail < 7) { return; }
    uint8_t status = p[0];
    uint16_t msgLen = hq_read_u16(p + 5);
    if (avail < (size_t)7 + msgLen) { return; }
    std::string message((const char *)p + 7, msgLen);
    consume(stream, 7 + msgLen);
    stream->responseParsed = true;
    if (status == 0) {
        failStream(stream, HQErrorF(HQErrorProtocol,
                                    @"服务端拒绝: %s",
                                    message.empty() ? "no message" : message.c_str()));
        return;
    }
    completeOpen(stream->shared_from_this(), nil);
}

void HQClientImpl::drainStreams() {
    if (failed) { return; }
    std::vector<std::shared_ptr<HQStreamImpl>> snapshot;
    snapshot.reserve(streams.size());
    for (auto &entry : streams) { snapshot.push_back(entry.second); }

    for (auto &stream : snapshot) {
        processStreamResponse(stream.get());
        if (stream->role == HQStreamRole::Data) {
            if (!stream->responseParsed && !stream->detached) {
                if (stream->rxFailed) {
                    failStream(stream.get(), stream->rxError);
                } else if (stream->rxEof && stream->rxAvailable() == 0) {
                    failStream(stream.get(), HQError(
                        HQErrorProtocol, @"流在响应到达之前结束"));
                }
            }
            if (!stream->detached) { stream->drainRead(); }
        }
    }

    if (authFailureStatus != 0 && !authComplete && !failed) {
        if (authFailureStatus < 0) {
            fail(HQError(HQErrorProtocol, @"认证响应在完成之前结束"));
        } else {
            fail(HQErrorF(HQErrorAuthentication,
                          @"Hysteria2 认证被拒绝 (HTTP %d)", authFailureStatus));
        }
        return;
    }
    if (authSucceededPending && !authComplete && !failed) {
        authComplete = true;
        becomeReady();
    }
    if (authComplete) { processPending(); }

    if (!closedStreamIDs.empty()) {
        for (int64_t streamID : closedStreamIDs) { streams.erase(streamID); }
        closedStreamIDs.clear();
    }
}

// ── 发送 ──────────────────────────────────────────────────────────────────

void HQClientImpl::rawSend(const uint8_t *data, size_t len) {
    if (fd < 0 || failed) { return; }
    std::vector<std::vector<uint8_t>> packets;
    obfs.wrapOutgoing(data, len, packets);
    for (auto &packet : packets) {
        ssize_t n = send(fd, packet.data(), packet.size(), 0);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS) {
            fail(HQErrorF(HQErrorConnectionClosed, @"UDP 发送失败: %s",
                          strerror(errno)));
            return;
        }
    }
}

void HQClientImpl::flush() {
    if (!conn || failed || shuttingDown) { return; }
    if (proto == HQProto::Hy2 && handshakeDone && h3Ready && !authSubmitted) {
        submitAuthRequest();
    }
    for (int round = 0; round < 32; round++) {
        bool progress = false;
        if (h3 && writeHTTP3()) { progress = true; }

        std::vector<std::shared_ptr<HQStreamImpl>> active;
        active.reserve(streams.size());
        for (auto &entry : streams) { active.push_back(entry.second); }
        for (auto &stream : active) {
            if (writeStream(stream.get())) { progress = true; }
        }
        while (!failed && writeDatagrams()) { progress = true; }
        while (!failed && writeControl()) { progress = true; }
        if (!progress) { break; }
    }
}

bool HQClientImpl::writeHTTP3() {
    if (!h3 || failed) { return false; }
    bool progress = false;
    for (int burst = 0; burst < 16; burst++) {
        int64_t streamID = -1;
        int fin = 0;
        nghttp3_vec vec[8];
        nghttp3_ssize sveccnt = nghttp3_conn_writev_stream(h3, &streamID, &fin,
                                                           vec, 8);
        if (sveccnt < 0) {
            fail(HQErrorF(HQErrorProtocol, @"nghttp3_writev_stream: %s",
                          nghttp3_strerror((int)sveccnt)));
            return false;
        }
        size_t vcnt = (size_t)sveccnt;
        uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
        if (fin) { flags |= NGTCP2_WRITE_STREAM_FLAG_FIN; }
        uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
        ngtcp2_pkt_info pi = {};
        ngtcp2_path outPath = path;
        ngtcp2_ssize pdatalen = -1;
        ngtcp2_ssize n = ngtcp2_conn_writev_stream(
            conn, &outPath, &pi, buf, sizeof(buf), &pdatalen, flags,
            streamID, (const ngtcp2_vec *)vec, vcnt, hq_now());
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
            nghttp3_conn_block_stream(h3, streamID);
            progress = true;
            continue;
        }
        if (n == NGTCP2_ERR_STREAM_SHUT_WR) {
            nghttp3_conn_shutdown_stream_write(h3, streamID);
            progress = true;
            continue;
        }
        if (n < 0) {
            fail(HQErrorF(HQErrorConnectionClosed, @"写 HTTP/3 失败: %s",
                          ngtcp2_strerror((int)n)));
            return false;
        }
        if (n == 0) { break; }
        rawSend(buf, (size_t)n);
        if (failed) { return false; }
        if (pdatalen >= 0 && streamID >= 0) {
            int rv = nghttp3_conn_add_write_offset(h3, streamID, (size_t)pdatalen);
            if (rv != 0) {
                fail(HQErrorF(HQErrorProtocol, @"nghttp3 add_write_offset: %s",
                              nghttp3_strerror(rv)));
                return false;
            }
        }
        progress = true;
    }
    return progress;
}

bool HQClientImpl::writeStream(HQStreamImpl *stream) {
    if (!conn || failed || stream->closed || stream->detached || stream->id < 0) {
        return false;
    }
    bool hasData = stream->txWritten < stream->txLen;
    bool wantFin = stream->finRequested && !stream->finSent &&
                   stream->txWritten == stream->txLen;
    if (!hasData && !wantFin) { return false; }

    std::vector<ngtcp2_vec> vecs;
    size_t total = 0;
    if (hasData) {
        for (auto &chunk : stream->chunks) {
            uint64_t end = chunk.start + chunk.len;
            if (end <= stream->txWritten) { continue; }
            size_t offset = stream->txWritten > chunk.start
                                ? (size_t)(stream->txWritten - chunk.start)
                                : 0;
            ngtcp2_vec vec;
            vec.base = chunk.data + offset;
            vec.len = chunk.len - offset;
            vecs.push_back(vec);
            total += vec.len;
            if (vecs.size() >= 8) { break; }
        }
        if (vecs.empty()) { return false; }
    }

    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_pkt_info pi = {};
    ngtcp2_path outPath = path;
    ngtcp2_ssize pdatalen = -1;
    uint32_t flags = wantFin ? NGTCP2_WRITE_STREAM_FLAG_FIN
                             : NGTCP2_WRITE_STREAM_FLAG_NONE;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        conn, &outPath, &pi, buf, sizeof(buf), &pdatalen, flags, stream->id,
        vecs.empty() ? nullptr : vecs.data(), vecs.size(), hq_now());
    if (n < 0) {
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
            n == NGTCP2_ERR_STREAM_SHUT_WR ||
            n == NGTCP2_ERR_STREAM_NOT_FOUND) {
            return false;
        }
        fail(HQErrorF(HQErrorConnectionClosed, @"写 stream 失败: %s",
                      ngtcp2_strerror((int)n)));
        return false;
    }
    if (n == 0) { return false; }
    rawSend(buf, (size_t)n);
    if (pdatalen > 0) {
        stream->txWritten += (uint64_t)pdatalen;
        stream->completeSends(nil, true);
    }
    if (wantFin && pdatalen == (ngtcp2_ssize)total) {
        stream->finSent = true;
    }
    return true;
}

bool HQClientImpl::writeDatagrams() {
    if (datagramQueue.empty() || !conn || failed) { return false; }
    std::vector<uint8_t> payload = std::move(datagramQueue.front());
    datagramQueue.pop_front();

    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_pkt_info pi = {};
    ngtcp2_path outPath = path;
    int accepted = 0;
    ngtcp2_ssize n = ngtcp2_conn_write_datagram(
        conn, &outPath, &pi, buf, sizeof(buf), &accepted,
        NGTCP2_WRITE_DATAGRAM_FLAG_NONE, datagramID++, payload.data(),
        payload.size(), hq_now());
    if (n == NGTCP2_ERR_INVALID_STATE || n == NGTCP2_ERR_INVALID_ARGUMENT) {
        fail(HQError(HQErrorUnsupported, @"QUIC DATAGRAM 未被对端支持"));
        return false;
    }
    if (n < 0) {
        fail(HQErrorF(HQErrorConnectionClosed, @"写 DATAGRAM 失败: %s",
                      ngtcp2_strerror((int)n)));
        return false;
    }
    if (n == 0 || accepted == 0) {
        datagramQueue.push_front(std::move(payload));
        return false;
    }
    rawSend(buf, (size_t)n);
    return !failed;
}

bool HQClientImpl::writeControl() {
    if (!conn || failed) { return false; }
    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_pkt_info pi = {};
    ngtcp2_path outPath = path;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        conn, &outPath, &pi, buf, sizeof(buf), nullptr,
        NGTCP2_WRITE_STREAM_FLAG_NONE, -1, nullptr, 0, hq_now());
    if (n < 0) {
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) { return false; }
        fail(HQErrorF(HQErrorConnectionClosed, @"写控制包失败: %s",
                      ngtcp2_strerror((int)n)));
        return false;
    }
    if (n == 0) { return false; }
    rawSend(buf, (size_t)n);
    return !failed;
}

// ── 读 / 定时器 / 失败 ────────────────────────────────────────────────────

void HQClientImpl::onReadable() {
    onReadableFrom(fd);
}

void HQClientImpl::onReadableFrom(int sourceFD) {
    if (!conn || failed || sourceFD < 0) { return; }
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(sourceFD, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { break; }
            // 上一跳的 socket 在下一跳时被关掉，已经排队的 handler 读到
            // EBADF 是预期内的，不能因此判连接失败。
            if (sourceFD != fd) { return; }
            fail(HQErrorF(HQErrorConnectionClosed, @"UDP 接收失败: %s",
                          strerror(errno)));
            return;
        }
        if (n == 0) { continue; }
        std::vector<uint8_t> packet;
        if (!obfs.unwrapIncoming(buf, (size_t)n, packet)) { continue; }
        if (packet.empty()) { continue; }
        ngtcp2_path inPath = path;
        int rv = ngtcp2_conn_read_pkt(conn, &inPath, nullptr, packet.data(),
                                      packet.size(), hq_now());
        if (rv != 0) {
            if (callbackFailure) { fail(callbackFailure); }
            else if (rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
                fail(HQError(HQErrorHandshakeTimeout, @"QUIC 握手超时"));
            } else if (rv == NGTCP2_ERR_IDLE_CLOSE || rv == NGTCP2_ERR_DRAINING ||
                       rv == NGTCP2_ERR_CLOSING) {
                fail(HQError(HQErrorConnectionClosed, @"连接已关闭"));
            } else if (!handshakeDone) {
                fail(HQErrorF(HQErrorHandshake, @"QUIC 握手失败: %s",
                              ngtcp2_strerror(rv)));
            } else {
                fail(HQErrorF(HQErrorConnectionClosed, @"QUIC 连接错误: %s",
                              ngtcp2_strerror(rv)));
            }
            return;
        }
        if (callbackFailure) {
            fail(callbackFailure);
            return;
        }
    }
    drainStreams();
    flush();
    armTimer();
}

void HQClientImpl::onTimer() {
    if (!conn || failed) { return; }
    int rv = ngtcp2_conn_handle_expiry(conn, hq_now());
    if (rv != 0) {
        if (callbackFailure) { fail(callbackFailure); }
        else if (rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
            fail(HQError(HQErrorHandshakeTimeout, @"QUIC 握手超时"));
        } else if (rv == NGTCP2_ERR_IDLE_CLOSE) {
            fail(HQError(HQErrorConnectionClosed, @"连接空闲超时"));
        } else {
            fail(HQErrorF(HQErrorConnectionClosed, @"QUIC 连接超时: %s",
                          ngtcp2_strerror(rv)));
        }
        return;
    }
    drainStreams();
    flush();
    armTimer();
}

void HQClientImpl::armTimer() {
    if (!timer || !conn || failed) { return; }
    ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(conn);
    if (expiry == UINT64_MAX) {
        dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER,
                                  DISPATCH_TIME_FOREVER, 0);
        return;
    }
    uint64_t now = hq_now();
    uint64_t delta = expiry > now ? expiry - now : 0;
    if (delta > 1000000000ull) { delta = 1000000000ull; }
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)delta),
                              DISPATCH_TIME_FOREVER, 0);
}

void HQClientImpl::fail(NSError *error) {
    if (failed) { return; }
    failed = true;
    dead.store(true);
    failure = error ?: HQError(HQErrorConnectionClosed, @"连接已失败");
    HQLog(@"连接失败: %@", failure.localizedDescription);

    if (timer) { dispatch_source_cancel(timer); timer = nullptr; }
    if (hopTimer) { dispatch_source_cancel(hopTimer); hopTimer = nullptr; }
    if (readSource) { dispatch_source_cancel(readSource); readSource = nullptr; }
    if (prevReadSource) {
        dispatch_source_cancel(prevReadSource);
        prevReadSource = nullptr;
    }
    if (prevFD >= 0) { close(prevFD); prevFD = -1; }

    auto completions = std::move(connectCompletions);
    connectCompletions.clear();
    connectCompleted = true;
    for (auto &completion : completions) {
        if (completion) { completion(failure); }
    }

    for (auto &request : pendingStreams) {
        if (request.completion) { request.completion(nil, failure); }
    }
    pendingStreams.clear();
    for (auto &pending : pendingHy2UDP) {
        if (pending.completion) { pending.completion(nil, failure); }
    }
    pendingHy2UDP.clear();
    for (auto &pending : pendingHy1UDP) {
        if (pending.completion) { pending.completion(nil, failure); }
    }
    pendingHy1UDP.clear();
    for (auto &entry : associates) {
        if (entry.second.completion) { entry.second.completion(nil, failure); }
    }
    associates.clear();

    for (auto &entry : streams) {
        auto stream = entry.second;
        if (!stream->openCompleted) { completeOpen(stream, failure); }
        stream->deliverFailure(failure);
    }
    for (auto &entry : udpSessions) { entry.second->closeFromClient(); }
    udpSessions.clear();
    udpEnabledFlag.store(false);

    auto weak = weak_from_this();
    dispatch_async(queue, ^{
        auto self = weak.lock();
        if (self) { self->teardown(); }
    });
}

void HQClientImpl::shutdown() {
    if (shuttingDown || failed) { return; }
    shuttingDown = true;
    dead.store(true);
    NSError *canceled = HQError(HQErrorCanceled, @"连接已取消");

    if (timer) { dispatch_source_cancel(timer); timer = nullptr; }
    if (hopTimer) { dispatch_source_cancel(hopTimer); hopTimer = nullptr; }
    if (readSource) { dispatch_source_cancel(readSource); readSource = nullptr; }
    if (prevReadSource) {
        dispatch_source_cancel(prevReadSource);
        prevReadSource = nullptr;
    }
    if (prevFD >= 0) { close(prevFD); prevFD = -1; }

    auto completions = std::move(connectCompletions);
    connectCompletions.clear();
    for (auto &completion : completions) {
        if (completion) { completion(canceled); }
    }
    for (auto &request : pendingStreams) {
        if (request.completion) { request.completion(nil, canceled); }
    }
    pendingStreams.clear();
    for (auto &pending : pendingHy2UDP) {
        if (pending.completion) { pending.completion(nil, canceled); }
    }
    pendingHy2UDP.clear();
    for (auto &pending : pendingHy1UDP) {
        if (pending.completion) { pending.completion(nil, canceled); }
    }
    pendingHy1UDP.clear();
    for (auto &entry : associates) {
        if (entry.second.completion) { entry.second.completion(nil, canceled); }
    }
    associates.clear();

    for (auto &entry : streams) {
        auto stream = entry.second;
        if (!stream->openCompleted) { completeOpen(stream, canceled); }
        stream->deliverFailure(canceled);
    }
    for (auto &entry : udpSessions) { entry.second->closeFromClient(); }
    udpSessions.clear();
    udpEnabledFlag.store(false);

    if (conn) {
        uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
        ngtcp2_path outPath = path;
        ngtcp2_pkt_info pi = {};
        ngtcp2_ccerr ccerr;
        ngtcp2_ccerr_default(&ccerr);
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
            conn, &outPath, &pi, buf, sizeof(buf), &ccerr, hq_now());
        if (n > 0) { rawSend(buf, (size_t)n); }
    }
    auto weak = weak_from_this();
    dispatch_async(queue, ^{
        auto self = weak.lock();
        if (self) { self->teardown(); }
    });
}

void HQClientImpl::teardown() {
    if (timer) { dispatch_source_cancel(timer); timer = nullptr; }
    if (hopTimer) { dispatch_source_cancel(hopTimer); hopTimer = nullptr; }
    if (readSource) { dispatch_source_cancel(readSource); readSource = nullptr; }
    if (prevReadSource) {
        dispatch_source_cancel(prevReadSource);
        prevReadSource = nullptr;
    }
    if (prevFD >= 0) { close(prevFD); prevFD = -1; }
    // ngtcp2 的重传队列持有 TxChunk 指针，必须先删连接再释放流。
    if (conn) { ngtcp2_conn_del(conn); conn = nullptr; }
    streams.clear();
    closedStreamIDs.clear();
    associates.clear();
    pendingHy2UDP.clear();
    pendingHy1UDP.clear();
    for (auto &entry : udpSessions) { entry.second->closeFromClient(); }
    udpSessions.clear();
    datagramQueue.clear();
    if (h3) { nghttp3_conn_del(h3); h3 = nullptr; }
    if (ssl) { SSL_free(ssl); ssl = nullptr; }
    if (sslCtx) { SSL_CTX_free(sslCtx); sslCtx = nullptr; }
    if (fd >= 0) { close(fd); fd = -1; }
}

void HQClientImpl::detachStream(HQStreamImpl *stream) {
    if (!stream || stream->detached) { return; }
    stream->detached = true;
    stream->failureHandler = nil;
    stream->dropPendingRead(HQError(HQErrorCanceled, @"流已取消"));
    stream->completeSends(HQError(HQErrorCanceled, @"流已取消"), false);
    if (conn && !failed && stream->id >= 0) {
        ngtcp2_conn_shutdown_stream(conn, 0, stream->id, 0);
    }
    flush();
}

void HQClientImpl::streamClosed(int64_t streamID, bool reset, NSError *error) {
    auto it = streams.find(streamID);
    if (it == streams.end()) { return; }
    auto stream = it->second;
    stream->closed = true;
    if (reset && !stream->rxEof) {
        stream->rxFailed = true;
        stream->rxError = error ?: HQError(HQErrorStreamReset, @"服务端重置了流");
        stream->rxEof = true;
    } else if (!stream->rxEof && stream->detached) {
        stream->rxEof = true;
    }
    stream->completeSends(error ?: HQError(HQErrorConnectionClosed, @"流已关闭"), false);
    closedStreamIDs.push_back(streamID);
}

// ── UDP ───────────────────────────────────────────────────────────────────

void HQClientImpl::sendUDPPayload(std::shared_ptr<HQUDPSessionImpl> session,
                                  std::string targetHost, uint16_t targetPort,
                                  NSData *payload, HQCompletion completion) {
    if (!session || session->closed || failed || !conn) {
        if (completion) { completion(HQError(HQErrorCanceled, @"UDP 会话已关闭")); }
        return;
    }
    const uint8_t *data = (const uint8_t *)payload.bytes;
    size_t len = payload.length;
    const size_t maxDatagram = 1200;

    std::vector<std::vector<uint8_t>> frames;
    if (proto == HQProto::Hy2) {
        std::string address = hq_join_host_port(targetHost, targetPort);
        size_t headerSize = 8 + hq_varint_len(address.size()) + address.size();
        if (headerSize + len <= maxDatagram) {
            std::vector<uint8_t> frame;
            frame.reserve(headerSize + len);
            frame.push_back((uint8_t)(session->sessionID >> 24));
            frame.push_back((uint8_t)(session->sessionID >> 16));
            frame.push_back((uint8_t)(session->sessionID >> 8));
            frame.push_back((uint8_t)(session->sessionID));
            hq_put_u16(frame, 0);
            frame.push_back(0);
            frame.push_back(1);
            hq_varint_put(frame, address.size());
            frame.insert(frame.end(), address.begin(), address.end());
            frame.insert(frame.end(), data, data + len);
            frames.push_back(std::move(frame));
        } else {
            if (headerSize + 1 > maxDatagram) {
                if (completion) {
                    completion(HQError(HQErrorProtocol, @"UDP 目标地址过长"));
                }
                return;
            }
            size_t maxPayload = maxDatagram - headerSize;
            size_t count = (len + maxPayload - 1) / maxPayload;
            if (count > 255) {
                if (completion) {
                    completion(HQError(HQErrorProtocol, @"UDP 载荷过大"));
                }
                return;
            }
            uint16_t packetID = (uint16_t)(hq_random_uint32() % 0xfffe + 1);
            for (size_t i = 0; i < count; i++) {
                size_t offset = i * maxPayload;
                size_t take = std::min(maxPayload, len - offset);
                std::vector<uint8_t> frame;
                frame.reserve(headerSize + take);
                frame.push_back((uint8_t)(session->sessionID >> 24));
                frame.push_back((uint8_t)(session->sessionID >> 16));
                frame.push_back((uint8_t)(session->sessionID >> 8));
                frame.push_back((uint8_t)(session->sessionID));
                hq_put_u16(frame, packetID);
                frame.push_back((uint8_t)i);
                frame.push_back((uint8_t)count);
                hq_varint_put(frame, address.size());
                frame.insert(frame.end(), address.begin(), address.end());
                frame.insert(frame.end(), data + offset, data + offset + take);
                frames.push_back(std::move(frame));
            }
        }
    } else {
        size_t headerSize = 14 + targetHost.size();
        if (headerSize + len <= maxDatagram) {
            std::vector<uint8_t> frame;
            frame.reserve(headerSize + len);
            frame.push_back((uint8_t)(session->sessionID >> 24));
            frame.push_back((uint8_t)(session->sessionID >> 16));
            frame.push_back((uint8_t)(session->sessionID >> 8));
            frame.push_back((uint8_t)(session->sessionID));
            hq_put_u16(frame, (uint16_t)targetHost.size());
            frame.insert(frame.end(), targetHost.begin(), targetHost.end());
            hq_put_u16(frame, targetPort);
            hq_put_u16(frame, 0);
            frame.push_back(0);
            frame.push_back(1);
            hq_put_u16(frame, (uint16_t)len);
            frame.insert(frame.end(), data, data + len);
            frames.push_back(std::move(frame));
        } else {
            if (headerSize + 1 > maxDatagram) {
                if (completion) {
                    completion(HQError(HQErrorProtocol, @"UDP 目标地址过长"));
                }
                return;
            }
            size_t maxPayload = maxDatagram - headerSize;
            size_t count = (len + maxPayload - 1) / maxPayload;
            if (count > 255) {
                if (completion) {
                    completion(HQError(HQErrorProtocol, @"UDP 载荷过大"));
                }
                return;
            }
            uint16_t messageID = (uint16_t)(hq_random_uint32() % 0xfffe + 1);
            for (size_t i = 0; i < count; i++) {
                size_t offset = i * maxPayload;
                size_t take = std::min(maxPayload, len - offset);
                std::vector<uint8_t> frame;
                frame.reserve(headerSize + take);
                frame.push_back((uint8_t)(session->sessionID >> 24));
                frame.push_back((uint8_t)(session->sessionID >> 16));
                frame.push_back((uint8_t)(session->sessionID >> 8));
                frame.push_back((uint8_t)(session->sessionID));
                hq_put_u16(frame, (uint16_t)targetHost.size());
                frame.insert(frame.end(), targetHost.begin(), targetHost.end());
                hq_put_u16(frame, targetPort);
                hq_put_u16(frame, messageID);
                frame.push_back((uint8_t)i);
                frame.push_back((uint8_t)count);
                hq_put_u16(frame, (uint16_t)take);
                frame.insert(frame.end(), data + offset, data + offset + take);
                frames.push_back(std::move(frame));
            }
        }
    }

    for (auto &frame : frames) { datagramQueue.push_back(std::move(frame)); }
    flush();
    if (completion) { completion(failed ? failure : nil); }
}

void HQClientImpl::onDatagram(const uint8_t *data, size_t len) {
    if (proto == HQProto::Hy2) { onHy2Datagram(data, len); }
    else { onHy1Datagram(data, len); }
}

void HQClientImpl::onHy2Datagram(const uint8_t *data, size_t len) {
    if (len < 8) { return; }
    uint32_t sessionID = hq_read_u32(data);
    uint16_t packetID = hq_read_u16(data + 4);
    uint8_t fragID = data[6];
    uint8_t fragCount = data[7];
    uint64_t addrLen = 0;
    size_t n = 0;
    if (!hq_varint_read(data + 8, len - 8, &addrLen, &n)) { return; }
    if (addrLen == 0 || addrLen > 2048) { return; }
    size_t pos = 8 + n;
    if (len < pos + (size_t)addrLen + 1) { return; }
    std::string address((const char *)data + pos, (size_t)addrLen);
    pos += (size_t)addrLen;
    auto it = udpSessions.find(sessionID);
    if (it == udpSessions.end()) { return; }
    std::vector<uint8_t> complete;
    if (it->second->defragger.feed(packetID, fragID, fragCount,
                                   data + pos, len - pos, complete)) {
        it->second->enqueue(std::move(complete), std::move(address));
    }
}

void HQClientImpl::onHy1Datagram(const uint8_t *data, size_t len) {
    if (len < 14) { return; }
    uint32_t sessionID = hq_read_u32(data);
    uint16_t hostLen = hq_read_u16(data + 4);
    size_t pos = 6;
    if (len < pos + (size_t)hostLen + 8) { return; }
    std::string host((const char *)data + pos, hostLen);
    pos += hostLen;
    uint16_t port = hq_read_u16(data + pos);
    pos += 2;
    uint16_t messageID = hq_read_u16(data + pos);
    pos += 2;
    uint8_t fragID = data[pos];
    uint8_t fragCount = data[pos + 1];
    pos += 2;
    uint16_t dataLen = hq_read_u16(data + pos);
    pos += 2;
    if (len < pos + dataLen) { return; }
    auto it = udpSessions.find(sessionID);
    if (it == udpSessions.end()) { return; }
    std::vector<uint8_t> complete;
    if (it->second->defragger.feed(messageID, fragID, fragCount,
                                   data + pos, dataLen, complete)) {
        it->second->enqueue(std::move(complete),
                            hq_join_host_port(host, port));
    }
}

void HQClientImpl::closeUDPSession(HQUDPSessionImpl *session) {
    if (!session) { return; }
    auto weak = weak_from_this();
    auto shared = session->shared_from_this();
    dispatch_async(queue, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->udpSessions.erase(shared->sessionID);
        shared->closeFromClient();
        if (shared->associateStreamID >= 0 && self->conn && !self->failed) {
            ngtcp2_conn_shutdown_stream(self->conn, 0,
                                        shared->associateStreamID, 0);
            self->flush();
        }
    });
}

// ── 端口跳跃 ──────────────────────────────────────────────────────────────

void HQClientImpl::startHopTimer() {
    if (hopTimer || hopPorts.size() < 2 || hopSeconds < 5) { return; }
    hopTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (!hopTimer) { return; }
    uint64_t interval = (uint64_t)(hopSeconds * 1000000000.0);
    dispatch_source_set_timer(hopTimer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)interval),
                              interval, interval / 10);
    auto weak = weak_from_this();
    dispatch_source_set_event_handler(hopTimer, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onHopTimer();
    });
    dispatch_resume(hopTimer);
    HQLog(@"端口跳跃已启动 ports=%zu 间隔=%.1fs",
          hopPorts.size(), hopSeconds);
}

int HQClientImpl::makeSocket(uint16_t serverPort, struct sockaddr_storage *local,
                             socklen_t *localLen) {
    struct sockaddr_storage target = remoteAddr;
    hq_set_sockaddr_port(target, serverPort);
    int newFD = socket(target.ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (newFD < 0) { return -1; }
    if (connect(newFD, (struct sockaddr *)&target, remoteAddrLen) != 0) {
        close(newFD);
        return -1;
    }
    fcntl(newFD, F_SETFL, fcntl(newFD, F_GETFL, 0) | O_NONBLOCK);
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(newFD, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_storage ss = {};
    socklen_t sl = sizeof(ss);
    if (getsockname(newFD, (struct sockaddr *)&ss, &sl) != 0) {
        close(newFD);
        return -1;
    }
    if (local) { memcpy(local, &ss, sl); }
    if (localLen) { *localLen = sl; }
    return newFD;
}

void HQClientImpl::performHop() {
    if (!conn || !ready || failed || shuttingDown || !handshakeConfirmed) { return; }
    if (hopPorts.size() < 2) { return; }
    uint16_t next = currentPort;
    for (int attempt = 0; attempt < 4 && next == currentPort; attempt++) {
        next = hopPorts[hq_random_uint32() % hopPorts.size()];
    }
    if (next == currentPort) { next = hopPorts[0] == currentPort ? hopPorts[1] : hopPorts[0]; }

    struct sockaddr_storage newLocal = {};
    socklen_t newLocalLen = 0;
    int newFD = makeSocket(next, &newLocal, &newLocalLen);
    if (newFD < 0) {
        HQLog(@"端口跳跃：创建新 socket 失败 (%s)", strerror(errno));
        return;
    }
    bool rebind = (proto == HQProto::Hy1);
    struct sockaddr_storage newRemote = remoteAddr;
    hq_set_sockaddr_port(newRemote, next);
    if (!rebind) {
        ngtcp2_path newPath = {};
        newPath.local.addr = (struct sockaddr *)&newLocal;
        newPath.local.addrlen = newLocalLen;
        newPath.remote.addr = (struct sockaddr *)&newRemote;
        newPath.remote.addrlen = remoteAddrLen;
        int rv = ngtcp2_conn_initiate_immediate_migration(conn, &newPath,
                                                          hq_now());
        if (rv != 0) {
            HQLog(@"端口跳跃：迁移失败 %s", ngtcp2_strerror(rv));
            close(newFD);
            return;
        }
    }
    if (rebind) {
        // 旧 socket 再保留一个跳跃周期，接收服务端认识到新地址之前还发往
        // 旧端口的包（v1 hop.go 的 prevConn）；下一跳才关掉。
        if (prevReadSource) {
            dispatch_source_cancel(prevReadSource);
            prevReadSource = nullptr;
        }
        if (prevFD >= 0) {
            close(prevFD);
            prevFD = -1;
        }
        prevFD = fd;
        prevReadSource = readSource;
        readSource = nullptr;
    } else {
        if (readSource) {
            dispatch_source_cancel(readSource);
            readSource = nullptr;
        }
        if (fd >= 0) { close(fd); }
    }
    fd = newFD;
    // v1 的官方服务端（apernet/quic-go 0.34 fork）在 transport params 里
    // 声明 disable_active_migration，ngtcp2 的 initiate_*_migration 会返回
    // ERR_INVALID_STATE。官方 v1 客户端也不通知 QUIC 层：它只换本地 UDP
    // socket 和目标端口，服务端收到新地址的包后自己 SetRemoteAddr
    // （fork 里的连接迁移）。这里保持一致——读写继续用旧 path，否则
    // ngtcp2 会把新 path 的包当成 unknown path 丢掉。
    if (!rebind) {
        memcpy(&localAddr, &newLocal, newLocalLen);
        localAddrLen = newLocalLen;
        memcpy(&remoteAddr, &newRemote, remoteAddrLen);
        path.local.addr = (struct sockaddr *)&localAddr;
        path.local.addrlen = localAddrLen;
        path.remote.addr = (struct sockaddr *)&remoteAddr;
        path.remote.addrlen = remoteAddrLen;
    }
    currentPort = next;
    port = next;
    installReadSource();
    if (rebind) {
        HQLog(@"端口跳跃：→ 服务端端口 %u（v1 换包连接）", (unsigned)next);
    } else {
        HQLog(@"端口跳跃：→ 服务端端口 %u", (unsigned)next);
    }
    flush();
    armTimer();
}

void HQClientImpl::onHopTimer() {
    performHop();
}

// ── ObjC 包装：HQStream ───────────────────────────────────────────────────

// MARK: - 包连接层混淆的 ObjC 包装（SwiftQUIC 用）

@implementation HQObfsCodec {
    HQObfs _obfs;
}

- (instancetype)initWithType:(NSString *)type
                    password:(NSString *)password
                   minPacket:(NSInteger)minPacket
                   maxPacket:(NSInteger)maxPacket {
    self = [super init];
    if (self == nil) { return nil; }
    HQObfs::Kind kind = HQObfs::Kind::Salamander;
    if ([type isEqualToString:@"gecko"]) {
        kind = HQObfs::Kind::Gecko;
    } else if (![type isEqualToString:@"salamander"]) {
        return nil;
    }
    _obfs.configure(kind, std::string(password.UTF8String ?: ""),
                    (int)minPacket, (int)maxPacket);
    return self;
}

- (NSArray<NSData *> *)wrapOutgoing:(NSData *)packet {
    std::vector<std::vector<uint8_t>> packets;
    _obfs.wrapOutgoing((const uint8_t *)packet.bytes, packet.length, packets);
    NSMutableArray<NSData *> *result = [NSMutableArray arrayWithCapacity:packets.size()];
    for (auto &p : packets) {
        [result addObject:[NSData dataWithBytes:p.data() length:p.size()]];
    }
    return result;
}

- (NSData *)unwrapIncoming:(NSData *)packet {
    std::vector<uint8_t> out;
    if (!_obfs.unwrapIncoming((const uint8_t *)packet.bytes, packet.length, out) ||
        out.empty()) {
        return nil;
    }
    return [NSData dataWithBytes:out.data() length:out.size()];
}

@end

@implementation HQStream

- (instancetype)initWithImpl:(std::shared_ptr<HQStreamImpl>)impl {
    self = [super init];
    if (self) { _impl = std::move(impl); }
    return self;
}

- (void)sendData:(NSData *)data completion:(HQCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(HQError(HQErrorCanceled, @"流已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    dispatch_async(client->queue, ^{
        if (impl->closed || impl->detached) {
            completion(HQError(HQErrorCanceled, @"流已关闭"));
            return;
        }
        impl->queueSend(data, completion);
        client->flush();
    });
}

- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(HQReadCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, YES, HQError(HQErrorCanceled, @"流已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(nil, YES, HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    dispatch_async(client->queue, ^{
        if (impl->detached) {
            completion(nil, YES, HQError(HQErrorCanceled, @"流已取消"));
            return;
        }
        if (impl->pendingRead) {
            completion(nil, YES, HQError(HQErrorProtocol, @"另一个 receive 还在途"));
            return;
        }
        impl->pendingRead = completion;
        impl->pendingReadMax = length;
        impl->drainRead();
    });
}

- (void)setFailureHandler:(HQCompletion)failureHandler {
    _failureHandler = [failureHandler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        if (impl->rxFailed && !impl->pendingRead && failureHandler) {
            NSError *error = impl->rxError ?: HQError(HQErrorConnectionClosed,
                                                      @"连接已关闭");
            failureHandler(error);
            return;
        }
        impl->failureHandler = failureHandler;
    });
}

- (HQCompletion)failureHandler {
    return _failureHandler;
}

- (void)finishSend {
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        if (impl->closed || impl->detached) { return; }
        impl->finRequested = true;
        client->flush();
    });
}

- (void)cancel {
    auto impl = std::move(_impl);
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        client->detachStream(impl.get());
    });
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        client->detachStream(impl.get());
    });
}

@end

// ── ObjC 包装：UDP 会话 ───────────────────────────────────────────────────

@implementation Hysteria2UDPSession

- (instancetype)initWithImpl:(std::shared_ptr<HQUDPSessionImpl>)impl {
    self = [super init];
    if (self) { _impl = std::move(impl); }
    return self;
}

- (void)sendData:(NSData *)data host:(NSString *)host port:(uint16_t)port
      completion:(HQCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(HQError(HQErrorCanceled, @"UDP 会话已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    std::string targetHost = host.UTF8String ?: "";
    NSData *payload = [data copy];
    dispatch_async(client->queue, ^{
        client->sendUDPPayload(impl, targetHost, port, payload, completion);
    });
}

- (NSData *)receiveWithAddress:(NSString **)address {
    auto impl = _impl;
    if (!impl) { return nil; }
    std::vector<uint8_t> data;
    std::string addr;
    if (!impl->receive(data, addr)) { return nil; }
    if (address) { *address = [NSString stringWithUTF8String:addr.c_str()]; }
    return [NSData dataWithBytes:data.data() length:data.size()];
}

- (void)close {
    auto impl = _impl;
    if (!impl) { return; }
    impl->close();
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (impl) { impl->close(); }
}

@end

@implementation Hysteria1UDPSession

- (instancetype)initWithImpl:(std::shared_ptr<HQUDPSessionImpl>)impl {
    self = [super init];
    if (self) { _impl = std::move(impl); }
    return self;
}

- (void)sendData:(NSData *)data host:(NSString *)host port:(uint16_t)port
      completion:(HQCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(HQError(HQErrorCanceled, @"UDP 会话已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(HQError(HQErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    std::string targetHost = host.UTF8String ?: "";
    NSData *payload = [data copy];
    dispatch_async(client->queue, ^{
        client->sendUDPPayload(impl, targetHost, port, payload, completion);
    });
}

- (NSData *)receiveWithAddress:(NSString **)address {
    auto impl = _impl;
    if (!impl) { return nil; }
    std::vector<uint8_t> data;
    std::string addr;
    if (!impl->receive(data, addr)) { return nil; }
    if (address) { *address = [NSString stringWithUTF8String:addr.c_str()]; }
    return [NSData dataWithBytes:data.data() length:data.size()];
}

- (void)close {
    auto impl = _impl;
    if (!impl) { return; }
    impl->close();
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (impl) { impl->close(); }
}

@end

// ── ObjC 包装：Hysteria2Client ────────────────────────────────────────────

@interface Hysteria2Client () {
    std::shared_ptr<HQClientImpl> _impl;
}
@end

@implementation Hysteria2Client

- (instancetype)initWithServer:(NSString *)server
                          port:(uint16_t)port
                           sni:(NSString *)sni
                      insecure:(BOOL)insecure
                          auth:(NSString *)auth
                       downBps:(uint64_t)downBps
                         upBps:(uint64_t)upBps
                      obfsType:(NSString *)obfsType
                  obfsPassword:(NSString *)obfsPassword
                      geckoMin:(NSInteger)geckoMin
                      geckoMax:(NSInteger)geckoMax
                         ports:(NSArray<NSNumber *> *)ports
                    hopSeconds:(double)hopSeconds {
    self = [super init];
    if (!self) { return nil; }
    auto impl = std::make_shared<HQClientImpl>();
    impl->proto = HQProto::Hy2;
    impl->host = server.UTF8String ?: "";
    impl->port = port;
    impl->currentPort = port;
    impl->sni = sni.UTF8String ?: "";
    impl->insecure = insecure;
    impl->auth = auth.UTF8String ?: "";
    impl->downBps = downBps;
    impl->upBps = upBps;
    impl->alpn = {"h3"};
    impl->hopSeconds = hopSeconds;

    std::string obfsName = obfsType.lowercaseString.UTF8String ?: "";
    if (obfsName == "salamander") {
        impl->obfs.configure(HQObfs::Kind::Salamander,
                             obfsPassword.UTF8String ?: "",
                             (int)geckoMin, (int)geckoMax);
    } else if (obfsName == "gecko") {
        impl->obfs.configure(HQObfs::Kind::Gecko,
                             obfsPassword.UTF8String ?: "",
                             (int)geckoMin, (int)geckoMax);
    }
    for (NSNumber *number in ports) {
        uint16_t value = (uint16_t)number.unsignedShortValue;
        if (value > 0) { impl->hopPorts.push_back(value); }
    }
    if (!impl->hopPorts.empty()) {
        impl->currentPort =
            impl->hopPorts[hq_random_uint32() % impl->hopPorts.size()];
        impl->port = impl->currentPort;
    }
    _impl = impl;
    return self;
}

- (void)connectWithCompletion:(HQCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(HQError(HQErrorCanceled, @"客户端已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        if (impl->ready) { completion(nil); return; }
        if (impl->failed) {
            completion(impl->failure);
            return;
        }
        impl->connectCompletions.push_back(completion);
        impl->start();
        impl->flush();
    });
}

- (void)openStreamToHost:(NSString *)host port:(uint16_t)port
              completion:(void (^)(HQStream *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, HQError(HQErrorCanceled, @"客户端已释放"));
        return;
    }
    std::string target = host.UTF8String ?: "";
    dispatch_async(impl->queue, ^{
        impl->openStream(target, port, completion);
    });
}

- (void)createUDPSessionWithCompletion:(void (^)(Hysteria2UDPSession *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, HQError(HQErrorCanceled, @"客户端已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        impl->createUDPSession2(completion);
    });
}

- (BOOL)udpEnabled {
    auto impl = _impl;
    return impl ? impl->udpEnabledFlag.load() : NO;
}

- (BOOL)usable {
    auto impl = _impl;
    return impl && !impl->dead.load() ? YES : NO;
}

- (void)cancel {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{ impl->shutdown(); });
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{ impl->shutdown(); });
}

@end

// ── ObjC 包装：Hysteria1Client ────────────────────────────────────────────

@interface Hysteria1Client () {
    std::shared_ptr<HQClientImpl> _impl;
}
@end

@implementation Hysteria1Client

- (instancetype)initWithServer:(NSString *)server
                          port:(uint16_t)port
                           sni:(NSString *)sni
                      insecure:(BOOL)insecure
                          auth:(NSData *)auth
                         upBps:(uint64_t)upBps
                       downBps:(uint64_t)downBps
                          alpn:(NSArray<NSString *> *)alpn
                      fastOpen:(BOOL)fastOpen
                    disableMTU:(BOOL)disableMTU
                      obfsType:(NSString *)obfsType
                  obfsPassword:(NSString *)obfsPassword
                         ports:(NSArray<NSNumber *> *)ports
                    hopSeconds:(double)hopSeconds {
    self = [super init];
    if (!self) { return nil; }
    auto impl = std::make_shared<HQClientImpl>();
    impl->proto = HQProto::Hy1;
    impl->host = server.UTF8String ?: "";
    impl->port = port;
    impl->currentPort = port;
    impl->sni = sni.UTF8String ?: "";
    impl->insecure = insecure;
    impl->upBps = upBps;
    impl->downBps = downBps;
    impl->fastOpen = fastOpen;
    impl->disableMTU = disableMTU;
    impl->hopSeconds = hopSeconds > 0 ? hopSeconds : 10;
    std::string obfsName = obfsType.lowercaseString.UTF8String ?: "";
    if (obfsName == "xplus") {
        impl->obfs.configure(HQObfs::Kind::XPlus,
                             obfsPassword.UTF8String ?: "", 0, 0);
    } else if (obfsName == "wechat") {
        impl->obfs.configure(HQObfs::Kind::WeChat,
                             obfsPassword.UTF8String ?: "", 0, 0);
    }
    for (NSNumber *number in ports) {
        uint16_t value = (uint16_t)number.unsignedShortValue;
        if (value > 0) { impl->hopPorts.push_back(value); }
    }
    if (!impl->hopPorts.empty()) {
        impl->currentPort =
            impl->hopPorts[hq_random_uint32() % impl->hopPorts.size()];
        impl->port = impl->currentPort;
    }
    const uint8_t *bytes = (const uint8_t *)auth.bytes;
    impl->authBytes.assign(bytes, bytes + auth.length);
    if (!alpn || alpn.count == 0) {
        impl->alpn = {"hysteria"};
    } else {
        for (NSString *item in alpn) {
            std::string value = item.UTF8String ?: "";
            if (!value.empty()) { impl->alpn.push_back(value); }
        }
    }
    if (impl->alpn.empty()) { impl->alpn = {"hysteria"}; }
    _impl = impl;
    return self;
}

- (void)connectWithCompletion:(HQCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(HQError(HQErrorCanceled, @"客户端已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        if (impl->ready) { completion(nil); return; }
        if (impl->failed) {
            completion(impl->failure);
            return;
        }
        impl->connectCompletions.push_back(completion);
        impl->start();
        impl->flush();
    });
}

- (void)openStreamToHost:(NSString *)host port:(uint16_t)port
              completion:(void (^)(HQStream *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, HQError(HQErrorCanceled, @"客户端已释放"));
        return;
    }
    std::string target = host.UTF8String ?: "";
    dispatch_async(impl->queue, ^{
        impl->openStream(target, port, completion);
    });
}

- (void)createUDPSessionWithCompletion:(void (^)(Hysteria1UDPSession *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, HQError(HQErrorCanceled, @"客户端已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        impl->createUDPSession1(completion);
    });
}

- (BOOL)usable {
    auto impl = _impl;
    return impl && !impl->dead.load() ? YES : NO;
}

- (void)cancel {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{ impl->shutdown(); });
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{ impl->shutdown(); });
}

@end
