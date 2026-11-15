// 包连接层混淆（QUIC 无感知）。
//
// 这里是 Hysteria2 的 salamander / gecko 与 Hysteria v1 的 XPlus / wechat
// 的 C++ 实现：QUIC 层只把组好的 UDP 载荷交进来，encode 返回线上包，
// decode 每次消费一个线上包（gecko/wechat 分片未齐时返回 nil）。
//
// Hysteria2 / Hysteria v1 的 QUIC 连接层都已经在 SwiftQUIC 上（见
// Hysteria2SwiftClient.swift / Hysteria1SwiftClient.swift）；本文件不再
// 包含任何 ngtcp2 / nghttp3 / BoringSSL 握手代码。

#import "HysteriaQUICC.h"

#include <openssl/blake2.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <string>
#include <vector>

static uint64_t hq_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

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


static uint16_t hq_read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}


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
    HQObfs::Kind kind;
    if ([type isEqualToString:@"salamander"]) {
        kind = HQObfs::Kind::Salamander;
    } else if ([type isEqualToString:@"gecko"]) {
        kind = HQObfs::Kind::Gecko;
    } else if ([type isEqualToString:@"xplus"]) {
        kind = HQObfs::Kind::XPlus;
    } else if ([type isEqualToString:@"wechat"]) {
        kind = HQObfs::Kind::WeChat;
    } else {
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
