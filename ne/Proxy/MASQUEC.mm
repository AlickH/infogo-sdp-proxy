// MASQUE（HTTP/3）原生客户端：ngtcp2 传输 + nghttp3 HTTP/3 + BoringSSL (TLS 1.3)。
//
// ── 协议事实 ──────────────────────────────────────────────────────────────
//
// 1. HTTP/3（RFC 9114）：QUIC 握手完成后客户端必须先开三条单向流分别承载
//    control stream（类型 0x00，首帧 SETTINGS）、QPACK encoder（0x02）和
//    QPACK decoder（0x03）。三条流由 nghttp3 管理，本文件只负责在 1-RTT
//    密钥装好后创建它们并绑定。
//
// 2. TCP-over-HTTP/3 CONNECT（mihomo `network: h3-l4proxy`）：
//
//        :method    = CONNECT
//        :authority = 目标 host:port
//
//    普通 CONNECT 不带 :scheme/:path/:protocol（RFC 9114 §4.4）；2xx 之后
//    请求流就是一条裸 TCP 字节管道，双向随便写。这是 Cloudflare
//    consumer-masque-proxy 的用法，也是 mihomo L4Client 的用法。
//
// 3. CONNECT-UDP（RFC 9298）：
//
//        :method    = CONNECT
//        :protocol  = connect-udp
//        :scheme    = https
//        :authority = MASQUE 服务端
//        :path      = /.well-known/masque/udp/<target_host>/<target_port>/
//        capsule-protocol: ?1
//
//    2xx 且响应带 `capsule-protocol: ?1` 后：
//      - capsule 模式：请求流 body 是 capsule 序列，DATAGRAM capsule
//        （type 0x00）的载荷就是 UDP 载荷（无 context ID 的 URI 模板）。
//      - datagram 模式：双方 SETTINGS 都开 H3_DATAGRAM(0x33) 后，可以用
//        QUIC DATAGRAM 承载，载荷 = Quarter Stream ID(varint) + UDP 载荷。
//
//    需要澄清一个常见误解：**RFC 9298 只能承载 UDP**，没有 TCP。要承载
//    TCP 目标，标准手段是上面的 L4 CONNECT，或者 CONNECT-IP（RFC 9484）
//    + 用户态 IP 栈。本模块实现了前两者（CONNECT 与 CONNECT-UDP）。
//
// 4. QPACK（RFC 9204）由 nghttp3 完整实现（encoder/decoder 流、动态表、
//    blocked streams），本文件不重复造。
//
// ── 认证（与 mihomo masque 一致）─────────────────────────────────────────
//
// `private-key` 是 base64 DER（x509.ParseECPrivateKey 的 SEC1 格式），
// 这里用它现生成一张自签 ECDSA 证书作为 TLS 客户端证书。`public-key`
// 是 base64 DER 的 PKIX 公钥，握手完成后与对端叶子证书公钥比较——
// WARP 的 MASQUE 端点会用客户端证书公钥识别账号，并用这个 pin 代替
// 证书链校验（SNI 通常不是 endpoint 域名，证书链本来也不可信）。
//
// ── 线程 ─────────────────────────────────────────────────────────────────
//
// 所有 ngtcp2/nghttp3 调用都在内部串行队列上；completion/handler 也在
// 该队列上执行。Swift 侧负责切回自己的队列（与 ShadowQUICC 相同）。
// 上层的回调一律延迟到 ngtcp2 回调之外（drainStreams）执行，避免在
// ngtcp2 仍持有栈帧时重入 send/flush。

#import "MASQUEC.h"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <nghttp2/nghttp2.h>
#include <nghttp3/nghttp3.h>

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

NSErrorDomain const MASQUEErrorDomain = @"MASQUEErrorDomain";

static NSError *MASQUEError(MASQUEErrorCode code, NSString *message) {
    return [NSError errorWithDomain:MASQUEErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"masque"}];
}

static void MASQUELog(NSString *format, ...) {
    static const BOOL enabled = getenv("MASQUE_DEBUG") != nullptr;
    if (!enabled) { return; }
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"[masque] %@", message);
}

static uint64_t mq_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static bool mq_is_ip_literal(const std::string &host) {
    struct in_addr v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

static bool mq_is_ipv6_literal(const std::string &host) {
    struct in6_addr v6;
    return inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

/// RFC 9000 变长整数。成功返回 true，consumed 是读掉的字节数。
static bool mq_read_varint(const uint8_t *data, size_t len,
                           uint64_t &value, size_t &consumed) {
    if (len < 1) { return false; }
    // RFC 9000 §16：2 位前缀 00/01/10/11 分别表示 1/2/4/8 字节。
    size_t n = (size_t)1 << (data[0] >> 6);
    if (len < n) { return false; }
    value = (uint64_t)(data[0] & 0x3f);
    for (size_t i = 1; i < n; i++) { value = (value << 8) | data[i]; }
    consumed = n;
    return true;
}

static void mq_append_varint(std::vector<uint8_t> &out, uint64_t value) {
    if (value < 0x40) {
        out.push_back((uint8_t)value);
    } else if (value < 0x4000) {
        out.push_back((uint8_t)(0x40 | (value >> 8)));
        out.push_back((uint8_t)(value & 0xff));
    } else if (value < 0x40000000) {
        out.push_back((uint8_t)(0x80 | (value >> 24)));
        out.push_back((uint8_t)((value >> 16) & 0xff));
        out.push_back((uint8_t)((value >> 8) & 0xff));
        out.push_back((uint8_t)(value & 0xff));
    } else {
        out.push_back((uint8_t)(0xc0 | ((value >> 56) & 0x3f)));
        out.push_back((uint8_t)((value >> 48) & 0xff));
        out.push_back((uint8_t)((value >> 40) & 0xff));
        out.push_back((uint8_t)((value >> 32) & 0xff));
        out.push_back((uint8_t)((value >> 24) & 0xff));
        out.push_back((uint8_t)((value >> 16) & 0xff));
        out.push_back((uint8_t)((value >> 8) & 0xff));
        out.push_back((uint8_t)(value & 0xff));
    }
}

/// 把 host:port 格式化成 URI authority / CONNECT :authority。
/// IPv6 需要方括号，否则 "::1:443" 无法区分地址与端口。
static std::string mq_authority(const std::string &host, uint16_t port,
                               bool alwaysPort) {
    std::string out = mq_is_ipv6_literal(host) ? "[" + host + "]" : host;
    if (alwaysPort || port != 443) {
        out += ":";
        out += std::to_string((unsigned)port);
    }
    return out;
}


// ── CONNECT-IP capsule 解析 ───────────────────────────────────────────────
//
// RFC 9484 里只有三种与 IP 配置有关的 capsule：
//   0x01 ADDRESS_ASSIGN      （peer → 本端，分配地址）
//   0x02 ADDRESS_REQUEST     （本端 → peer，请求地址；本实现不发）
//   0x03 ROUTE_ADVERTISEMENT （双方，声明可路由的 start/end 区间）
// IP 包本身**不是** capsule：RFC 9484 §6 规定用 HTTP Datagram，
// 载荷 = Context ID(varint, IP 包为 0) + 完整 IP 包。

struct MQU128 {
    uint64_t hi = 0;
    uint64_t lo = 0;
};

static bool mq_u128_leq(MQU128 a, MQU128 b) {
    return a.hi < b.hi || (a.hi == b.hi && a.lo <= b.lo);
}

static MQU128 mq_u128_add(MQU128 a, MQU128 b) {
    MQU128 out;
    out.lo = a.lo + b.lo;
    out.hi = a.hi + b.hi + (out.lo < a.lo ? 1 : 0);
    return out;
}

static int mq_u128_trailing_zeros(MQU128 v) {
    if (v.lo != 0) { return __builtin_ctzll(v.lo); }
    if (v.hi != 0) { return 64 + __builtin_ctzll(v.hi); }
    return 128;
}

static MQU128 mq_u128_from_bytes(const uint8_t *p) {
    MQU128 out;
    for (int i = 0; i < 8; i++) { out.hi = (out.hi << 8) | p[i]; }
    for (int i = 8; i < 16; i++) { out.lo = (out.lo << 8) | p[i]; }
    return out;
}

static std::string mq_ipv4_to_string(uint32_t value) {
    struct in_addr addr;
    addr.s_addr = htonl(value);
    char buf[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return std::string(buf);
}

static std::string mq_ipv6_to_string(MQU128 value) {
    uint8_t bytes[16];
    for (int i = 0; i < 8; i++) { bytes[i] = (uint8_t)(value.hi >> (56 - i * 8)); }
    for (int i = 0; i < 8; i++) { bytes[8 + i] = (uint8_t)(value.lo >> (56 - i * 8)); }
    char buf[INET6_ADDRSTRLEN] = {};
    inet_ntop(AF_INET6, bytes, buf, sizeof(buf));
    return std::string(buf);
}

/// IPv4 [start,end]（host order）→ 前缀列表。覆盖 /0（start=0,end=UINT32_MAX）。
static bool mq_ipv4_range_prefixes(uint32_t start, uint32_t end,
                                   std::vector<std::string> &out) {
    uint64_t s = start;
    uint64_t e = end;
    while (s <= e) {
        int align = (s == 0) ? 32 : __builtin_ctzll(s);
        int len = 32 - align;
        uint64_t size = 0;
        for (;;) {
            if (len > 32) { return false; }
            size = 1ull << (32 - len);
            if (s + size - 1 <= e) { break; }
            ++len;
        }
        out.push_back(mq_ipv4_to_string((uint32_t)s) + "/" + std::to_string(len));
        if (out.size() > 4096) { return false; }
        s += size;
    }
    return true;
}

/// IPv6 [start,end] → 前缀列表。128 位区间按最长对齐块逐段展开。
static bool mq_ipv6_range_prefixes(const uint8_t startBytes[16],
                                   const uint8_t endBytes[16],
                                   std::vector<std::string> &out) {
    MQU128 s = mq_u128_from_bytes(startBytes);
    MQU128 e = mq_u128_from_bytes(endBytes);
    if (!mq_u128_leq(s, e)) { return false; }
    for (;;) {
        int align = mq_u128_trailing_zeros(s);
        int len = 128 - align;
        MQU128 blockEnd;
        bool fits = false;
        for (;;) {
            if (len > 128) { return false; }
            if (len == 0) {
                blockEnd = {UINT64_MAX, UINT64_MAX};
                fits = (s.hi == 0 && s.lo == 0);
            } else {
                int bits = 128 - len;  // 1..127
                MQU128 sizeMinusOne;
                if (bits >= 64) {
                    sizeMinusOne.hi = (bits == 64) ? 0 : ((1ull << (bits - 64)) - 1);
                    sizeMinusOne.lo = UINT64_MAX;
                } else {
                    sizeMinusOne.hi = 0;
                    sizeMinusOne.lo = (1ull << bits) - 1;
                }
                blockEnd = mq_u128_add(s, sizeMinusOne);
                fits = mq_u128_leq(blockEnd, e);
            }
            if (fits) { break; }
            ++len;
        }
        out.push_back(mq_ipv6_to_string(s) + "/" + std::to_string(len));
        if (out.size() > 4096) { return false; }
        if (len == 0) { break; }  // s=::, e=ffff:...，唯一覆盖全部
        MQU128 next = mq_u128_add(blockEnd, {0, 1});
        if (!mq_u128_leq(next, e)) { break; }
        s = next;
    }
    return true;
}

static bool mq_parse_address_assign(const uint8_t *data, size_t len,
                                    std::vector<std::string> &out) {
    size_t pos = 0;
    while (pos < len) {
        uint64_t requestID = 0;
        size_t consumed = 0;
        if (!mq_read_varint(data + pos, len - pos, requestID, consumed)) {
            return false;
        }
        (void)requestID;
        pos += consumed;
        if (pos >= len) { return false; }
        uint8_t version = data[pos++];
        size_t addrLen = version == 4 ? 4 : (version == 6 ? 16 : 0);
        if (addrLen == 0 || pos + addrLen + 1 > len) { return false; }
        const uint8_t *addr = data + pos;
        pos += addrLen;
        uint8_t prefixLen = data[pos++];
        if (prefixLen > addrLen * 8) { return false; }
        char buf[INET6_ADDRSTRLEN] = {};
        if (!inet_ntop(version == 4 ? AF_INET : AF_INET6, addr, buf, sizeof(buf))) {
            return false;
        }
        out.push_back(std::string(buf) + "/" + std::to_string(prefixLen));
    }
    return true;
}

static bool mq_parse_route_advertisement(const uint8_t *data, size_t len,
                                         std::vector<std::string> &out) {
    size_t pos = 0;
    while (pos < len) {
        if (pos >= len) { return false; }
        uint8_t version = data[pos++];
        size_t addrLen = version == 4 ? 4 : (version == 6 ? 16 : 0);
        if (addrLen == 0 || pos + addrLen * 2 + 1 > len) { return false; }
        const uint8_t *startBytes = data + pos;
        pos += addrLen;
        const uint8_t *endBytes = data + pos;
        pos += addrLen;
        uint8_t protocol = data[pos++];
        (void)protocol;  // 路由表按目标地址分，本实现不按协议拆分
        if (version == 4) {
            uint32_t start = ((uint32_t)startBytes[0] << 24) |
                             ((uint32_t)startBytes[1] << 16) |
                             ((uint32_t)startBytes[2] << 8) |
                             (uint32_t)startBytes[3];
            uint32_t end = ((uint32_t)endBytes[0] << 24) |
                           ((uint32_t)endBytes[1] << 16) |
                           ((uint32_t)endBytes[2] << 8) |
                           (uint32_t)endBytes[3];
            if (!mq_ipv4_range_prefixes(start, end, out)) { return false; }
        } else {
            if (!mq_ipv6_range_prefixes(startBytes, endBytes, out)) { return false; }
        }
        if (out.size() > 4096) { return false; }
    }
    return true;
}

/// 客户端声明「我能接收全部 IPv4 + IPv6 目标」的 ROUTE_ADVERTISEMENT 载荷。
/// 与 mihomo masque 的 AdvertiseRoute(0.0.0.0/0, ::/0) 语义一致。
static std::vector<uint8_t> mq_build_client_route_advertisement(void) {
    std::vector<uint8_t> out;
    out.push_back(4);
    out.insert(out.end(), {0, 0, 0, 0});
    out.insert(out.end(), {255, 255, 255, 255});
    out.push_back(0);
    out.push_back(6);
    out.insert(out.end(), 16, 0);
    out.insert(out.end(), 16, 0xff);
    out.push_back(0);
    return out;
}

class MQClientImpl;
class MQH2ClientImpl;
class MQStreamOwner;

enum class MQStreamKind : uint8_t {
    TCP,   // HTTP/3 CONNECT，裸 TCP 字节流
    UDP,   // CONNECT-UDP，capsule / H3 datagram
    IP,    // CONNECT-IP（RFC 9484），IP 包走 H3 datagram
};

struct MQSendRequest {
    uint64_t end = 0;
    MASQUECompletion completion = nil;
};

/// 一条 HTTP/3 请求流的状态。
///
/// 发送侧：chunks 保存已入队但可能还没交给 QUIC 的字节。nghttp3 的
/// read_data 回调每次返回新数据，`txHanded` 随返回长度前进（这些数据
/// 由 nghttp3 持有引用，直到 acked_stream_data 通知才能释放）；
/// `txAcked` 是 nghttp3 通知已确认的应用数据字节数，到这里的 chunk 才能
/// free。发送 completion 在 txAcked 越过请求末尾时回调。
///
/// 接收侧：rx / capsuleBuffer 是还未交给上层的数据；TCP 在 pendingRead
/// 时投递，UDP 先做 capsule 解包再投递。投递都延迟到 ngtcp2 回调之外
/// （drainStreams）。
struct MQStreamImpl;

struct MQStreamImpl {
    std::weak_ptr<MQStreamOwner> clientWeak;
    int64_t sid = -1;
    MQStreamKind kind = MQStreamKind::TCP;
    bool closed = false;
    bool detached = false;

    // ── 请求/响应状态 ──
    bool ready = false;
    bool readyPending = false;
    bool failurePending = false;
    bool failureNotified = false;
    int httpStatus = 0;
    bool sawCapsuleProtocol = false;
    bool httpResponseEnded = false;
    NSError *pendingFailure = nil;
    NSError *closeSendError = nil;
    void (^openCompletion)(id _Nullable, NSError * _Nullable) = nil;

    // ── 发送 ──
    struct TxChunk {
        uint8_t *data = nullptr;
        size_t len = 0;
        uint64_t start = 0;
    };
    std::deque<TxChunk> chunks;
    uint64_t txLen = 0;
    uint64_t txHanded = 0;   // 已交给 nghttp3 的应用数据字节数
    uint64_t txDelivered = 0;// 已确认被 QUIC 接受（或已 ack）的应用数据字节数
    uint64_t txAcked = 0;    // nghttp3 通知已确认的应用数据字节数
    bool finRequested = false;
    std::vector<MQSendRequest> sends;

    // ── 接收 ──
    std::vector<uint8_t> rx;
    size_t rxStart = 0;
    bool rxEof = false;
    bool rxFailed = false;
    NSError *rxError = nil;
    MASQUEReadCompletion pendingRead = nil;
    NSUInteger pendingReadMax = 0;

    // ── CONNECT-UDP ──
    std::vector<uint8_t> capsuleBuffer;      // 响应 body 的 capsule 字节
    std::deque<NSData *> pendingInbound;     // 已到达、handler 还没装好的 UDP 载荷
    bool useDatagrams = false;               // 对端支持时启用
    void (^receiveHandler)(NSData *) = nil;
    void (^failureHandler)(NSError *) = nil;

    // ── CONNECT-IP ──
    std::deque<NSData *> pendingPackets;     // 已到达、handler 还没装好的 IP 包
    std::vector<std::string> assignedAddresses; // ADDRESS_ASSIGN 的 CIDR
    std::vector<std::string> advertisedRoutes;  // ROUTE_ADVERTISEMENT 展开的前缀
    bool addressAssignReceived = false;
    bool routeAdvReceived = false;
    bool configReceived = false;
    bool configDirty = false;
    bool routesAdvertised = false;
    void (^packetHandler)(NSData *) = nil;
    void (^configurationHandler)(NSArray<NSString *> *, NSArray<NSString *> *,
                                 BOOL, BOOL) = nil;

    ~MQStreamImpl();

    size_t rxAvailable() const { return rx.size() - rxStart; }
    void compactRx();
    bool appendTx(const uint8_t *data, size_t len);
    void queueSend(NSData *data, MASQUECompletion completion);
    void completeSends(NSError *error, bool onlyAcked);
    void freeAckedChunks();
    void dropPendingRead(NSError *error);
    void drainRead();
    void deliverFailure(NSError *error);
    void processCapsules();
    void deliverInbound();
    void deliverPackets();
    void notifyConfiguration();
    void extendFlowControl(size_t count);
    bool failed() const { return failureNotified || detached; }
};

MQStreamImpl::~MQStreamImpl() {
    for (auto &chunk : chunks) { free(chunk.data); }
}

void MQStreamImpl::compactRx() {
    if (rxStart == 0) { return; }
    if (rxStart == rx.size()) {
        rx.clear();
        rxStart = 0;
        return;
    }
    // 只在读指针超过一半且至少 64KB 时搬一次，避免每读一小段就 memmove。
    if (rxStart >= 65536 && rxStart * 2 >= rx.size()) {
        rx.erase(rx.begin(), rx.begin() + (ptrdiff_t)rxStart);
        rxStart = 0;
    }
}

bool MQStreamImpl::appendTx(const uint8_t *data, size_t len) {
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

void MQStreamImpl::queueSend(NSData *data, MASQUECompletion completion) {
    if (detached || closed) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已关闭")); }
        return;
    }
    if (data.length == 0) {
        if (completion) { completion(nil); }
        return;
    }
    if (!appendTx((const uint8_t *)data.bytes, data.length)) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorConnectionClosed, @"发送缓冲分配失败"));
        }
        return;
    }
    MQSendRequest request;
    request.end = txLen;
    request.completion = completion;
    sends.push_back(request);
}

/// onlyAcked=true 时只完成已确认（txAcked）的请求；失败路径用 false 全部完成。
void MQStreamImpl::completeSends(NSError *error, bool onlyAcked) {
    std::vector<MQSendRequest> completed;
    for (auto it = sends.begin(); it != sends.end();) {
        if (error || !onlyAcked || it->end <= txDelivered) {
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

void MQStreamImpl::freeAckedChunks() {
    while (!chunks.empty()) {
        TxChunk &chunk = chunks.front();
        if (chunk.start + chunk.len > txAcked) { break; }
        free(chunk.data);
        chunks.pop_front();
    }
}

void MQStreamImpl::dropPendingRead(NSError *error) {
    MASQUEReadCompletion block = pendingRead;
    pendingRead = nil;
    pendingReadMax = 0;
    if (block) { block(nil, YES, error); }
}

void MQStreamImpl::drainRead() {
    if (!pendingRead) { return; }
    size_t available = rxAvailable();
    if (available > 0) {
        size_t take = std::min(available, (size_t)pendingReadMax);
        if (take == 0) { return; }
        NSData *data = [NSData dataWithBytes:rx.data() + rxStart length:take];
        MASQUEReadCompletion block = pendingRead;
        pendingRead = nil;
        pendingReadMax = 0;
        rxStart += take;
        bool eof = rxAvailable() == 0 && rxEof;
        compactRx();
        extendFlowControl(take);
        block(data.length > 0 ? data : nil, eof, nil);
        return;
    }
    if (rxFailed) {
        MASQUEReadCompletion block = pendingRead;
        NSError *error = rxError ?: MASQUEError(MASQUEErrorStreamReset, @"流已重置");
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, error);
        return;
    }
    if (rxEof) {
        MASQUEReadCompletion block = pendingRead;
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, nil);
    }
}

/// 连接/流失败时通知上层：open 阶段失败只回调 openCompletion，否则走
/// failureHandler（没有在途 receive 时也必须通知，否则转发层会永远等）。
void MQStreamImpl::deliverFailure(NSError *error) {
    if (failureNotified) { return; }
    failureNotified = true;
    rxFailed = true;
    rxEof = true;
    rxError = error;
    bool hadPendingRead = pendingRead != nil;
    if (hadPendingRead) { dropPendingRead(error); }
    completeSends(error, false);
    if (openCompletion) {
        void (^block)(id, NSError *) = openCompletion;
        openCompletion = nil;
        block(nil, error);
        return;
    }
    if (kind != MQStreamKind::TCP) {
        if (failureHandler) {
            void (^handler)(NSError *) = failureHandler;
            failureHandler = nil;
            handler(error);
        }
        return;
    }
    if (!hadPendingRead && failureHandler) {
        void (^handler)(NSError *) = failureHandler;
        failureHandler = nil;
        handler(error);
    }
}

/// 解析响应 body 里的 capsule。
///
/// - CONNECT-UDP：RFC 9297，DATAGRAM(0x00) 的 payload 是 UDP 载荷；
/// - CONNECT-IP：RFC 9484，0x01 ADDRESS_ASSIGN / 0x03 ROUTE_ADVERTISEMENT
///   是 IP 配置；IP 包本身走 HTTP Datagram，不在这里。
void MQStreamImpl::processCapsules() {
    size_t pos = 0;
    std::vector<uint8_t> &buf = capsuleBuffer;
    while (pos < buf.size()) {
        uint64_t type = 0, length = 0;
        size_t consumed = 0;
        if (!mq_read_varint(buf.data() + pos, buf.size() - pos, type, consumed)) {
            break;
        }
        size_t header = pos + consumed;
        if (!mq_read_varint(buf.data() + header, buf.size() - header, length, consumed)) {
            break;
        }
        header += consumed;
        if (length > (1u << 20)) {
            deliverFailure(MASQUEError(MASQUEErrorProtocol, @"capsule 长度非法"));
            capsuleBuffer.clear();
            return;
        }
        if (buf.size() - header < (size_t)length) { break; }
        if (kind == MQStreamKind::UDP) {
            if (type == 0x00) {
                NSData *payload = [NSData dataWithBytes:buf.data() + header
                                                 length:(NSUInteger)length];
                if (receiveHandler) {
                    receiveHandler(payload);
                } else if (pendingInbound.size() < 1024) {
                    pendingInbound.push_back(payload);
                }
            }
            // 其它 capsule 类型按 RFC 9297 忽略。
        } else if (kind == MQStreamKind::IP) {
            if (type == 0x00) {
                // HTTP/2 CONNECT-IP（Cloudflare cf-connect-ip）：IP 包走
                // DATAGRAM capsule，载荷就是完整 IP 包（没有 Context ID）。
                NSData *packet = [NSData dataWithBytes:buf.data() + header
                                                length:(NSUInteger)length];
                if (packetHandler) {
                    packetHandler(packet);
                } else if (pendingPackets.size() < 1024) {
                    pendingPackets.push_back(packet);
                }
            } else if (type == 0x01) {
                std::vector<std::string> addresses;
                if (!mq_parse_address_assign(buf.data() + header, (size_t)length,
                                             addresses)) {
                    deliverFailure(MASQUEError(MASQUEErrorProtocol,
                                               @"ADDRESS_ASSIGN capsule 格式错误"));
                    capsuleBuffer.clear();
                    return;
                }
                assignedAddresses = std::move(addresses);
                addressAssignReceived = true;
                configReceived = true;
                configDirty = true;
            } else if (type == 0x03) {
                std::vector<std::string> routes;
                if (!mq_parse_route_advertisement(buf.data() + header, (size_t)length,
                                                  routes)) {
                    deliverFailure(MASQUEError(MASQUEErrorProtocol,
                                               @"ROUTE_ADVERTISEMENT capsule 格式错误"));
                    capsuleBuffer.clear();
                    return;
                }
                advertisedRoutes = std::move(routes);
                routeAdvReceived = true;
                configReceived = true;
                configDirty = true;
            }
            // 0x02 ADDRESS_REQUEST 由 peer 发来；VPN 客户端不分配地址，忽略。
        }
        pos = header + (size_t)length;
    }
    if (pos > 0) {
        buf.erase(buf.begin(), buf.begin() + (ptrdiff_t)pos);
        extendFlowControl(pos);
    }
}

void MQStreamImpl::deliverInbound() {
    while (!pendingInbound.empty() && receiveHandler) {
        NSData *payload = pendingInbound.front();
        pendingInbound.pop_front();
        receiveHandler(payload);
    }
}

void MQStreamImpl::deliverPackets() {
    while (!pendingPackets.empty() && packetHandler) {
        NSData *packet = pendingPackets.front();
        pendingPackets.pop_front();
        packetHandler(packet);
    }
}

void MQStreamImpl::notifyConfiguration() {
    configDirty = false;
    if (!configurationHandler || !configReceived) { return; }
    NSMutableArray<NSString *> *addresses = [NSMutableArray array];
    for (const auto &value : assignedAddresses) {
        [addresses addObject:@(value.c_str())];
    }
    NSMutableArray<NSString *> *routes = [NSMutableArray array];
    for (const auto &value : advertisedRoutes) {
        [routes addObject:@(value.c_str())];
    }
    configurationHandler(addresses, routes, addressAssignReceived,
                         routeAdvReceived);
}

@interface MASQUEStream () {
    std::shared_ptr<MQStreamImpl> _impl;
    MASQUECompletion _failureHandler;
}
- (instancetype)initWithImpl:(std::shared_ptr<MQStreamImpl>)impl;
@end

@interface MASQUEUDPFlow () {
    std::shared_ptr<MQStreamImpl> _impl;
    void (^_receiveHandler)(NSData *);
    MASQUECompletion _failureHandler;
}
- (instancetype)initWithImpl:(std::shared_ptr<MQStreamImpl>)impl;
@end

@interface MASQUEIPFlow () {
    std::shared_ptr<MQStreamImpl> _impl;
    void (^_packetHandler)(NSData *);
    void (^_configurationHandler)(NSArray<NSString *> *, NSArray<NSString *> *,
                                  BOOL, BOOL);
    MASQUECompletion _failureHandler;
}
- (instancetype)initWithImpl:(std::shared_ptr<MQStreamImpl>)impl;
@end

@interface MASQUEConnection () {
    std::shared_ptr<MQStreamOwner> _impl;
}
@end

/// 一条流的「所有者」：底层可以是 QUIC（HTTP/3）或 TCP+TLS（HTTP/2）。
///
/// MQStreamImpl 与 ObjC 包装只依赖这套接口，因此 HTTP/3 的 CONNECT /
/// CONNECT-UDP / CONNECT-IP 与 HTTP/2 的 CONNECT-IP 可以共用同一份
/// 流状态机（capsule 解析、读写回调、失败通知）。
class MQStreamOwner {
public:
    dispatch_queue_t queue = nullptr;
    std::atomic<bool> dead{false};
    /// 内层 IP 包的最大尺寸（CONNECT-IP 用；0 表示未知）。
    std::atomic<size_t> ipMaxPacketSize{0};
    virtual ~MQStreamOwner() = default;

    virtual void open(MQStreamKind kind, std::string targetHost, uint16_t targetPort,
                      void (^completion)(id _Nullable,
                                         NSError * _Nullable)) = 0;
    virtual void openIP(std::string scheme, std::string authority, std::string path,
                        void (^completion)(id _Nullable,
                                           NSError * _Nullable)) = 0;
    virtual void getRTTMilliseconds(void (^completion)(double)) = 0;
    virtual void shutdown() = 0;
    virtual void detachStream(MQStreamImpl *stream) = 0;
    virtual void sendStreamData(std::shared_ptr<MQStreamImpl> stream, NSData *data,
                                MASQUECompletion completion) = 0;
    virtual void finishStream(std::shared_ptr<MQStreamImpl> stream) = 0;
    virtual void sendUDPPayload(std::shared_ptr<MQStreamImpl> stream, NSData *payload,
                                MASQUECompletion completion) = 0;
    virtual void sendIPPacket(std::shared_ptr<MQStreamImpl> stream, NSData *packet,
                              MASQUECompletion completion) = 0;
    /// 流层消费了 count 字节后扩大窗口（QUIC 需要；HTTP/2 在
    /// on_data_chunk_recv 里直接 consume，因此是空操作）。
    virtual void extendStreamFlowControl(MQStreamImpl *stream, size_t count) = 0;
};

/// TLS 客户端材料：pin 公钥、客户端私钥/自签证书。
///
/// HTTP/3（ngtcp2）与 HTTP/2 两条传输用同一套认证语义，只是 ALPN 不同。
struct MQTLSMaterial {
    EVP_PKEY *clientKey = nullptr;
    X509 *clientCert = nullptr;
    EVP_PKEY *pinnedKey = nullptr;

    ~MQTLSMaterial() {
        if (clientCert) { X509_free(clientCert); }
        if (clientKey) { EVP_PKEY_free(clientKey); }
        if (pinnedKey) { EVP_PKEY_free(pinnedKey); }
    }
};

/// 配置 SSL_CTX：证书策略（pin > 跳过校验 > 系统信任链）、客户端自签
/// 证书、ALPN。失败时通过 error 返回原因。
static bool mq_configure_client_tls(SSL_CTX *ctx, bool skipCertVerify,
                                    const std::string &privateKeyB64,
                                    const std::string &publicKeyB64,
                                    const unsigned char *alpn, size_t alpnLen,
                                    MQTLSMaterial &material, NSError **error);

static bool mq_configure_client_tls(SSL_CTX *ctx, bool skipCertVerify,
                                    const std::string &privateKeyB64,
                                    const std::string &publicKeyB64,
                                    const unsigned char *alpn, size_t alpnLen,
                                    MQTLSMaterial &material, NSError **error) {
    auto failWith = [&](MASQUEErrorCode code, NSString *message) {
        if (error) { *error = MASQUEError(code, message); }
        return false;
    };
    // 证书策略：显式 pin（WARP）> 跳过校验（测试）> 系统信任链。
    if (skipCertVerify) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else if (!publicKeyB64.empty()) {
        // pin 在握手完成后做，这里先关掉链校验（endpoint 证书本来就不是
        // 可信链，mihomo 也是同一个逻辑）。
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        NSData *data = [[NSData alloc] initWithBase64EncodedString:@(publicKeyB64.c_str())
                                                          options:0];
        if (!data) {
            return failWith(MASQUEErrorConfig, @"public-key 不是合法 base64");
        }
        const uint8_t *p = (const uint8_t *)data.bytes;
        material.pinnedKey = d2i_PUBKEY(nullptr, &p, (long)data.length);
        if (!material.pinnedKey) {
            return failWith(MASQUEErrorConfig, @"public-key 不是 PKIX DER 公钥");
        }
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        SSL_CTX_set_default_verify_paths(ctx);
    }

    if (!privateKeyB64.empty()) {
        NSData *data = [[NSData alloc] initWithBase64EncodedString:@(privateKeyB64.c_str())
                                                          options:0];
        if (!data) {
            return failWith(MASQUEErrorConfig, @"private-key 不是合法 base64");
        }
        const uint8_t *p = (const uint8_t *)data.bytes;
        material.clientKey = d2i_AutoPrivateKey(nullptr, &p, (long)data.length);
        if (!material.clientKey) {
            ERR_clear_error();
            p = (const uint8_t *)data.bytes;
            EC_KEY *ec = d2i_ECPrivateKey(nullptr, &p, (long)data.length);
            if (ec) {
                material.clientKey = EVP_PKEY_new();
                if (!material.clientKey ||
                    EVP_PKEY_assign_EC_KEY(material.clientKey, ec) != 1) {
                    if (material.clientKey) {
                        EVP_PKEY_free(material.clientKey);
                        material.clientKey = nullptr;
                    }
                    EC_KEY_free(ec);
                }
            }
        }
        if (!material.clientKey) {
            return failWith(MASQUEErrorConfig, @"private-key 不是 SEC1/PKCS8 EC 私钥");
        }

        // 自签证书：WARP 只关心证书里的公钥，mihomo 也是现生成一张
        // 证书。这里加一个 CN 只为调试时能认出来。
        material.clientCert = X509_new();
        if (!material.clientCert) {
            return failWith(MASQUEErrorHandshake, @"X509_new 失败");
        }
        ASN1_INTEGER_set(X509_get_serialNumber(material.clientCert), 1);
        X509_set_version(material.clientCert, 2);
        X509_gmtime_adj(X509_getm_notBefore(material.clientCert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(material.clientCert), 86400);
        X509_set_pubkey(material.clientCert, material.clientKey);
        X509_NAME *name = X509_get_subject_name(material.clientCert);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"masque", -1, -1, 0);
        X509_set_issuer_name(material.clientCert, name);
        if (X509_sign(material.clientCert, material.clientKey, EVP_sha256()) <= 0) {
            return failWith(MASQUEErrorHandshake, @"生成客户端证书失败");
        }
        if (SSL_CTX_use_certificate(ctx, material.clientCert) != 1 ||
            SSL_CTX_use_PrivateKey(ctx, material.clientKey) != 1) {
            return failWith(MASQUEErrorHandshake, @"装载客户端证书失败");
        }
    }

    if (SSL_CTX_set_alpn_protos(ctx, alpn, (unsigned int)alpnLen) != 0) {
        return failWith(MASQUEErrorHandshake, @"设置 ALPN 失败");
    }
    return true;
}

class MQClientImpl : public MQStreamOwner, public std::enable_shared_from_this<MQClientImpl> {
public:
    std::string host;
    uint16_t port = 0;
    std::string sni;
    std::string privateKeyB64;
    std::string publicKeyB64;
    bool skipCertVerify = false;

    int fd = -1;
    ngtcp2_conn *conn = nullptr;
    nghttp3_conn *h3 = nullptr;
    SSL_CTX *sslCtx = nullptr;
    SSL *ssl = nullptr;
    MQTLSMaterial tls;
    ngtcp2_crypto_conn_ref connRef = {};
    struct sockaddr_storage localAddr = {};
    struct sockaddr_storage remoteAddr = {};
    socklen_t localAddrLen = 0;
    socklen_t remoteAddrLen = 0;
    ngtcp2_path path = {};

    dispatch_source_t readSource = nullptr;
    dispatch_source_t timer = nullptr;

    bool started = false;
    bool ready = false;
    bool h3Ready = false;
    bool failed = false;
    bool shuttingDown = false;
    bool peerH3Datagram = false;
    bool canSendDatagrams = false;
    NSError *failure = nil;
    NSError *callbackFailure = nil;
    uint64_t dgramID = 0;
    std::string serverAuthority;

    std::unordered_map<int64_t, std::shared_ptr<MQStreamImpl>> streams;
    std::vector<int64_t> closedStreamIDs;

    struct OpenRequest {
        MQStreamKind kind;
        std::string host;
        uint16_t port;
        std::string scheme;
        std::string authority;
        std::string path;
        void (^completion)(id _Nullable, NSError * _Nullable);
    };
    std::vector<OpenRequest> openRequests;

    /// 待发送的 H3 datagram（按入队顺序）。
    struct PendingDatagram {
        std::weak_ptr<MQStreamImpl> stream;
        std::vector<uint8_t> payload;
    };
    std::deque<PendingDatagram> datagramQueue;

    MQClientImpl(std::string hostValue, uint16_t portValue, std::string sniValue,
                 std::string privateKey, std::string publicKey, bool skipVerify)
        : host(std::move(hostValue)),
          port(portValue),
          sni(std::move(sniValue)),
          privateKeyB64(std::move(privateKey)),
          publicKeyB64(std::move(publicKey)),
          skipCertVerify(skipVerify) {
        serverAuthority = mq_authority(host, port, false);
        queue = dispatch_queue_create("com.alick.sdp.masque", DISPATCH_QUEUE_SERIAL);
    }

    ~MQClientImpl() { teardown(); }

    void start();
    void setupTransport();
    bool createConn();
    bool setupHTTP3();

    void open(MQStreamKind kind, std::string targetHost, uint16_t targetPort,
              void (^completion)(id, NSError *)) override;
    void openIP(std::string scheme, std::string authority, std::string path,
                void (^completion)(id, NSError *)) override;
    void getRTTMilliseconds(void (^completion)(double)) override;
    void extendStreamFlowControl(MQStreamImpl *stream, size_t count) override;
    void processOpenRequests();
    bool createRequest(MQStreamKind kind, const std::string &targetHost,
                       uint16_t targetPort, const std::string &scheme,
                       const std::string &authority, const std::string &path,
                       std::shared_ptr<MQStreamImpl> &outStream,
                       NSError **outError);

    void fail(NSError *error);
    void shutdown() override;
    void teardown();

    NSError *errorForReadFailure(int rv);
    void rawSend(const uint8_t *data, size_t len);
    void onReadable();
    void onTimer();
    void armTimer();
    void flush();
    void drainStreams();
    void streamClosed(int64_t streamID, bool reset, uint64_t appErrorCode);
    void detachStream(MQStreamImpl *stream) override;

    void sendStreamData(std::shared_ptr<MQStreamImpl> stream, NSData *data,
                        MASQUECompletion completion) override;
    void finishStream(std::shared_ptr<MQStreamImpl> stream) override;
    void sendUDPPayload(std::shared_ptr<MQStreamImpl> stream, NSData *payload,
                        MASQUECompletion completion) override;
    void sendIPPacket(std::shared_ptr<MQStreamImpl> stream, NSData *packet,
                      MASQUECompletion completion) override;
    void enqueueDatagram(std::shared_ptr<MQStreamImpl> stream,
                         const uint8_t *payload, size_t len);
    void enqueueCapsuleForStream(std::shared_ptr<MQStreamImpl> stream,
                                 const uint8_t *payload, size_t len,
                                 MASQUECompletion completion);
    void enqueueCapsuleFrame(std::shared_ptr<MQStreamImpl> stream, uint64_t type,
                             const std::vector<uint8_t> &payload,
                             MASQUECompletion completion);
    void advertiseIPRoutes(std::shared_ptr<MQStreamImpl> stream);
    bool writeDatagrams();
    bool writeControl();

    void markReady(MQStreamImpl *stream);
    void markHTTPFailure(MQStreamImpl *stream, NSError *error);
    std::shared_ptr<MQStreamImpl> streamFor(int64_t streamID);
};

void MQStreamImpl::extendFlowControl(size_t count) {
    if (count == 0) { return; }
    auto client = clientWeak.lock();
    if (client) { client->extendStreamFlowControl(this, count); }
}

// ── ngtcp2 回调 ───────────────────────────────────────────────────────────

namespace {

int mq_recv_rx_key_cb(ngtcp2_conn *conn, ngtcp2_encryption_level level,
                      void *userData) {
    (void)conn;
    if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) { return 0; }
    auto *impl = (MQClientImpl *)userData;
    if (impl->h3Ready) { return 0; }
    if (!impl->setupHTTP3()) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    return 0;
}

int mq_handshake_completed_cb(ngtcp2_conn *conn, void *userData) {
    (void)conn;
    auto *impl = (MQClientImpl *)userData;
    if (impl->failed) { return NGTCP2_ERR_CALLBACK_FAILURE; }

    // HTTP/3 必须协商到 h3；协商不到说明对端不是 HTTP/3 服务端，或者
    // 中间设备改写了 ALPN，继续下去只会在 nghttp3 里报错。
    const uint8_t *proto = nullptr;
    unsigned int protoLen = 0;
    SSL_get0_alpn_selected(impl->ssl, &proto, &protoLen);
    if (!proto || protoLen != 2 || memcmp(proto, "h3", 2) != 0) {
        impl->callbackFailure = MASQUEError(MASQUEErrorHandshake,
                                            @"服务端没有协商 h3 ALPN");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    if (impl->tls.pinnedKey && !impl->skipCertVerify) {
        X509 *peer = SSL_get_peer_certificate(impl->ssl);
        if (!peer) {
            impl->callbackFailure = MASQUEError(MASQUEErrorHandshake,
                                                @"服务端没有提供证书");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        EVP_PKEY *key = X509_get_pubkey(peer);
        bool match = key && EVP_PKEY_eq(key, impl->tls.pinnedKey) == 1;
        if (key) { EVP_PKEY_free(key); }
        X509_free(peer);
        if (!match) {
            impl->callbackFailure = MASQUEError(
                MASQUEErrorHandshake, @"服务端证书公钥与 public-key 不匹配");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }

    // 对端 transport parameter 的 max_datagram_frame_size 决定能不能发
    // QUIC DATAGRAM；H3 还要看 SETTINGS（在 nghttp3 的 recv_settings2 里）。
    const ngtcp2_transport_params *tp =
        ngtcp2_conn_get_remote_transport_params2(impl->conn);
    impl->canSendDatagrams = tp && tp->max_datagram_frame_size > 0;
    impl->ready = true;
    MASQUELog(@"QUIC+TLS handshake completed");
    return 0;
}

int mq_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t streamID,
                           uint64_t offset, const uint8_t *data, size_t datalen,
                           void *userData, void *streamUserData) {
    (void)offset;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)userData;
    if (!impl->h3) { return 0; }
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(
        impl->h3, streamID, data, datalen,
        (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0, mq_now());
    if (nconsumed < 0) {
        impl->callbackFailure = MASQUEError(
            MASQUEErrorProtocol,
            [NSString stringWithFormat:@"HTTP/3 解析失败: %s",
                                       nghttp3_strerror((int)nconsumed)]);
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (nconsumed > 0) {
        ngtcp2_conn_extend_max_stream_offset(conn, streamID, (uint64_t)nconsumed);
        ngtcp2_conn_extend_max_offset(conn, (uint64_t)nconsumed);
    }
    return 0;
}

int mq_acked_stream_data_cb(ngtcp2_conn *conn, int64_t streamID, uint64_t offset,
                            uint64_t datalen, void *userData, void *streamUserData) {
    (void)conn;
    (void)offset;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)userData;
    if (!impl->h3) { return 0; }
    int rv = nghttp3_conn_add_ack_offset(impl->h3, streamID, datalen);
    if (rv != 0) {
        impl->callbackFailure = MASQUEError(
            MASQUEErrorProtocol,
            [NSString stringWithFormat:@"nghttp3 add_ack_offset: %s",
                                       nghttp3_strerror(rv)]);
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

int mq_extend_max_stream_data_cb(ngtcp2_conn *conn, int64_t streamID,
                                 uint64_t maxData, void *userData,
                                 void *streamUserData) {
    (void)conn;
    (void)maxData;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)userData;
    if (impl->h3 && streamID >= 0) {
        if (nghttp3_conn_unblock_stream(impl->h3, streamID) != 0) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

int mq_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t streamID,
                       uint64_t rxAppErrorCode, uint64_t txAppErrorCode,
                       void *userData, void *streamUserData) {
    (void)conn;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)userData;
    if (impl->h3) {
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
            impl->callbackFailure = MASQUEError(
                MASQUEErrorProtocol,
                [NSString stringWithFormat:@"nghttp3 close_stream: %s",
                                           nghttp3_strerror(rv)]);
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    bool reset = (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) != 0 &&
                 rxAppErrorCode != 0;
    impl->streamClosed(streamID, reset, rxAppErrorCode);
    return 0;
}

int mq_stream_reset_cb(ngtcp2_conn *conn, int64_t streamID, uint64_t finalSize,
                       uint64_t appErrorCode, void *userData, void *streamUserData) {
    (void)conn;
    (void)finalSize;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)userData;
    if (impl->h3) { nghttp3_conn_shutdown_stream_read(impl->h3, streamID); }
    auto stream = impl->streamFor(streamID);
    if (stream) {
        impl->markHTTPFailure(
            stream.get(),
            MASQUEError(MASQUEErrorStreamReset,
                        [NSString stringWithFormat:@"服务端 reset 流 (code=%llu)",
                                                   (unsigned long long)appErrorCode]));
    }
    return 0;
}

int mq_stream_stop_sending_cb(ngtcp2_conn *conn, int64_t streamID,
                              uint64_t appErrorCode, void *userData,
                              void *streamUserData) {
    (void)conn;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)userData;
    auto stream = impl->streamFor(streamID);
    if (stream) {
        impl->markHTTPFailure(
            stream.get(),
            MASQUEError(MASQUEErrorStreamReset,
                        [NSString stringWithFormat:@"服务端 STOP_SENDING (code=%llu)",
                                                   (unsigned long long)appErrorCode]));
    }
    return 0;
}

int mq_recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                        size_t datalen, void *userData) {
    (void)conn;
    (void)flags;
    auto *impl = (MQClientImpl *)userData;
    uint64_t qsid = 0;
    size_t consumed = 0;
    if (!mq_read_varint(data, datalen, qsid, consumed)) { return 0; }
    auto stream = impl->streamFor((int64_t)(qsid * 4));
    if (!stream) { return 0; }
    if (stream->kind == MQStreamKind::IP) {
        // RFC 9484 §6：HTTP Datagram 载荷 = Context ID(varint) + IP 包。
        // Context ID 0 才表示 IP 载荷；其它 ID 本实现没有注册，按规范丢弃。
        uint64_t contextID = 0;
        size_t contextLen = 0;
        if (!mq_read_varint(data + consumed, datalen - consumed, contextID,
                            contextLen)) {
            return 0;
        }
        if (contextID != 0) { return 0; }
        size_t packetLen = datalen - consumed - contextLen;
        if (packetLen == 0) { return 0; }
        NSData *packet = [NSData dataWithBytes:data + consumed + contextLen
                                        length:packetLen];
        if (stream->pendingPackets.size() < 1024) {
            stream->pendingPackets.push_back(packet);
        }
        return 0;
    }
    if (stream->kind != MQStreamKind::UDP) { return 0; }
    size_t payloadLen = datalen - consumed;
    if (payloadLen == 0) { return 0; }
    NSData *payload = [NSData dataWithBytes:data + consumed length:payloadLen];
    if (stream->pendingInbound.size() < 1024) {
        stream->pendingInbound.push_back(payload);
    }
    return 0;
}

void mq_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *randCtx) {
    (void)randCtx;
    RAND_bytes(dest, (int)destlen);
}

int mq_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                  ngtcp2_stateless_reset_token *token, size_t cidlen,
                  void *userData) {
    (void)conn;
    (void)userData;
    if (cidlen == 0 || cidlen > sizeof(cid->data)) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    if (RAND_bytes(token->data, (int)sizeof(token->data)) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

// ── nghttp3 回调 ─────────────────────────────────────────────────────────

nghttp3_ssize mq_read_data_cb(nghttp3_conn *h3, int64_t streamID,
                              nghttp3_vec *vec, size_t veccnt, uint32_t *pflags,
                              void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    auto stream = impl->streamFor(streamID);
    if (!stream) { return NGHTTP3_ERR_CALLBACK_FAILURE; }

    if (stream->detached || stream->closed) {
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }

    // 从 txHanded 开始给新数据；nghttp3 会持有这些 buffer 的引用直到
    // acked_stream_data，期间不能释放，也不能重复给同一段。
    size_t out = 0;
    uint64_t pos = stream->txHanded;
    uint64_t handed = 0;
    for (auto &chunk : stream->chunks) {
        uint64_t end = chunk.start + chunk.len;
        if (end <= pos) { continue; }
        size_t offset = pos > chunk.start ? (size_t)(pos - chunk.start) : 0;
        vec[out].base = chunk.data + offset;
        vec[out].len = chunk.len - offset;
        handed += vec[out].len;
        pos = end;
        ++out;
        if (out == veccnt) { break; }
    }
    if (out > 0) {
        stream->txHanded += handed;
        return (nghttp3_ssize)out;
    }
    if (stream->finRequested && stream->txHanded >= stream->txLen) {
        MASQUELog(@"read_data EOF stream=%lld", (long long)streamID);
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    return NGHTTP3_ERR_WOULDBLOCK;
}

int mq_h3_acked_stream_data(nghttp3_conn *h3, int64_t streamID, uint64_t datalen,
                            void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    auto stream = impl->streamFor(streamID);
    if (!stream) { return 0; }
    stream->txAcked += datalen;
    if (stream->txDelivered < stream->txAcked) {
        stream->txDelivered = stream->txAcked;
    }
    stream->freeAckedChunks();
    stream->completeSends(nil, true);
    return 0;
}

int mq_h3_recv_data(nghttp3_conn *h3, int64_t streamID, const uint8_t *data,
                    size_t datalen, void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    auto stream = impl->streamFor(streamID);
    if (!stream) { return 0; }
    if (stream->kind == MQStreamKind::UDP) {
        stream->capsuleBuffer.insert(stream->capsuleBuffer.end(), data, data + datalen);
    } else if (stream->kind == MQStreamKind::IP) {
        MASQUELog(@"CONNECT-IP 收到 body %zu 字节", datalen);
        stream->capsuleBuffer.insert(stream->capsuleBuffer.end(), data, data + datalen);
    } else {
        stream->rx.insert(stream->rx.end(), data, data + datalen);
    }
    return 0;
}

int mq_h3_deferred_consume(nghttp3_conn *h3, int64_t streamID, size_t nconsumed,
                           void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    if (impl->conn) {
        ngtcp2_conn_extend_max_stream_offset(impl->conn, streamID, nconsumed);
        ngtcp2_conn_extend_max_offset(impl->conn, nconsumed);
    }
    return 0;
}

int mq_h3_begin_headers(nghttp3_conn *h3, int64_t streamID, void *connUserData,
                        void *streamUserData) {
    (void)h3;
    (void)streamID;
    (void)connUserData;
    (void)streamUserData;
    return 0;
}

int mq_h3_recv_header(nghttp3_conn *h3, int64_t streamID, int32_t token,
                      nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                      void *connUserData, void *streamUserData) {
    (void)h3;
    (void)flags;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    auto stream = impl->streamFor(streamID);
    if (!stream) { return 0; }

    nghttp3_vec nameBuf = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec valueBuf = nghttp3_rcbuf_get_buf(value);

    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        std::string text((const char *)valueBuf.base, valueBuf.len);
        stream->httpStatus = atoi(text.c_str());
        return 0;
    }
    if (nameBuf.len == 16 && memcmp(nameBuf.base, "capsule-protocol", 16) == 0) {
        stream->sawCapsuleProtocol =
            valueBuf.len == 2 && valueBuf.base[0] == '?' && valueBuf.base[1] == '1';
    }
    return 0;
}

int mq_h3_end_headers(nghttp3_conn *h3, int64_t streamID, int fin,
                      void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    auto stream = impl->streamFor(streamID);
    if (!stream) { return 0; }
    if (fin) {
        stream->httpResponseEnded = true;
        stream->rxEof = true;
    }
    if (stream->httpStatus == 0) {
        impl->markHTTPFailure(stream.get(),
                              MASQUEError(MASQUEErrorProtocol, @"响应缺少 :status"));
        return 0;
    }
    if (stream->httpStatus >= 100 && stream->httpStatus < 200) {
        // 信息性响应（1xx）不是最终结果，继续等下一个 HEADERS。
        stream->httpStatus = 0;
        return 0;
    }
    if (stream->httpStatus >= 200 && stream->httpStatus <= 299) {
        if (stream->kind != MQStreamKind::TCP && !stream->sawCapsuleProtocol) {
            impl->markHTTPFailure(
                stream.get(),
                MASQUEError(MASQUEErrorProtocol,
                            [NSString stringWithFormat:@"%@ 响应缺少 capsule-protocol: ?1",
                                                       stream->kind == MQStreamKind::IP
                                                           ? @"CONNECT-IP" : @"CONNECT-UDP"]));
            return 0;
        }
        impl->markReady(stream.get());
        return 0;
    }
    impl->markHTTPFailure(
        stream.get(),
        [NSError errorWithDomain:MASQUEErrorDomain
                            code:MASQUEErrorHTTPStatus
                        userInfo:@{
                            NSLocalizedDescriptionKey:
                                [NSString stringWithFormat:@"CONNECT 被拒绝 (HTTP %d)",
                                                           stream->httpStatus]
                        }]);
    return 0;
}

int mq_h3_end_stream(nghttp3_conn *h3, int64_t streamID, void *connUserData,
                     void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    auto stream = impl->streamFor(streamID);
    if (!stream) { return 0; }
    stream->httpResponseEnded = true;
    stream->rxEof = true;
    if (!stream->ready && !stream->failurePending) {
        impl->markHTTPFailure(
            stream.get(),
            MASQUEError(MASQUEErrorProtocol, @"响应在 CONNECT 建立之前结束"));
    }
    return 0;
}

int mq_h3_stop_sending(nghttp3_conn *h3, int64_t streamID, uint64_t appErrorCode,
                       void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    if (impl->conn) {
        ngtcp2_conn_shutdown_stream_write(impl->conn, 0, streamID, appErrorCode);
    }
    return 0;
}

int mq_h3_reset_stream(nghttp3_conn *h3, int64_t streamID, uint64_t appErrorCode,
                       void *connUserData, void *streamUserData) {
    (void)h3;
    (void)streamUserData;
    auto *impl = (MQClientImpl *)connUserData;
    if (impl->conn) {
        ngtcp2_conn_shutdown_stream_write(impl->conn, 0, streamID, appErrorCode);
    }
    return 0;
}

int mq_h3_recv_settings(nghttp3_conn *h3, const nghttp3_proto_settings *settings,
                        void *connUserData) {
    (void)h3;
    auto *impl = (MQClientImpl *)connUserData;
    impl->peerH3Datagram = settings->h3_datagram != 0;
    MASQUELog(@"对端 SETTINGS: connect=%d h3_datagram=%d",
              (int)settings->enable_connect_protocol, (int)settings->h3_datagram);
    return 0;
}

void mq_h3_rand(uint8_t *dest, size_t destlen) {
    RAND_bytes(dest, (int)destlen);
}

}  // namespace

// ── MQClientImpl 实现 ─────────────────────────────────────────────────────

std::shared_ptr<MQStreamImpl> MQClientImpl::streamFor(int64_t streamID) {
    auto it = streams.find(streamID);
    if (it == streams.end()) { return nullptr; }
    return it->second;
}

void MQClientImpl::start() {
    if (started) { return; }
    started = true;
    auto weak = weak_from_this();
    dispatch_queue_t q = queue;
    std::string hostCopy = host;
    uint16_t portCopy = port;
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
                self->fail(MASQUEError(
                    MASQUEErrorResolve,
                    [NSString stringWithFormat:@"解析 %s 失败: %s", self->host.c_str(),
                                               gai_strerror(saved)]));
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
            if (candidate < 0) {
                lastErrno = errno;
                continue;
            }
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
                self->fail(MASQUEError(
                    MASQUEErrorSocket,
                    [NSString stringWithFormat:@"连接 %s:%u 失败: %s", self->host.c_str(),
                                               (unsigned)self->port, strerror(lastErrno)]));
                return;
            }
            self->fd = foundFD;
            memcpy(&self->remoteAddr, &foundAddr, foundLen);
            self->remoteAddrLen = foundLen;
            self->setupTransport();
        });
    });
}

void MQClientImpl::setupTransport() {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_storage ss = {};
    socklen_t sl = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) {
        fail(MASQUEError(MASQUEErrorSocket, @"读取本地 UDP 地址失败"));
        return;
    }
    memcpy(&localAddr, &ss, sl);
    localAddrLen = sl;

    sslCtx = SSL_CTX_new(TLS_client_method());
    if (!sslCtx) {
        fail(MASQUEError(MASQUEErrorHandshake, @"SSL_CTX_new 失败"));
        return;
    }
    if (ngtcp2_crypto_boringssl_configure_client_context(sslCtx) != 0) {
        fail(MASQUEError(MASQUEErrorHandshake, @"配置 BoringSSL QUIC 失败"));
        return;
    }
    static const unsigned char kH3ALPN[] = {2, 'h', '3'};
    NSError *tlsError = nil;
    if (!mq_configure_client_tls(sslCtx, skipCertVerify, privateKeyB64,
                                 publicKeyB64, kH3ALPN, sizeof(kH3ALPN),
                                 tls, &tlsError)) {
        fail(tlsError ?: MASQUEError(MASQUEErrorHandshake, @"TLS 配置失败"));
        return;
    }

    ssl = SSL_new(sslCtx);
    if (!ssl) {
        fail(MASQUEError(MASQUEErrorHandshake, @"SSL_new 失败"));
        return;
    }
    SSL_set_app_data(ssl, &connRef);
    SSL_set_connect_state(ssl);
    if (!sni.empty() && !mq_is_ip_literal(sni)) {
        SSL_set_tlsext_host_name(ssl, sni.c_str());
    }

    connRef.get_conn = [](ngtcp2_crypto_conn_ref *ref) -> ngtcp2_conn * {
        auto *impl = (MQClientImpl *)ref->user_data;
        return impl ? impl->conn : nullptr;
    };
    connRef.user_data = this;

    if (!createConn()) { return; }
    ngtcp2_conn_set_tls_native_handle(conn, ssl);
    ngtcp2_conn_set_keep_alive_timeout(conn, 20 * NGTCP2_SECONDS);

    auto weak = weak_from_this();
    readSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, queue);
    if (!readSource) {
        fail(MASQUEError(MASQUEErrorSocket, @"创建读事件源失败"));
        return;
    }
    dispatch_source_set_event_handler(readSource, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onReadable();
    });
    dispatch_resume(readSource);

    timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (!timer) {
        fail(MASQUEError(MASQUEErrorSocket, @"创建定时器失败"));
        return;
    }
    dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
    dispatch_source_set_event_handler(timer, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onTimer();
    });
    dispatch_resume(timer);

    flush();
    armTimer();
}

bool MQClientImpl::createConn() {
    ngtcp2_cid dcid;
    ngtcp2_cid scid;
    dcid.datalen = 8;
    scid.datalen = 8;
    if (RAND_bytes(dcid.data, (int)dcid.datalen) != 1 ||
        RAND_bytes(scid.data, (int)scid.datalen) != 1) {
        fail(MASQUEError(MASQUEErrorHandshake, @"生成 connection ID 失败"));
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
    callbacks.handshake_completed = mq_handshake_completed_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = mq_recv_stream_data_cb;
    callbacks.acked_stream_data_offset = mq_acked_stream_data_cb;
    callbacks.stream_close2 = mq_stream_close_cb;
    callbacks.stream_reset = mq_stream_reset_cb;
    callbacks.stream_stop_sending = mq_stream_stop_sending_cb;
    callbacks.extend_max_stream_data = mq_extend_max_stream_data_cb;
    callbacks.rand = mq_rand_cb;
    callbacks.get_new_connection_id2 = mq_new_cid_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.recv_rx_key = mq_recv_rx_key_cb;
    callbacks.recv_datagram = mq_recv_datagram_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = mq_now();
    settings.handshake_timeout = 10 * NGTCP2_SECONDS;
    // CONNECT-IP 的内层 MTU 是 1280（WARP 默认），外层 QUIC 包还要加
    // QSID/Context ID/AEAD 等开销，所以按 ngtcp2 允许的最大值发送；
    // 不做 PMTUD 时假设底层路径是常见的 1500 MTU。
    settings.max_tx_udp_payload_size = NGTCP2_MAX_UDP_PAYLOAD_SIZE;
    settings.no_pmtud = 1;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 4 * 1024 * 1024;
    params.initial_max_stream_data_bidi_remote = 4 * 1024 * 1024;
    params.initial_max_stream_data_uni = 1024 * 1024;
    params.initial_max_data = 16 * 1024 * 1024;
    params.initial_max_streams_bidi = 64;
    params.initial_max_streams_uni = 16;
    params.max_idle_timeout = 60 * NGTCP2_SECONDS;
    params.active_connection_id_limit = 4;
    params.max_datagram_frame_size = 65535;

    int rv = ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                    &callbacks, &settings, &params, nullptr, this);
    if (rv != 0) {
        fail(MASQUEError(MASQUEErrorHandshake,
                         [NSString stringWithFormat:@"ngtcp2_conn_client_new: %s",
                                                    ngtcp2_strerror(rv)]));
        return false;
    }
    return true;
}

bool MQClientImpl::setupHTTP3() {
    if (h3Ready) { return true; }
    if (!conn) { return false; }
    if (ngtcp2_conn_get_streams_uni_left2(conn) < 3) {
        callbackFailure = MASQUEError(MASQUEErrorHandshake,
                                      @"服务端 uni 流配额不足 3 条，无法承载 HTTP/3");
        return false;
    }

    nghttp3_callbacks callbacks = {};
    callbacks.acked_stream_data = mq_h3_acked_stream_data;
    callbacks.recv_data = mq_h3_recv_data;
    callbacks.deferred_consume = mq_h3_deferred_consume;
    callbacks.begin_headers = mq_h3_begin_headers;
    callbacks.recv_header = mq_h3_recv_header;
    callbacks.end_headers = mq_h3_end_headers;
    callbacks.end_stream = mq_h3_end_stream;
    callbacks.stop_sending = mq_h3_stop_sending;
    callbacks.reset_stream = mq_h3_reset_stream;
    callbacks.rand = mq_h3_rand;
    callbacks.recv_settings2 = mq_h3_recv_settings;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.max_field_section_size = 64 * 1024;
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 100;
    settings.enable_connect_protocol = 1;
    settings.h3_datagram = 1;

    int rv = nghttp3_conn_client_new(&h3, &callbacks, &settings,
                                     nghttp3_mem_default(), this);
    if (rv != 0) {
        callbackFailure = MASQUEError(
            MASQUEErrorProtocol,
            [NSString stringWithFormat:@"nghttp3_conn_client_new: %s",
                                       nghttp3_strerror(rv)]);
        return false;
    }

    int64_t ctrl = -1, enc = -1, dec = -1;
    rv = ngtcp2_conn_open_uni_stream(conn, &ctrl, nullptr);
    if (rv == 0) { rv = nghttp3_conn_bind_control_stream(h3, ctrl); }
    if (rv == 0) { rv = ngtcp2_conn_open_uni_stream(conn, &enc, nullptr); }
    if (rv == 0) { rv = ngtcp2_conn_open_uni_stream(conn, &dec, nullptr); }
    if (rv == 0) { rv = nghttp3_conn_bind_qpack_streams(h3, enc, dec); }
    if (rv != 0) {
        callbackFailure = MASQUEError(
            MASQUEErrorProtocol,
            [NSString stringWithFormat:@"初始化 HTTP/3 流失败: %s", nghttp3_strerror(rv)]);
        return false;
    }

    h3Ready = true;
    MASQUELog(@"HTTP/3 就绪 control=%lld enc=%lld dec=%lld",
              (long long)ctrl, (long long)enc, (long long)dec);
    return true;
}

void MQClientImpl::open(MQStreamKind kind, std::string targetHost,
                        uint16_t targetPort, void (^completion)(id, NSError *)) {
    if (failed || shuttingDown || dead.load()) {
        completion(nil, failure ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (!ready || !h3Ready) {
        OpenRequest request;
        request.kind = kind;
        request.host = std::move(targetHost);
        request.port = targetPort;
        request.completion = completion;
        openRequests.push_back(request);
        start();
        return;
    }
    processOpenRequests();
    std::shared_ptr<MQStreamImpl> stream;
    NSError *error = nil;
    if (!createRequest(kind, targetHost, targetPort, "", "", "", stream, &error)) {
        completion(nil, error ?: MASQUEError(MASQUEErrorProtocol, @"创建请求失败"));
        return;
    }
    stream->openCompletion = completion;
    flush();
}

void MQClientImpl::openIP(std::string scheme, std::string authority,
                          std::string path, void (^completion)(id, NSError *)) {
    if (failed || shuttingDown || dead.load()) {
        completion(nil, failure ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (!ready || !h3Ready) {
        OpenRequest request;
        request.kind = MQStreamKind::IP;
        request.port = 0;
        request.scheme = std::move(scheme);
        request.authority = std::move(authority);
        request.path = std::move(path);
        request.completion = completion;
        openRequests.push_back(request);
        start();
        return;
    }
    processOpenRequests();
    std::shared_ptr<MQStreamImpl> stream;
    NSError *error = nil;
    if (!createRequest(MQStreamKind::IP, "", 0, scheme, authority, path, stream,
                       &error)) {
        completion(nil, error ?: MASQUEError(MASQUEErrorProtocol, @"创建 CONNECT-IP 请求失败"));
        return;
    }
    stream->openCompletion = completion;
    flush();
}

void MQClientImpl::processOpenRequests() {
    if (!ready || !h3Ready || failed || shuttingDown) { return; }
    std::vector<OpenRequest> pending;
    pending.swap(openRequests);
    for (auto &request : pending) {
        std::shared_ptr<MQStreamImpl> stream;
        NSError *error = nil;
        if (!createRequest(request.kind, request.host, request.port,
                           request.scheme, request.authority, request.path,
                           stream, &error)) {
            request.completion(nil, error ?: MASQUEError(MASQUEErrorProtocol,
                                                         @"创建请求失败"));
            continue;
        }
        stream->openCompletion = request.completion;
    }
    if (!pending.empty()) { flush(); }
}

bool MQClientImpl::createRequest(MQStreamKind kind, const std::string &targetHost,
                                 uint16_t targetPort, const std::string &scheme,
                                 const std::string &targetAuthority,
                                 const std::string &targetPath,
                                 std::shared_ptr<MQStreamImpl> &outStream,
                                 NSError **outError) {
    if (!conn || !h3 || failed) {
        if (outError) {
            *outError = failure ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭");
        }
        return false;
    }
    if (kind != MQStreamKind::IP && targetHost.empty()) {
        if (outError) { *outError = MASQUEError(MASQUEErrorConfig, @"目标地址为空"); }
        return false;
    }
    if (kind == MQStreamKind::IP &&
        (scheme.empty() || targetAuthority.empty() || targetPath.empty())) {
        if (outError) {
            *outError = MASQUEError(MASQUEErrorConfig, @"CONNECT-IP URI 不完整");
        }
        return false;
    }

    std::vector<uint8_t> path;
    std::string authority;
    if (kind == MQStreamKind::UDP) {
        std::string hostPart = mq_is_ipv6_literal(targetHost) ? "[" + targetHost + "]"
                                                              : targetHost;
        std::string p = "/.well-known/masque/udp/" + hostPart + "/" +
                        std::to_string((unsigned)targetPort) + "/";
        path.assign(p.begin(), p.end());
        authority = serverAuthority;
    } else if (kind == MQStreamKind::IP) {
        authority = targetAuthority;
        path.assign(targetPath.begin(), targetPath.end());
    } else {
        authority = mq_authority(targetHost, targetPort, true);
    }

    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_bidi_stream(conn, &streamID, nullptr);
    if (rv != 0) {
        if (outError) {
            *outError = MASQUEError(
                MASQUEErrorProtocol,
                [NSString stringWithFormat:@"open_bidi_stream: %s", ngtcp2_strerror(rv)]);
        }
        return false;
    }

    auto stream = std::make_shared<MQStreamImpl>();
    stream->clientWeak = weak_from_this();
    stream->sid = streamID;
    stream->kind = kind;
    streams[streamID] = stream;

    std::vector<std::string> names;
    std::vector<std::string> values;
    auto add = [&](const char *name, const std::string &value) {
        names.push_back(name);
        values.push_back(value);
    };
    add(":method", "CONNECT");
    if (kind == MQStreamKind::UDP) {
        add(":protocol", "connect-udp");
        add(":scheme", "https");
        add(":authority", authority);
        add(":path", std::string(path.begin(), path.end()));
        add("capsule-protocol", "?1");
    } else if (kind == MQStreamKind::IP) {
        add(":protocol", "connect-ip");
        add(":scheme", scheme);
        add(":authority", authority);
        add(":path", std::string(path.begin(), path.end()));
        add("capsule-protocol", "?1");
    } else {
        add(":authority", authority);
    }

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

    nghttp3_data_reader reader;
    reader.read_data = mq_read_data_cb;

    rv = nghttp3_conn_submit_request(h3, streamID, nva.data(), nva.size(),
                                     &reader, stream.get());
    if (rv != 0) {
        streams.erase(streamID);
        ngtcp2_conn_shutdown_stream(conn, 0, streamID, NGHTTP3_H3_REQUEST_CANCELLED);
        if (outError) {
            *outError = MASQUEError(
                MASQUEErrorProtocol,
                [NSString stringWithFormat:@"提交 CONNECT 请求失败: %s",
                                           nghttp3_strerror(rv)]);
        }
        return false;
    }
    outStream = stream;
    return true;
}

void MQClientImpl::fail(NSError *error) {
    if (failed) { return; }
    failed = true;
    dead.store(true);
    failure = error ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已失败");
    MASQUELog(@"连接失败: %@", failure.localizedDescription);

    std::vector<OpenRequest> pending;
    pending.swap(openRequests);
    for (auto &request : pending) { request.completion(nil, failure); }

    std::vector<std::shared_ptr<MQStreamImpl>> snapshot;
    snapshot.reserve(streams.size());
    for (auto &entry : streams) { snapshot.push_back(entry.second); }
    for (auto &stream : snapshot) { stream->deliverFailure(failure); }

    datagramQueue.clear();
    teardown();
}

void MQClientImpl::shutdown() {
    if (shuttingDown) { return; }
    shuttingDown = true;
    dead.store(true);
    NSError *canceled = MASQUEError(MASQUEErrorCanceled, @"连接已取消");

    for (auto &request : openRequests) { request.completion(nil, canceled); }
    openRequests.clear();

    std::vector<std::shared_ptr<MQStreamImpl>> snapshot;
    snapshot.reserve(streams.size());
    for (auto &entry : streams) { snapshot.push_back(entry.second); }
    for (auto &stream : snapshot) { stream->deliverFailure(canceled); }
    datagramQueue.clear();

    if (conn && !failed) {
        uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
        ngtcp2_path outPath = path;
        ngtcp2_pkt_info pi = {};
        ngtcp2_ccerr ccerr;
        ngtcp2_ccerr_default(&ccerr);
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
            conn, &outPath, &pi, buf, sizeof(buf), &ccerr, mq_now());
        if (n > 0) { rawSend(buf, (size_t)n); }
    }
    teardown();
}

void MQClientImpl::teardown() {
    if (timer) {
        dispatch_source_cancel(timer);
        timer = nullptr;
    }
    if (readSource) {
        dispatch_source_cancel(readSource);
        readSource = nullptr;
    }
    if (h3) {
        nghttp3_conn_del(h3);
        h3 = nullptr;
    }
    h3Ready = false;
    // 先删 ngtcp2 连接：它的重传队列还引用流里 chunk 的数据指针，
    // 必须先把连接拆掉，再释放流。
    if (conn) {
        ngtcp2_conn_del(conn);
        conn = nullptr;
    }
    streams.clear();
    closedStreamIDs.clear();
    datagramQueue.clear();
    if (ssl) {
        SSL_free(ssl);
        ssl = nullptr;
    }
    if (sslCtx) {
        SSL_CTX_free(sslCtx);
        sslCtx = nullptr;
    }
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

void MQClientImpl::getRTTMilliseconds(void (^completion)(double)) {
    double milliseconds = 0;
    if (conn && ready) {
        ngtcp2_conn_info info = {};
        ngtcp2_conn_get_conn_info2(conn, &info);
        milliseconds = (double)info.smoothed_rtt / 1000000.0;
    }
    if (completion) { completion(milliseconds); }
}

void MQClientImpl::extendStreamFlowControl(MQStreamImpl *stream, size_t count) {
    if (!stream || !conn || failed) { return; }
    ngtcp2_conn_extend_max_stream_offset(conn, stream->sid, count);
    ngtcp2_conn_extend_max_offset(conn, count);
}

void MQClientImpl::rawSend(const uint8_t *data, size_t len) {
    if (fd < 0) { return; }
    ssize_t n = send(fd, data, len, 0);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS) {
        fail(MASQUEError(MASQUEErrorConnectionClosed,
                         [NSString stringWithFormat:@"UDP 发送失败: %s", strerror(errno)]));
    }
}

NSError *MQClientImpl::errorForReadFailure(int rv) {
    if (failed) { return failure; }
    if (rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
        return MASQUEError(MASQUEErrorHandshakeTimeout, @"QUIC 握手超时");
    }
    if (rv == NGTCP2_ERR_IDLE_CLOSE || rv == NGTCP2_ERR_DRAINING ||
        rv == NGTCP2_ERR_CLOSING) {
        return MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭");
    }
    if (!ready) {
        return MASQUEError(
            MASQUEErrorHandshake,
            [NSString stringWithFormat:@"QUIC 握手失败: %s", ngtcp2_strerror(rv)]);
    }
    return MASQUEError(
        MASQUEErrorConnectionClosed,
        [NSString stringWithFormat:@"QUIC 连接错误: %s", ngtcp2_strerror(rv)]);
}

void MQClientImpl::onReadable() {
    if (!conn || failed) { return; }
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { break; }
            fail(MASQUEError(MASQUEErrorConnectionClosed,
                             [NSString stringWithFormat:@"UDP 接收失败: %s",
                                                        strerror(errno)]));
            return;
        }
        if (n == 0) { continue; }
        ngtcp2_path inPath = path;
        int rv = ngtcp2_conn_read_pkt(conn, &inPath, nullptr, buf, (size_t)n, mq_now());
        if (rv != 0) {
            fail(callbackFailure ?: this->errorForReadFailure(rv));
            return;
        }
        if (callbackFailure) {
            fail(callbackFailure);
            return;
        }
    }
    drainStreams();
    processOpenRequests();
    flush();
    armTimer();
}

void MQClientImpl::onTimer() {
    if (!conn || failed) { return; }
    int rv = ngtcp2_conn_handle_expiry(conn, mq_now());
    if (rv != 0) {
        NSError *error = callbackFailure;
        if (!error) {
            if (rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
                error = MASQUEError(MASQUEErrorHandshakeTimeout, @"QUIC 握手超时");
            } else if (rv == NGTCP2_ERR_IDLE_CLOSE) {
                error = MASQUEError(MASQUEErrorConnectionClosed, @"连接空闲超时");
            } else {
                error = MASQUEError(
                    MASQUEErrorConnectionClosed,
                    [NSString stringWithFormat:@"QUIC 连接超时: %s", ngtcp2_strerror(rv)]);
            }
        }
        fail(error);
        return;
    }
    drainStreams();
    processOpenRequests();
    flush();
    armTimer();
}

void MQClientImpl::armTimer() {
    if (!timer || !conn || failed) { return; }
    ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(conn);
    if (expiry == UINT64_MAX) {
        dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
        return;
    }
    uint64_t now = mq_now();
    uint64_t delta = expiry > now ? expiry - now : 0;
    if (delta > 1000000000ull) { delta = 1000000000ull; }
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)delta),
                              DISPATCH_TIME_FOREVER, 0);
}

void MQClientImpl::flush() {
    if (!conn || failed) { return; }
    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];

    for (int round = 0; round < 64 && !failed; round++) {
        bool progress = false;

        if (h3) {
            for (int burst = 0; burst < 16; burst++) {
                int64_t streamID = -1;
                int fin = 0;
                nghttp3_vec vec[8];
                nghttp3_ssize sveccnt =
                    nghttp3_conn_writev_stream(h3, &streamID, &fin, vec, 8);
                if (sveccnt < 0) {
                    fail(MASQUEError(
                        MASQUEErrorProtocol,
                        [NSString stringWithFormat:@"nghttp3_writev_stream: %s",
                                                   nghttp3_strerror((int)sveccnt)]));
                    return;
                }
                size_t vcnt = (size_t)sveccnt;
                uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
                if (fin) {
                    flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
                    MASQUELog(@"writev fin stream=%lld", (long long)streamID);
                }
                ngtcp2_ssize pdatalen = -1;
                ngtcp2_path outPath = path;
                ngtcp2_pkt_info pi = {};
                ngtcp2_ssize n = ngtcp2_conn_writev_stream(
                    conn, &outPath, &pi, buf, sizeof(buf), &pdatalen, flags,
                    streamID, (const ngtcp2_vec *)vec, vcnt, mq_now());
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
                    fail(MASQUEError(
                        MASQUEErrorConnectionClosed,
                        [NSString stringWithFormat:@"写 QUIC 流失败: %s",
                                                   ngtcp2_strerror((int)n)]));
                    return;
                }
                if (n == 0) { break; }
                rawSend(buf, (size_t)n);
                if (failed) { return; }
                if (pdatalen >= 0 && streamID >= 0) {
                    int rv = nghttp3_conn_add_write_offset(h3, streamID,
                                                           (size_t)pdatalen);
                    if (rv != 0) {
                        fail(MASQUEError(
                            MASQUEErrorProtocol,
                            [NSString stringWithFormat:@"nghttp3 add_write_offset: %s",
                                                       nghttp3_strerror(rv)]));
                        return;
                    }
                    auto stream = streamFor(streamID);
                    if (stream && nghttp3_conn_is_stream_flushed(h3, streamID)) {
                        if (stream->txDelivered < stream->txHanded) {
                            stream->txDelivered = stream->txHanded;
                        }
                        stream->completeSends(nil, true);
                    }
                }
                progress = true;
            }
        }

        while (!failed && writeDatagrams()) { progress = true; }
        while (!failed && writeControl()) { progress = true; }
        if (!progress) { break; }
    }
}

bool MQClientImpl::writeDatagrams() {
    if (datagramQueue.empty() || !conn || failed) { return false; }
    auto item = std::move(datagramQueue.front());
    datagramQueue.pop_front();
    auto stream = item.stream.lock();
    if (!stream || stream->detached || stream->closed) { return true; }

    std::vector<uint8_t> framed;
    mq_append_varint(framed, (uint64_t)stream->sid / 4);
    framed.insert(framed.end(), item.payload.begin(), item.payload.end());

    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_path outPath = path;
    ngtcp2_pkt_info pi = {};
    int accepted = 0;
    ngtcp2_ssize n = ngtcp2_conn_write_datagram(
        conn, &outPath, &pi, buf, sizeof(buf), &accepted,
        NGTCP2_WRITE_DATAGRAM_FLAG_NONE, dgramID++, framed.data(), framed.size(),
        mq_now());
    if (n == NGTCP2_ERR_INVALID_STATE || n == NGTCP2_ERR_INVALID_ARGUMENT) {
        MASQUELog(@"DATAGRAM 不可用（%s）", ngtcp2_strerror((int)n));
        if (stream->kind == MQStreamKind::IP) {
            // CONNECT-IP 的 IP 包没有 capsule 承载（RFC 9484 §6 只定义
            // HTTP Datagram），只能把这条隧道判失败。
            if (n == NGTCP2_ERR_INVALID_STATE) { canSendDatagrams = false; }
            NSError *error = MASQUEError(
                MASQUEErrorProtocol,
                @"CONNECT-IP 的 IP 包无法装进 QUIC DATAGRAM");
            if (conn && !failed) {
                ngtcp2_conn_shutdown_stream(conn, 0, stream->sid,
                                            NGHTTP3_H3_REQUEST_CANCELLED);
            }
            stream->deliverFailure(error);
            return false;
        }
        // CONNECT-UDP：RFC 9298 允许同一流里混用 capsule 与 datagram。
        if (n == NGTCP2_ERR_INVALID_STATE) { canSendDatagrams = false; }
        stream->useDatagrams = false;
        enqueueCapsuleForStream(stream, item.payload.data(), item.payload.size(), nullptr);
        return true;
    }
    if (n < 0) {
        fail(MASQUEError(MASQUEErrorConnectionClosed,
                         [NSString stringWithFormat:@"写 QUIC datagram 失败: %s",
                                                    ngtcp2_strerror((int)n)]));
        return false;
    }
    if (n == 0) {
        // 拥塞/缓冲不足：放回队头下次再试。
        datagramQueue.push_front(std::move(item));
        return false;
    }
    rawSend(buf, (size_t)n);
    if (failed) { return false; }
    if (accepted == 0) {
        // 包写出来了但 DATAGRAM 没进去（拥塞/缓冲不足），放回队头并
        // 结束本轮，避免在 flush 的 while 里空转。UDP 语义允许丢，但
        // 本机自检会因此不稳定，重试一次更可控。
        datagramQueue.push_front(std::move(item));
        return false;
    }
    return true;
}

bool MQClientImpl::writeControl() {
    if (!conn || failed) { return false; }
    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_path outPath = path;
    ngtcp2_pkt_info pi = {};
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        conn, &outPath, &pi, buf, sizeof(buf), nullptr,
        NGTCP2_WRITE_STREAM_FLAG_NONE, -1, nullptr, 0, mq_now());
    if (n < 0) {
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) { return false; }
        fail(MASQUEError(MASQUEErrorConnectionClosed,
                         [NSString stringWithFormat:@"写控制包失败: %s",
                                                    ngtcp2_strerror((int)n)]));
        return false;
    }
    if (n == 0) { return false; }
    rawSend(buf, (size_t)n);
    return !failed;
}

void MQClientImpl::markReady(MQStreamImpl *stream) {
    if (!stream || stream->ready || stream->failurePending || stream->failureNotified) {
        return;
    }
    stream->ready = true;
    stream->readyPending = true;
    if (stream->kind == MQStreamKind::UDP) {
        stream->useDatagrams = peerH3Datagram && canSendDatagrams;
    } else if (stream->kind == MQStreamKind::IP) {
        // RFC 9484 的 IP 包只能走 HTTP Datagram（Context ID 0）；没有协商
        // 到 H3 datagram 的服务器无法承载 CONNECT-IP 数据面。
        if (!peerH3Datagram || !canSendDatagrams) {
            stream->ready = false;
            stream->readyPending = false;
            stream->pendingFailure = MASQUEError(
                MASQUEErrorProtocol,
                @"CONNECT-IP 需要服务端开启 HTTP/3 datagram（SETTINGS_H3_DATAGRAM=1）");
            stream->failurePending = true;
            return;
        }
        stream->useDatagrams = true;
        size_t pathMax = conn ? ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn) : 0;
        size_t limit = pathMax > 66 ? pathMax - 65 : 1135;
        ipMaxPacketSize.store(limit);
        MASQUELog(@"CONNECT-IP 内层最大 IP 包 %zu 字节 (path=%zu)", limit, pathMax);
    }
}

void MQClientImpl::markHTTPFailure(MQStreamImpl *stream, NSError *error) {
    if (!stream || stream->failureNotified) { return; }
    if (stream->ready) {
        stream->pendingFailure = error;
        stream->failurePending = true;
        return;
    }
    stream->pendingFailure = error;
    stream->failurePending = true;
}

void MQClientImpl::sendStreamData(std::shared_ptr<MQStreamImpl> stream, NSData *data,
                                  MASQUECompletion completion) {
    if (!stream) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已取消")); }
        return;
    }
    if (stream->detached || stream->closed || failed) {
        if (completion) {
            completion(failure ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        }
        return;
    }
    if (stream->finRequested) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorProtocol, @"写侧已关闭"));
        }
        return;
    }
    stream->queueSend(data, completion);
    if (h3) { nghttp3_conn_resume_stream(h3, stream->sid); }
    flush();
}

void MQClientImpl::finishStream(std::shared_ptr<MQStreamImpl> stream) {
    if (!stream || stream->detached || stream->closed) { return; }
    stream->finRequested = true;
    if (h3) { nghttp3_conn_resume_stream(h3, stream->sid); }
    flush();
}

void MQClientImpl::sendUDPPayload(std::shared_ptr<MQStreamImpl> stream,
                                  NSData *payload, MASQUECompletion completion) {
    if (!stream) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已取消")); }
        return;
    }
    if (stream->detached || stream->closed || failed) {
        if (completion) {
            completion(failure ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        }
        return;
    }
    if (stream->kind != MQStreamKind::UDP) {
        if (completion) { completion(MASQUEError(MASQUEErrorConfig, @"不是 UDP 流")); }
        return;
    }
    if (stream->useDatagrams && canSendDatagrams && payload.length > 0) {
        enqueueDatagram(stream, (const uint8_t *)payload.bytes, payload.length);
        flush();
        if (completion) { completion(nil); }
        return;
    }
    enqueueCapsuleForStream(stream, (const uint8_t *)payload.bytes, payload.length,
                            completion);
    flush();
}

void MQClientImpl::enqueueDatagram(std::shared_ptr<MQStreamImpl> stream,
                                   const uint8_t *payload, size_t len) {
    if (!stream || stream->detached || stream->closed || len == 0) { return; }
    const ngtcp2_transport_params *tp =
        conn ? ngtcp2_conn_get_remote_transport_params2(conn) : nullptr;
    uint64_t maxFrame = tp ? tp->max_datagram_frame_size : 0;
    uint64_t qsid = (uint64_t)stream->sid / 4;
    size_t overhead = qsid < 0x40 ? 1 : (qsid < 0x4000 ? 2 : (qsid < 0x40000000 ? 4 : 8));
    // H3 datagram 不能分片：整个 DATAGRAM frame 必须装进一个 QUIC 包。
    // MASQUE 的典型路径 MTU 是 1280（WARP），把整帧限制在 1200 以内，
    // 超过就走 capsule（RFC 9298 允许同一流混用两种承载）。
    const size_t kMaxFramedDatagram = 1200;
    if (maxFrame == 0 || len + overhead > (size_t)maxFrame ||
        len + overhead > kMaxFramedDatagram) {
        enqueueCapsuleForStream(stream, payload, len, nullptr);
        return;
    }
    if (datagramQueue.size() >= 1024) {
        // UDP 语义允许丢；队列无限增长会在高速率下吃光内存。
        return;
    }
    PendingDatagram item;
    item.stream = stream;
    item.payload.assign(payload, payload + len);
    datagramQueue.push_back(std::move(item));
}

void MQClientImpl::enqueueCapsuleFrame(std::shared_ptr<MQStreamImpl> stream,
                                       uint64_t type,
                                       const std::vector<uint8_t> &payload,
                                       MASQUECompletion completion) {
    if (!stream || stream->detached || stream->closed) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已关闭")); }
        return;
    }
    std::vector<uint8_t> capsule;
    mq_append_varint(capsule, type);
    mq_append_varint(capsule, (uint64_t)payload.size());
    capsule.insert(capsule.end(), payload.begin(), payload.end());
    stream->queueSend([NSData dataWithBytes:capsule.data() length:capsule.size()],
                      completion);
    if (h3) { nghttp3_conn_resume_stream(h3, stream->sid); }
}

void MQClientImpl::enqueueCapsuleForStream(std::shared_ptr<MQStreamImpl> stream,
                                           const uint8_t *payload, size_t len,
                                           MASQUECompletion completion) {
    std::vector<uint8_t> body(payload, payload + len);
    enqueueCapsuleFrame(stream, 0x00, body, completion);
}

void MQClientImpl::advertiseIPRoutes(std::shared_ptr<MQStreamImpl> stream) {
    if (!stream || stream->routesAdvertised || stream->kind != MQStreamKind::IP) {
        return;
    }
    stream->routesAdvertised = true;
    // mihomo masque 在 ConnectTunnel 之后 AdvertiseRoute(0.0.0.0/0, ::/0)：
    // 告诉服务端「这些目标我都能接收」。CAPSULE type 0x03。
    enqueueCapsuleFrame(stream, 0x03, mq_build_client_route_advertisement(), nil);
    MASQUELog(@"CONNECT-IP 已发送 ROUTE_ADVERTISEMENT (IPv4/IPv6 all)");
}

void MQClientImpl::sendIPPacket(std::shared_ptr<MQStreamImpl> stream, NSData *packet,
                                MASQUECompletion completion) {
    if (!stream) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已取消")); }
        return;
    }
    if (stream->detached || stream->closed || failed) {
        if (completion) {
            completion(failure ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        }
        return;
    }
    if (stream->kind != MQStreamKind::IP) {
        if (completion) { completion(MASQUEError(MASQUEErrorConfig, @"不是 CONNECT-IP 流")); }
        return;
    }
    if (!stream->useDatagrams || !canSendDatagrams) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorProtocol,
                                   @"CONNECT-IP 未协商到 HTTP/3 datagram"));
        }
        return;
    }
    if (packet.length == 0) {
        if (completion) { completion(nil); }
        return;
    }

    std::vector<uint8_t> payload;
    mq_append_varint(payload, 0);  // Context ID 0 = IP 载荷
    payload.insert(payload.end(), (const uint8_t *)packet.bytes,
                   (const uint8_t *)packet.bytes + packet.length);

    size_t pathMax = conn ? ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn) : 0;
    size_t maxPayload = pathMax > 64 ? pathMax - 64 : 1136;
    size_t maxPacket = maxPayload > 0 ? maxPayload - 1 : 1135;
    ipMaxPacketSize.store(maxPacket);
    if (payload.size() > maxPayload) {
        if (completion) {
            completion(MASQUEError(
                MASQUEErrorProtocol,
                [NSString stringWithFormat:@"IP 包 %lu 字节超过 QUIC DATAGRAM 上限 %zu",
                                           (unsigned long)packet.length, maxPacket]));
        }
        return;
    }
    if (datagramQueue.size() >= 1024) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorProtocol, @"CONNECT-IP 发送队列已满"));
        }
        return;
    }
    PendingDatagram item;
    item.stream = stream;
    item.payload = std::move(payload);
    datagramQueue.push_back(std::move(item));
    flush();
    if (completion) { completion(nil); }
}

void MQClientImpl::drainStreams() {
    if (failed) { return; }
    std::vector<std::shared_ptr<MQStreamImpl>> snapshot;
    snapshot.reserve(streams.size());
    for (auto &entry : streams) { snapshot.push_back(entry.second); }

    for (auto &stream : snapshot) {
        if (stream->failurePending && !stream->failureNotified) {
            stream->failurePending = false;
            NSError *error = stream->pendingFailure;
            stream->pendingFailure = nil;
            if (conn && !failed && !stream->closed) {
                ngtcp2_conn_shutdown_stream(conn, 0, stream->sid,
                                            NGHTTP3_H3_REQUEST_CANCELLED);
            }
            stream->deliverFailure(error ?: MASQUEError(MASQUEErrorStreamReset,
                                                        @"流已失败"));
            continue;
        }
        if (stream->readyPending) {
            stream->readyPending = false;
            if (stream->openCompletion && !stream->failureNotified) {
                void (^block)(id, NSError *) = stream->openCompletion;
                stream->openCompletion = nil;
                id wrapper = nil;
                if (stream->kind == MQStreamKind::TCP) {
                    wrapper = [[MASQUEStream alloc] initWithImpl:stream];
                } else if (stream->kind == MQStreamKind::IP) {
                    wrapper = [[MASQUEIPFlow alloc] initWithImpl:stream];
                } else {
                    wrapper = [[MASQUEUDPFlow alloc] initWithImpl:stream];
                }
                block(wrapper, nil);
                if (stream->kind == MQStreamKind::IP) {
                    advertiseIPRoutes(stream);
                }
            }
        }
        if (stream->closeSendError) {
            NSError *error = stream->closeSendError;
            stream->closeSendError = nil;
            stream->completeSends(error, false);
        }
        if (stream->failed()) { continue; }
        if (stream->kind == MQStreamKind::UDP) {
            stream->processCapsules();
            if (!stream->failed()) { stream->deliverInbound(); }
        } else if (stream->kind == MQStreamKind::IP) {
            stream->processCapsules();
            if (!stream->failed()) {
                stream->deliverPackets();
                if (stream->configDirty) { stream->notifyConfiguration(); }
            }
        } else {
            stream->drainRead();
        }
    }

    if (!closedStreamIDs.empty()) {
        for (int64_t streamID : closedStreamIDs) { streams.erase(streamID); }
        closedStreamIDs.clear();
    }
}

void MQClientImpl::detachStream(MQStreamImpl *stream) {
    if (!stream || stream->detached) { return; }
    stream->detached = true;
    stream->failureHandler = nil;
    stream->receiveHandler = nil;
    stream->packetHandler = nil;
    stream->configurationHandler = nil;
    stream->dropPendingRead(nil);
    stream->completeSends(MASQUEError(MASQUEErrorCanceled, @"流已取消"), false);
    if (conn && !failed && stream->sid >= 0) {
        ngtcp2_conn_shutdown_stream(conn, 0, stream->sid, NGHTTP3_H3_REQUEST_CANCELLED);
    }
    flush();
}

void MQClientImpl::streamClosed(int64_t streamID, bool reset, uint64_t appErrorCode) {
    auto it = streams.find(streamID);
    if (it == streams.end()) { return; }
    auto stream = it->second;
    stream->closed = true;
    if (stream->kind != MQStreamKind::TCP) {
        if (!stream->failureNotified) {
            stream->failurePending = true;
            stream->pendingFailure = reset
                ? MASQUEError(MASQUEErrorStreamReset,
                              [NSString stringWithFormat:@"服务端 reset 流 (code=%llu)",
                                                         (unsigned long long)appErrorCode])
                : MASQUEError(MASQUEErrorConnectionClosed,
                              stream->kind == MQStreamKind::IP
                                  ? @"CONNECT-IP 流已关闭" : @"CONNECT-UDP 流已关闭");
        }
    } else if (!stream->ready && !stream->failureNotified) {
        stream->failurePending = true;
        stream->pendingFailure = MASQUEError(
            MASQUEErrorConnectionClosed,
            [NSString stringWithFormat:@"CONNECT 流在响应前关闭 (code=%llu)",
                                       (unsigned long long)appErrorCode]);
    } else if (!stream->rxEof) {
        if (reset) {
            stream->rxFailed = true;
            stream->rxError = MASQUEError(
                MASQUEErrorStreamReset,
                [NSString stringWithFormat:@"服务端 reset 流 (code=%llu)",
                                           (unsigned long long)appErrorCode]);
        }
        stream->rxEof = true;
    }
    // 已经关闭的流不会再有发送完成回调；必须显式收尾，否则转发层
    // 的在途字节数永远不归零。实际回调推迟到 drainStreams。
    stream->closeSendError =
        MASQUEError(MASQUEErrorConnectionClosed, @"流已关闭");
    closedStreamIDs.push_back(streamID);
}

// ══════════════════════════════════════════════════════════════════════════
// HTTP/2 传输（`network: h2`）：CONNECT-IP + CONNECT-UDP
// ══════════════════════════════════════════════════════════════════════════
//
// TLS 1.2/1.3 + ALPN h2，之后在一条（或多条）HTTP/2 请求流上跑两种语义：
//
// 1. CONNECT-IP（mihomo `network: h2` 的等价实现）：
//
//     :method          = CONNECT
//     :authority       = <uri 的 host:port>（默认 cloudflareaccess.com:443）
//     cf-connect-proto = cf-connect-ip
//     pq-enabled       = false
//     user-agent       = ""
//
//   2xx 之后请求流就是双向胶囊管道：每个 capsule 是 QUIC varint 的
//   type + length + payload；type 0 的 payload 是**完整 IP 包**
//   （没有 HTTP/3 CONNECT-IP 的 Context ID 前缀）。
//   服务端若发 ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT，这里也解析。
//   一条 h2 连接只承载一条 CONNECT-IP 流。
//
// 2. CONNECT-UDP（RFC 8441 扩展 CONNECT + RFC 9298）：
//
//     :method          = CONNECT
//     :protocol        = connect-udp
//     :scheme          = https
//     :authority       = MASQUE 服务端 authority
//     :path            = /.well-known/masque/udp/<target_host>/<target_port>/
//     capsule-protocol = ?1
//
//   RFC 8441 §3 要求客户端先收到服务端的
//   SETTINGS_ENABLE_CONNECT_PROTOCOL=1 才能发带 :protocol 的请求，所以
//   CONNECT-UDP 的 open 会先排队，等 SETTINGS 到达再提交（服务端没开就
//   明确失败）。HTTP/2 没有 QUIC DATAGRAM，UDP 载荷一律用 DATAGRAM
//   capsule（RFC 9297 type 0x00）承载；每个目标一条流，可以并发多条。
//
// 与 HTTP/3 模式共用 MQStreamImpl 的 capsule 状态机与 ObjC 包装，
// 所以 MASQUEEngine / MASQUEUDPTransport 不需要区分传输。

/// 一次「TCP 连接 + TLS 握手」的结果。跨到内部队列之前只带 C++ 类型，
/// NSError 在队列上重建（避免 ObjC 对象跨 dispatch 的所有权问题）。
struct MQH2HandshakeResult {
    bool ok = false;
    int fd = -1;
    SSL_CTX *sslCtx = nullptr;
    SSL *ssl = nullptr;
    MQTLSMaterial *material = nullptr;
    MASQUEErrorCode errorCode = MASQUEErrorHandshake;
    std::string errorMessage;
    double milliseconds = 0;
};

static void mq_h2_connect_blocking(const std::string &host, uint16_t port,
                                   const std::string &sni,
                                   const std::string &privateKeyB64,
                                   const std::string &publicKeyB64,
                                   bool skipCertVerify,
                                   MQH2HandshakeResult *result) {
    auto failWith = [&](MASQUEErrorCode code, const std::string &message) {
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
        failWith(MASQUEErrorResolve,
                 std::string("解析 ") + host + " 失败: " + gai_strerror(gai));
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
            fd_set writeSet;
            FD_ZERO(&writeSet);
            FD_SET(candidate, &writeSet);
            auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(
                deadline - std::chrono::steady_clock::now());
            struct timeval tv = {};
            if (remaining.count() <= 0) {
                lastErrno = ETIMEDOUT;
                close(candidate);
                continue;
            }
            tv.tv_sec = (time_t)(remaining.count() / 1000000);
            tv.tv_usec = (suseconds_t)(remaining.count() % 1000000);
            int ready = select(candidate + 1, nullptr, &writeSet, nullptr, &tv);
            if (ready <= 0) {
                lastErrno = ready == 0 ? ETIMEDOUT : errno;
                close(candidate);
                continue;
            }
            int soError = 0;
            socklen_t soLen = sizeof(soError);
            if (getsockopt(candidate, SOL_SOCKET, SO_ERROR, &soError, &soLen) != 0 ||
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
        failWith(MASQUEErrorSocket,
                 std::string("连接 ") + host + ":" + std::to_string(port) +
                     " 失败: " + strerror(lastErrno));
        return;
    }
    result->fd = foundFD;

    // TLS：握手阶段仍用阻塞 socket（配合 SO_RCVTIMEO/SO_SNDTIMEO），
    // 握手完成后再切回非阻塞交给 dispatch source。
    fcntl(foundFD, F_SETFL, fcntl(foundFD, F_GETFL, 0) & ~O_NONBLOCK);
    struct timeval timeout = {};
    timeout.tv_sec = 15;
    setsockopt(foundFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(foundFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        failWith(MASQUEErrorHandshake, "SSL_CTX_new 失败");
        return;
    }
    result->sslCtx = ctx;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    // 所有权直接交给 result：不能先放进局部 unique_ptr 再取 .get()，
    // 否则函数返回时材料就被释放，result 里留下悬空指针（实测在
    // teardown 的 X509_free 里崩溃）。
    result->material = new MQTLSMaterial();
    static const unsigned char kH2ALPN[] = {2, 'h', '2'};
    NSError *tlsError = nil;
    if (!mq_configure_client_tls(ctx, skipCertVerify, privateKeyB64, publicKeyB64,
                                 kH2ALPN, sizeof(kH2ALPN), *result->material,
                                 &tlsError)) {
        failWith(MASQUEErrorConfig, tlsError.localizedDescription.UTF8String
                                        ?: "TLS 配置失败");
        return;
    }

    SSL *sslConn = SSL_new(ctx);
    if (!sslConn) {
        failWith(MASQUEErrorHandshake, "SSL_new 失败");
        return;
    }
    result->ssl = sslConn;
    SSL_set_connect_state(sslConn);
    if (!sni.empty() && !mq_is_ip_literal(sni)) {
        SSL_set_tlsext_host_name(sslConn, sni.c_str());
    }
    SSL_set_fd(sslConn, foundFD);

    auto started = std::chrono::steady_clock::now();
    for (;;) {
        int rc = SSL_do_handshake(sslConn);
        if (rc == 1) { break; }
        int sslError = SSL_get_error(sslConn, rc);
        if (sslError != SSL_ERROR_WANT_READ && sslError != SSL_ERROR_WANT_WRITE) {
            unsigned long code = ERR_get_error();
            char message[256] = {};
            if (code != 0) { ERR_error_string_n(code, message, sizeof(message)); }
            failWith(MASQUEErrorHandshake,
                     std::string("TLS 握手失败: ") +
                         (message[0] ? message : "对端关闭或证书被拒"));
            return;
        }
    }
    result->milliseconds = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - started).count();

    const unsigned char *proto = nullptr;
    unsigned int protoLen = 0;
    SSL_get0_alpn_selected(sslConn, &proto, &protoLen);
    if (!proto || protoLen != 2 || memcmp(proto, "h2", 2) != 0) {
        failWith(MASQUEErrorHandshake, "服务端没有协商 h2 ALPN");
        return;
    }
    if (result->material->pinnedKey && !skipCertVerify) {
        X509 *peer = SSL_get_peer_certificate(sslConn);
        if (!peer) {
            failWith(MASQUEErrorHandshake, "服务端没有提供证书");
            return;
        }
        EVP_PKEY *key = X509_get_pubkey(peer);
        bool match = key && EVP_PKEY_eq(key, result->material->pinnedKey) == 1;
        if (key) { EVP_PKEY_free(key); }
        X509_free(peer);
        if (!match) {
            failWith(MASQUEErrorHandshake, "服务端证书公钥与 public-key 不匹配");
            return;
        }
    }
    result->ok = true;
}

/// h2 请求流的发送队列。
///
/// nghttp2 的 data provider 每次回调时只给我们「最多一帧」的缓冲，
/// 队列里放的是已经编码好的 capsule 帧或裸字节。数据被 nghttp2 拷进
/// DATA 帧后立刻可以丢弃（HTTP/2 没有 QUIC 那种「发送确认」语义）。
struct MQH2SendState {
    std::deque<std::vector<uint8_t>> queue;
    size_t offset = 0;
    bool finRequested = false;
};

/// 一条尚未提交的请求。
///
/// CONNECT-UDP 不能一建连就提交：RFC 8441 要求客户端先收到服务端的
/// `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`，然后才能发带 `:protocol` 的
/// 扩展 CONNECT（nghttp2 在提交时也会校验这一点）。所以 UDP 的 open
/// 先排在这里，等 SETTINGS 到达再决定提交还是明确失败。
struct MQH2PendingOpen {
    MQStreamKind kind = MQStreamKind::UDP;
    std::string host;
    uint16_t port = 0;
    std::shared_ptr<MQStreamImpl> stream;
    std::shared_ptr<MQH2SendState> sender;
};

class MQH2ClientImpl : public MQStreamOwner,
                       public std::enable_shared_from_this<MQH2ClientImpl> {
public:
    std::string host;
    uint16_t port = 0;
    std::string sni;
    std::string privateKeyB64;
    std::string publicKeyB64;
    bool skipCertVerify = false;

    /// CONNECT-IP 请求的目标（一条 h2 连接只承载一条 CONNECT-IP 流）。
    std::string scheme = "https";
    std::string authority;
    std::string requestPath = "/";
    std::shared_ptr<MQStreamImpl> ipStream;

    int fd = -1;
    SSL_CTX *sslCtx = nullptr;
    SSL *ssl = nullptr;
    std::unique_ptr<MQTLSMaterial> tlsMaterial;
    nghttp2_session *session = nullptr;

    /// 按 nghttp2 流号索引的活动流。CONNECT-UDP 每个目标一条流，
    /// 同一条连接上可以并发多条（与 HTTP/3 模式一致）。
    std::map<int32_t, std::shared_ptr<MQStreamImpl>> streams;
    std::map<int32_t, std::shared_ptr<MQH2SendState>> senders;
    std::deque<MQH2PendingOpen> pendingOpens;
    /// nghttp2 回调里不能直接调用上层 completion（会重入 session），
    /// 失败先记在这里，由 drainStreams 在回调之外投递。
    std::vector<std::pair<std::shared_ptr<MQStreamImpl>, NSError *>> pendingFailures;

    std::vector<uint8_t> out;
    size_t outOffset = 0;

    dispatch_source_t readSource = nullptr;
    dispatch_source_t writeSource = nullptr;
    dispatch_source_t pingTimer = nullptr;

    bool started = false;
    bool http2Ready = false;
    bool remoteSettingsReceived = false;
    bool remoteExtendedConnect = false;
    bool failed = false;
    bool shuttingDown = false;
    NSError *failure = nil;
    /// 在 nghttp2 回调里发现的连接级错误，等回到队列上再拆连接。
    NSError *deferredError = nil;
    double handshakeMilliseconds = 0;

    MQH2ClientImpl(std::string hostValue, uint16_t portValue, std::string sniValue,
                   std::string privateKey, std::string publicKey, bool skipVerify)
        : host(std::move(hostValue)),
          port(portValue),
          sni(std::move(sniValue)),
          privateKeyB64(std::move(privateKey)),
          publicKeyB64(std::move(publicKey)),
          skipCertVerify(skipVerify) {
        queue = dispatch_queue_create("masque.h2", DISPATCH_QUEUE_SERIAL);
    }

    ~MQH2ClientImpl() override { teardown(); }

    void start();
    void setupHTTP2();
    void processPendingOpens();
    bool submitRequest(std::shared_ptr<MQStreamImpl> target,
                       std::shared_ptr<MQH2SendState> sender,
                       const std::string &targetAuthority,
                       const std::string &targetPath,
                       bool extendedConnect,
                       const std::string &protocol);
    void onRemoteSettings();
    void onReadable();
    void flush();
    void writePending();
    void ensureWriteSource();
    void cancelWriteSource();
    void open(MQStreamKind kind, std::string targetHost, uint16_t targetPort,
              void (^completion)(id _Nullable, NSError * _Nullable)) override;
    void openIP(std::string schemeValue, std::string authorityValue,
                std::string pathValue,
                void (^completion)(id _Nullable, NSError * _Nullable)) override;
    void getRTTMilliseconds(void (^completion)(double)) override;
    void shutdown() override;
    void detachStream(MQStreamImpl *target) override;
    void sendStreamData(std::shared_ptr<MQStreamImpl> target, NSData *data,
                        MASQUECompletion completion) override;
    void finishStream(std::shared_ptr<MQStreamImpl> target) override;
    void sendUDPPayload(std::shared_ptr<MQStreamImpl> target, NSData *payload,
                        MASQUECompletion completion) override;
    void sendIPPacket(std::shared_ptr<MQStreamImpl> target, NSData *packet,
                      MASQUECompletion completion) override;
    void extendStreamFlowControl(MQStreamImpl *target, size_t count) override;

    void enqueueDatagram(std::shared_ptr<MQStreamImpl> target, NSData *payload,
                         MASQUECompletion completion);
    void markReady(std::shared_ptr<MQStreamImpl> target);
    void fail(NSError *error);
    void teardown();
    void drainStreams();
};

// ── nghttp2 回调 ─────────────────────────────────────────────────────────

static ssize_t mq_h2_send_callback(nghttp2_session *session, const uint8_t *data,
                                   size_t length, int flags, void *userData) {
    (void)session;
    (void)flags;
    auto *impl = (MQH2ClientImpl *)userData;
    impl->out.insert(impl->out.end(), data, data + length);
    return (ssize_t)length;
}

static ssize_t mq_h2_read_callback(nghttp2_session *session, int32_t streamID,
                                   uint8_t *buf, size_t length,
                                   uint32_t *dataFlags,
                                   nghttp2_data_source *source,
                                   void *userData) {
    (void)session;
    (void)streamID;
    (void)userData;
    auto *sender = (MQH2SendState *)source->ptr;
    if (!sender) { return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE; }
    if (sender->queue.empty()) {
        if (sender->finRequested) {
            *dataFlags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        // 没有待发数据：nghttp2 会把这个流标记成 deferred，等
        // nghttp2_session_resume_data 再回调。返回 0 会被当成「零长度
        // DATA」反复回调（实测会卡死在 session_send 里）。
        return NGHTTP2_ERR_DEFERRED;
    }
    std::vector<uint8_t> &front = sender->queue.front();
    size_t available = front.size() - sender->offset;
    size_t take = std::min(available, length);
    memcpy(buf, front.data() + sender->offset, take);
    sender->offset += take;
    if (sender->offset == front.size()) {
        sender->queue.pop_front();
        sender->offset = 0;
    }
    if (sender->queue.empty() && sender->finRequested) {
        *dataFlags |= NGHTTP2_DATA_FLAG_EOF;
    }
    return (ssize_t)take;
}

static int mq_h2_on_header(nghttp2_session *session, const nghttp2_frame *frame,
                           const uint8_t *name, size_t nameLength,
                           const uint8_t *value, size_t valueLength,
                           uint8_t flags, void *userData) {
    (void)session;
    (void)flags;
    auto *impl = (MQH2ClientImpl *)userData;
    if (!impl || frame->hd.type != NGHTTP2_HEADERS) { return 0; }
    auto it = impl->streams.find(frame->hd.stream_id);
    if (it == impl->streams.end()) { return 0; }
    auto &stream = it->second;
    if (nameLength == 7 && memcmp(name, ":status", 7) == 0) {
        std::string text((const char *)value, valueLength);
        stream->httpStatus = atoi(text.c_str());
    } else if (nameLength == 16 && memcmp(name, "capsule-protocol", 16) == 0) {
        stream->sawCapsuleProtocol =
            valueLength == 2 && value[0] == '?' && value[1] == '1';
    }
    return 0;
}

static int mq_h2_on_frame_recv(nghttp2_session *session,
                               const nghttp2_frame *frame, void *userData) {
    (void)session;
    auto *impl = (MQH2ClientImpl *)userData;
    if (!impl || impl->failed) { return 0; }
    if (frame->hd.type == NGHTTP2_SETTINGS) {
        impl->onRemoteSettings();
        return 0;
    }
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_RESPONSE) {
        return 0;
    }
    auto it = impl->streams.find(frame->hd.stream_id);
    if (it == impl->streams.end()) { return 0; }
    auto stream = it->second;
    if (stream->ready || stream->failureNotified || stream->failurePending) {
        return 0;
    }
    if (stream->httpStatus == 0) { return 0; }  // trailers 或还没解析到状态
    if (stream->httpStatus >= 100 && stream->httpStatus < 200) {
        // 信息性响应（1xx）不是最终结果，继续等下一个 HEADERS。
        stream->httpStatus = 0;
        return 0;
    }
    if (stream->httpStatus >= 200 && stream->httpStatus < 300) {
        // CONNECT-UDP 必须有 capsule-protocol: ?1（RFC 9297 §3.4），
        // 否则没有承载 UDP 载荷的通道。
        //
        // CONNECT-IP 不查：Cloudflare 的 h2 变体（cf-connect-proto:
        // cf-connect-ip）不加这个头，mihomo 的 h2 客户端也不查；
        // 它仍用 DATAGRAM capsule，只是没有走 RFC 9297 的协商头。
        if (stream->kind == MQStreamKind::UDP && !stream->sawCapsuleProtocol) {
            stream->pendingFailure = MASQUEError(
                MASQUEErrorProtocol, @"CONNECT-UDP 响应缺少 capsule-protocol: ?1");
            stream->failurePending = true;
            return 0;
        }
        impl->markReady(stream);
        return 0;
    }
    // 回调里不直接通知上层：统一由 onReadable 末尾的 drainStreams 收尾，
    // 避免在 nghttp2 仍持有栈帧时重入。
    stream->pendingFailure = MASQUEError(
        MASQUEErrorHTTPStatus,
        [NSString stringWithFormat:@"CONNECT 被拒绝: HTTP %d", stream->httpStatus]);
    stream->failurePending = true;
    return 0;
}

static int mq_h2_on_data_chunk_recv(nghttp2_session *session, uint8_t flags,
                                    int32_t streamID, const uint8_t *data,
                                    size_t length, void *userData) {
    (void)session;
    (void)flags;
    auto *impl = (MQH2ClientImpl *)userData;
    if (!impl || impl->failed) { return 0; }
    auto it = impl->streams.find(streamID);
    if (it == impl->streams.end()) { return 0; }
    auto &target = it->second;
    target->capsuleBuffer.insert(target->capsuleBuffer.end(), data, data + length);
    // 立刻消费窗口：我们不缓存未交付的数据，处理完 capsule 就释放。
    nghttp2_session_consume(impl->session, streamID, length);
    return 0;
}

static int mq_h2_on_stream_close(nghttp2_session *session, int32_t streamID,
                                 uint32_t errorCode, void *userData) {
    (void)session;
    auto *impl = (MQH2ClientImpl *)userData;
    if (!impl) { return 0; }
    auto it = impl->streams.find(streamID);
    if (it == impl->streams.end()) { return 0; }
    auto stream = it->second;
    stream->closed = true;
    auto sender = impl->senders.find(streamID);
    if (sender != impl->senders.end()) { sender->second->queue.clear(); }
    if (!stream->failureNotified && !stream->failurePending) {
        NSString *label = stream->kind == MQStreamKind::IP ? @"CONNECT-IP"
                                                           : @"CONNECT-UDP";
        stream->pendingFailure = MASQUEError(
            MASQUEErrorConnectionClosed,
            errorCode == NGHTTP2_NO_ERROR
                ? [NSString stringWithFormat:@"%@ 流已关闭", label]
                : [NSString stringWithFormat:@"%@ 流被重置 (code=%u)", label,
                                             errorCode]);
        stream->failurePending = true;
    }
    return 0;
}

// ── 生命周期 ─────────────────────────────────────────────────────────────

void MQH2ClientImpl::start() {
    if (started) { return; }
    started = true;
    auto weak = weak_from_this();
    dispatch_queue_t q = queue;
    std::string hostCopy = host;
    std::string sniCopy = sni;
    std::string privateKeyCopy = privateKeyB64;
    std::string publicKeyCopy = publicKeyB64;
    bool skipCopy = skipCertVerify;
    uint16_t portCopy = port;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        // __block 让内层 dispatch 能接管所有权（unique_ptr 不能进 block 捕获）。
        __block MQH2HandshakeResult *result = new MQH2HandshakeResult();
        mq_h2_connect_blocking(hostCopy, portCopy, sniCopy, privateKeyCopy,
                               publicKeyCopy, skipCopy, result);
        dispatch_async(q, ^{
            auto self = weak.lock();
            if (!self) {
                if (result->ssl) { SSL_free(result->ssl); }
                if (result->sslCtx) { SSL_CTX_free(result->sslCtx); }
                delete result->material;
                if (result->fd >= 0) { close(result->fd); }
                delete result;
                return;
            }
            if (self->shuttingDown || self->failed) {
                if (result->ssl) { SSL_free(result->ssl); }
                if (result->sslCtx) { SSL_CTX_free(result->sslCtx); }
                delete result->material;
                if (result->fd >= 0) { close(result->fd); }
                delete result;
                return;
            }
            if (!result->ok) {
                NSError *error = MASQUEError(
                    result->errorCode, @(result->errorMessage.c_str()));
                if (result->ssl) { SSL_free(result->ssl); }
                if (result->sslCtx) { SSL_CTX_free(result->sslCtx); }
                delete result->material;
                if (result->fd >= 0) { close(result->fd); }
                delete result;
                self->fail(error);
                return;
            }
            self->fd = result->fd;
            self->ssl = result->ssl;
            self->sslCtx = result->sslCtx;
            self->tlsMaterial.reset(result->material);
            self->handshakeMilliseconds = result->milliseconds;
            delete result;
            self->setupHTTP2();
        });
    });
}

void MQH2ClientImpl::setupHTTP2() {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

    nghttp2_session_callbacks *callbacks = nullptr;
    if (nghttp2_session_callbacks_new(&callbacks) != 0) {
        fail(MASQUEError(MASQUEErrorProtocol, @"nghttp2 回调初始化失败"));
        return;
    }
    nghttp2_session_callbacks_set_send_callback(callbacks, mq_h2_send_callback);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, mq_h2_on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks,
                                                         mq_h2_on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
        callbacks, mq_h2_on_data_chunk_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks,
                                                           mq_h2_on_stream_close);
    int rv = nghttp2_session_client_new(&session, callbacks, this);
    nghttp2_session_callbacks_del(callbacks);
    if (rv != 0) {
        fail(MASQUEError(MASQUEErrorProtocol,
                         [NSString stringWithFormat:@"nghttp2 会话创建失败: %s",
                                                    nghttp2_strerror(rv)]));
        return;
    }

    // 请求体是无限长（CONNECT 的裸管道），窗口给足；响应侧不需要大窗口。
    // MAX_CONCURRENT_STREAMS 要容得下同时进行的多个 CONNECT-UDP 目标。
    nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 * 1024 * 1024},
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 16},
    };
    nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, settings,
                            sizeof(settings) / sizeof(settings[0]));
    nghttp2_session_set_local_window_size(session, NGHTTP2_FLAG_NONE, 0,
                                          16 * 1024 * 1024);

    auto weak = weak_from_this();
    readSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, queue);
    if (!readSource) {
        fail(MASQUEError(MASQUEErrorSocket, @"创建读事件源失败"));
        return;
    }
    dispatch_source_set_event_handler(readSource, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onReadable();
    });
    dispatch_resume(readSource);

    pingTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    if (pingTimer) {
        dispatch_source_set_timer(pingTimer,
                                  dispatch_time(DISPATCH_TIME_NOW, 25ull * NSEC_PER_SEC),
                                  25ull * NSEC_PER_SEC, 1ull * NSEC_PER_SEC);
        dispatch_source_set_event_handler(pingTimer, ^{
            auto self = weak.lock();
            if (!self || !self->session || self->failed) { return; }
            nghttp2_submit_ping(self->session, NGHTTP2_FLAG_NONE, nullptr);
            self->flush();
        });
        dispatch_resume(pingTimer);
    }

    http2Ready = true;
    MASQUELog(@"HTTP/2 会话就绪");
    processPendingOpens();
    flush();
}

bool MQH2ClientImpl::submitRequest(std::shared_ptr<MQStreamImpl> target,
                                   std::shared_ptr<MQH2SendState> sender,
                                   const std::string &targetAuthority,
                                   const std::string &targetPath,
                                   bool extendedConnect,
                                   const std::string &protocol) {
    if (!session || failed || !target || !sender) { return false; }

    // 这些值必须活到 nghttp2_submit_request 返回（它在这之前只是记录
    // 指针，不拷贝）。写成立即销毁的临时 std::string 会让 header value
    // 指向已释放内存——实测是服务端 HPACK 解出乱码。
    const std::string method = "CONNECT";
    const std::string schemeValue = "https";
    const std::string authorityValue = targetAuthority;
    const std::string pathValue = targetPath;
    const std::string protocolValue = protocol;
    const std::string capsuleProtocol = "?1";
    const std::string connectProto = "cf-connect-ip";
    const std::string pqEnabled = "false";
    const std::string userAgent;
    std::vector<nghttp2_nv> nva;
    auto add = [&](const char *name, const std::string &value) {
        nghttp2_nv nv;
        nv.name = (uint8_t *)name;
        nv.namelen = strlen(name);
        nv.value = (uint8_t *)value.data();
        nv.valuelen = value.size();
        nv.flags = NGHTTP2_NV_FLAG_NONE;
        nva.push_back(nv);
    };
    add(":method", method);
    if (extendedConnect) {
        // RFC 8441 扩展 CONNECT：必须带 :protocol/:scheme/:authority/:path。
        add(":protocol", protocolValue);
        add(":scheme", schemeValue);
        add(":authority", authorityValue);
        add(":path", pathValue);
        add("capsule-protocol", capsuleProtocol);
    } else if (target->kind == MQStreamKind::IP) {
        // Cloudflare cf-connect-ip（普通 CONNECT，只带 :authority）。
        add(":authority", authorityValue);
        add("cf-connect-proto", connectProto);
        add("pq-enabled", pqEnabled);
        add("user-agent", userAgent);
    } else {
        add(":authority", authorityValue);
    }

    nghttp2_data_provider provider = {};
    provider.source.ptr = sender.get();
    provider.read_callback = mq_h2_read_callback;
    int32_t streamID = nghttp2_submit_request(session, nullptr, nva.data(), nva.size(),
                                              &provider, target.get());
    if (streamID < 0) {
        MASQUELog(@"提交请求失败: %s", nghttp2_strerror(streamID));
        return false;
    }
    target->sid = streamID;
    streams[streamID] = target;
    senders[streamID] = sender;
    MASQUELog(@"HTTP/2 %s stream=%d authority=%s path=%s",
              target->kind == MQStreamKind::IP ? "CONNECT-IP" : "CONNECT-UDP",
              streamID, authorityValue.c_str(), pathValue.c_str());
    return true;
}

void MQH2ClientImpl::processPendingOpens() {
    if (!http2Ready || failed || shuttingDown) { return; }
    while (!pendingOpens.empty()) {
        MQH2PendingOpen pending = std::move(pendingOpens.front());
        pendingOpens.pop_front();
        if (!pending.stream || !pending.sender) { continue; }

        if (pending.kind == MQStreamKind::IP) {
            if (!submitRequest(pending.stream, pending.sender, authority,
                               requestPath, false, "cf-connect-ip")) {
                if (!deferredError) {
                    deferredError = MASQUEError(
                        MASQUEErrorProtocol, @"提交 CONNECT-IP 请求失败");
                }
            }
            continue;
        }

        // CONNECT-UDP：RFC 8441 要求先看到服务端的
        // SETTINGS_ENABLE_CONNECT_PROTOCOL=1；没收到 SETTINGS 之前不能提交，
        // 收到但没开就明确失败（不能悄悄换成别的形态）。
        if (!remoteSettingsReceived) {
            pendingOpens.push_front(std::move(pending));
            return;
        }
        if (!remoteExtendedConnect) {
            pendingFailures.push_back({pending.stream,
                MASQUEError(MASQUEErrorProtocol,
                            @"服务端未启用 RFC 8441 扩展 CONNECT"
                            @"（SETTINGS_ENABLE_CONNECT_PROTOCOL=0），"
                            @"无法承载 CONNECT-UDP")});
            continue;
        }
        std::string targetHost = pending.host;
        std::string hostPart = mq_is_ipv6_literal(targetHost)
            ? "[" + targetHost + "]" : targetHost;
        std::string path = "/.well-known/masque/udp/" + hostPart + "/" +
                           std::to_string((unsigned)pending.port) + "/";
        // RFC 9298 §3：:authority 是 MASQUE 服务端自己的 authority，
        // 目标由 :path 表达。
        if (!submitRequest(pending.stream, pending.sender,
                           mq_authority(host, port, false), path, true, "connect-udp")) {
            if (!deferredError) {
                deferredError = MASQUEError(MASQUEErrorProtocol,
                                            @"提交 CONNECT-UDP 请求失败");
            }
        }
    }
}

void MQH2ClientImpl::onRemoteSettings() {
    if (failed) { return; }
    remoteSettingsReceived = true;
    remoteExtendedConnect =
        nghttp2_session_get_remote_settings(
            session, NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL) != 0;
    MASQUELog(@"HTTP/2 服务端 SETTINGS: extended-connect=%d",
              (int)remoteExtendedConnect);
    processPendingOpens();
}

// ── I/O ─────────────────────────────────────────────────────────────────

void MQH2ClientImpl::flush() {
    if (!session || failed || shuttingDown) { return; }
    int rv = nghttp2_session_send(session);
    if (rv != 0) {
        fail(MASQUEError(MASQUEErrorProtocol,
                         [NSString stringWithFormat:@"nghttp2_session_send: %s",
                                                    nghttp2_strerror(rv)]));
        return;
    }
    writePending();
}

void MQH2ClientImpl::writePending() {
    if (failed || fd < 0) { return; }
    while (outOffset < out.size()) {
        size_t remaining = out.size() - outOffset;
        int written = SSL_write(ssl, out.data() + outOffset, (int)remaining);
        if (written > 0) {
            outOffset += (size_t)written;
            continue;
        }
        int sslError = SSL_get_error(ssl, written);
        if (sslError == SSL_ERROR_WANT_WRITE || sslError == SSL_ERROR_WANT_READ) {
            ensureWriteSource();
            return;
        }
        MASQUELog(@"SSL_write 失败: %d", sslError);
        fail(MASQUEError(MASQUEErrorConnectionClosed, @"HTTP/2 写失败"));
        return;
    }
    out.clear();
    outOffset = 0;
    cancelWriteSource();
}

void MQH2ClientImpl::ensureWriteSource() {
    if (writeSource || fd < 0) { return; }
    auto weak = weak_from_this();
    writeSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_WRITE,
                                         (uintptr_t)fd, 0, queue);
    if (!writeSource) { return; }
    dispatch_source_set_event_handler(writeSource, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->writePending();
    });
    dispatch_resume(writeSource);
}

void MQH2ClientImpl::cancelWriteSource() {
    if (!writeSource) { return; }
    dispatch_source_cancel(writeSource);
    writeSource = nullptr;
}

void MQH2ClientImpl::onReadable() {
    if (failed || !ssl) { return; }
    uint8_t buffer[64 * 1024];
    for (;;) {
        int n = SSL_read(ssl, buffer, (int)sizeof(buffer));
        if (n > 0) {
            size_t consumed = 0;
            while (consumed < (size_t)n) {
                ssize_t rv = nghttp2_session_mem_recv(
                    session, buffer + consumed, (size_t)n - consumed);
                if (rv < 0) {
                    fail(MASQUEError(
                        MASQUEErrorProtocol,
                        [NSString stringWithFormat:@"HTTP/2 解析失败: %s",
                                                   nghttp2_strerror((int)rv)]));
                    return;
                }
                if (rv == 0) { break; }
                consumed += (size_t)rv;
            }
            continue;
        }
        int sslError = SSL_get_error(ssl, n);
        if (sslError == SSL_ERROR_WANT_READ || sslError == SSL_ERROR_WANT_WRITE) {
            break;
        }
        if (sslError == SSL_ERROR_ZERO_RETURN) {
            fail(MASQUEError(MASQUEErrorConnectionClosed, @"HTTP/2 连接被对端关闭"));
            return;
        }
        fail(MASQUEError(MASQUEErrorConnectionClosed, @"HTTP/2 读失败"));
        return;
    }
    // SETTINGS 处理里可能发现请求提交失败；等 mem_recv 返回、nghttp2
    // 不再持有栈帧之后再拆连接。
    if (deferredError) {
        NSError *error = deferredError;
        deferredError = nil;
        fail(error);
        return;
    }
    flush();
    drainStreams();
}

// ── 流接口 ───────────────────────────────────────────────────────────────

void MQH2ClientImpl::open(MQStreamKind kind, std::string targetHost,
                          uint16_t targetPort,
                          void (^completion)(id _Nullable, NSError * _Nullable)) {
    if (kind != MQStreamKind::UDP) {
        completion(nil, MASQUEError(MASQUEErrorConfig,
                                    @"h2 模式没有 L4 TCP 字节流；"
                                    @"TCP 请用 network=h3-l4proxy，"
                                    @"或用 CONNECT-IP L3"));
        return;
    }
    if (failed || shuttingDown) {
        completion(nil, failure ?: MASQUEError(MASQUEErrorConnectionClosed,
                                               @"连接已关闭"));
        return;
    }
    if (targetHost.empty()) {
        completion(nil, MASQUEError(MASQUEErrorConfig, @"UDP 目标地址为空"));
        return;
    }
    auto stream = std::make_shared<MQStreamImpl>();
    stream->clientWeak = weak_from_this();
    stream->kind = MQStreamKind::UDP;
    stream->openCompletion = completion;

    MQH2PendingOpen pending;
    pending.kind = MQStreamKind::UDP;
    pending.host = targetHost;
    pending.port = targetPort;
    pending.stream = stream;
    pending.sender = std::make_shared<MQH2SendState>();
    pendingOpens.push_back(std::move(pending));

    start();
    processPendingOpens();
    if (deferredError) {
        NSError *error = deferredError;
        deferredError = nil;
        fail(error);
        return;
    }
    flush();
    drainStreams();
}

void MQH2ClientImpl::openIP(std::string schemeValue, std::string authorityValue,
                            std::string pathValue,
                            void (^completion)(id _Nullable, NSError * _Nullable)) {
    if (failed || shuttingDown) {
        completion(nil, failure ?: MASQUEError(MASQUEErrorConnectionClosed,
                                               @"连接已关闭"));
        return;
    }
    if (ipStream) {
        completion(nil, MASQUEError(MASQUEErrorProtocol,
                                    @"h2 连接只支持一条 CONNECT-IP 流"));
        return;
    }
    scheme = schemeValue;
    authority = authorityValue;
    requestPath = pathValue;
    auto stream = std::make_shared<MQStreamImpl>();
    stream->clientWeak = weak_from_this();
    stream->kind = MQStreamKind::IP;
    stream->openCompletion = completion;
    ipStream = stream;

    MQH2PendingOpen pending;
    pending.kind = MQStreamKind::IP;
    pending.stream = stream;
    pending.sender = std::make_shared<MQH2SendState>();
    pendingOpens.push_back(std::move(pending));

    start();
    processPendingOpens();
    if (deferredError) {
        NSError *error = deferredError;
        deferredError = nil;
        fail(error);
        return;
    }
    flush();
    drainStreams();
}

void MQH2ClientImpl::getRTTMilliseconds(void (^completion)(double)) {
    if (completion) { completion(handshakeMilliseconds); }
}

void MQH2ClientImpl::enqueueDatagram(std::shared_ptr<MQStreamImpl> target,
                                     NSData *payload,
                                     MASQUECompletion completion) {
    if (!target || target->detached || target->closed || failed || !target->ready) {
        if (completion) {
            completion(failure ?: MASQUEError(MASQUEErrorConnectionClosed,
                                              @"连接未就绪"));
        }
        return;
    }
    if (payload.length == 0) {
        if (completion) { completion(nil); }
        return;
    }
    auto it = senders.find(target->sid);
    if (it == senders.end() || !it->second) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorConnectionClosed, @"流已关闭"));
        }
        return;
    }
    auto &sender = it->second;
    if (sender->queue.size() >= 1024) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorProtocol, @"发送队列已满"));
        }
        return;
    }
    // DATAGRAM capsule（RFC 9297 type 0x00）：CONNECT-UDP 的 UDP 载荷与
    // CONNECT-IP 的 IP 包都用它承载，没有 HTTP/3 的 Context ID 前缀。
    std::vector<uint8_t> frame;
    mq_append_varint(frame, 0);
    mq_append_varint(frame, (uint64_t)payload.length);
    frame.insert(frame.end(), (const uint8_t *)payload.bytes,
                 (const uint8_t *)payload.bytes + payload.length);
    sender->queue.push_back(std::move(frame));
    nghttp2_session_resume_data(session, target->sid);
    flush();
    if (completion) { completion(nil); }
}

void MQH2ClientImpl::sendIPPacket(std::shared_ptr<MQStreamImpl> target,
                                  NSData *packet, MASQUECompletion completion) {
    enqueueDatagram(target, packet, completion);
}

void MQH2ClientImpl::sendUDPPayload(std::shared_ptr<MQStreamImpl> target,
                                    NSData *payload, MASQUECompletion completion) {
    enqueueDatagram(target, payload, completion);
}

void MQH2ClientImpl::sendStreamData(std::shared_ptr<MQStreamImpl> target,
                                    NSData *data, MASQUECompletion completion) {
    (void)target;
    (void)data;
    if (completion) {
        completion(MASQUEError(MASQUEErrorConfig, @"h2 模式没有 L4 字节流"));
    }
}

void MQH2ClientImpl::finishStream(std::shared_ptr<MQStreamImpl> target) {
    if (!target) { return; }
    auto it = senders.find(target->sid);
    if (it == senders.end()) { return; }
    it->second->finRequested = true;
    if (session && target->sid >= 0) {
        nghttp2_session_resume_data(session, target->sid);
    }
    flush();
}

void MQH2ClientImpl::extendStreamFlowControl(MQStreamImpl *target, size_t count) {
    (void)target;
    (void)count;
    // on_data_chunk_recv 已经 nghttp2_session_consume，窗口更新由 nghttp2 发。
}

void MQH2ClientImpl::detachStream(MQStreamImpl *target) {
    if (!target || target->detached) { return; }
    target->detached = true;
    target->failureHandler = nil;
    target->receiveHandler = nil;
    target->packetHandler = nil;
    target->configurationHandler = nil;
    target->dropPendingRead(nil);
    target->completeSends(MASQUEError(MASQUEErrorCanceled, @"流已取消"), false);
    auto it = senders.find(target->sid);
    if (it != senders.end()) { it->second->queue.clear(); }
    if (session && target->sid >= 0 && !failed) {
        nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, target->sid,
                                  NGHTTP2_CANCEL);
        flush();
    }
}

void MQH2ClientImpl::markReady(std::shared_ptr<MQStreamImpl> target) {
    if (!target || target->ready || target->failureNotified) { return; }
    target->ready = true;
    target->readyPending = true;
    if (target->kind == MQStreamKind::IP) {
        // h2 没有 QUIC DATAGRAM 的路径限制；内层 MTU 沿用 CONNECT-IP 的 1280。
        ipMaxPacketSize.store(1280);
    }
}

/// 把 MQStreamImpl 上排队的回调交给上层（open 完成 / 收包 / 配置更新）。
/// 与 MQClientImpl::drainStreams 的对应部分一致，区别只是 h2 可以有多条流。
void MQH2ClientImpl::drainStreams() {
    if (failed) { return; }
    // 先在回调之外投递「提交失败」这类排队的失败。
    auto failures = std::move(pendingFailures);
    pendingFailures.clear();
    for (auto &entry : failures) {
        auto stream = entry.first;
        NSError *error = entry.second;
        if (stream && !stream->failureNotified) { stream->deliverFailure(error); }
    }

    std::vector<std::shared_ptr<MQStreamImpl>> snapshot;
    snapshot.reserve(streams.size());
    for (auto &entry : streams) { snapshot.push_back(entry.second); }

    bool needsFlush = false;
    for (auto &target : snapshot) {
        if (target->failurePending && !target->failureNotified) {
            target->failurePending = false;
            NSError *error = target->pendingFailure;
            target->pendingFailure = nil;
            if (session && !failed && !target->closed && target->sid >= 0) {
                nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, target->sid,
                                          NGHTTP2_CANCEL);
                needsFlush = true;
            }
            target->deliverFailure(error ?: MASQUEError(MASQUEErrorStreamReset,
                                                        @"流已失败"));
            continue;
        }
        if (target->readyPending) {
            target->readyPending = false;
            if (target->openCompletion && !target->failureNotified) {
                void (^block)(id, NSError *) = target->openCompletion;
                target->openCompletion = nil;
                id wrapper = nil;
                if (target->kind == MQStreamKind::IP) {
                    wrapper = [[MASQUEIPFlow alloc] initWithImpl:target];
                } else if (target->kind == MQStreamKind::UDP) {
                    wrapper = [[MASQUEUDPFlow alloc] initWithImpl:target];
                }
                block(wrapper, nil);
            }
        }
        if (target->failed()) { continue; }
        if (target->kind == MQStreamKind::UDP) {
            target->processCapsules();
            if (!target->failed()) { target->deliverInbound(); }
        } else if (target->kind == MQStreamKind::IP) {
            target->processCapsules();
            if (!target->failed()) {
                target->deliverPackets();
                if (target->configDirty) { target->notifyConfiguration(); }
            }
        } else {
            target->drainRead();
        }
    }

    // 已关闭且已通知过的流可以从索引里摘掉（ObjC 包装仍持有 shared_ptr，
    // 数据本身不受影响）。不摘会随 UDP 目标数量线性增长。
    for (auto it = streams.begin(); it != streams.end();) {
        auto &target = it->second;
        if (target->closed && target->failureNotified) {
            senders.erase(it->first);
            it = streams.erase(it);
        } else {
            ++it;
        }
    }
    if (needsFlush) { flush(); }
}

void MQH2ClientImpl::fail(NSError *error) {
    if (failed) { return; }
    failed = true;
    dead.store(true);
    failure = error ?: MASQUEError(MASQUEErrorConnectionClosed, @"连接失败");
    MASQUELog(@"HTTP/2 连接失败: %@", failure.localizedDescription);
    for (auto &entry : streams) { entry.second->deliverFailure(failure); }
    for (auto &pending : pendingOpens) {
        if (pending.stream) { pending.stream->deliverFailure(failure); }
    }
    pendingOpens.clear();
    ipStream.reset();
    // 保留 NSError 的 strong 引用到 teardown；teardown 里释放资源。
    teardown();
}

void MQH2ClientImpl::shutdown() {
    if (shuttingDown) { return; }
    shuttingDown = true;
    dead.store(true);
    NSError *canceled = MASQUEError(MASQUEErrorCanceled, @"连接已取消");
    for (auto &entry : streams) { entry.second->deliverFailure(canceled); }
    for (auto &pending : pendingOpens) {
        if (pending.stream) { pending.stream->deliverFailure(canceled); }
    }
    pendingOpens.clear();
    teardown();
}

void MQH2ClientImpl::teardown() {
    if (pingTimer) {
        dispatch_source_cancel(pingTimer);
        pingTimer = nullptr;
    }
    if (readSource) {
        dispatch_source_cancel(readSource);
        readSource = nullptr;
    }
    cancelWriteSource();
    // nghttp2 的 data provider 还持有 sender 的裸指针，必须先删 session
    // 再释放 sender。
    if (session) {
        nghttp2_session_del(session);
        session = nullptr;
    }
    streams.clear();
    senders.clear();
    pendingOpens.clear();
    pendingFailures.clear();
    ipStream.reset();
    out.clear();
    outOffset = 0;
    if (ssl) {
        SSL_free(ssl);
        ssl = nullptr;
    }
    if (sslCtx) {
        SSL_CTX_free(sslCtx);
        sslCtx = nullptr;
    }
    tlsMaterial.reset();
    if (fd >= 0) {
        close(fd);
        fd = -1;
    }
}

// ── ObjC 包装 ────────────────────────────────────────────────────────────
// ── ObjC 包装 ─────────────────────────────────────────────────────────────


@implementation MASQUEConnection

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify {
    return [self initWithHost:host port:port sni:sni privateKey:privateKey
                   publicKey:publicKey skipCertVerify:skipCertVerify network:nil];
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network {
    self = [super init];
    if (self) {
        std::string sniValue = sni.UTF8String ?: "";
        if (sniValue.empty()) {
            std::string hostValue = host.UTF8String ?: "";
            if (!mq_is_ip_literal(hostValue)) { sniValue = hostValue; }
        }
        std::string networkValue = network.UTF8String ?: "";
        if (networkValue == "h2") {
            _impl = std::make_shared<MQH2ClientImpl>(
                host.UTF8String ?: "", port, sniValue,
                privateKey.UTF8String ?: "", publicKey.UTF8String ?: "",
                skipCertVerify);
        } else {
            _impl = std::make_shared<MQClientImpl>(
                host.UTF8String ?: "", port, sniValue,
                privateKey.UTF8String ?: "", publicKey.UTF8String ?: "",
                skipCertVerify);
        }
    }
    return self;
}

- (BOOL)usable {
    // 只读原子 dead：failed 是内部队列上的普通 bool，跨线程读会是数据竞争。
    return _impl && !_impl->dead.load();
}

- (void)openTCPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(MASQUEStream *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, MASQUEError(MASQUEErrorConnectionClosed, @"连接已释放"));
        return;
    }
    std::string target = host.UTF8String ?: "";
    uint16_t targetPort = port;
    dispatch_async(impl->queue, ^{
        impl->open(MQStreamKind::TCP, target, targetPort, completion);
    });
}

- (void)openUDPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(MASQUEUDPFlow *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, MASQUEError(MASQUEErrorConnectionClosed, @"连接已释放"));
        return;
    }
    std::string target = host.UTF8String ?: "";
    uint16_t targetPort = port;
    dispatch_async(impl->queue, ^{
        impl->open(MQStreamKind::UDP, target, targetPort,
                   (void (^)(id, NSError *))completion);
    });
}

- (void)openIPWithURI:(NSString *)uri
           completion:(void (^)(MASQUEIPFlow *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, MASQUEError(MASQUEErrorConnectionClosed, @"连接已释放"));
        return;
    }
    NSString *raw = uri.length > 0 ? uri : @"https://cloudflareaccess.com";
    NSURLComponents *components = [NSURLComponents componentsWithString:raw];
    if (components.host.length == 0) {
        completion(nil, MASQUEError(MASQUEErrorConfig,
                                    @"CONNECT-IP 的 uri 缺少 host"));
        return;
    }
    NSString *scheme = components.scheme.length > 0 ? components.scheme : @"https";
    if (![scheme.lowercaseString isEqualToString:@"https"]) {
        completion(nil, MASQUEError(MASQUEErrorConfig,
                                    @"CONNECT-IP 只支持 https URI"));
        return;
    }
    NSString *host = components.host;
    uint16_t uriPort = (uint16_t)(components.port ? components.port.unsignedShortValue : 443);
    NSString *path = components.percentEncodedPath.length > 0
        ? components.percentEncodedPath : @"/";
    if (components.percentEncodedQuery.length > 0) {
        path = [path stringByAppendingFormat:@"?%@", components.percentEncodedQuery];
    }
    std::string schemeValue = scheme.lowercaseString.UTF8String ?: "https";
    std::string authority = mq_authority(host.UTF8String ?: "", uriPort, false);
    std::string pathValue = path.UTF8String ?: "/";
    dispatch_async(impl->queue, ^{
        impl->openIP(schemeValue, authority, pathValue,
                     (void (^)(id, NSError *))completion);
    });
}

- (void)getRTTMilliseconds:(void (^)(double))completion {
    auto impl = _impl;
    if (!impl) {
        completion(0);
        return;
    }
    dispatch_async(impl->queue, ^{
        impl->getRTTMilliseconds(completion);
    });
}

- (void)cancel {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{
        impl->shutdown();
    });
}

- (void)dealloc {
    auto impl = std::move(_impl);
    if (impl) {
        dispatch_async(impl->queue, ^{
            impl->shutdown();
        });
    }
}

@end

@implementation MASQUEStream

- (instancetype)initWithImpl:(std::shared_ptr<MQStreamImpl>)impl {
    self = [super init];
    if (self) { _impl = std::move(impl); }
    return self;
}

- (void)sendData:(NSData *)data completion:(MASQUECompletion)completion {
    auto impl = _impl;
    if (!impl) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已取消")); }
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        }
        return;
    }
    MASQUECompletion block = completion ? [completion copy] : nil;
    dispatch_async(client->queue, ^{
        client->sendStreamData(impl, data, block);
    });
}

- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(MASQUEReadCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, YES, MASQUEError(MASQUEErrorCanceled, @"流已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(nil, YES, MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    dispatch_async(client->queue, ^{
        if (impl->detached) {
            completion(nil, YES, MASQUEError(MASQUEErrorCanceled, @"流已取消"));
            return;
        }
        if (impl->pendingRead) {
            completion(nil, YES, MASQUEError(MASQUEErrorProtocol, @"另一个 receive 还在途"));
            return;
        }
        impl->pendingRead = completion;
        impl->pendingReadMax = length;
        impl->drainRead();
    });
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    _failureHandler = [failureHandler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->failureHandler = failureHandler;
        if (impl->failureNotified && failureHandler) {
            void (^handler)(NSError *) = failureHandler;
            impl->failureHandler = nil;
            handler(impl->rxError ?: MASQUEError(MASQUEErrorConnectionClosed,
                                                 @"流已关闭"));
        }
    });
}

- (MASQUECompletion)failureHandler {
    return _failureHandler;
}

- (void)finishSend {
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        client->finishStream(impl);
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

@implementation MASQUEUDPFlow

- (instancetype)initWithImpl:(std::shared_ptr<MQStreamImpl>)impl {
    self = [super init];
    if (self) { _impl = std::move(impl); }
    return self;
}

- (void)sendPayload:(NSData *)payload completion:(MASQUECompletion)completion {
    auto impl = _impl;
    if (!impl) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已取消")); }
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        }
        return;
    }
    MASQUECompletion block = completion ? [completion copy] : nil;
    dispatch_async(client->queue, ^{
        client->sendUDPPayload(impl, payload, block);
    });
}

- (void)setReceiveHandler:(void (^)(NSData *))handler {
    _receiveHandler = [handler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->receiveHandler = handler;
        if (!impl->failureNotified) { impl->deliverInbound(); }
    });
}

- (void (^)(NSData *))receiveHandler {
    return _receiveHandler;
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    _failureHandler = [failureHandler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->failureHandler = failureHandler;
        if (impl->failureNotified && failureHandler) {
            void (^handler)(NSError *) = failureHandler;
            impl->failureHandler = nil;
            handler(impl->rxError ?: MASQUEError(MASQUEErrorConnectionClosed,
                                                 @"流已关闭"));
        }
    });
}

- (MASQUECompletion)failureHandler {
    return _failureHandler;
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

@implementation MASQUEIPFlow

- (NSUInteger)maxPacketSize {
    auto impl = _impl;
    if (!impl) { return 0; }
    auto client = impl->clientWeak.lock();
    if (!client) { return 0; }
    size_t value = client->ipMaxPacketSize.load();
    return value > 0 ? value : 1135;
}

- (instancetype)initWithImpl:(std::shared_ptr<MQStreamImpl>)impl {
    self = [super init];
    if (self) { _impl = std::move(impl); }
    return self;
}

- (void)sendPacket:(NSData *)packet completion:(MASQUECompletion)completion {
    auto impl = _impl;
    if (!impl) {
        if (completion) { completion(MASQUEError(MASQUEErrorCanceled, @"流已取消")); }
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        if (completion) {
            completion(MASQUEError(MASQUEErrorConnectionClosed, @"连接已关闭"));
        }
        return;
    }
    MASQUECompletion block = completion ? [completion copy] : nil;
    dispatch_async(client->queue, ^{
        client->sendIPPacket(impl, packet, block);
    });
}

- (void)setPacketHandler:(void (^)(NSData *))packetHandler {
    _packetHandler = [packetHandler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->packetHandler = packetHandler;
        if (!impl->failureNotified) { impl->deliverPackets(); }
    });
}

- (void (^)(NSData *))packetHandler {
    return _packetHandler;
}

- (void)setConfigurationHandler:(void (^)(NSArray<NSString *> *,
                                          NSArray<NSString *> *,
                                          BOOL, BOOL))handler {
    _configurationHandler = [handler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->configurationHandler = handler;
        impl->notifyConfiguration();
    });
}

- (void (^)(NSArray<NSString *> *, NSArray<NSString *> *, BOOL, BOOL))configurationHandler {
    return _configurationHandler;
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    _failureHandler = [failureHandler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->failureHandler = failureHandler;
        if (impl->failureNotified && failureHandler) {
            void (^handler)(NSError *) = failureHandler;
            impl->failureHandler = nil;
            handler(impl->rxError ?: MASQUEError(MASQUEErrorConnectionClosed,
                                                 @"CONNECT-IP 已关闭"));
        }
    });
}

- (MASQUECompletion)failureHandler {
    return _failureHandler;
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
