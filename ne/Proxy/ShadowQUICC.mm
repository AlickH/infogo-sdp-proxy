// ShadowQuic（QUIC + JLS）原生客户端。
//
// ── 协议事实（以 mihomo v1.19.34 / metacubex/jls-tls 源码为准）──────────────
//
// 1. 应用层：QUIC 双向流，首字节 command，随后是 SOCKS5 地址。
//    0x01 = TCP connect（0x03/0x04 = UDP associate；0x05 是 SunnyQUIC 的
//    认证命令，不属于 ShadowQuic）。mihomo 的 DialContext 写 0x01，服务端
//    也只处理 0x01/0x03/0x04/0xff。这里实现 TCP connect。
//
// 2. JLS 不是 TLS 扩展。jls-tls 把 **ClientHello.random 的 32 字节整体替换**
//    为一段伪造随机数：
//
//        authData = ClientHello 原始字节（含 4 字节握手头），random 32 字节
//                   清零，PSK binders 清零（本实现不发 PSK，无需处理）
//        nonce    = SHA256(username || authData)
//        key      = SHA256(password || authData)
//        seed     = ClientHello.random 的前 16 字节
//        fakeRandom = AES-256-GCM-Seal(key, nonce(32B), seed(16B), no AAD)
//                     = 16B 密文 + 16B tag = 32B
//
//    ServerHello 用同一算法替换 random，客户端解密验证。JLS 认证成功时
//    Go 客户端跳过证书链校验（camouflage 证书本来就不是可信链），所以本
//    实现关闭 BoringSSL 证书校验，改为「ServerHello 必须通过 JLS 认证」，
//    否则断开。
//
// 3. 为什么不用 SSL_CTX_add_custom_ext：JLS 不新增扩展，服务端对整条
//    ClientHello 字节做 MAC 输入；任何额外扩展只会改变 authData。本实现
//    改为在 BoringSSL 生成完整 ClientHello 后原地改写 random：
//
//      - SSL msg callback 在 tls_add_message() 里、transcript.Update(msg)
//        之前收到完整握手消息；在此计算 fakeRandom 并改写 msg（transcript
//        因此使用改写后的字节）。
//      - BoringSSL 的 QUIC 路径把 msg 先拷进 pending_hs_data，再回调 msg
//        callback，最后更新 transcript。所以 SSL_QUIC_METHOD 的
//        add_handshake_data 收到的仍是原始字节；在那里把同样的 32 字节再
//        改写一次，线上字节与 transcript 就一致了。
//
//    这两处改写缺一不可。只改线上字节会让 transcript 与对端不一致，
//    Finished 校验必然失败。
//
// ── QUIC 栈 ────────────────────────────────────────────────────────────────
//
// 全部用 Vendor/SDPTransport.xcframework 里的 ngtcp2 1.26 + BoringSSL：
// ngtcp2 负责传输（Initial/Handshake/1-RTT 密钥、ACK、丢包重传、流控），
// ngtcp2_crypto_boringssl 负责把 BoringSSL 的 QUIC secret 装进 ngtcp2。
// TLS 的 QUIC 钩子由本文件实现（与 ngtcp2 crypto/boringssl/boringssl.c 的
// 官方实现一致），只多了上面的 JLS 改写。

#import "ShadowQUICC.h"

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

NSErrorDomain const SQCErrorDomain = @"SQCErrorDomain";

static NSError *SQCError(SQCErrorCode code, NSString *message) {
    return [NSError errorWithDomain:SQCErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"shadowquic"}];
}

static void SQCLog(NSString *format, ...) {
    static const BOOL enabled = getenv("SQC_DEBUG") != nullptr;
    if (!enabled) { return; }
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"[shadowquic] %@", message);
}

static uint64_t sq_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/// host 是 IP 字面量时 Go 不发 SNI（hostnameInSNI 对 IP 返回空）。
static bool sq_is_ip_literal(const std::string &host) {
    struct in_addr v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
           inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

// ── JLS ────────────────────────────────────────────────────────────────────

namespace {

const uint8_t kDowngradeTLS12[8] = {'D', 'O', 'W', 'N', 'G', 'R', 'D', 0x01};
const uint8_t kDowngradeTLS11[8] = {'D', 'O', 'W', 'N', 'G', 'R', 'D', 0x00};
// helloRetryRequestRandom 的最后 8 字节（Go crypto/tls common.go）。
const uint8_t kHRRSuffix[8] = {0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C};

struct JLSState {
    std::string username;
    std::string password;
    uint8_t fakeRandom[32] = {};
    bool helloPatched = false;
    bool wirePatchPending = false;
    bool serverHelloChecked = false;
    bool serverAuthenticated = false;
    bool failed = false;
};

int gJLSExIndex = -1;  // SSL ex_data 槽位，进程内只分配一次

void jlsEnsureExIndex(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gJLSExIndex = SSL_get_ex_new_index(0, (void *)"shadowquic-jls", nullptr,
                                           nullptr, nullptr);
    });
}

JLSState *jlsStateFor(SSL *ssl) {
    if (!ssl || gJLSExIndex < 0) { return nullptr; }
    return (JLSState *)SSL_get_ex_data(ssl, gJLSExIndex);
}

bool sq_sha256_2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
                 uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { return false; }
    unsigned int outlen = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, a, alen) == 1 &&
              EVP_DigestUpdate(ctx, b, blen) == 1 &&
              EVP_DigestFinal_ex(ctx, out, &outlen) == 1 && outlen == 32;
    EVP_MD_CTX_free(ctx);
    return ok;
}

/// AES-256-GCM，32 字节 nonce（JLS 直接把 SHA256 当 nonce）。
bool sq_gcm_seal(const uint8_t key[32], const uint8_t nonce[32],
                 const uint8_t *plain, size_t plen, uint8_t *out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { return false; }
    int len = 0;
    int flen = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 32, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1 &&
              EVP_EncryptUpdate(ctx, out, &len, plain, (int)plen) == 1 &&
              EVP_EncryptFinal_ex(ctx, out + len, &flen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + plen) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok && (size_t)(len + flen) == plen;
}

bool sq_gcm_open(const uint8_t key[32], const uint8_t nonce[32],
                 const uint8_t *ciphertext, size_t clen, uint8_t *out) {
    if (clen < 16) { return false; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { return false; }
    int len = 0;
    int flen = 0;
    size_t plainlen = clen - 16;
    uint8_t tag[16];
    memcpy(tag, ciphertext + plainlen, 16);
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 32, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1 &&
              EVP_DecryptUpdate(ctx, out, &len, ciphertext, (int)plainlen) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
              EVP_DecryptFinal_ex(ctx, out + len, &flen) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok && (size_t)(len + flen) == plainlen;
}

void jlsDeriveKeyNonce(const JLSState &jls, const std::vector<uint8_t> &authData,
                       uint8_t key[32], uint8_t nonce[32]) {
    const uint8_t *u = (const uint8_t *)jls.username.data();
    const uint8_t *p = (const uint8_t *)jls.password.data();
    sq_sha256_2(u, jls.username.size(), authData.data(), authData.size(), nonce);
    sq_sha256_2(p, jls.password.size(), authData.data(), authData.size(), key);
}

bool jlsForbiddenSuffix(const uint8_t random[32]) {
    const uint8_t *suffix = random + 24;
    return memcmp(suffix, kDowngradeTLS12, 8) == 0 ||
           memcmp(suffix, kDowngradeTLS11, 8) == 0 ||
           memcmp(suffix, kHRRSuffix, 8) == 0;
}

/// 由 ClientHello 字节生成 fakeRandom。msg 是完整握手消息（含 4 字节头）。
bool jlsBuildFakeRandom(JLSState *jls, const uint8_t *msg, size_t len) {
    if (len < 38 || msg[0] != SSL3_MT_CLIENT_HELLO) { return false; }
    std::vector<uint8_t> authData(msg, msg + len);
    uint8_t seed[16];
    memcpy(seed, msg + 6, 16);
    memset(authData.data() + 6, 0, 32);
    uint8_t key[32];
    uint8_t nonce[32];
    jlsDeriveKeyNonce(*jls, authData, key, nonce);
    for (int attempt = 0; attempt < 128; attempt++) {
        if (!sq_gcm_seal(key, nonce, seed, 16, jls->fakeRandom)) { return false; }
        if (!jlsForbiddenSuffix(jls->fakeRandom)) { return true; }
        if (RAND_bytes(seed, sizeof(seed)) != 1) { return false; }
    }
    return false;
}

bool jlsCheckServerHello(JLSState *jls, const uint8_t *msg, size_t len) {
    if (len < 38 || msg[0] != SSL3_MT_SERVER_HELLO) { return false; }
    std::vector<uint8_t> authData(msg, msg + len);
    uint8_t ciphertext[32];
    memcpy(ciphertext, msg + 6, 32);
    memset(authData.data() + 6, 0, 32);
    uint8_t key[32];
    uint8_t nonce[32];
    jlsDeriveKeyNonce(*jls, authData, key, nonce);
    uint8_t plain[16];
    return sq_gcm_open(key, nonce, ciphertext, 32, plain);
}

static void sq_dump_vector(const char *label, const uint8_t *data, size_t len) {
    if (!getenv("SQC_JLS_VECTOR")) { return; }
    fprintf(stderr, "%s ", label);
    for (size_t i = 0; i < len; i++) { fprintf(stderr, "%02x", data[i]); }
    fprintf(stderr, "\n");
}

void jlsMsgCallback(int isWrite, int version, int contentType, const void *buf,
                    size_t len, SSL *ssl, void *arg) {
    (void)version;
    (void)arg;
    if (contentType != SSL3_RT_HANDSHAKE || len < 6 || !buf) { return; }
    JLSState *jls = jlsStateFor(ssl);
    if (!jls) { return; }
    const uint8_t *msg = (const uint8_t *)buf;
    uint8_t type = msg[0];
    if (isWrite && type == SSL3_MT_CLIENT_HELLO) {
        if (jls->helloPatched) { return; }
        if (!jlsBuildFakeRandom(jls, msg, len)) {
            jls->failed = true;
            SQCLog(@"JLS ClientHello 生成 fakeRandom 失败");
            return;
        }
        jls->helloPatched = true;
        jls->wirePatchPending = true;
        // msg 是 BoringSSL 即将喂给 transcript 的同一块内存；此处改写让
        // transcript 使用假 random（线上字节在 add_handshake_data 里同步改）。
        if (getenv("SQC_JLS_VECTOR")) {
            fprintf(stderr, "SQC_JLS_USER %s\n", jls->username.c_str());
            fprintf(stderr, "SQC_JLS_PASS %s\n", jls->password.c_str());
            sq_dump_vector("SQC_JLS_CLIENTHELLO", msg, len);
            sq_dump_vector("SQC_JLS_FAKERANDOM", jls->fakeRandom, 32);
        }
        memcpy((uint8_t *)msg + 6, jls->fakeRandom, 32);
        SQCLog(@"JLS ClientHello patched (%zu bytes)", len);
    } else if (!isWrite && type == SSL3_MT_SERVER_HELLO) {
        if (jls->serverHelloChecked) { return; }
        jls->serverHelloChecked = true;
        jls->serverAuthenticated = jlsCheckServerHello(jls, msg, len);
        if (!jls->serverAuthenticated) {
            jls->failed = true;
            SQCLog(@"JLS ServerHello authentication FAILED");
        } else {
            SQCLog(@"JLS ServerHello authenticated");
        }
    }
}

}  // namespace

// ── 数据结构 ──────────────────────────────────────────────────────────────

class SQClientImpl;
struct SQStreamImpl;

namespace {

struct TxChunk {
    uint8_t *data;
    size_t len;
    uint64_t start;
};

struct SendRequest {
    uint64_t end;
    SQCCompletion completion;
};

}  // namespace

struct SQStreamImpl {
    std::weak_ptr<SQClientImpl> clientWeak;
    int64_t id = -1;
    bool detached = false;
    bool closed = false;

    std::deque<TxChunk> chunks;
    uint64_t txLen = 0;
    uint64_t txWritten = 0;
    bool finRequested = false;
    bool finSent = false;
    std::vector<SendRequest> sends;

    std::vector<uint8_t> rx;
    bool rxEof = false;
    bool rxFailed = false;
    NSError *rxError = nil;

    SQCReadCompletion pendingRead = nil;
    NSUInteger pendingReadMax = 0;
    SQCCompletion failureHandler = nil;

    ~SQStreamImpl();

    bool append(const uint8_t *data, size_t len);
    void queueSend(NSData *data, SQCCompletion completion);
    void completeSends(NSError *error, bool onlyWritten);
    void dropPendingRead(NSError *error);
    void drainRead(void);
    void deliverFailure(NSError *error);
};

class SQClientImpl : public std::enable_shared_from_this<SQClientImpl> {
public:
    std::string host;
    uint16_t port = 0;
    std::string sni;
    std::vector<std::string> alpn;
    std::string username;
    std::string password;

    dispatch_queue_t queue = nullptr;
    int fd = -1;
    ngtcp2_conn *conn = nullptr;
    SSL_CTX *sslCtx = nullptr;
    SSL *ssl = nullptr;
    ngtcp2_crypto_conn_ref connRef = {};
    JLSState jls;
    struct sockaddr_storage localAddr = {};
    struct sockaddr_storage remoteAddr = {};
    socklen_t localAddrLen = 0;
    socklen_t remoteAddrLen = 0;
    ngtcp2_path path = {};

    dispatch_source_t readSource = nullptr;
    dispatch_source_t timer = nullptr;

    bool started = false;
    bool ready = false;
    bool failed = false;
    bool shuttingDown = false;
    std::atomic<bool> dead{false};
    NSError *failure = nil;

    std::unordered_map<int64_t, std::shared_ptr<SQStreamImpl>> streams;
    std::vector<int64_t> closedStreamIDs;
    /// 服务端发起的单向流（UDP 下行）到达时回调。
    void (^uniStreamHandler)(ShadowQuicStream *stream) = nil;

    struct OpenRequest {
        std::string host;
        uint16_t port;
        void (^completion)(ShadowQuicStream *, NSError *);
    };
    std::vector<OpenRequest> openRequests;
    /// 握手完成后执行的一次性动作（UDP associate/uni 流）。
    std::vector<void (^)(void)> readyBlocks;
    /// 空闲 keep-alive 间隔（毫秒），0 关闭。
    uint64_t keepAliveMillis = 0;

    SQClientImpl(std::string hostValue, uint16_t portValue, std::string sniValue,
                 std::string alpnValue, std::string usernameValue,
                 std::string passwordValue)
        : host(std::move(hostValue)),
          port(portValue),
          sni(std::move(sniValue)),
          username(std::move(usernameValue)),
          password(std::move(passwordValue)) {
        std::string remaining = alpnValue;
        while (!remaining.empty()) {
            size_t comma = remaining.find(',');
            std::string item = remaining.substr(0, comma);
            size_t begin = item.find_first_not_of(" \t");
            size_t end = item.find_last_not_of(" \t");
            if (begin != std::string::npos) {
                item = item.substr(begin, end - begin + 1);
                if (!item.empty()) { alpn.push_back(item); }
            }
            if (comma == std::string::npos) { break; }
            remaining = remaining.substr(comma + 1);
        }
        if (alpn.empty()) { alpn.push_back("h3"); }
        queue = dispatch_queue_create("com.alick.sdp.shadowquic", DISPATCH_QUEUE_SERIAL);
    }

    ~SQClientImpl(void) { teardown(); }

    void start(void);
    void setupTransport(void);
    bool createConn(void);

    void openStream(std::string targetHost, uint16_t targetPort,
                    void (^completion)(ShadowQuicStream *, NSError *));
    void openBidi(std::string targetHost, uint16_t targetPort,
                  void (^completion)(ShadowQuicStream *, NSError *));
    /// 用已编码的「command + 地址」请求开一条双向流。
    void openBidiRequest(std::vector<uint8_t> request,
                         void (^completion)(ShadowQuicStream *, NSError *));
    void openAssociate(void (^completion)(ShadowQuicStream *, NSError *));
    void openUni(void (^completion)(ShadowQuicStream *, NSError *));
    void whenReady(void (^block)(void));
    void setKeepAlive(uint64_t milliseconds);
    void processOpenRequests(void);
    static bool encodeRequest(const std::string &host, uint16_t port,
                              std::vector<uint8_t> &out);

    void fail(SQCErrorCode code, NSString *message);
    void shutdown(void);
    void teardown(void);

    void rawSend(const uint8_t *data, size_t len);
    void onReadable(void);
    void onTimer(void);
    void armTimer(void);
    void flush(void);
    bool writeStream(SQStreamImpl *stream);
    bool writeControl(void);
    void drainStreams(void);
    void detachStream(SQStreamImpl *stream);
    void streamClosed(int64_t streamID, bool reset, NSError *error);
};

// ShadowQuicStream 的私有 C++ 持有者。ObjC++ 允许方法参数/成员用 C++ 类型；
// Swift 侧看不到这个方法（header 里没有声明）。
@interface ShadowQuicStream () {
    std::shared_ptr<SQStreamImpl> _impl;
    SQCCompletion _failureHandler;
}
- (instancetype)initWithImpl:(std::shared_ptr<SQStreamImpl>)impl;
@end

// ── SQStreamImpl 实现 ─────────────────────────────────────────────────────

SQStreamImpl::~SQStreamImpl() {
    for (auto &chunk : chunks) { free(chunk.data); }
}

bool SQStreamImpl::append(const uint8_t *data, size_t len) {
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

void SQStreamImpl::queueSend(NSData *data, SQCCompletion completion) {
    if (!append((const uint8_t *)data.bytes, data.length)) {
        completion(SQCError(SQCErrorConnectionClosed, @"发送缓冲分配失败"));
        return;
    }
    SendRequest request;
    request.end = txLen;
    request.completion = completion;
    sends.push_back(request);
}

void SQStreamImpl::completeSends(NSError *error, bool onlyWritten) {
    // 先把完成的请求摘出来再调用 completion：completion 可能同步触发新的
    // send（追加到 sends），直接边遍历边删会丢数据。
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
        request.completion(error);
    }
}

void SQStreamImpl::dropPendingRead(NSError *error) {
    SQCReadCompletion block = pendingRead;
    pendingRead = nil;
    pendingReadMax = 0;
    if (block) { block(nil, YES, error); }
}

void SQStreamImpl::drainRead(void) {
    if (!pendingRead) { return; }
    SQCReadCompletion block = pendingRead;
    NSUInteger maxLength = pendingReadMax;

    if (!rx.empty()) {
        size_t take = rx.size();
        if (take > maxLength) { take = maxLength; }
        if (take == 0) { return; }
        NSData *data = [NSData dataWithBytes:rx.data() length:take];
        rx.erase(rx.begin(), rx.begin() + take);
        pendingRead = nil;
        pendingReadMax = 0;
        bool eof = rx.empty() && rxEof;
        auto client = clientWeak.lock();
        if (client && client->conn && !client->failed) {
            ngtcp2_conn_extend_max_stream_offset(client->conn, id, take);
            ngtcp2_conn_extend_max_offset(client->conn, take);
        }
        block(data.length > 0 ? data : nil, eof, nil);
        return;
    }
    if (rxFailed) {
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, rxError ?: SQCError(SQCErrorStreamReset, @"流已重置"));
        return;
    }
    if (rxEof) {
        pendingRead = nil;
        pendingReadMax = 0;
        block(nil, YES, nil);
    }
}

void SQStreamImpl::deliverFailure(NSError *error) {
    closed = true;
    rxFailed = true;
    rxError = error;
    bool hadPendingRead = pendingRead != nil;
    dropPendingRead(error);
    completeSends(error, false);
    // 没有在途 receive 时，必须单独通知转发层，否则这条流会永远等下去。
    if (!hadPendingRead && failureHandler) {
        SQCCompletion handler = failureHandler;
        failureHandler = nil;
        handler(error);
    }
}

// ── SSL_QUIC_METHOD / ngtcp2 回调 ─────────────────────────────────────────

namespace {

int sq_set_read_secret(SSL *ssl, enum ssl_encryption_level_t level,
                       const SSL_CIPHER *cipher, const uint8_t *secret,
                       size_t secretlen) {
    (void)cipher;
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (!ref || !ref->user_data) { return 0; }
    auto *impl = (SQClientImpl *)ref->user_data;
    if (!impl->conn) { return 0; }
    ngtcp2_encryption_level nlevel =
        ngtcp2_crypto_boringssl_from_ssl_encryption_level(level);
    return ngtcp2_crypto_derive_and_install_rx_key(impl->conn, nullptr, nullptr,
                                                   nullptr, nlevel, secret,
                                                   secretlen) == 0;
}

int sq_set_write_secret(SSL *ssl, enum ssl_encryption_level_t level,
                        const SSL_CIPHER *cipher, const uint8_t *secret,
                        size_t secretlen) {
    (void)cipher;
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (!ref || !ref->user_data) { return 0; }
    auto *impl = (SQClientImpl *)ref->user_data;
    if (!impl->conn) { return 0; }
    ngtcp2_encryption_level nlevel =
        ngtcp2_crypto_boringssl_from_ssl_encryption_level(level);
    return ngtcp2_crypto_derive_and_install_tx_key(impl->conn, nullptr, nullptr,
                                                   nullptr, nlevel, secret,
                                                   secretlen) == 0;
}

int sq_add_handshake_data(SSL *ssl, enum ssl_encryption_level_t level,
                          const uint8_t *data, size_t len) {
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (!ref || !ref->user_data) { return 0; }
    auto *impl = (SQClientImpl *)ref->user_data;

    // 第二处 JLS 改写：BoringSSL 的 QUIC 路径在 msg callback 之前就已经把
    // ClientHello 拷进 pending_hs_data，这里收到的还是原始 random。
    JLSState *jls = jlsStateFor(ssl);
    if (jls && jls->wirePatchPending && len >= 38 &&
        data[0] == SSL3_MT_CLIENT_HELLO) {
        memcpy((uint8_t *)data + 6, jls->fakeRandom, 32);
        jls->wirePatchPending = false;
        SQCLog(@"JLS ClientHello wire bytes patched");
    }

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

int sq_flush_flight(SSL *ssl) {
    (void)ssl;
    return 1;
}

int sq_send_alert(SSL *ssl, enum ssl_encryption_level_t level, uint8_t alert) {
    (void)level;
    auto *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    if (ref && ref->user_data) {
        auto *impl = (SQClientImpl *)ref->user_data;
        if (impl->conn) { ngtcp2_conn_set_tls_alert(impl->conn, alert); }
    }
    return 1;
}

SSL_QUIC_METHOD gQuicMethod = {
    sq_set_read_secret,
    sq_set_write_secret,
    sq_add_handshake_data,
    sq_flush_flight,
    sq_send_alert,
};

int sq_handshake_completed_cb(ngtcp2_conn *conn, void *userData) {
    (void)conn;
    auto *impl = (SQClientImpl *)userData;
    if (!impl->jls.serverAuthenticated) {
        impl->jls.failed = true;
        SQCLog(@"handshake completed but JLS not authenticated");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    impl->ready = true;
    SQCLog(@"QUIC handshake completed");
    return 0;
}

int sq_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t streamID,
                           uint64_t offset, const uint8_t *data, size_t datalen,
                           void *userData, void *streamUserData) {
    (void)conn;
    (void)offset;
    (void)streamUserData;
    auto *impl = (SQClientImpl *)userData;
    auto it = impl->streams.find(streamID);
    if (it == impl->streams.end()) {
        // 对端发起的单向流（ShadowQuic UDP 下行）：首次收到数据时建流并
        // 交给注册的回调。stream ID 的 bit 1 表示单向流。
        if (ngtcp2_conn_is_local_stream(conn, streamID) || (streamID & 0x2) == 0) {
            return 0;
        }
        auto stream = std::make_shared<SQStreamImpl>();
        stream->clientWeak = impl->weak_from_this();
        stream->id = streamID;
        impl->streams[streamID] = stream;
        SQCLog(@"rx new uni stream id=%lld", (long long)streamID);
        auto handler = impl->uniStreamHandler;
        if (handler) {
            ShadowQuicStream *wrapper = [[ShadowQuicStream alloc] initWithImpl:stream];
            dispatch_async(impl->queue, ^{ handler(wrapper); });
        }
        it = impl->streams.find(streamID);
    }
    SQStreamImpl *stream = it->second.get();
    if (datalen > 0) {
        stream->rx.insert(stream->rx.end(), data, data + datalen);
        SQCLog(@"rx stream=%lld %zu bytes (buf=%zu)", (long long)streamID, datalen, stream->rx.size());
    }
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        stream->rxEof = true;
        SQCLog(@"rx FIN stream=%lld", (long long)streamID);
    }
    return 0;
}

int sq_acked_stream_data_cb(ngtcp2_conn *conn, int64_t streamID, uint64_t offset,
                            uint64_t datalen, void *userData, void *streamUserData) {
    (void)conn;
    (void)streamUserData;
    auto *impl = (SQClientImpl *)userData;
    auto it = impl->streams.find(streamID);
    if (it == impl->streams.end()) { return 0; }
    SQStreamImpl *stream = it->second.get();
    uint64_t acked = offset + datalen;
    while (!stream->chunks.empty()) {
        TxChunk &chunk = stream->chunks.front();
        if (chunk.start + chunk.len > acked) { break; }
        free(chunk.data);
        stream->chunks.pop_front();
    }
    return 0;
}

int sq_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t streamID,
                       uint64_t rxAppErrorCode, uint64_t txAppErrorCode,
                       void *userData, void *streamUserData) {
    (void)conn;
    (void)txAppErrorCode;
    (void)streamUserData;
    auto *impl = (SQClientImpl *)userData;
    SQCLog(@"stream_close2 id=%lld flags=%u rxcode=%llu txcode=%llu", (long long)streamID,
           (unsigned)flags, (unsigned long long)rxAppErrorCode,
           (unsigned long long)txAppErrorCode);
    bool reset = (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) != 0;
    NSError *error = reset
        ? SQCError(SQCErrorStreamReset,
                   [NSString stringWithFormat:@"服务端 reset 流 (code=%llu)",
                                              (unsigned long long)rxAppErrorCode])
        : nil;
    impl->streamClosed(streamID, reset, error);
    return 0;
}

int sq_stream_reset_cb(ngtcp2_conn *conn, int64_t streamID, uint64_t finalSize,
                       uint64_t appErrorCode, void *userData, void *streamUserData) {
    (void)conn;
    (void)finalSize;
    (void)streamUserData;
    auto *impl = (SQClientImpl *)userData;
    auto it = impl->streams.find(streamID);
    if (it == impl->streams.end()) { return 0; }
    SQStreamImpl *stream = it->second.get();
    SQCLog(@"stream_reset id=%lld code=%llu", (long long)streamID,
           (unsigned long long)appErrorCode);
    stream->rxFailed = true;
    stream->rxEof = true;
    stream->rxError = SQCError(SQCErrorStreamReset,
                               [NSString stringWithFormat:@"服务端 reset 流 (code=%llu)",
                                                          (unsigned long long)appErrorCode]);
    return 0;
}

void sq_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *randCtx) {
    (void)randCtx;
    RAND_bytes(dest, (int)destlen);
}

int sq_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                  ngtcp2_stateless_reset_token *token, size_t cidlen,
                  void *userData) {
    (void)conn;
    (void)userData;
    if (cidlen == 0 || cidlen > sizeof(cid->data)) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    cid->datalen = cidlen;
    if (RAND_bytes(cid->data, (int)cidlen) != 1) { return NGTCP2_ERR_CALLBACK_FAILURE; }
    if (RAND_bytes(token->data, (int)sizeof(token->data)) != 1) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

}  // namespace

// ── SQClientImpl 实现 ─────────────────────────────────────────────────────

void SQClientImpl::start(void) {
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
                self->fail(SQCErrorResolve,
                           [NSString stringWithFormat:@"解析 %s 失败: %s",
                                                      self->host.c_str(),
                                                      gai_strerror(saved)]);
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
                self->fail(SQCErrorSocket,
                           [NSString stringWithFormat:@"连接 %s:%u 失败: %s",
                                                      self->host.c_str(),
                                                      (unsigned)self->port,
                                                      strerror(lastErrno)]);
                return;
            }
            self->fd = foundFD;
            memcpy(&self->remoteAddr, &foundAddr, foundLen);
            self->remoteAddrLen = foundLen;
            self->setupTransport();
        });
    });
}

void SQClientImpl::setupTransport(void) {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_storage ss = {};
    socklen_t sl = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) {
        fail(SQCErrorSocket, @"读取本地 UDP 地址失败");
        return;
    }
    memcpy(&localAddr, &ss, sl);
    localAddrLen = sl;

    jls.username = username;
    jls.password = password;
    jlsEnsureExIndex();

    sslCtx = SSL_CTX_new(TLS_client_method());
    if (!sslCtx) {
        fail(SQCErrorHandshake, @"SSL_CTX_new 失败");
        return;
    }
    SSL_CTX_set_min_proto_version(sslCtx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(sslCtx, TLS1_3_VERSION);
    SSL_CTX_set_verify(sslCtx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_quic_method(sslCtx, &gQuicMethod);
    SSL_CTX_set_msg_callback(sslCtx, jlsMsgCallback);

    ssl = SSL_new(sslCtx);
    if (!ssl) {
        fail(SQCErrorHandshake, @"SSL_new 失败");
        return;
    }
    SSL_set_app_data(ssl, &connRef);  // ngtcp2 crypto helper 依赖
    SSL_set_connect_state(ssl);
    SSL_set_ex_data(ssl, gJLSExIndex, &jls);
    if (!sni.empty() && !sq_is_ip_literal(sni)) {
        SSL_set_tlsext_host_name(ssl, sni.c_str());
    }
    std::vector<uint8_t> alpnWire;
    for (const auto &proto : alpn) {
        if (proto.empty() || proto.size() > 255) { continue; }
        alpnWire.push_back((uint8_t)proto.size());
        alpnWire.insert(alpnWire.end(), proto.begin(), proto.end());
    }
    if (!alpnWire.empty()) {
        SSL_set_alpn_protos(ssl, alpnWire.data(), (unsigned)alpnWire.size());
    }

    connRef.get_conn = [](ngtcp2_crypto_conn_ref *ref) -> ngtcp2_conn * {
        auto *impl = (SQClientImpl *)ref->user_data;
        return impl ? impl->conn : nullptr;
    };
    connRef.user_data = this;

    if (!createConn()) { return; }
    ngtcp2_conn_set_tls_native_handle(conn, ssl);

    auto weak = weak_from_this();
    readSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, queue);
    if (!readSource) {
        fail(SQCErrorSocket, @"创建读事件源失败");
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
        fail(SQCErrorSocket, @"创建定时器失败");
        return;
    }
    dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
    dispatch_source_set_event_handler(timer, ^{
        auto self = weak.lock();
        if (!self) { return; }
        self->onTimer();
    });
    dispatch_resume(timer);

    // 首包（ClientHello）由 ngtcp2 在第一次 writev 时通过 client_initial
    // 回调生成；这里先跑一次，避免必须等到读事件。
    flush();
    armTimer();
}

bool SQClientImpl::createConn(void) {
    ngtcp2_cid dcid;
    ngtcp2_cid scid;
    dcid.datalen = 8;
    scid.datalen = 8;
    if (RAND_bytes(dcid.data, (int)dcid.datalen) != 1 ||
        RAND_bytes(scid.data, (int)scid.datalen) != 1) {
        fail(SQCErrorHandshake, @"生成 connection ID 失败");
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
    callbacks.handshake_completed = sq_handshake_completed_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data = sq_recv_stream_data_cb;
    callbacks.acked_stream_data_offset = sq_acked_stream_data_cb;
    callbacks.stream_close2 = sq_stream_close_cb;
    callbacks.stream_reset = sq_stream_reset_cb;
    callbacks.rand = sq_rand_cb;
    callbacks.get_new_connection_id2 = sq_new_cid_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = sq_now();
    settings.handshake_timeout = 5 * NGTCP2_SECONDS;
    settings.max_tx_udp_payload_size = NGTCP2_MAX_UDP_PAYLOAD_SIZE;
    settings.no_pmtud = 1;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = 4 * 1024 * 1024;
    params.initial_max_stream_data_bidi_remote = 4 * 1024 * 1024;
    params.initial_max_stream_data_uni = 4 * 1024 * 1024;
    params.initial_max_data = 8 * 1024 * 1024;
    params.initial_max_streams_bidi = 16;
    params.initial_max_streams_uni = 64;
    params.max_idle_timeout = 30 * NGTCP2_SECONDS;
    params.active_connection_id_limit = 4;

    int rv = ngtcp2_conn_client_new(&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                    &callbacks, &settings, &params, nullptr, this);
    if (rv != 0) {
        fail(SQCErrorHandshake,
             [NSString stringWithFormat:@"ngtcp2_conn_client_new: %s",
                                        ngtcp2_strerror(rv)]);
        return false;
    }
    if (keepAliveMillis > 0) {
        ngtcp2_conn_set_keep_alive_timeout(conn, keepAliveMillis * NGTCP2_MILLISECONDS);
    }
    return true;
}

void SQClientImpl::setKeepAlive(uint64_t milliseconds) {
    keepAliveMillis = milliseconds;
    if (conn && !failed) {
        ngtcp2_conn_set_keep_alive_timeout(conn, milliseconds * NGTCP2_MILLISECONDS);
        armTimer();
    }
}

void SQClientImpl::openStream(std::string targetHost, uint16_t targetPort,
                              void (^completion)(ShadowQuicStream *, NSError *)) {
    if (failed || shuttingDown || dead.load()) {
        completion(nil, failure ?: SQCError(SQCErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    if (!ready) {
        openRequests.push_back({std::move(targetHost), targetPort, completion});
        start();
        return;
    }
    openBidi(std::move(targetHost), targetPort, completion);
}

void SQClientImpl::processOpenRequests(void) {
    if (!ready || failed || shuttingDown) { return; }
    std::vector<void (^)(void)> blocks;
    blocks.swap(readyBlocks);
    for (auto &block : blocks) { block(); }
    std::vector<OpenRequest> pending;
    pending.swap(openRequests);
    for (auto &request : pending) {
        openBidi(request.host, request.port, request.completion);
    }
}

void SQClientImpl::whenReady(void (^block)(void)) {
    if (ready && !failed && !shuttingDown) {
        block();
        return;
    }
    readyBlocks.push_back([block copy]);
    start();
}

void SQClientImpl::openBidi(std::string targetHost, uint16_t targetPort,
                            void (^completion)(ShadowQuicStream *, NSError *)) {
    std::vector<uint8_t> request;
    if (!encodeRequest(targetHost, targetPort, request)) {
        completion(nil, SQCError(SQCErrorProtocol, @"目标地址无法编码"));
        return;
    }
    openBidiRequest(std::move(request), completion);
}

void SQClientImpl::openAssociate(void (^completion)(ShadowQuicStream *, NSError *)) {
    // command=0x04 (CommandAssociateStream) + 0.0.0.0:0
    std::vector<uint8_t> request = {0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    openBidiRequest(std::move(request), completion);
}

void SQClientImpl::openUni(void (^completion)(ShadowQuicStream *, NSError *)) {
    if (!conn || failed || shuttingDown) {
        completion(nil, failure ?: SQCError(SQCErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    auto stream = std::make_shared<SQStreamImpl>();
    stream->clientWeak = weak_from_this();
    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_uni_stream(conn, &streamID, stream.get());
    SQCLog(@"open_uni_stream id=%lld rv=%d", (long long)streamID, rv);
    if (rv != 0) {
        completion(nil, SQCError(SQCErrorProtocol,
                                 [NSString stringWithFormat:@"open_uni_stream: %s",
                                                            ngtcp2_strerror(rv)]));
        return;
    }
    stream->id = streamID;
    streams[streamID] = stream;
    ShadowQuicStream *wrapper = [[ShadowQuicStream alloc] initWithImpl:stream];
    completion(wrapper, nil);
}

void SQClientImpl::openBidiRequest(std::vector<uint8_t> request,
                                   void (^completion)(ShadowQuicStream *, NSError *)) {
    if (!conn || failed || shuttingDown) {
        completion(nil, failure ?: SQCError(SQCErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    auto stream = std::make_shared<SQStreamImpl>();
    stream->clientWeak = weak_from_this();
    int64_t streamID = -1;
    int rv = ngtcp2_conn_open_bidi_stream(conn, &streamID, stream.get());
    SQCLog(@"open_bidi_stream id=%lld rv=%d", (long long)streamID, rv);
    if (rv != 0) {
        completion(nil, SQCError(SQCErrorProtocol,
                                 [NSString stringWithFormat:@"open_bidi_stream: %s",
                                                            ngtcp2_strerror(rv)]));
        return;
    }
    stream->id = streamID;
    streams[streamID] = stream;
    if (!stream->append(request.data(), request.size())) {
        streams.erase(streamID);
        completion(nil, SQCError(SQCErrorConnectionClosed, @"发送缓冲分配失败"));
        return;
    }
    flush();
    if (failed) {
        completion(nil, failure ?: SQCError(SQCErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    ShadowQuicStream *wrapper = [[ShadowQuicStream alloc] initWithImpl:stream];
    completion(wrapper, nil);
}

bool SQClientImpl::encodeRequest(const std::string &host, uint16_t port,
                                 std::vector<uint8_t> &out) {
    out.clear();
    out.push_back(0x01);  // CommandConnect
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        out.push_back(0x01);
        out.insert(out.end(), (uint8_t *)&v4, (uint8_t *)&v4 + 4);
    } else if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        out.push_back(0x04);
        out.insert(out.end(), (uint8_t *)&v6, (uint8_t *)&v6 + 16);
    } else {
        if (host.empty() || host.size() > 255) { return false; }
        out.push_back(0x03);
        out.push_back((uint8_t)host.size());
        out.insert(out.end(), host.begin(), host.end());
    }
    out.push_back((uint8_t)(port >> 8));
    out.push_back((uint8_t)(port & 0xff));
    return true;
}

void SQClientImpl::fail(SQCErrorCode code, NSString *message) {
    if (failed) { return; }
    failed = true;
    dead.store(true);
    failure = SQCError(code, message);
    SQCLog(@"connection failed: %@", failure.localizedDescription);
    std::vector<OpenRequest> pending;
    pending.swap(openRequests);
    for (auto &request : pending) {
        request.completion(nil, failure);
    }
    readyBlocks.clear();
    for (auto &entry : streams) {
        entry.second->deliverFailure(failure);
    }
    teardown();
}

void SQClientImpl::shutdown(void) {
    if (shuttingDown) { return; }
    shuttingDown = true;
    dead.store(true);
    NSError *canceled = SQCError(SQCErrorCanceled, @"连接已取消");
    for (auto &entry : streams) {
        entry.second->deliverFailure(canceled);
    }
    for (auto &request : openRequests) {
        request.completion(nil, canceled);
    }
    openRequests.clear();
    readyBlocks.clear();
    if (conn && !failed) {
        uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
        ngtcp2_path outPath = path;
        ngtcp2_pkt_info pi = {};
        ngtcp2_ccerr ccerr;
        ngtcp2_ccerr_default(&ccerr);
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
            conn, &outPath, &pi, buf, sizeof(buf), &ccerr, sq_now());
        if (n > 0) { rawSend(buf, (size_t)n); }
    }
    teardown();
}

void SQClientImpl::teardown(void) {
    if (timer) {
        dispatch_source_cancel(timer);
        timer = nullptr;
    }
    if (readSource) {
        dispatch_source_cancel(readSource);
        readSource = nullptr;
    }
    // 先删 ngtcp2 连接：它的重传队列还持有我们 TxChunk 的数据指针，
    // 必须先把连接拆掉，再释放 stream（= 释放 chunk）。
    if (conn) {
        ngtcp2_conn_del(conn);
        conn = nullptr;
    }
    streams.clear();
    closedStreamIDs.clear();
    if (ssl) {
        SSL_set_ex_data(ssl, gJLSExIndex, nullptr);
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

void SQClientImpl::rawSend(const uint8_t *data, size_t len) {
    if (fd < 0) { return; }
    ssize_t n = send(fd, data, len, 0);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS) {
        fail(SQCErrorConnectionClosed,
             [NSString stringWithFormat:@"UDP 发送失败: %s", strerror(errno)]);
    }
}

void SQClientImpl::onReadable(void) {
    if (!conn || failed) { return; }
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { break; }
            fail(SQCErrorConnectionClosed,
                 [NSString stringWithFormat:@"UDP 接收失败: %s", strerror(errno)]);
            return;
        }
        if (n == 0) { continue; }
        ngtcp2_path inPath = path;
        int rv = ngtcp2_conn_read_pkt(conn, &inPath, nullptr, buf, (size_t)n, sq_now());
        if (rv != 0) {
            if (rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
                fail(SQCErrorHandshakeTimeout, @"QUIC 握手超时");
            } else if (rv == NGTCP2_ERR_IDLE_CLOSE || rv == NGTCP2_ERR_DRAINING ||
                       rv == NGTCP2_ERR_CLOSING) {
                fail(SQCErrorConnectionClosed, @"连接已关闭");
            } else if (!ready) {
                fail(SQCErrorHandshake,
                     [NSString stringWithFormat:@"QUIC 握手失败: %s", ngtcp2_strerror(rv)]);
            } else {
                fail(SQCErrorConnectionClosed,
                     [NSString stringWithFormat:@"QUIC 连接错误: %s", ngtcp2_strerror(rv)]);
            }
            return;
        }
    }
    if (jls.failed && !failed) {
        fail(SQCErrorHandshake, @"JLS 认证失败");
        return;
    }
    drainStreams();
    processOpenRequests();
    flush();
    armTimer();
}

void SQClientImpl::onTimer(void) {
    if (!conn || failed) { return; }
    int rv = ngtcp2_conn_handle_expiry(conn, sq_now());
    if (rv != 0) {
        if (rv == NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
            fail(SQCErrorHandshakeTimeout, @"QUIC 握手超时");
        } else if (rv == NGTCP2_ERR_IDLE_CLOSE) {
            fail(SQCErrorConnectionClosed, @"连接空闲超时");
        } else {
            fail(SQCErrorConnectionClosed,
                 [NSString stringWithFormat:@"QUIC 连接超时: %s", ngtcp2_strerror(rv)]);
        }
        return;
    }
    drainStreams();
    processOpenRequests();
    flush();
    armTimer();
}

void SQClientImpl::armTimer(void) {
    if (!timer || !conn || failed) { return; }
    ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(conn);
    if (expiry == UINT64_MAX) {
        dispatch_source_set_timer(timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
        return;
    }
    uint64_t now = sq_now();
    uint64_t delta = expiry > now ? expiry - now : 0;
    if (delta > 1000000000ull) { delta = 1000000000ull; }
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)delta),
                              DISPATCH_TIME_FOREVER, 0);
}

void SQClientImpl::flush(void) {
    if (!conn || failed) { return; }
    for (int round = 0; round < 32; round++) {
        bool progress = false;
        std::vector<std::shared_ptr<SQStreamImpl>> active;
        active.reserve(streams.size());
        for (auto &entry : streams) { active.push_back(entry.second); }
        for (auto &stream : active) {
            if (writeStream(stream.get())) { progress = true; }
        }
        while (writeControl()) { progress = true; }
        if (!progress) { break; }
    }
}

bool SQClientImpl::writeStream(SQStreamImpl *stream) {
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
        vecs.empty() ? nullptr : vecs.data(), vecs.size(), sq_now());
    if (n < 0) {
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED || n == NGTCP2_ERR_STREAM_SHUT_WR ||
            n == NGTCP2_ERR_STREAM_NOT_FOUND) {
            return false;
        }
        fail(SQCErrorConnectionClosed,
             [NSString stringWithFormat:@"写 stream 失败: %s", ngtcp2_strerror((int)n)]);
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

bool SQClientImpl::writeControl(void) {
    if (!conn || failed) { return false; }
    uint8_t buf[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_pkt_info pi = {};
    ngtcp2_path outPath = path;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        conn, &outPath, &pi, buf, sizeof(buf), nullptr,
        NGTCP2_WRITE_STREAM_FLAG_NONE, -1, nullptr, 0, sq_now());
    if (n < 0) {
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) { return false; }
        fail(SQCErrorConnectionClosed,
             [NSString stringWithFormat:@"写控制包失败: %s", ngtcp2_strerror((int)n)]);
        return false;
    }
    if (n == 0) { return false; }
    rawSend(buf, (size_t)n);
    return true;
}

void SQClientImpl::drainStreams(void) {
    if (failed) { return; }
    std::vector<std::shared_ptr<SQStreamImpl>> snapshot;
    snapshot.reserve(streams.size());
    for (auto &entry : streams) { snapshot.push_back(entry.second); }
    for (auto &stream : snapshot) {
        stream->drainRead();
    }
    if (!closedStreamIDs.empty()) {
        for (int64_t streamID : closedStreamIDs) { streams.erase(streamID); }
        closedStreamIDs.clear();
    }
}

void SQClientImpl::detachStream(SQStreamImpl *stream) {
    if (!stream || stream->detached) { return; }
    stream->detached = true;
    stream->failureHandler = nil;
    stream->dropPendingRead(nil);
    stream->completeSends(SQCError(SQCErrorCanceled, @"流已取消"), false);
    if (conn && !failed && stream->id >= 0) {
        ngtcp2_conn_shutdown_stream(conn, 0, stream->id, 0);
    }
    flush();
}

void SQClientImpl::streamClosed(int64_t streamID, bool reset, NSError *error) {
    SQCLog(@"streamClosed id=%lld reset=%d", (long long)streamID, (int)reset);
    auto it = streams.find(streamID);
    if (it == streams.end()) { return; }
    SQStreamImpl *stream = it->second.get();
    stream->closed = true;
    if (reset && !stream->rxEof) {
        stream->rxFailed = true;
        stream->rxError = error ?: SQCError(SQCErrorStreamReset, @"服务端重置了流");
        stream->rxEof = true;
    } else if (!stream->rxEof && stream->detached) {
        stream->rxEof = true;
    }
    // 流已经关闭，没写进 QUIC 的 send 不会再有完成回调；这里必须显式收尾，
    // 否则 NativeRelay 的在途字节数永远不归零。
    stream->completeSends(error ?: SQCError(SQCErrorConnectionClosed, @"流已关闭"), false);
    // 读取投递留到 read_pkt/handle_expiry 返回之后（drainStreams），避免在
    // ngtcp2 回调里回调上层。这里只标记关闭，等 drain 完再摘掉。
    closedStreamIDs.push_back(streamID);
}

// ── ObjC 包装 ─────────────────────────────────────────────────────────────

@interface ShadowQuicConnection () {
    std::shared_ptr<SQClientImpl> _impl;
}
@end

@implementation ShadowQuicConnection

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                        alpn:(nullable NSString *)alpn
                    username:(NSString *)username
                    password:(NSString *)password {
    self = [super init];
    if (self) {
        _impl = std::make_shared<SQClientImpl>(
            host.UTF8String ?: "", port, sni.UTF8String ?: "", alpn.UTF8String ?: "",
            username.UTF8String ?: "", password.UTF8String ?: "");
    }
    return self;
}

- (BOOL)usable {
    return _impl && !_impl->dead.load();
}

- (void)openStreamToHost:(NSString *)host
                    port:(uint16_t)port
              completion:(void (^)(ShadowQuicStream *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, SQCError(SQCErrorConnectionClosed, @"连接已释放"));
        return;
    }
    std::string targetHost = host.UTF8String ?: "";
    dispatch_async(impl->queue, ^{
        impl->openStream(targetHost, port, completion);
    });
}

- (void)openAssociation:(void (^)(ShadowQuicStream *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, SQCError(SQCErrorConnectionClosed, @"连接已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        impl->whenReady(^{
            impl->openAssociate(completion);
        });
    });
}

- (void)openUniStream:(void (^)(ShadowQuicStream *, NSError *))completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, SQCError(SQCErrorConnectionClosed, @"连接已释放"));
        return;
    }
    dispatch_async(impl->queue, ^{
        impl->whenReady(^{
            impl->openUni(completion);
        });
    });
}

- (void)setUniStreamHandler:(void (^)(ShadowQuicStream *))handler {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{
        impl->uniStreamHandler = handler;
    });
}

- (void)setKeepAliveInterval:(uint64_t)milliseconds {
    auto impl = _impl;
    if (!impl) { return; }
    dispatch_async(impl->queue, ^{
        impl->setKeepAlive(milliseconds);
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

@implementation ShadowQuicStream

- (instancetype)initWithImpl:(std::shared_ptr<SQStreamImpl>)impl {
    self = [super init];
    if (self) {
        _impl = std::move(impl);
    }
    return self;
}

- (std::shared_ptr<SQStreamImpl>)implIfUsable {
    auto impl = _impl;
    if (!impl) { return nullptr; }
    return impl;
}

- (void)sendData:(NSData *)data completion:(SQCCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(SQCError(SQCErrorCanceled, @"流已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(SQCError(SQCErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    dispatch_async(client->queue, ^{
        if (impl->closed || impl->detached) {
            completion(SQCError(SQCErrorCanceled, @"流已关闭"));
            return;
        }
        impl->queueSend(data, completion);
        client->flush();
    });
}

- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(SQCReadCompletion)completion {
    auto impl = _impl;
    if (!impl) {
        completion(nil, YES, SQCError(SQCErrorCanceled, @"流已取消"));
        return;
    }
    auto client = impl->clientWeak.lock();
    if (!client) {
        completion(nil, YES, SQCError(SQCErrorConnectionClosed, @"连接已关闭"));
        return;
    }
    dispatch_async(client->queue, ^{
        // 注意：closed 只表示 QUIC 流已经关闭，接收缓冲里可能还有数据没读完
        // （FIN 与数据同批到达时就是这种情况）。这时必须继续 drain，直到
        // 缓冲读空再交付 EOF；只有 detach（本端取消）才直接拒绝。
        if (impl->detached) {
            completion(nil, YES, SQCError(SQCErrorCanceled, @"流已取消"));
            return;
        }
        if (impl->pendingRead) {
            completion(nil, YES, SQCError(SQCErrorProtocol, @"另一个 receive 还在途"));
            return;
        }
        impl->pendingRead = completion;
        impl->pendingReadMax = length;
        impl->drainRead();
    });
}

- (void)setFailureHandler:(SQCCompletion)failureHandler {
    _failureHandler = [failureHandler copy];
    auto impl = _impl;
    if (!impl) { return; }
    auto client = impl->clientWeak.lock();
    if (!client) { return; }
    dispatch_async(client->queue, ^{
        impl->failureHandler = failureHandler;
    });
}

- (SQCCompletion)failureHandler {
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
