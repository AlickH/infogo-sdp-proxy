#import "SSHClient.h"

#import <Foundation/Foundation.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <libssh2.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <mutex>

namespace {

static uint32_t (^gSSHPhysicalIfProvider)(void) = nil;

static bool ssh_is_public_sockaddr(const struct sockaddr *addr) {
    if (!addr) return false;
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint32_t v = ntohl(sin->sin_addr.s_addr);
        uint32_t a = (v >> 24) & 0xFF;
        uint32_t b = (v >> 16) & 0xFF;
        if (a == 0 || a == 10 || a == 127) return false;
        if (a == 100 && (b >= 64 && b <= 127)) return false;
        if (a == 169 && b == 254) return false;
        if (a == 172 && (b >= 16 && b <= 31)) return false;
        if (a == 192 && b == 168) return false;
        if (a >= 224) return false;
        return true;
    }
    if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        const uint8_t *raw = sin6->sin6_addr.s6_addr;
        bool allZero = true;
        for (int i = 0; i < 15; i++) if (raw[i] != 0) { allZero = false; break; }
        if (allZero && (raw[15] == 0 || raw[15] == 1)) return false;
        if ((raw[0] & 0xFE) == 0xFC) return false;
        if (raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80) return false;
        if (raw[0] == 0xFF) return false;
        return true;
    }
    return false;
}

const NSUInteger SSHReadChunk = 256 * 1024;
const NSUInteger SSHWriteChunk = 256 * 1024;
const NSUInteger SSHInboxHighWatermark = 1024 * 1024;
const size_t SSHThreadStackSize = 256 * 1024;

NSError *SSHError(NSString *message) {
    return [NSError errorWithDomain:@"SSHClient"
                               code:1
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

/// libssh2 的 last_error 只有在会话还有效时才能取；错误信息按长度拷贝，
/// 不能假设以 NUL 结尾。
NSError *SSHSessionError(LIBSSH2_SESSION *session, int rc, NSString *prefix) {
    char *message = NULL;
    int length = 0;
    if (session) {
        libssh2_session_last_error(session, &message, &length, 0);
    }
    NSString *detail = nil;
    if (message && length > 0) {
        detail = [[NSString alloc] initWithBytes:message
                                          length:(NSUInteger)length
                                        encoding:NSUTF8StringEncoding];
    }
    if (detail.length == 0) {
        detail = [NSString stringWithFormat:@"libssh2 错误 %d", rc];
    }
    return SSHError([NSString stringWithFormat:@"%@：%@", prefix, detail]);
}

NSString *SSHErrnoText(int code) {
    return [NSString stringWithUTF8String:strerror(code)] ?: @"未知错误";
}

// keyboard-interactive 回调的密码暂存：阻塞会话下回调与 authenticate 在同一
// I/O 线程同步触发，故用 thread_local 按调用传递，不跨线程共享。
thread_local const char *gSSHKeyboardInteractivePassword = nullptr;

// libssh2 keyboard-interactive 应答回调：无交互输入通道，每个文本提示都以
// 配置密码应答（responses 文本由 libssh2 在回调返回后释放，故用 strdup）。
void SSHKeyboardInteractiveCallback(const char *name, int name_len,
                                    const char *instruction, int instruction_len,
                                    int num_prompts,
                                    const LIBSSH2_USERAUTH_KBDINT_PROMPT *prompts,
                                    LIBSSH2_USERAUTH_KBDINT_RESPONSE *responses,
                                    void **abstract) {
    (void)name;
    (void)name_len;
    (void)instruction;
    (void)instruction_len;
    (void)prompts;
    (void)abstract;
    const char *password = gSSHKeyboardInteractivePassword;
    const char *answer = password ? password : "";
    for (int i = 0; i < num_prompts; i++) {
        responses[i].text = strdup(answer);
        responses[i].length = (unsigned int)strlen(answer);
    }
}

}  // namespace

static void *SSHClientThreadMain(void *context);

/// 待发送的一段数据。多个 send 同时在途，按入队顺序消费。
@interface SSHClientSendChunk : NSObject
@property (nonatomic) NSUInteger remaining;
@property (nonatomic, copy) SSHSendCompletion completion;
@end

@implementation SSHClientSendChunk
@end

@implementation SSHClient {
    // 不可变配置
    NSString *_server;
    uint16_t _port;
    NSString *_username;
    NSString *_password;
    NSString *_privateKey;
    NSString *_passphrase;
    NSArray<NSString *> *_hostKeys;
    NSArray<NSString *> *_hostKeyAlgorithms;
    NSTimeInterval _connectTimeout;

    // 目标（connectToHost 设置）
    NSString *_targetHost;
    uint16_t _targetPort;

    pthread_t _thread;
    BOOL _threadStarted;

    // 以下状态全部由 _mutex 保护（_session/_channel/_blockDirections 例外：
    // 它们只被 I/O 线程访问）
    std::mutex _mutex;
    BOOL _finished;
    BOOL _connected;
    BOOL _cancelled;
    NSError *_connectError;
    SSHConnectCompletion _connectCompletion;

    int _sockFD;
    int _wakeRead;
    int _wakeWrite;

    NSMutableData *_outgoing;
    NSUInteger _outgoingOffset;
    NSMutableArray<SSHClientSendChunk *> *_sendChunks;
    NSUInteger _sendChunksHead;
    SSHReceiveCompletion _pendingReceive;
    NSUInteger _pendingReceiveMax;
    NSMutableData *_inbox;
    NSUInteger _inboxOffset;
    BOOL _sendEOFRequested;
    BOOL _sentEOF;
    BOOL _eofReceived;

    void (^_onFailure)(NSError *error);

    // 仅 I/O 线程
    int _blockDirections;
}

+ (void)setDefaultPhysicalInterfaceProvider:(uint32_t (^ _Nullable)(void))provider {
    gSSHPhysicalIfProvider = [provider copy];
}

- (instancetype)initWithServer:(NSString *)server
                          port:(uint16_t)port
                      username:(NSString *)username
                      password:(nullable NSString *)password
                    privateKey:(nullable NSString *)privateKey
                    passphrase:(nullable NSString *)passphrase
                      hostKeys:(nullable NSArray<NSString *> *)hostKeys
           hostKeyAlgorithms:(nullable NSArray<NSString *> *)hostKeyAlgorithms
              connectTimeout:(NSTimeInterval)timeout {
    self = [super init];
    if (self) {
        _server = [server copy];
        _port = port;
        _username = [username copy];
        _password = [password copy];
        _privateKey = [privateKey copy];
        _passphrase = [passphrase copy];
        _hostKeys = [hostKeys copy];
        _hostKeyAlgorithms = [hostKeyAlgorithms copy];
        _connectTimeout = timeout > 0 ? timeout : 8.0;
        _sockFD = -1;
        _wakeRead = -1;
        _wakeWrite = -1;
        _outgoing = [NSMutableData data];
        _outgoingOffset = 0;
        _sendChunks = [NSMutableArray array];
        _sendChunksHead = 0;
        _inbox = [NSMutableData data];
        _inboxOffset = 0;
        _blockDirections = 0;
    }
    return self;
}

- (void)dealloc {
    // 正常情况下 finishWithError: 已经关掉；这里只兜底释放尚未关闭的 fd。
    if (_sockFD >= 0) close(_sockFD);
    if (_wakeRead >= 0) close(_wakeRead);
    if (_wakeWrite >= 0) close(_wakeWrite);
}

#pragma mark - onFailure

- (void)setOnFailure:(void (^)(NSError *))onFailure {
    std::lock_guard<std::mutex> guard(_mutex);
    _onFailure = [onFailure copy];
}

- (void (^)(NSError *))onFailure {
    std::lock_guard<std::mutex> guard(_mutex);
    return _onFailure;
}

#pragma mark - 对外接口

- (void)connectToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(SSHConnectCompletion)completion {
    SSHConnectCompletion setupFailure = nil;
    NSError *setupError = nil;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_threadStarted || _finished) {
            setupError = SSHError(@"SSH 连接只能发起一次");
        } else {
            _targetHost = [host copy];
            _targetPort = port;
            _connectCompletion = [completion copy];

            int fds[2] = {-1, -1};
            if (pipe(fds) != 0) {
                setupError = SSHError([NSString stringWithFormat:@"SSH 唤醒管道创建失败：%@",
                                                                SSHErrnoText(errno)]);
            } else {
                for (int i = 0; i < 2; i++) {
                    int flags = fcntl(fds[i], F_GETFL, 0);
                    if (flags >= 0) fcntl(fds[i], F_SETFL, flags | O_NONBLOCK);
                }
                _wakeRead = fds[0];
                _wakeWrite = fds[1];
                _threadStarted = YES;

                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                pthread_attr_setstacksize(&attr, SSHThreadStackSize);
                void *context = (__bridge_retained void *)self;
                int rc = pthread_create(&_thread, &attr, SSHClientThreadMain, context);
                pthread_attr_destroy(&attr);
                if (rc != 0) {
                    CFRelease(context);
                    _wakeRead = -1;
                    _wakeWrite = -1;
                    close(fds[0]);
                    close(fds[1]);
                    _threadStarted = NO;
                    setupError = SSHError([NSString stringWithFormat:@"SSH 线程创建失败：%s",
                                                                    strerror(rc)]);
                }
            }
        }
        if (setupError) {
            _finished = YES;
            setupFailure = _connectCompletion;
            _connectCompletion = nil;
        }
    }
    if (setupError) {
        if (setupFailure) setupFailure(setupError);
        return;
    }

    // 握手/认证/开通道的总体超时。完成连接后这个 block 看到 _connected 就退出。
    __weak SSHClient *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                 (int64_t)(_connectTimeout * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        [weakSelf abortConnectingWithMessage:@"SSH 连接超时"];
    });
}

- (void)send:(NSData *)data completion:(SSHSendCompletion)completion {
    if (data.length == 0) {
        completion(nil);
        return;
    }
    NSError *failure = nil;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_finished || _cancelled) {
            failure = SSHError(@"SSH 连接已关闭");
        } else {
            SSHClientSendChunk *chunk = [[SSHClientSendChunk alloc] init];
            chunk.remaining = data.length;
            chunk.completion = completion;
            [_outgoing appendData:data];
            [_sendChunks addObject:chunk];
            [self wakeIOLocked];
        }
    }
    if (failure) completion(failure);
}

- (void)receiveWithMaximumLength:(NSUInteger)maximumLength
                      completion:(SSHReceiveCompletion)completion {
    if (maximumLength == 0) maximumLength = 1;
    NSData *data = nil;
    BOOL eof = NO;
    NSError *failure = nil;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_cancelled) {
            failure = SSHError(@"SSH 连接已取消");
        } else if (_inbox.length > _inboxOffset) {
            NSUInteger avail = _inbox.length - _inboxOffset;
            NSUInteger take = MIN(maximumLength, avail);
            data = [NSData dataWithBytes:(const uint8_t *)_inbox.bytes + _inboxOffset length:take];
            _inboxOffset += take;
            if (_inboxOffset >= _inbox.length) {
                [_inbox setLength:0];
                _inboxOffset = 0;
            } else if (_inboxOffset >= 65536 && _inboxOffset * 2 >= _inbox.length) {
                [_inbox replaceBytesInRange:NSMakeRange(0, _inboxOffset) withBytes:NULL length:0];
                _inboxOffset = 0;
            }
            // 腾出了空间，唤醒 I/O 线程继续从通道读。
            [self wakeIOLocked];
        } else if (_eofReceived) {
            eof = YES;
        } else if (_finished) {
            failure = SSHError(@"SSH 连接已关闭");
        } else if (_pendingReceive != nil) {
            failure = SSHError(@"SSH 同时只能有一个未完成的 receive");
        } else {
            _pendingReceive = [completion copy];
            _pendingReceiveMax = maximumLength;
            [self wakeIOLocked];
        }
    }
    if (failure) {
        completion(nil, NO, failure);
    } else if (data != nil) {
        completion(data, NO, nil);
    } else if (eof) {
        completion(nil, YES, nil);
    }
}

- (void)finishSend {
    std::lock_guard<std::mutex> guard(_mutex);
    if (_finished || _cancelled || _sendEOFRequested) return;
    _sendEOFRequested = YES;
    [self wakeIOLocked];
}

- (void)cancel {
    std::lock_guard<std::mutex> guard(_mutex);
    if (_finished) return;
    _cancelled = YES;
    if (!_connected && _connectError == nil) {
        _connectError = SSHError(@"SSH 连接已取消");
    }
    if (_sockFD >= 0) shutdown(_sockFD, SHUT_RDWR);
    [self wakeIOLocked];
}

#pragma mark - 内部：状态

- (BOOL)isCancelled {
    std::lock_guard<std::mutex> guard(_mutex);
    return _cancelled;
}

- (void)abortConnectingWithMessage:(NSString *)message {
    std::lock_guard<std::mutex> guard(_mutex);
    if (_finished || _connected) return;
    if (_connectError == nil) _connectError = SSHError(message);
    _cancelled = YES;
    if (_sockFD >= 0) shutdown(_sockFD, SHUT_RDWR);
    [self wakeIOLocked];
}

/// 调用时必须持有 _mutex。
- (void)wakeIOLocked {
    if (_wakeWrite < 0) return;
    char byte = 1;
    ssize_t ignored = write(_wakeWrite, &byte, 1);
    (void)ignored;
}

- (void)drainWake {
    char buffer[64];
    while (read(_wakeRead, buffer, sizeof(buffer)) > 0) {
    }
}

- (BOOL)markConnected {
    SSHConnectCompletion completion = nil;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_finished || _cancelled) return NO;
        _connected = YES;
        completion = _connectCompletion;
        _connectCompletion = nil;
    }
    if (completion) completion(nil);
    return YES;
}

#pragma mark - 内部：连接与握手

/// 建立到 SSH 服务器的 TCP 连接。超时包含在 _connectTimeout 里；cancel
/// 通过 shutdown 打断非阻塞 connect。
- (int)openSocketWithError:(NSString **)error {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portText[8];
    snprintf(portText, sizeof(portText), "%u", (unsigned)_port);
    struct addrinfo *addresses = NULL;
    int gai = getaddrinfo(_server.UTF8String, portText, &hints, &addresses);
    if (gai != 0) {
        *error = [NSString stringWithFormat:@"SSH 服务器解析失败：%s",
                                            gai_strerror(gai)];
        return -1;
    }

    NSTimeInterval deadline = [NSDate timeIntervalSinceReferenceDate] + _connectTimeout;
    int lastError = 0;
    int connectedFD = -1;
    for (struct addrinfo *ai = addresses; ai != NULL; ai = ai->ai_next) {
        if ([self isCancelled]) {
            lastError = ECANCELED;
            break;
        }
        NSTimeInterval remaining = deadline - [NSDate timeIntervalSinceReferenceDate];
        if (remaining <= 0) {
            lastError = ETIMEDOUT;
            break;
        }

        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            lastError = errno;
            continue;
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        if (gSSHPhysicalIfProvider && ssh_is_public_sockaddr(ai->ai_addr)) {
            uint32_t ifIdx = gSSHPhysicalIfProvider();
            if (ifIdx > 0) {
                if (ai->ai_family == AF_INET) {
                    setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifIdx, sizeof(ifIdx));
                } else if (ai->ai_family == AF_INET6) {
                    setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &ifIdx, sizeof(ifIdx));
                }
            }
        }

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        // 先登记，让 cancel/超时能 shutdown 正在 connect 的 fd。
        {
            std::lock_guard<std::mutex> guard(_mutex);
            _sockFD = fd;
        }

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) {
            lastError = errno;
        } else if (rc != 0) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int waitMS = (int)(remaining * 1000.0);
            if (waitMS < 1) waitMS = 1;
            int polled;
            do {
                polled = poll(&pfd, 1, waitMS);
            } while (polled < 0 && errno == EINTR && ![self isCancelled]);

            if (polled < 0) {
                lastError = errno;
            } else if (polled == 0) {
                lastError = ETIMEDOUT;
            } else if ([self isCancelled]) {
                lastError = ECANCELED;
            } else {
                int soerror = 0;
                socklen_t soLength = sizeof(soerror);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerror, &soLength) != 0) {
                    lastError = errno;
                } else if (soerror != 0) {
                    lastError = soerror;
                } else {
                    connectedFD = fd;
                }
            }
        } else {
            connectedFD = fd;
        }

        if (connectedFD >= 0) break;

        {
            std::lock_guard<std::mutex> guard(_mutex);
            if (_sockFD == fd) _sockFD = -1;
        }
        close(fd);
    }
    freeaddrinfo(addresses);

    if (connectedFD < 0) {
        if ([self isCancelled]) {
            *error = @"SSH 连接已取消";
        } else if (lastError == ETIMEDOUT) {
            *error = @"SSH 连接超时";
        } else {
            *error = [NSString stringWithFormat:@"SSH 服务器连接失败：%@",
                                                SSHErrnoText(lastError)];
        }
        return -1;
    }

    // 握手/认证是阻塞调用，恢复阻塞模式；超时由 cancel 的 shutdown 打断。
    int flags = fcntl(connectedFD, F_GETFL, 0);
    if (flags >= 0) fcntl(connectedFD, F_SETFL, flags & ~O_NONBLOCK);
    int one = 1;
    setsockopt(connectedFD, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int sockBuf = 2 * 1024 * 1024;
    setsockopt(connectedFD, SOL_SOCKET, SO_RCVBUF, &sockBuf, sizeof(sockBuf));
    setsockopt(connectedFD, SOL_SOCKET, SO_SNDBUF, &sockBuf, sizeof(sockBuf));
    return connectedFD;
}

- (BOOL)verifyHostKeyWithSession:(LIBSSH2_SESSION *)session
                           error:(NSString **)error {
    if (_hostKeys.count == 0) return YES;

    size_t keyLength = 0;
    int keyType = 0;
    const char *key = libssh2_session_hostkey(session, &keyLength, &keyType);
    if (key == NULL || keyLength == 0) {
        *error = @"SSH 服务端没有提供 host key";
        return NO;
    }
    NSData *serverKey = [NSData dataWithBytes:key length:keyLength];

    for (NSString *entry in _hostKeys) {
        NSArray<NSString *> *parts = [[entry componentsSeparatedByCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]]
            filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:
                ^BOOL(NSString *value, NSDictionary *bindings) {
                    return value.length > 0;
                }]];
        // 既接受 authorized_keys 的「类型 base64 注释」，也接受裸 base64
        NSString *encoded = parts.count >= 2 ? parts[1] : (parts.count == 1 ? parts[0] : nil);
        if (encoded.length == 0) continue;
        NSData *pinned = [[NSData alloc] initWithBase64EncodedString:encoded
                                                             options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (pinned.length == serverKey.length &&
            memcmp(pinned.bytes, serverKey.bytes, serverKey.length) == 0) {
            return YES;
        }
    }

    NSString *fingerprint = [serverKey base64EncodedStringWithOptions:0] ?: @"";
    *error = [NSString stringWithFormat:@"SSH host key 不匹配（服务端 %@）", fingerprint];
    return NO;
}

- (BOOL)authenticateWithSession:(LIBSSH2_SESSION *)session
                          error:(NSString **)error {
    const char *user = _username.UTF8String;
    size_t userLength = strlen(user);
    NSString *lastFailure = nil;

    if (_privateKey.length > 0) {
        const char *key = _privateKey.UTF8String;
        const char *passphrase = _passphrase.length > 0 ? _passphrase.UTF8String : NULL;
        int rc = libssh2_userauth_publickey_frommemory(session, user, userLength,
                                                       NULL, 0,
                                                       key, strlen(key),
                                                       passphrase);
        if (rc == 0 && libssh2_userauth_authenticated(session)) return YES;
        lastFailure = SSHSessionError(session, rc, @"SSH 私钥认证失败").localizedDescription;
    }

    if (_password.length > 0) {
        const char *password = _password.UTF8String;
        int rc = libssh2_userauth_password_ex(session, user,
                                              (unsigned int)userLength,
                                              password, (unsigned int)strlen(password), NULL);
        if (rc == 0 && libssh2_userauth_authenticated(session)) return YES;
        lastFailure = SSHSessionError(session, rc, @"SSH 密码认证失败").localizedDescription;

        // keyboard-interactive 兜底（PAM 二次认证、服务端禁用 password 方法时）：
        // 回退链顺序 pubkey -> password -> keyboard-interactive，password 已能
        // 成功登录的服务端行为不变；失败文案形态与上面两个分支一致。
        const char *previousPassword = gSSHKeyboardInteractivePassword;
        gSSHKeyboardInteractivePassword = password;
        rc = libssh2_userauth_keyboard_interactive_ex(
            session, user, (unsigned int)userLength, SSHKeyboardInteractiveCallback);
        gSSHKeyboardInteractivePassword = previousPassword;
        if (rc == 0 && libssh2_userauth_authenticated(session)) return YES;
        lastFailure = SSHSessionError(session, rc, @"SSH keyboard-interactive 认证失败").localizedDescription;
    }

    *error = lastFailure ?: @"SSH 没有可用的认证方式";
    return NO;
}

#pragma mark - I/O 线程

static void *SSHClientThreadMain(void *context) {
    @autoreleasepool {
        SSHClient *client = (__bridge_transfer SSHClient *)context;
        [client run];
    }
    return NULL;
}

- (void)run {
    NSError *failure = nil;
    BOOL didConnect = NO;
    int sock = -1;
    LIBSSH2_SESSION *session = NULL;
    LIBSSH2_CHANNEL *channel = NULL;

    do {
        NSString *errorText = nil;
        sock = [self openSocketWithError:&errorText];
        if (sock < 0) {
            failure = SSHError(errorText ?: @"SSH 连接失败");
            break;
        }
        if ([self isCancelled]) {
            failure = SSHError(@"SSH 连接已取消");
            break;
        }

        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            libssh2_init(0);
        });

        session = libssh2_session_init();
        if (session == NULL) {
            failure = SSHError(@"libssh2 会话创建失败");
            break;
        }
        libssh2_session_set_blocking(session, 1);

        if (_hostKeyAlgorithms.count > 0) {
            NSString *preferences = [_hostKeyAlgorithms componentsJoinedByString:@","];
            int rc = libssh2_session_method_pref(session, LIBSSH2_METHOD_HOSTKEY,
                                                 preferences.UTF8String);
            if (rc != 0) {
                failure = SSHSessionError(session, rc, @"SSH host-key-algorithms 设置失败");
                break;
            }
        }

        // 提前设置客户端 banner：部分老服务端按 banner 做白名单。
        libssh2_session_banner_set(session, "SSH-2.0-OpenSSH_9.6");

        int rc = libssh2_session_handshake(session, sock);
        if (rc != 0) {
            failure = SSHSessionError(session, rc, @"SSH 握手失败");
            break;
        }

        if (![self verifyHostKeyWithSession:session error:&errorText]) {
            failure = SSHError(errorText ?: @"SSH host key 校验失败");
            break;
        }

        if (![self authenticateWithSession:session error:&errorText]) {
            failure = SSHError(errorText ?: @"SSH 认证失败");
            break;
        }

        channel = libssh2_channel_direct_tcpip_ex(session, _targetHost.UTF8String,
                                                  (int)_targetPort, "127.0.0.1", 0);
        if (channel == NULL) {
            failure = SSHSessionError(session, -1,
                                      [NSString stringWithFormat:@"SSH direct-tcpip %@:%u 失败",
                                                                 _targetHost, (unsigned)_targetPort]);
            break;
        }

        libssh2_session_set_blocking(session, 0);
        if (![self markConnected]) {
            failure = SSHError(@"SSH 连接已取消");
            break;
        }
        didConnect = YES;
        failure = [self ioLoopWithSession:session channel:channel socket:sock];
    } while (0);

    // 收尾：不等待服务端的 close 确认——socket 马上关闭，阻塞等待只会在
    // 网络中断时把线程永久挂住。
    if (session) {
        // 先 shutdown 再 free：libssh2 的 channel_free/session_free 在非阻塞
        // 模式下遇到 EAGAIN 会不释放对象（session_free 直接返回 EAGAIN）。
        // 把 socket 关写侧后，关闭包发送会立刻失败，free 才能确定走完；
        // 不先 close fd 是为了避免 fd 被复用后 libssh2 往新 fd 上写。
        if (sock >= 0) shutdown(sock, SHUT_RDWR);
        libssh2_session_set_blocking(session, 0);
        if (channel) {
            libssh2_channel_close(channel);
            libssh2_channel_free(channel);
            channel = NULL;
        }
        libssh2_session_disconnect_ex(session, SSH_DISCONNECT_BY_APPLICATION, "bye", "");
        libssh2_session_free(session);
        session = NULL;
    }
    if (sock >= 0) {
        {
            std::lock_guard<std::mutex> guard(_mutex);
            if (_sockFD == sock) _sockFD = -1;
        }
        close(sock);
        sock = -1;
    }

    [self finishWithError:failure didConnect:didConnect];
}

- (void)finishWithError:(NSError *)error didConnect:(BOOL)didConnect {
    SSHConnectCompletion connectCompletion = nil;
    NSError *connectError = nil;
    SSHReceiveCompletion receiveCompletion = nil;
    NSMutableArray<SSHSendCompletion> *sendCompletions = [NSMutableArray array];
    void (^failureHandler)(NSError *) = nil;
    NSError *finalError = nil;
    int sock = -1, wakeRead = -1, wakeWrite = -1;

    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_finished) return;
        _finished = YES;

        connectCompletion = _connectCompletion;
        _connectCompletion = nil;
        connectError = _connectError;

        receiveCompletion = _pendingReceive;
        _pendingReceive = nil;
        _pendingReceiveMax = 0;
        for (NSUInteger i = _sendChunksHead; i < _sendChunks.count; i++) {
            SSHClientSendChunk *chunk = _sendChunks[i];
            if (chunk.completion) [sendCompletions addObject:chunk.completion];
        }
        [_sendChunks removeAllObjects];
        _sendChunksHead = 0;
        [_outgoing setLength:0];
        _outgoingOffset = 0;

        if (didConnect && !_cancelled) failureHandler = _onFailure;
        _onFailure = nil;

        if (error) {
            finalError = error;
        } else if (_cancelled) {
            finalError = SSHError(@"SSH 连接已取消");
        } else {
            finalError = SSHError(@"SSH 连接已关闭");
        }
        if (!didConnect && connectError) finalError = connectError;

        sock = _sockFD;
        _sockFD = -1;
        wakeRead = _wakeRead;
        _wakeRead = -1;
        wakeWrite = _wakeWrite;
        _wakeWrite = -1;
    }

    if (sock >= 0) close(sock);
    if (wakeRead >= 0) close(wakeRead);
    if (wakeWrite >= 0) close(wakeWrite);

    if (!didConnect && connectCompletion) connectCompletion(finalError);
    if (receiveCompletion) receiveCompletion(nil, NO, finalError);
    for (SSHSendCompletion completion in sendCompletions) completion(finalError);
    if (failureHandler) failureHandler(finalError);
}

#pragma mark - I/O 循环

- (NSError *)ioLoopWithSession:(LIBSSH2_SESSION *)session
                       channel:(LIBSSH2_CHANNEL *)channel
                        socket:(int)sock {
    NSMutableData *readBuffer = [NSMutableData dataWithLength:SSHReadChunk];

    while (YES) {
        @autoreleasepool {
            BOOL wantRead = NO;
            BOOL wantWrite = NO;
            int wakeRead = -1;
            {
                std::lock_guard<std::mutex> guard(_mutex);
                if (_cancelled) return nil;

                BOOL needReadToUnblockWrite =
                    (_outgoing.length > _outgoingOffset || (_sendEOFRequested && !_sentEOF)) &&
                    (_blockDirections & LIBSSH2_SESSION_BLOCK_INBOUND) != 0;

                wantRead = (!_eofReceived && (_pendingReceive != nil ||
                                              (_inbox.length - _inboxOffset) < SSHInboxHighWatermark)) ||
                           needReadToUnblockWrite;
                wantWrite = _outgoing.length > _outgoingOffset || (_sendEOFRequested && !_sentEOF);
                if ((_blockDirections & LIBSSH2_SESSION_BLOCK_INBOUND) != 0 &&
                    (_blockDirections & LIBSSH2_SESSION_BLOCK_OUTBOUND) == 0) {
                    // 写被 SSH 窗口卡住：等 POLLIN（WINDOW_ADJUST）再重试。
                    wantWrite = NO;
                }
                wakeRead = _wakeRead;
            }

            struct pollfd fds[2];
            nfds_t count = 0;
            int socketIndex = -1;
            int wakeIndex = -1;
            if (wantRead || wantWrite) {
                fds[count].fd = sock;
                fds[count].events = (wantRead ? POLLIN : 0) | (wantWrite ? POLLOUT : 0);
                fds[count].revents = 0;
                socketIndex = (int)count;
                count++;
            }
            if (wakeRead >= 0) {
                fds[count].fd = wakeRead;
                fds[count].events = POLLIN;
                fds[count].revents = 0;
                wakeIndex = (int)count;
                count++;
            }

            int polled = poll(fds, count, -1);
            if (polled < 0) {
                if (errno == EINTR) continue;
                return SSHError([NSString stringWithFormat:@"SSH poll 失败：%@",
                                                           SSHErrnoText(errno)]);
            }

            if (wakeIndex >= 0 && (fds[wakeIndex].revents & POLLIN)) {
                [self drainWake];
                BOOL shouldDrain = NO;
                {
                    std::lock_guard<std::mutex> guard(_mutex);
                    shouldDrain = !_cancelled && !_eofReceived &&
                                  (_pendingReceive != nil || (_inbox.length - _inboxOffset) < SSHInboxHighWatermark);
                }
                if (shouldDrain) {
                    NSError *readError = [self readAvailableWithSession:session
                                                                channel:channel
                                                                 buffer:readBuffer];
                    if (readError) return readError;
                }
            }

            if (socketIndex >= 0) {
                short revents = fds[socketIndex].revents;
                if (revents & POLLNVAL) {
                    return SSHError(@"SSH socket 无效");
                }
                if (revents & (POLLIN | POLLHUP | POLLERR)) {
                    NSError *readError = [self readAvailableWithSession:session
                                                                channel:channel
                                                                 buffer:readBuffer];
                    if (readError) return readError;
                }
                BOOL hasPendingWrite = NO;
                {
                    std::lock_guard<std::mutex> guard(_mutex);
                    hasPendingWrite = _outgoing.length > _outgoingOffset;
                }
                if ((revents & POLLOUT) || ((revents & POLLIN) && hasPendingWrite)) {
                    NSError *writeError = [self writeAvailableWithSession:session
                                                                  channel:channel];
                    if (writeError) return writeError;
                }
                if (revents & POLLERR) {
                    return SSHError(@"SSH 连接已断开");
                }
                if (revents & POLLHUP) {
                    // 读尽缓冲后再判定：若已收到通道 EOF 或无更多可读数据，仅标记 EOF
                    // 保留 _inbox 让调用方排空，不把正常 POLLIN|POLLHUP 当成硬错。
                    BOOL isEOF = NO;
                    {
                        std::lock_guard<std::mutex> guard(_mutex);
                        isEOF = _eofReceived;
                    }
                    if (!isEOF && !(revents & POLLIN)) {
                        [self markEOF];
                    }
                }
            }

            NSError *eofError = [self sendEOFIfReadyWithSession:session channel:channel];
            if (eofError) return eofError;
        }
    }
}

/// 把通道里已经到达的数据读到 inbox / pending receive。
///
/// 循环到 EAGAIN/EOF 为止：libssh2 可能已经把解密后的数据放在内部缓冲区，
/// 但 socket 不再可读，只读一次会把这些数据拖到下一次网络事件。
- (NSError *)readAvailableWithSession:(LIBSSH2_SESSION *)session
                              channel:(LIBSSH2_CHANNEL *)channel
                               buffer:(NSMutableData *)buffer {
    while (YES) {
        NSUInteger want = 0;
        {
            std::lock_guard<std::mutex> guard(_mutex);
            if (_cancelled) return nil;
            if (_eofReceived) return nil;

            BOOL needReadToUnblockWrite =
                (_outgoing.length > _outgoingOffset || (_sendEOFRequested && !_sentEOF)) &&
                (_blockDirections & LIBSSH2_SESSION_BLOCK_INBOUND) != 0;

            if (_pendingReceive != nil) {
                want = MIN(_pendingReceiveMax, SSHReadChunk);
            } else {
                NSUInteger inboxAvail = _inbox.length - _inboxOffset;
                NSUInteger room = inboxAvail < SSHInboxHighWatermark
                                      ? SSHInboxHighWatermark - inboxAvail
                                      : 0;
                if (room == 0 && !needReadToUnblockWrite) return nil;
                want = MIN(SSHReadChunk, MAX(room, (NSUInteger)1));
            }
        }

        ssize_t n = libssh2_channel_read(channel, (char *)buffer.mutableBytes, want);
        if (n > 0) {
            [self deliverReadData:buffer.bytes length:(NSUInteger)n];
            continue;
        }
        if (n == 0) {
            [self markEOF];
            return nil;
        }
        if (n == LIBSSH2_ERROR_EAGAIN) {
            return nil;
        }
        if (libssh2_channel_eof(channel)) {
            [self markEOF];
            return nil;
        }
        return SSHSessionError(session, (int)n, @"SSH 读取失败");
    }
}

- (void)deliverReadData:(const void *)bytes length:(NSUInteger)length {
    SSHReceiveCompletion completion = nil;
    NSData *data = nil;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_pendingReceive != nil) {
            NSUInteger take = MIN(length, _pendingReceiveMax);
            data = [NSData dataWithBytes:bytes length:take];
            completion = _pendingReceive;
            _pendingReceive = nil;
            _pendingReceiveMax = 0;
            if (take < length) {
                [_inbox appendBytes:(const uint8_t *)bytes + take length:length - take];
            }
        } else {
            [_inbox appendBytes:bytes length:length];
        }
    }
    if (completion) completion(data, NO, nil);
}

- (void)markEOF {
    SSHReceiveCompletion completion = nil;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_eofReceived) return;
        _eofReceived = YES;
        if (_pendingReceive != nil) {
            completion = _pendingReceive;
            _pendingReceive = nil;
            _pendingReceiveMax = 0;
        }
    }
    if (completion) completion(nil, YES, nil);
}

- (NSError *)writeAvailableWithSession:(LIBSSH2_SESSION *)session
                               channel:(LIBSSH2_CHANNEL *)channel {
    while (YES) {
        NSData *chunk = nil;
        {
            std::lock_guard<std::mutex> guard(_mutex);
            if (_cancelled) return nil;
            if (_outgoing.length <= _outgoingOffset) return nil;
            NSUInteger avail = _outgoing.length - _outgoingOffset;
            NSUInteger take = MIN(avail, SSHWriteChunk);
            chunk = [NSData dataWithBytes:(const uint8_t *)_outgoing.bytes + _outgoingOffset length:take];
        }

        ssize_t n = libssh2_channel_write(channel, (const char *)chunk.bytes, chunk.length);
        if (n > 0) {
            _blockDirections = 0;
            NSMutableArray<SSHSendCompletion> *completed = [NSMutableArray array];
            {
                std::lock_guard<std::mutex> guard(_mutex);
                [self consumeWrittenLocked:(NSUInteger)n completed:completed];
            }
            for (SSHSendCompletion completion in completed) completion(nil);
            if ((NSUInteger)n < chunk.length) {
                // 窗口/发送缓冲没吃下全部：问 libssh2 在等哪个方向。
                _blockDirections = libssh2_session_block_directions(session);
            }
            continue;
        }
        if (n == LIBSSH2_ERROR_EAGAIN || n == 0) {
            _blockDirections = libssh2_session_block_directions(session);
            return nil;
        }
        return SSHSessionError(session, (int)n, @"SSH 写入失败");
    }
}

/// 调用时必须持有 _mutex。count 是已经从 _outgoing 头部写入通道的字节数。
- (void)consumeWrittenLocked:(NSUInteger)count
                   completed:(NSMutableArray<SSHSendCompletion> *)completed {
    if (count == 0) return;
    NSUInteger avail = _outgoing.length - _outgoingOffset;
    count = MIN(count, avail);
    _outgoingOffset += count;
    if (_outgoingOffset >= _outgoing.length) {
        [_outgoing setLength:0];
        _outgoingOffset = 0;
    } else if (_outgoingOffset >= 65536 && _outgoingOffset * 2 >= _outgoing.length) {
        [_outgoing replaceBytesInRange:NSMakeRange(0, _outgoingOffset) withBytes:NULL length:0];
        _outgoingOffset = 0;
    }

    NSUInteger left = count;
    while (left > 0 && _sendChunksHead < _sendChunks.count) {
        SSHClientSendChunk *chunk = _sendChunks[_sendChunksHead];
        NSUInteger take = MIN(left, chunk.remaining);
        chunk.remaining -= take;
        left -= take;
        if (chunk.remaining == 0) {
            if (chunk.completion) [completed addObject:chunk.completion];
            _sendChunksHead += 1;
        }
    }
    if (_sendChunksHead >= _sendChunks.count) {
        [_sendChunks removeAllObjects];
        _sendChunksHead = 0;
    } else if (_sendChunksHead >= 64 && _sendChunksHead * 2 >= _sendChunks.count) {
        [_sendChunks removeObjectsInRange:NSMakeRange(0, _sendChunksHead)];
        _sendChunksHead = 0;
    }
}

- (NSError *)sendEOFIfReadyWithSession:(LIBSSH2_SESSION *)session
                               channel:(LIBSSH2_CHANNEL *)channel {
    BOOL needEOF = NO;
    {
        std::lock_guard<std::mutex> guard(_mutex);
        if (_cancelled) return nil;
        needEOF = _sendEOFRequested && !_sentEOF && _outgoing.length <= _outgoingOffset;
    }
    if (!needEOF) return nil;

    int rc = libssh2_channel_send_eof(channel);
    if (rc == 0) {
        std::lock_guard<std::mutex> guard(_mutex);
        _sentEOF = YES;
        return nil;
    }
    if (rc == LIBSSH2_ERROR_EAGAIN) {
        _blockDirections = libssh2_session_block_directions(session);
        return nil;
    }
    return SSHSessionError(session, rc, @"SSH 发送 EOF 失败");
}

@end
