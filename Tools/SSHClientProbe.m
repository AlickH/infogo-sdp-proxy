// SSHClient 的真实 sshd 自检（由 scripts/run-ssh-selftest.sh 编译并运行）。
//
// 覆盖：私钥认证（含 passphrase）、direct-tcpip 回显、半关闭（finishSend →
// 对端 EOF）、host-key pin 正/负向、取消。
//
// 不覆盖：密码认证——非 root 的 sshd 在 macOS 上无法校验当前用户的密码，
// 脚本里 PasswordAuthentication 只能关掉。

#import <Foundation/Foundation.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <unistd.h>

#import "SSHClient.h"

static const NSUInteger kPayloadSize = 1024 * 1024;
static const NSUInteger kSendChunk = 16 * 1024;
static const NSUInteger kReceiveChunk = 64 * 1024;

#pragma mark - 回显服务器

/// 本机回显服务器：accept 一条连接，收到什么原样发回，读到 EOF 后关写侧。
static void *EchoThreadMain(void *context);

@interface EchoServer : NSObject
@property(nonatomic, readonly) uint16_t port;
- (BOOL)startWithError:(NSString **)error;
- (void)stop;
@end

@implementation EchoServer {
    int _listenFD;
    pthread_t _thread;
    _Atomic(BOOL) _stopped;
}

- (instancetype)init {
    self = [super init];
    if (self) _listenFD = -1;
    return self;
}

- (BOOL)startWithError:(NSString **)error {
    _listenFD = socket(AF_INET, SOCK_STREAM, 0);
    if (_listenFD < 0) {
        *error = [NSString stringWithFormat:@"echo socket: %s", strerror(errno)];
        return NO;
    }
    int one = 1;
    setsockopt(_listenFD, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(_listenFD, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(_listenFD, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(_listenFD, 8) != 0) {
        *error = [NSString stringWithFormat:@"echo bind/listen: %s", strerror(errno)];
        close(_listenFD);
        _listenFD = -1;
        return NO;
    }
    socklen_t length = sizeof(addr);
    if (getsockname(_listenFD, (struct sockaddr *)&addr, &length) != 0) {
        *error = [NSString stringWithFormat:@"echo getsockname: %s", strerror(errno)];
        close(_listenFD);
        _listenFD = -1;
        return NO;
    }
    _port = ntohs(addr.sin_port);
    _stopped = NO;

    void *context = (__bridge_retained void *)self;
    int rc = pthread_create(&_thread, NULL, EchoThreadMain, context);
    if (rc != 0) {
        CFRelease(context);
        *error = [NSString stringWithFormat:@"echo pthread: %s", strerror(rc)];
        close(_listenFD);
        _listenFD = -1;
        return NO;
    }
    return YES;
}

static void *EchoThreadMain(void *context) {
    @autoreleasepool {
        EchoServer *server = (__bridge_transfer EchoServer *)context;
        [server run];
    }
    return NULL;
}

- (void)run {
    while (!_stopped) {
        struct pollfd pfd;
        pfd.fd = _listenFD;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int polled = poll(&pfd, 1, 100);
        if (polled < 0 && errno == EINTR) continue;
        if (polled <= 0) continue;
        if (!(pfd.revents & POLLIN)) continue;

        int client = accept(_listenFD, NULL, NULL);
        if (client < 0) continue;
        int one = 1;
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        char buffer[64 * 1024];
        while (!_stopped) {
            ssize_t n = recv(client, buffer, sizeof(buffer), 0);
            if (n > 0) {
                ssize_t offset = 0;
                while (offset < n) {
                    ssize_t sent = send(client, buffer + offset,
                                        (size_t)(n - offset), 0);
                    if (sent <= 0) goto connectionDone;
                    offset += sent;
                }
                continue;
            }
            if (n == 0) break;  // 对端半关闭（SSH EOF）→ 关写侧，回显结束
            if (errno == EINTR) continue;
            break;
        }
        shutdown(client, SHUT_WR);
        // 等对端读到 EOF 后收尾（最多 2 秒），避免直接 RST 丢数据。
        struct pollfd drain;
        drain.fd = client;
        drain.events = POLLIN;
        drain.revents = 0;
        poll(&drain, 1, 2000);
    connectionDone:
        close(client);
    }
}

- (void)stop {
    _stopped = YES;
    pthread_join(_thread, NULL);
    if (_listenFD >= 0) {
        close(_listenFD);
        _listenFD = -1;
    }
}

@end

#pragma mark - 工具

static BOOL Wait(dispatch_semaphore_t semaphore, double seconds) {
    return dispatch_semaphore_wait(
               semaphore,
               dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * NSEC_PER_SEC))) == 0;
}

static NSString *Env(NSString *name) {
    const char *value = getenv(name.UTF8String);
    return value ? [NSString stringWithUTF8String:value] : @"";
}

static NSData *MakePayload(NSUInteger size) {
    NSMutableData *data = [NSMutableData dataWithLength:size];
    uint8_t *bytes = data.mutableBytes;
    for (NSUInteger i = 0; i < size; i++) {
        bytes[i] = (uint8_t)((i * 31u + 7u) & 0xffu);
    }
    return data;
}

static SSHClient *CreateClientWithAlgorithms(NSString *hostKey, NSString *key,
                                             NSString *passphrase,
                                             NSArray<NSString *> *algorithms);

static SSHClient *CreateClient(NSString *hostKey, NSString *key, NSString *passphrase) {
    return CreateClientWithAlgorithms(hostKey, key, passphrase, nil);
}

static SSHClient *CreateClientWithAlgorithms(NSString *hostKey, NSString *key,
                                             NSString *passphrase,
                                             NSArray<NSString *> *algorithms) {
    return [[SSHClient alloc] initWithServer:Env(@"SSH_SERVER")
                                        port:(uint16_t)Env(@"SSH_PORT").intValue
                                    username:Env(@"SSH_USER")
                                    password:nil
                                  privateKey:key
                                  passphrase:passphrase.length > 0 ? passphrase : nil
                                    hostKeys:hostKey.length > 0 ? @[ hostKey ] : nil
                         hostKeyAlgorithms:algorithms
                                connectTimeout:8];
}

/// 连接，返回 client；失败时 error 非空。
static SSHClient *ConnectClient(SSHClient *client, uint16_t targetPort,
                                NSError **error, double timeout) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSError *connectError = nil;
    [client connectToHost:@"127.0.0.1" port:targetPort
               completion:^(NSError *failure) {
                   connectError = failure;
                   dispatch_semaphore_signal(done);
               }];
    if (!Wait(done, timeout)) {
        [client cancel];
        *error = [NSError errorWithDomain:@"probe" code:1
                                userInfo:@{NSLocalizedDescriptionKey: @"连接超时"}];
        return nil;
    }
    if (connectError) {
        *error = connectError;
        return nil;
    }
    return client;
}

/// 顺序接收泵：保证同一时刻只有一个 receive 在途（SSHClient 的契约）。
@interface SSHReceivePump : NSObject
@property(nonatomic, strong) SSHClient *client;
@property(nonatomic, strong) NSMutableData *received;
@property(nonatomic, strong) dispatch_semaphore_t done;
@property(nonatomic, strong) NSError *error;
@property(nonatomic) BOOL finished;
@end

@implementation SSHReceivePump
- (void)start {
    [self.client receiveWithMaximumLength:kReceiveChunk
                             completion:^(NSData *data, BOOL eof, NSError *error) {
        if (error) {
            self.error = error;
            self.finished = YES;
            dispatch_semaphore_signal(self.done);
        } else if (eof) {
            self.finished = YES;
            dispatch_semaphore_signal(self.done);
        } else {
            if (data.length > 0) [self.received appendData:data];
            [self start];
        }
    }];
}
@end

/// 并发收发：发送 payload，同时持续 receive，直到对端 EOF。
/// 必须同时进行——只发不收会耗尽 SSH 通道窗口，回显数据也无人读取。
static BOOL TransferAndCheck(SSHClient *client, NSData *payload,
                             NSString **failure) {
    dispatch_semaphore_t receiveDone = dispatch_semaphore_create(0);
    SSHReceivePump *pump = [[SSHReceivePump alloc] init];
    pump.client = client;
    pump.received = [NSMutableData data];
    pump.done = receiveDone;
    [pump start];

    dispatch_group_t sendGroup = dispatch_group_create();
    __block NSError *sendError = nil;
    NSUInteger offset = 0;
    while (offset < payload.length) {
        NSUInteger length = MIN(kSendChunk, payload.length - offset);
        NSData *chunk = [payload subdataWithRange:NSMakeRange(offset, length)];
        offset += length;
        dispatch_group_enter(sendGroup);
        [client send:chunk completion:^(NSError *error) {
            if (error) sendError = error;
            dispatch_group_leave(sendGroup);
        }];
    }

    if (dispatch_group_wait(sendGroup,
                            dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC)) != 0) {
        [client cancel];
        *failure = @"发送超时（SSH 窗口未前进）";
        return NO;
    }
    if (sendError) {
        *failure = [NSString stringWithFormat:@"发送失败：%@",
                                              sendError.localizedDescription];
        return NO;
    }

    [client finishSend];
    if (!Wait(receiveDone, 30)) {
        [client cancel];
        *failure = @"等待回显 EOF 超时";
        return NO;
    }
    if (pump.error) {
        *failure = [NSString stringWithFormat:@"接收失败：%@",
                                              pump.error.localizedDescription];
        return NO;
    }
    if (!pump.finished) {
        *failure = @"接收未以 EOF 结束";
        return NO;
    }
    if (![pump.received isEqualToData:payload]) {
        *failure = [NSString stringWithFormat:@"回显不一致：发出 %lu 字节，收到 %lu 字节",
                                              (unsigned long)payload.length,
                                              (unsigned long)pump.received.length];
        return NO;
    }
    return YES;
}

static BOOL Report(NSString *name, BOOL ok, NSString *failure) {
    if (ok) {
        fprintf(stdout, "PASS  %s\n", name.UTF8String);
        return YES;
    }
    fprintf(stdout, "FAIL  %s: %s\n", name.UTF8String,
            (failure ?: @"未知错误").UTF8String);
    return NO;
}

#pragma mark - 用例

static BOOL TestKeyAuthAndEcho(NSString *name, NSString *key, NSString *passphrase,
                               NSString *pin) {
    NSString *failure = nil;
    EchoServer *server = [[EchoServer alloc] init];
    if (![server startWithError:&failure]) return Report(name, NO, failure);

    NSError *connectError = nil;
    SSHClient *client = ConnectClient(CreateClient(pin, key, passphrase),
                                      server.port, &connectError, 20);
    BOOL ok = NO;
    if (client == nil) {
        failure = [NSString stringWithFormat:@"连接失败：%@",
                                             connectError.localizedDescription];
    } else {
        ok = TransferAndCheck(client, MakePayload(kPayloadSize), &failure);
        [client cancel];
    }
    [server stop];
    return Report(name, ok, failure);
}

static BOOL TestHostKeyAlgorithm(void) {
    NSString *failure = nil;
    EchoServer *server = [[EchoServer alloc] init];
    if (![server startWithError:&failure]) {
        return Report(@"host-key-algorithms", NO, failure);
    }

    NSError *connectError = nil;
    SSHClient *client = ConnectClient(
        CreateClientWithAlgorithms(Env(@"SSH_HOST_KEY"), Env(@"SSH_KEY"), @"",
                                   @[ @"ssh-ed25519" ]),
        server.port, &connectError, 20);
    BOOL ok = NO;
    if (client == nil) {
        failure = [NSString stringWithFormat:@"连接失败：%@",
                                             connectError.localizedDescription];
    } else {
        ok = TransferAndCheck(client, MakePayload(64 * 1024), &failure);
        [client cancel];
    }
    [server stop];
    return Report(@"host-key-algorithms=ssh-ed25519", ok, failure);
}

static BOOL TestHostKeyAlgorithmMismatch(void) {
    NSString *failure = nil;
    EchoServer *server = [[EchoServer alloc] init];
    if (![server startWithError:&failure]) {
        return Report(@"host-key-algorithms 不匹配", NO, failure);
    }

    NSError *connectError = nil;
    SSHClient *client = ConnectClient(
        CreateClientWithAlgorithms(Env(@"SSH_HOST_KEY"), Env(@"SSH_KEY"), @"",
                                   @[ @"rsa-sha2-256" ]),
        server.port, &connectError, 20);
    BOOL ok = NO;
    if (client != nil) {
        failure = @"只允许 rsa-sha2-256 时仍然握手成功（算法偏好未生效）";
        [client cancel];
    } else {
        ok = YES;
    }
    [server stop];
    return Report(@"host-key-algorithms 不匹配（负向）", ok, failure);
}

static BOOL TestHostKeyMismatch(void) {
    NSString *failure = nil;
    EchoServer *server = [[EchoServer alloc] init];
    if (![server startWithError:&failure]) return Report(@"host-key 不匹配", NO, failure);

    NSError *connectError = nil;
    SSHClient *client = ConnectClient(CreateClient(Env(@"SSH_WRONG_HOST_KEY"),
                                                   Env(@"SSH_KEY"), @""),
                                      server.port, &connectError, 20);
    BOOL ok = NO;
    if (client != nil) {
        failure = @"错误 host key 竟然连接成功";
        [client cancel];
    } else if (![connectError.localizedDescription containsString:@"host key 不匹配"]) {
        failure = [NSString stringWithFormat:@"失败原因不是 host key：%@",
                                             connectError.localizedDescription];
    } else {
        ok = YES;
    }
    [server stop];
    return Report(@"host-key 不匹配（负向）", ok, failure);
}

static BOOL TestWrongPassphrase(void) {
    NSString *failure = nil;
    EchoServer *server = [[EchoServer alloc] init];
    if (![server startWithError:&failure]) return Report(@"私钥口令错误", NO, failure);

    NSError *connectError = nil;
    SSHClient *client = ConnectClient(CreateClient(Env(@"SSH_HOST_KEY"),
                                                   Env(@"SSH_PASS_KEY"),
                                                   @"wrong-passphrase"),
                                      server.port, &connectError, 20);
    BOOL ok = NO;
    if (client != nil) {
        failure = @"错误私钥口令竟然认证成功";
        [client cancel];
    } else if (![connectError.localizedDescription containsString:@"认证失败"]) {
        failure = [NSString stringWithFormat:@"失败原因不是认证：%@",
                                             connectError.localizedDescription];
    } else {
        ok = YES;
    }
    [server stop];
    return Report(@"私钥口令错误（负向）", ok, failure);
}

static BOOL TestCancel(void) {
    NSString *failure = nil;
    EchoServer *server = [[EchoServer alloc] init];
    if (![server startWithError:&failure]) return Report(@"取消", NO, failure);

    NSError *connectError = nil;
    SSHClient *client = ConnectClient(CreateClient(Env(@"SSH_HOST_KEY"),
                                                   Env(@"SSH_KEY"), @""),
                                      server.port, &connectError, 20);
    if (client == nil) {
        failure = [NSString stringWithFormat:@"连接失败：%@",
                                             connectError.localizedDescription];
        [server stop];
        return Report(@"取消", NO, failure);
    }

    __block NSError *receiveError = nil;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [client receiveWithMaximumLength:65536
                         completion:^(NSData *data, BOOL eof, NSError *error) {
        receiveError = error;
        dispatch_semaphore_signal(done);
    }];
    [client cancel];
    if (!Wait(done, 5)) {
        failure = @"cancel 后 pending receive 没有以错误完成";
    } else if (receiveError == nil) {
        failure = @"cancel 后 pending receive 没有报错";
    }
    [server stop];
    return Report(@"取消（pending receive 收尾）", failure == nil, failure);
}

#pragma mark - main

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *key = [NSString stringWithContentsOfFile:Env(@"SSH_KEY_FILE")
                                                  encoding:NSUTF8StringEncoding
                                                     error:NULL];
        NSString *passKey = [NSString stringWithContentsOfFile:Env(@"SSH_PASS_KEY_FILE")
                                                      encoding:NSUTF8StringEncoding
                                                         error:NULL];
        NSString *rsaKey = [NSString stringWithContentsOfFile:Env(@"SSH_RSA_KEY_FILE")
                                                     encoding:NSUTF8StringEncoding
                                                        error:NULL];
        NSString *ecdsaKey = [NSString stringWithContentsOfFile:Env(@"SSH_ECDSA_KEY_FILE")
                                                       encoding:NSUTF8StringEncoding
                                                          error:NULL];
        if (key.length == 0 || passKey.length == 0 ||
            rsaKey.length == 0 || ecdsaKey.length == 0) {
            fprintf(stderr, "缺少 SSH_KEY_FILE / SSH_PASS_KEY_FILE / "
                            "SSH_RSA_KEY_FILE / SSH_ECDSA_KEY_FILE\n");
            return 2;
        }
        setenv("SSH_KEY", key.UTF8String, 1);
        setenv("SSH_PASS_KEY", passKey.UTF8String, 1);

        BOOL ok = YES;
        ok = TestKeyAuthAndEcho(@"私钥认证 + direct-tcpip 1MB 回显 + 半关闭",
                                key, @"", Env(@"SSH_HOST_KEY")) && ok;
        // host-key 用裸 base64（不带 ssh-ed25519 前缀）也应接受。
        ok = TestKeyAuthAndEcho(@"host-key 裸 base64 pin",
                                key, @"", Env(@"SSH_HOST_KEY_BASE64")) && ok;
        ok = TestKeyAuthAndEcho(@"带口令私钥认证",
                                passKey, Env(@"SSH_PASSPHRASE"),
                                Env(@"SSH_HOST_KEY")) && ok;
        ok = TestKeyAuthAndEcho(@"RSA 私钥认证 + 回显",
                                rsaKey, @"", Env(@"SSH_HOST_KEY")) && ok;
        ok = TestKeyAuthAndEcho(@"ECDSA 私钥认证 + 回显",
                                ecdsaKey, @"", Env(@"SSH_HOST_KEY")) && ok;
        ok = TestHostKeyAlgorithm() && ok;
        ok = TestHostKeyAlgorithmMismatch() && ok;
        ok = TestHostKeyMismatch() && ok;
        ok = TestWrongPassphrase() && ok;
        ok = TestCancel() && ok;

        return ok ? 0 : 1;
    }
}
