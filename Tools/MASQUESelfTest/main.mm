// MASQUE 原生客户端自检：HTTP/3 握手 + 客户端证书 + 两个数据面。
//
// 用法：
//   masque-selftest <server> <port> <sni> <serverPubB64> <clientPrivB64> \
//                   <tcpHost> <tcpPort> <udpHost> <udpPort> <bytes>
//
// 覆盖：
//   - TLS 1.3 + ALPN h3 + 客户端 ECDSA 证书（由 private-key 现场生成）
//   - public-key pin（服务端公钥）
//   - HTTP/3 CONNECT：TCP 字节流双向 + FIN + N 字节回显
//   - CONNECT-UDP：H3 datagram（小包）与 DATAGRAM capsule（超过 1200 的包）
//     两种承载方式
// 退出码：0 成功；1 参数/连接失败；2 内容不一致；3 超时。

#import <Foundation/Foundation.h>
#import "MASQUEC.h"

static NSLock *gLock;
static MASQUEUDPFlow *gUDPFlow;
static NSMutableArray<NSData *> *gUDPPayloads;
static dispatch_semaphore_t gUDPDone;

static void printError(NSString *label, NSError *error) {
    fprintf(stderr, "FAIL %s: %s\n", label.UTF8String,
            error.localizedDescription.UTF8String ?: "unknown");
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 11) {
            fprintf(stderr, "usage: %s <server> <port> <sni> <serverPubB64> "
                            "<clientPrivB64> <tcpHost> <tcpPort> <udpHost> "
                            "<udpPort> <bytes>\n", argv[0]);
            return 1;
        }
        NSString *server = @(argv[1]);
        uint16_t serverPort = (uint16_t)atoi(argv[2]);
        NSString *sni = @(argv[3]);
        NSString *serverPub = @(argv[4]);
        NSString *clientPriv = @(argv[5]);
        NSString *tcpHost = @(argv[6]);
        uint16_t tcpPort = (uint16_t)atoi(argv[7]);
        NSString *udpHost = @(argv[8]);
        uint16_t udpPort = (uint16_t)atoi(argv[9]);
        size_t total = (size_t)strtoull(argv[10], nullptr, 10);

        gLock = [NSLock new];
        gUDPPayloads = [NSMutableArray array];
        gUDPDone = dispatch_semaphore_create(0);

        MASQUEConnection *conn = [[MASQUEConnection alloc]
            initWithHost:server port:serverPort sni:sni
              privateKey:clientPriv publicKey:serverPub skipCertVerify:NO];

        // ── TCP：HTTP/3 CONNECT 回显 ────────────────────────────────────
        __block NSMutableData *received = [NSMutableData data];
        __block NSError *tcpError = nil;
        __block BOOL tcpEOF = NO;
        dispatch_semaphore_t tcpDone = dispatch_semaphore_create(0);

        [conn openTCPToHost:tcpHost port:tcpPort
                completion:^(MASQUEStream *stream, NSError *error) {
            if (!stream) {
                tcpError = error;
                dispatch_semaphore_signal(tcpDone);
                return;
            }
            __block void (^readNext)(void);
            readNext = ^{
                [stream receiveMaximumLength:65536
                                  completion:^(NSData *data, BOOL eof, NSError *err) {
                    if (err) {
                        tcpError = err;
                        dispatch_semaphore_signal(tcpDone);
                        return;
                    }
                    if (data.length) { [received appendData:data]; }
                    if (eof) {
                        tcpEOF = YES;
                        dispatch_semaphore_signal(tcpDone);
                        return;
                    }
                    readNext();
                }];
            };
            readNext();

            __block size_t sent = 0;
            __block void (^sendNext)(void);
            sendNext = ^{
                if (sent >= total) {
                    [stream finishSend];
                    return;
                }
                size_t n = MIN((size_t)(64 * 1024), total - sent);
                NSMutableData *payload = [NSMutableData dataWithLength:n];
                uint8_t *bytes = (uint8_t *)payload.mutableBytes;
                for (size_t i = 0; i < n; i++) {
                    bytes[i] = (uint8_t)((sent + i) % 251);
                }
                sent += n;
                [stream sendData:payload completion:^(NSError *sendError) {
                    if (sendError) {
                        tcpError = sendError;
                        dispatch_semaphore_signal(tcpDone);
                        return;
                    }
                    sendNext();
                }];
            };
            sendNext();
        }];

        if (dispatch_semaphore_wait(tcpDone, dispatch_time(DISPATCH_TIME_NOW,
                                                           30ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL tcp timeout after %lu bytes\n",
                    (unsigned long)received.length);
            return 3;
        }
        if (tcpError) {
            printError(@"tcp", tcpError);
            return 1;
        }
        if (received.length != total) {
            fprintf(stderr, "FAIL tcp length %lu != %zu\n",
                    (unsigned long)received.length, total);
            return 2;
        }
        const uint8_t *bytes = (const uint8_t *)received.bytes;
        for (size_t i = 0; i < total; i++) {
            if (bytes[i] != (uint8_t)(i % 251)) {
                fprintf(stderr, "FAIL tcp payload mismatch at %zu\n", i);
                return 2;
            }
        }
        if (!tcpEOF) {
            fprintf(stderr, "FAIL tcp without EOF\n");
            return 2;
        }
        printf("PASS http3-connect tcp echo %zu bytes\n", total);

        // ── UDP：CONNECT-UDP（datagram + capsule）──────────────────────
        __block NSError *udpError = nil;
        dispatch_semaphore_t udpOpened = dispatch_semaphore_create(0);
        [conn openUDPToHost:udpHost port:udpPort
                  completion:^(MASQUEUDPFlow *flow, NSError *error) {
            if (!flow) {
                udpError = error;
                dispatch_semaphore_signal(udpOpened);
                return;
            }
            gUDPFlow = flow;
            [flow setReceiveHandler:^(NSData *payload) {
                [gLock lock];
                [gUDPPayloads addObject:payload];
                BOOL done = gUDPPayloads.count >= 4;
                [gLock unlock];
                if (done) { dispatch_semaphore_signal(gUDPDone); }
            }];
            NSMutableData *small = [NSMutableData dataWithLength:100];
            memset(small.mutableBytes, 0xA1, small.length);
            NSMutableData *large = [NSMutableData dataWithLength:2000];
            memset(large.mutableBytes, 0xA2, large.length);
            NSMutableData *tiny = [NSMutableData dataWithLength:32];
            memset(tiny.mutableBytes, 0xA3, tiny.length);
            // 20000 字节会走 capsule，且 capsule 长度需要 4 字节 varint
            // （RFC 9000 §16），专门覆盖 1/2 字节之外的编码。
            NSMutableData *huge = [NSMutableData dataWithLength:20000];
            memset(huge.mutableBytes, 0xA4, huge.length);
            for (NSData *payload in @[small, large, tiny, huge]) {
                [flow sendPayload:payload completion:^(NSError *sendError) {
                    if (sendError) {
                        udpError = sendError;
                        dispatch_semaphore_signal(gUDPDone);
                    }
                }];
            }
            dispatch_semaphore_signal(udpOpened);
        }];
        if (dispatch_semaphore_wait(udpOpened, dispatch_time(DISPATCH_TIME_NOW,
                                                             30ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL udp open timeout\n");
            return 3;
        }
        if (udpError) {
            printError(@"udp-open", udpError);
            return 1;
        }
        if (dispatch_semaphore_wait(gUDPDone, dispatch_time(DISPATCH_TIME_NOW,
                                                            30ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL udp echo timeout (got %lu)\n",
                    (unsigned long)gUDPPayloads.count);
            return 3;
        }

        [gLock lock];
        NSArray<NSData *> *echoed = [gUDPPayloads copy];
        [gLock unlock];
        if (echoed.count != 4) {
            fprintf(stderr, "FAIL udp count %lu\n", (unsigned long)echoed.count);
            return 2;
        }
        NSMutableArray<NSNumber *> *matched = [NSMutableArray array];
        for (NSData *payload in echoed) {
            if (payload.length == 100 &&
                *(const uint8_t *)payload.bytes == 0xA1) {
                [matched addObject:@1];
            } else if (payload.length == 2000 &&
                       *(const uint8_t *)payload.bytes == 0xA2) {
                [matched addObject:@2];
            } else if (payload.length == 32 &&
                       *(const uint8_t *)payload.bytes == 0xA3) {
                [matched addObject:@3];
            } else if (payload.length == 14 &&
                       memcmp(payload.bytes, "MASQUE-BIG-ACK", 14) == 0) {
                // 20000B 在 macOS 上超过 UDP maxdgram；服务端确认收到我们
                // 用 4 字节 varint 编码的 capsule 后回这个小包。
                [matched addObject:@4];
            }
        }
        if (matched.count != 4) {
            fprintf(stderr, "FAIL udp payload mismatch\n");
            return 2;
        }
        printf("PASS connect-udp echo datagram=100B capsule=2000B datagram=32B "
               "capsule=20000B(4-byte varint, acked)\n");

        [conn cancel];
        return 0;
    }
}
