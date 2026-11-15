// MASQUE `network: h2` 的 CONNECT-UDP（RFC 8441 + RFC 9298）C 层自检。
//
// 用法：
//   masque-h2-udp-selftest <server> <port> <serverPubB64> <clientPrivB64>
//                          <udpPort1> <udpPort2> [--no-extended-connect]
//
// 覆盖：
//   - TLS + ALPN h2 握手（客户端证书 + 服务端公钥 pin）
//   - 同一连接上并发两条扩展 CONNECT（`:protocol=connect-udp`），
//     `:path=/.well-known/masque/udp/<host>/<port>/` 指向各自目标
//   - DATAGRAM capsule（type 0x00）承载 UDP：32 / 1200 / 8192B 回显
//   - --no-extended-connect：服务端不开 SETTINGS_ENABLE_CONNECT_PROTOCOL
//     时，客户端必须在建流阶段明确失败，而不是静默换传输
// 退出码：0 成功；1 连接失败；2 内容不一致；3 超时。

#import <Foundation/Foundation.h>
#import "MASQUEC.h"

static BOOL gExpectRejection = NO;

static MASQUEUDPFlow *openFlow(MASQUEConnection *conn, uint16_t port,
                               NSError **outError) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block MASQUEUDPFlow *result = nil;
    __block NSError *openError = nil;
    [conn openUDPToHost:@"127.0.0.1" port:port completion:^(MASQUEUDPFlow *flow,
                                                            NSError *error) {
        result = flow;
        openError = error;
        dispatch_semaphore_signal(done);
    }];
    if (dispatch_semaphore_wait(done,
                                dispatch_time(DISPATCH_TIME_NOW,
                                              15ull * NSEC_PER_SEC)) != 0) {
        if (outError) {
            *outError = [NSError errorWithDomain:@"masque.selftest"
                                            code:3
                                        userInfo:@{NSLocalizedDescriptionKey:
                                                       @"openUDP 超时"}];
        }
        return nil;
    }
    if (outError) { *outError = openError; }
    return result;
}

/// 发送一个 size 字节的载荷，等待回显并逐字节比较。
static BOOL echo(MASQUEUDPFlow *flow, NSUInteger size, uint8_t flavor) {
    NSMutableData *payload = [NSMutableData dataWithLength:size];
    uint8_t *bytes = (uint8_t *)payload.mutableBytes;
    for (NSUInteger i = 0; i < size; i++) {
        bytes[i] = (uint8_t)((i + flavor) % 251);
    }
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSData *reply = nil;
    __block NSError *sendError = nil;
    flow.receiveHandler = ^(NSData *data) {
        if (reply != nil) { return; }
        reply = data;
        dispatch_semaphore_signal(done);
    };
    [flow sendPayload:payload completion:^(NSError *error) {
        if (error) {
            sendError = error;
            dispatch_semaphore_signal(done);
        }
    }];
    if (dispatch_semaphore_wait(done,
                                dispatch_time(DISPATCH_TIME_NOW,
                                              15ull * NSEC_PER_SEC)) != 0) {
        fprintf(stderr, "FAIL %luB 回显超时\n", (unsigned long)size);
        return NO;
    }
    if (sendError) {
        fprintf(stderr, "FAIL %luB 发送失败: %s\n", (unsigned long)size,
                sendError.localizedDescription.UTF8String ?: "unknown");
        return NO;
    }
    if (reply == nil) {
        fprintf(stderr, "FAIL %luB 没有收到回显\n", (unsigned long)size);
        return NO;
    }
    if (reply.length != size) {
        fprintf(stderr, "FAIL %luB 回显长度 %lu\n", (unsigned long)size,
                (unsigned long)reply.length);
        return NO;
    }
    const uint8_t *got = (const uint8_t *)reply.bytes;
    for (NSUInteger i = 0; i < size; i++) {
        if (got[i] != bytes[i]) {
            fprintf(stderr, "FAIL %luB 第 %lu 字节不一致\n",
                    (unsigned long)size, (unsigned long)i);
            return NO;
        }
    }
    printf("PASS h2 CONNECT-UDP echo %luB\n", (unsigned long)size);
    return YES;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 7) {
            fprintf(stderr,
                    "usage: %s <server> <port> <serverPubB64> <clientPrivB64> "
                    "<udpPort1> <udpPort2> [--no-extended-connect]\n", argv[0]);
            return 1;
        }
        NSString *server = @(argv[1]);
        uint16_t port = (uint16_t)atoi(argv[2]);
        NSString *serverPub = @(argv[3]);
        NSString *clientPriv = @(argv[4]);
        uint16_t udpPort1 = (uint16_t)atoi(argv[5]);
        uint16_t udpPort2 = (uint16_t)atoi(argv[6]);
        for (int i = 7; i < argc; i++) {
            if (strcmp(argv[i], "--no-extended-connect") == 0) {
                gExpectRejection = YES;
            }
        }

        MASQUEConnection *conn = [[MASQUEConnection alloc]
            initWithHost:server port:port sni:@"localhost"
              privateKey:clientPriv publicKey:serverPub skipCertVerify:NO
                 network:@"h2"];

        NSError *error = nil;
        MASQUEUDPFlow *flow1 = openFlow(conn, udpPort1, &error);
        if (gExpectRejection) {
            if (flow1 != nil) {
                fprintf(stderr, "FAIL 服务端未开 ENABLE_CONNECT_PROTOCOL，"
                                "客户端却建流成功\n");
                [flow1 cancel];
                [conn cancel];
                return 2;
            }
            NSString *message = error.localizedDescription ?: @"";
            if ([message rangeOfString:@"RFC 8441"].location == NSNotFound) {
                fprintf(stderr, "FAIL 拒绝原因不是 RFC 8441: %s\n",
                        message.UTF8String);
                [conn cancel];
                return 2;
            }
            printf("PASS 未协商扩展 CONNECT 时明确拒绝: %s\n", message.UTF8String);
            [conn cancel];
            return 0;
        }
        if (flow1 == nil) {
            fprintf(stderr, "FAIL 打开第一条 CONNECT-UDP 失败: %s\n",
                    error.localizedDescription.UTF8String ?: "unknown");
            [conn cancel];
            return 1;
        }
        // 并发开第二条：同一 h2 连接上多条请求流（不同目标端口）。
        NSError *secondError = nil;
        MASQUEUDPFlow *flow2 = openFlow(conn, udpPort2, &secondError);
        if (flow2 == nil) {
            fprintf(stderr, "FAIL 打开第二条 CONNECT-UDP 失败: %s\n",
                    secondError.localizedDescription.UTF8String ?: "unknown");
            [flow1 cancel];
            [conn cancel];
            return 1;
        }
        printf("PASS 同一 h2 连接上两条 CONNECT-UDP 并发\n");

        if (!echo(flow1, 32, 1)) { return 2; }
        if (!echo(flow1, 1200, 2)) { return 2; }
        if (!echo(flow2, 64, 3)) { return 2; }
        if (!echo(flow1, 8192, 4)) { return 2; }

        flow1.receiveHandler = nil;
        flow2.receiveHandler = nil;
        [flow1 cancel];
        [flow2 cancel];
        [conn cancel];
        printf("PASS masque network=h2 CONNECT-UDP（32/1200/8192B，双流）\n");
    }
    return 0;
}
