// ShadowQuic 原生客户端自检：JLS 握手 + TCP connect + 1MB 回显。
//
// 用法：shadowquic-selftest <server> <serverPort> <user> <pass> <target> <targetPort> <bytes>
// 退出码：0 成功；1 参数/连接失败；2 回显内容不一致；3 超时。
#import <Foundation/Foundation.h>
#import "ShadowQUICC.h"

static NSMutableData *gReceived;
static dispatch_semaphore_t gDone;
static NSError *gError;

static void startRead(ShadowQuicStream *stream) {
    [stream receiveMaximumLength:64 * 1024 completion:^(NSData *data, BOOL eof, NSError *error) {
        if (error) {
            gError = error;
            dispatch_semaphore_signal(gDone);
            return;
        }
        if (data.length) { [gReceived appendData:data]; }
        if (eof) {
            dispatch_semaphore_signal(gDone);
            return;
        }
        startRead(stream);
    }];
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 8) {
            fprintf(stderr, "usage: %s <server> <port> <user> <pass> <target> <targetPort> <bytes>\n", argv[0]);
            return 1;
        }
        NSString *server = @(argv[1]);
        uint16_t serverPort = (uint16_t)atoi(argv[2]);
        NSString *user = @(argv[3]);
        NSString *pass = @(argv[4]);
        NSString *target = @(argv[5]);
        uint16_t targetPort = (uint16_t)atoi(argv[6]);
        size_t total = (size_t)strtoull(argv[7], nullptr, 10);

        gReceived = [NSMutableData data];
        gDone = dispatch_semaphore_create(0);

        ShadowQuicConnection *conn = [[ShadowQuicConnection alloc]
            initWithHost:server port:serverPort sni:@"localhost" alpn:nil
                username:user password:pass];
        __block BOOL opened = NO;
        [conn openStreamToHost:target port:targetPort completion:^(ShadowQuicStream *stream, NSError *error) {
            if (!stream) {
                gError = error;
                dispatch_semaphore_signal(gDone);
                return;
            }
            opened = YES;
            startRead(stream);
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
                        gError = sendError;
                        dispatch_semaphore_signal(gDone);
                        return;
                    }
                    sendNext();
                }];
            };
            sendNext();
        }];

        if (dispatch_semaphore_wait(gDone, dispatch_time(DISPATCH_TIME_NOW, 30ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL timeout after %d bytes\n", (int)gReceived.length);
            return 3;
        }
        if (gError || !opened) {
            fprintf(stderr, "FAIL %s\n", gError.localizedDescription.UTF8String ?: "open failed");
            return 1;
        }
        if (gReceived.length != total) {
            fprintf(stderr, "FAIL length %lu != %zu\n", (unsigned long)gReceived.length, total);
            return 2;
        }
        const uint8_t *bytes = (const uint8_t *)gReceived.bytes;
        for (size_t i = 0; i < total; i++) {
            if (bytes[i] != (uint8_t)(i % 251)) {
                fprintf(stderr, "FAIL payload mismatch at %zu\n", i);
                return 2;
            }
        }
        printf("PASS jls+quic tcp-connect echo %zu bytes\n", total);
        [conn cancel];
        return 0;
    }
}
