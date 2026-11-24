// MASQUE `network: h2`（HTTP/2 CONNECT-IP）C 层自检。
//
// 用法：
//   masque-h2-selftest <server> <port> <serverPubB64> <clientPrivB64> <uri>
//
// 覆盖：
//   - TLS + ALPN h2 握手（客户端证书 + 服务端公钥 pin）
//   - CONNECT + cf-connect-proto: cf-connect-ip
//   - ADDRESS_ASSIGN → 地址、ROUTE_ADVERTISEMENT → 路由
//   - IP 包走 DATAGRAM capsule（type 0）双向回显
//   - 握手 RTT
//   - h2 模式不支持 L4：openTCP 必须明确报错而不是挂住
// 退出码：0 成功；1 连接失败；2 内容不一致；3 超时。

#import <Foundation/Foundation.h>
#import "MASQUEC.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 6) {
            fprintf(stderr, "usage: %s <server> <port> <serverPubB64> "
                            "<clientPrivB64> <uri>\n", argv[0]);
            return 1;
        }
        NSString *server = @(argv[1]);
        uint16_t port = (uint16_t)atoi(argv[2]);
        NSString *serverPub = @(argv[3]);
        NSString *clientPriv = @(argv[4]);
        NSString *uri = @(argv[5]);

        MASQUEConnection *conn = [[MASQUEConnection alloc]
            initWithHost:server port:port sni:@"localhost"
              privateKey:clientPriv publicKey:serverPub skipCertVerify:NO
                 network:@"h2"];

        // 负向：h2 不是 L4 传输，openTCP 必须立刻失败。
        dispatch_semaphore_t l4Done = dispatch_semaphore_create(0);
        __block NSError *l4Error = nil;
        [conn openTCPToHost:@"127.0.0.1" port:1 completion:^(MASQUEStream *stream,
                                                            NSError *error) {
            if (stream) { [stream cancel]; }
            l4Error = error;
            dispatch_semaphore_signal(l4Done);
        }];
        if (dispatch_semaphore_wait(l4Done, dispatch_time(DISPATCH_TIME_NOW,
                                                          5ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL h2 openTCP 没有明确失败（挂住了）\n");
            return 2;
        }
        if (!l4Error) {
            fprintf(stderr, "FAIL h2 openTCP 应当报错\n");
            return 2;
        }
        printf("PASS h2 openTCP 明确拒绝: %s\n",
               l4Error.localizedDescription.UTF8String ?: "unknown");

        dispatch_semaphore_t configDone = dispatch_semaphore_create(0);
        dispatch_semaphore_t packetDone = dispatch_semaphore_create(0);
        NSLock *lock = [NSLock new];
        __block NSArray<NSString *> *addresses = @[];
        __block NSArray<NSString *> *routes = @[];
        __block NSData *echoedPacket = nil;
        __block MASQUEIPFlow *ipFlow = nil;
        __block NSError *openError = nil;
        dispatch_semaphore_t opened = dispatch_semaphore_create(0);

        [conn openIPWithURI:uri completion:^(MASQUEIPFlow *flow, NSError *error) {
            if (!flow) {
                openError = error;
                dispatch_semaphore_signal(opened);
                return;
            }
            ipFlow = flow;
            [flow setConfigurationHandler:^(NSArray<NSString *> *newAddresses,
                                            NSArray<NSString *> *newRoutes,
                                            BOOL addressesAssigned,
                                            BOOL routesAdvertised) {
                [lock lock];
                addresses = newAddresses;
                routes = newRoutes;
                BOOL ready = addresses.count > 0 && routes.count > 0;
                [lock unlock];
                if (ready) { dispatch_semaphore_signal(configDone); }
            }];
            [flow setPacketHandler:^(NSData *packet) {
                [lock lock];
                echoedPacket = packet;
                [lock unlock];
                dispatch_semaphore_signal(packetDone);
            }];
            [flow setFailureHandler:^(NSError *failure) {
                fprintf(stderr, "FAIL h2 CONNECT-IP 中断: %s\n",
                        failure.localizedDescription.UTF8String ?: "unknown");
                dispatch_semaphore_signal(configDone);
            }];
            dispatch_semaphore_signal(opened);
        }];
        if (dispatch_semaphore_wait(opened, dispatch_time(DISPATCH_TIME_NOW,
                                                          30ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL h2 CONNECT-IP open 超时\n");
            return 3;
        }
        if (!ipFlow) {
            fprintf(stderr, "FAIL h2 CONNECT-IP open: %s\n",
                    openError.localizedDescription.UTF8String ?: "unknown");
            return 1;
        }
        if (dispatch_semaphore_wait(configDone, dispatch_time(DISPATCH_TIME_NOW,
                                                              20ull * NSEC_PER_SEC)) != 0) {
            [lock lock];
            fprintf(stderr, "FAIL h2 配置超时 addresses=%lu routes=%lu\n",
                    (unsigned long)addresses.count, (unsigned long)routes.count);
            [lock unlock];
            return 3;
        }
        [lock lock];
        NSArray<NSString *> *configAddresses = [addresses copy];
        NSArray<NSString *> *configRoutes = [routes copy];
        [lock unlock];
        printf("CONNECT-IP h2 addresses=%s routes=%s\n",
               [[configAddresses description] UTF8String],
               [[configRoutes description] UTF8String]);
        if (![configAddresses containsObject:@"172.16.0.2/32"]) {
            fprintf(stderr, "FAIL h2 ADDRESS_ASSIGN 缺少 172.16.0.2/32\n");
            return 2;
        }
        if (![configRoutes containsObject:@"0.0.0.0/0"] ||
            ![configRoutes containsObject:@"::/0"]) {
            fprintf(stderr, "FAIL h2 ROUTE_ADVERTISEMENT 缺少默认路由\n");
            return 2;
        }
        if (![configAddresses containsObject:@"2606:4700:4700::2/128"]) {
            fprintf(stderr, "FAIL h2 ADDRESS_ASSIGN 缺少 IPv6 地址\n");
            return 2;
        }
        if (![configRoutes containsObject:@"2001:db8:100::/112"]) {
            fprintf(stderr, "FAIL h2 ROUTE_ADVERTISEMENT 缺少 IPv6 前缀\n");
            return 2;
        }
        printf("PASS h2 CONNECT-IP IPv6 地址/路由: %s\n",
               [[configRoutes description] UTF8String]);

        // 一个最小 IPv4 包：ICMP 载荷里放标记，服务端原包回显。
        NSMutableData *packet = [NSMutableData dataWithLength:34];
        uint8_t *p = (uint8_t *)packet.mutableBytes;
        p[0] = 0x45;
        p[2] = 0; p[3] = 34;
        p[4] = 0x12; p[5] = 0x34;
        p[6] = 0x40; p[7] = 0;
        p[8] = 64;
        p[9] = 1;
        p[12] = 172; p[13] = 16; p[14] = 0; p[15] = 2;
        p[16] = 1; p[17] = 1; p[18] = 1; p[19] = 1;
        const char *marker = "MASQUE-H2-TEST";
        memcpy(p + 20, marker, strlen(marker));

        __block NSError *sendError = nil;
        dispatch_semaphore_t sendDone = dispatch_semaphore_create(0);
        [ipFlow sendPacket:packet completion:^(NSError *error) {
            sendError = error;
            dispatch_semaphore_signal(sendDone);
        }];
        dispatch_semaphore_wait(sendDone, dispatch_time(DISPATCH_TIME_NOW,
                                                        5ull * NSEC_PER_SEC));
        if (sendError) {
            fprintf(stderr, "FAIL h2 sendPacket: %s\n",
                    sendError.localizedDescription.UTF8String ?: "unknown");
            return 1;
        }
        if (dispatch_semaphore_wait(packetDone, dispatch_time(DISPATCH_TIME_NOW,
                                                              20ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL h2 IP echo 超时\n");
            return 3;
        }
        [lock lock];
        NSData *echoed = echoedPacket;
        [lock unlock];
        BOOL h2V4Valid = (echoed.length == packet.length && echoed.length >= 20);
        if (h2V4Valid) {
            const uint8_t *eb = (const uint8_t *)echoed.bytes;
            const uint8_t *ob = (const uint8_t *)packet.bytes;
            uint32_t sum = 0;
            for (int i = 0; i < 20; i += 2) {
                sum += ((uint32_t)eb[i] << 8) | (uint32_t)eb[i + 1];
            }
            while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
            h2V4Valid = ((uint16_t)(~sum) == 0) && (eb[8] == 63) &&
                        (memcmp(eb, ob, 8) == 0 && eb[9] == ob[9] &&
                         memcmp(eb + 12, ob + 12, echoed.length - 12) == 0);
        }
        if (!h2V4Valid) {
            fprintf(stderr, "FAIL h2 IP echo 不一致 (%lu 字节)\n",
                    (unsigned long)echoed.length);
            return 2;
        }
        printf("PASS h2 CONNECT-IP 配置 + IP capsule 回显 %luB (TTL=63, checksum valid)\n",
               (unsigned long)echoed.length);

        // 一个最小 IPv6 包（ICMPv6 echo），验证 IPv6 也能走 DATAGRAM capsule。
        dispatch_semaphore_t v6Done = dispatch_semaphore_create(0);
        __block NSData *v6Echo = nil;
        [ipFlow setPacketHandler:^(NSData *v6packet) {
            [lock lock];
            v6Echo = v6packet;
            [lock unlock];
            dispatch_semaphore_signal(v6Done);
        }];
        NSMutableData *v6 = [NSMutableData dataWithLength:58];
        uint8_t *q = (uint8_t *)v6.mutableBytes;
        q[0] = 0x60;
        q[4] = 0; q[5] = 18;          // payload length
        q[6] = 58;                    // ICMPv6
        q[7] = 64;                    // hop limit
        const uint8_t src6[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
                                  0, 0, 0, 0, 0, 0, 0, 2};
        const uint8_t dst6[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 1};
        memcpy(q + 8, src6, 16);
        memcpy(q + 24, dst6, 16);
        q[40] = 128;                  // echo request
        q[44] = 0x12; q[45] = 0x34;   // id
        q[46] = 0; q[47] = 1;         // seq
        const char *v6marker = "MASQUE-H2-V6";
        memcpy(q + 48, v6marker, strlen(v6marker));
        [ipFlow sendPacket:v6 completion:^(NSError *error) {
            if (error) {
                fprintf(stderr, "FAIL h2 IPv6 sendPacket: %s\n",
                        error.localizedDescription.UTF8String ?: "unknown");
                dispatch_semaphore_signal(v6Done);
            }
        }];
        if (dispatch_semaphore_wait(v6Done, dispatch_time(DISPATCH_TIME_NOW,
                                                          20ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL h2 IPv6 echo 超时\n");
            return 3;
        }
        [lock lock];
        NSData *v6Back = v6Echo;
        [lock unlock];
        NSMutableData *expectedV6 = [v6 mutableCopy];
        ((uint8_t *)expectedV6.mutableBytes)[7] = 63;
        if (![v6Back isEqualToData:expectedV6]) {
            fprintf(stderr, "FAIL h2 IPv6 echo 不一致 (%lu 字节)\n",
                    (unsigned long)v6Back.length);
            return 2;
        }
        printf("PASS h2 CONNECT-IP IPv6 包回显 58B (HopLimit=63)\n");

        __block double rtt = 0;
        dispatch_semaphore_t rttDone = dispatch_semaphore_create(0);
        [conn getRTTMilliseconds:^(double milliseconds) {
            rtt = milliseconds;
            dispatch_semaphore_signal(rttDone);
        }];
        if (dispatch_semaphore_wait(rttDone, dispatch_time(DISPATCH_TIME_NOW,
                                                           5ull * NSEC_PER_SEC)) != 0 ||
            rtt <= 0) {
            fprintf(stderr, "FAIL h2 RTT 不可用\n");
            return 2;
        }
        printf("PASS h2 握手 RTT %.3f ms\n", rtt);

        [ipFlow setFailureHandler:nil];
        [conn cancel];
        return 0;
    }
}
