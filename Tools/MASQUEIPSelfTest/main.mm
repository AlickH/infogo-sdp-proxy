// MASQUE CONNECT-IP（RFC 9484）C 层自检。
//
// 用法：
//   masque-ip-selftest <server> <port> <serverPubB64> <clientPrivB64> <uri>
//
// 覆盖：
//   - CONNECT-IP 请求（:protocol=connect-ip + capsule-protocol=?1）
//   - ADDRESS_ASSIGN → 地址、ROUTE_ADVERTISEMENT → 路由
//   - 客户端 ROUTE_ADVERTISEMENT（capsule 0x03）
//   - IP 包 HTTP Datagram（Context ID 0）双向回显
//   - QUIC 平滑 RTT
// 退出码：0 成功；1 连接失败；2 内容不一致；3 超时。

#import <Foundation/Foundation.h>
#import "MASQUEC.h"

static NSLock *gLock;
static NSMutableArray<NSString *> *gAddresses;
static NSMutableArray<NSString *> *gRoutes;
static NSData *gEchoedPacket;
static dispatch_semaphore_t gConfigDone;
static dispatch_semaphore_t gPacketDone;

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

        gLock = [NSLock new];
        gAddresses = [NSMutableArray array];
        gRoutes = [NSMutableArray array];
        gConfigDone = dispatch_semaphore_create(0);
        gPacketDone = dispatch_semaphore_create(0);

        MASQUEConnection *conn = [[MASQUEConnection alloc]
            initWithHost:server port:port sni:@"localhost"
              privateKey:clientPriv publicKey:serverPub skipCertVerify:NO];

        __block NSError *openError = nil;
        dispatch_semaphore_t opened = dispatch_semaphore_create(0);
        __block MASQUEIPFlow *ipFlow = nil;
        [conn openIPWithURI:uri completion:^(MASQUEIPFlow *flow, NSError *error) {
            if (!flow) {
                openError = error;
                dispatch_semaphore_signal(opened);
                return;
            }
            ipFlow = flow;
            [flow setConfigurationHandler:^(NSArray<NSString *> *addresses,
                                            NSArray<NSString *> *routes,
                                            BOOL addressesAssigned,
                                            BOOL routesAdvertised) {
                [gLock lock];
                [gAddresses setArray:addresses];
                [gRoutes setArray:routes];
                BOOL ready = gAddresses.count > 0 && gRoutes.count > 0;
                [gLock unlock];
                if (ready) { dispatch_semaphore_signal(gConfigDone); }
            }];
            [flow setFailureHandler:^(NSError *error) {
                fprintf(stderr, "FAIL connect-ip flow: %s\n",
                        error.localizedDescription.UTF8String ?: "unknown");
                dispatch_semaphore_signal(gConfigDone);
            }];
            [flow setPacketHandler:^(NSData *packet) {
                [gLock lock];
                gEchoedPacket = packet;
                [gLock unlock];
                dispatch_semaphore_signal(gPacketDone);
            }];
            dispatch_semaphore_signal(opened);
        }];
        if (dispatch_semaphore_wait(opened, dispatch_time(DISPATCH_TIME_NOW,
                                                          30ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL connect-ip open timeout\n");
            return 3;
        }
        if (!ipFlow) {
            fprintf(stderr, "FAIL connect-ip open: %s\n",
                    openError.localizedDescription.UTF8String ?: "unknown");
            return 1;
        }
        if (dispatch_semaphore_wait(gConfigDone,
                                    dispatch_time(DISPATCH_TIME_NOW,
                                                  20ull * NSEC_PER_SEC)) != 0) {
            [gLock lock];
            fprintf(stderr, "FAIL config timeout addresses=%lu routes=%lu\n",
                    (unsigned long)gAddresses.count, (unsigned long)gRoutes.count);
            [gLock unlock];
            return 3;
        }
        [gLock lock];
        NSArray<NSString *> *addresses = [gAddresses copy];
        NSArray<NSString *> *routes = [gRoutes copy];
        [gLock unlock];
        NSLog(@"CONNECT-IP addresses=%@ routes=%@", addresses, routes);
        if (![addresses containsObject:@"172.16.0.2/32"]) {
            fprintf(stderr, "FAIL address assignment missing 172.16.0.2/32\n");
            return 2;
        }
        if (![routes containsObject:@"0.0.0.0/0"] ||
            ![routes containsObject:@"::/0"]) {
            fprintf(stderr, "FAIL route advertisement missing default routes\n");
            return 2;
        }
        if (![addresses containsObject:@"2606:4700:4700::2/128"]) {
            fprintf(stderr, "FAIL address assignment missing IPv6 address\n");
            return 2;
        }
        if (![routes containsObject:@"2001:db8:100::/112"]) {
            fprintf(stderr, "FAIL route advertisement missing IPv6 prefix\n");
            return 2;
        }
        printf("PASS connect-ip IPv6 address/route: %s\n",
               [[routes description] UTF8String]);

        // 一个最小 IPv4 包：ICMP echo payload，源地址用刚分配的地址。
        NSMutableData *packet = [NSMutableData dataWithLength:34];
        uint8_t *p = (uint8_t *)packet.mutableBytes;
        p[0] = 0x45;              // IPv4, IHL=5
        p[1] = 0;
        p[2] = 0; p[3] = 34;      // total length
        p[4] = 0x12; p[5] = 0x34; // id
        p[6] = 0x40; p[7] = 0;    // DF
        p[8] = 64;                // TTL
        p[9] = 1;                 // ICMP
        p[10] = 0; p[11] = 0;     // checksum（服务端只回显，不校验）
        p[12] = 172; p[13] = 16; p[14] = 0; p[15] = 2;
        p[16] = 1; p[17] = 1; p[18] = 1; p[19] = 1;
        const char *marker = "MASQUE-IP-TEST";
        memcpy(p + 20, marker, strlen(marker));

        __block NSError *sendError = nil;
        [ipFlow sendPacket:packet completion:^(NSError *error) {
            sendError = error;
        }];
        if (sendError) {
            fprintf(stderr, "FAIL sendPacket: %s\n",
                    sendError.localizedDescription.UTF8String ?: "unknown");
            return 1;
        }
        if (dispatch_semaphore_wait(gPacketDone,
                                    dispatch_time(DISPATCH_TIME_NOW,
                                                  20ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL IP echo timeout\n");
            return 3;
        }
        [gLock lock];
        NSData *echoed = gEchoedPacket;
        [gLock unlock];
        // RFC 9484 CONNECT-IP 转发递减 TTL (64 -> 63) 并重算 IPv4 头校验和。
        BOOL v4Valid = (echoed.length == packet.length && echoed.length >= 20);
        if (v4Valid) {
            const uint8_t *eb = (const uint8_t *)echoed.bytes;
            const uint8_t *ob = (const uint8_t *)packet.bytes;
            uint32_t sum = 0;
            for (int i = 0; i < 20; i += 2) {
                sum += ((uint32_t)eb[i] << 8) | (uint32_t)eb[i + 1];
            }
            while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
            BOOL csumOK = ((uint16_t)(~sum) == 0);
            BOOL ttlOK = (eb[8] == 63);
            BOOL restOK = (memcmp(eb, ob, 8) == 0 && eb[9] == ob[9] &&
                           memcmp(eb + 12, ob + 12, echoed.length - 12) == 0);
            v4Valid = csumOK && ttlOK && restOK;
        }
        if (!v4Valid) {
            fprintf(stderr, "FAIL IP echo mismatch (%lu bytes)\n",
                    (unsigned long)echoed.length);
            return 2;
        }
        printf("PASS connect-ip config + IP datagram echo 34B (TTL=63, checksum valid)\n");

        // 校验 TTL == 1 的 IPv4 包被丢弃不转发。
        dispatch_semaphore_t dropDone = dispatch_semaphore_create(0);
        __block BOOL dropReceived = NO;
        [ipFlow setPacketHandler:^(NSData *pkt) {
            dropReceived = YES;
            dispatch_semaphore_signal(dropDone);
        }];
        NSMutableData *ttl1 = [packet mutableCopy];
        ((uint8_t *)ttl1.mutableBytes)[8] = 1;
        [ipFlow sendPacket:ttl1 completion:^(NSError *error) {}];
        if (dispatch_semaphore_wait(dropDone, dispatch_time(DISPATCH_TIME_NOW,
                                                            300ull * NSEC_PER_MSEC)) == 0 || dropReceived) {
            fprintf(stderr, "FAIL TTL=1 packet should be dropped\n");
            return 2;
        }
        printf("PASS connect-ip drops TTL=1 IPv4 packet\n");

        dispatch_semaphore_t v6Done = dispatch_semaphore_create(0);
        __block NSData *v6Echo = nil;
        [ipFlow setPacketHandler:^(NSData *v6packet) {
            [gLock lock];
            v6Echo = v6packet;
            [gLock unlock];
            dispatch_semaphore_signal(v6Done);
        }];
        NSMutableData *v6 = [NSMutableData dataWithLength:58];
        uint8_t *q = (uint8_t *)v6.mutableBytes;
        q[0] = 0x60;
        q[4] = 0; q[5] = 18;
        q[6] = 58;
        q[7] = 64;
        const uint8_t src6[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
                                  0, 0, 0, 0, 0, 0, 0, 2};
        const uint8_t dst6[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 1};
        memcpy(q + 8, src6, 16);
        memcpy(q + 24, dst6, 16);
        q[40] = 128;
        q[44] = 0x12; q[45] = 0x34;
        q[46] = 0; q[47] = 1;
        const char *v6marker = "MASQUE-IP-V6-TEST";
        memcpy(q + 48, v6marker, 16);
        [ipFlow sendPacket:v6 completion:^(NSError *error) {
            if (error) {
                fprintf(stderr, "FAIL IPv6 sendPacket: %s\n",
                        error.localizedDescription.UTF8String ?: "unknown");
                dispatch_semaphore_signal(v6Done);
            }
        }];
        if (dispatch_semaphore_wait(v6Done, dispatch_time(DISPATCH_TIME_NOW,
                                                          20ull * NSEC_PER_SEC)) != 0) {
            fprintf(stderr, "FAIL IPv6 echo timeout\n");
            return 3;
        }
        [gLock lock];
        NSData *v6Back = v6Echo;
        [gLock unlock];
        NSMutableData *expectedV6 = [v6 mutableCopy];
        ((uint8_t *)expectedV6.mutableBytes)[7] = 63;
        if (![v6Back isEqualToData:expectedV6]) {
            fprintf(stderr, "FAIL IPv6 echo mismatch (%lu bytes)\n",
                    (unsigned long)v6Back.length);
            return 2;
        }
        printf("PASS connect-ip IPv6 datagram echo 58B (HopLimit=63)\n");

        __block double rtt = 0;
        dispatch_semaphore_t rttDone = dispatch_semaphore_create(0);
        [conn getRTTMilliseconds:^(double milliseconds) {
            rtt = milliseconds;
            dispatch_semaphore_signal(rttDone);
        }];
        if (dispatch_semaphore_wait(rttDone, dispatch_time(DISPATCH_TIME_NOW,
                                                           5ull * NSEC_PER_SEC)) != 0 ||
            rtt <= 0) {
            fprintf(stderr, "FAIL RTT unavailable\n");
            return 2;
        }
        printf("PASS connect-ip smoothed RTT %.3f ms\n", rtt);

        // 清掉失败回调再取消，避免正常关闭被误报成 CONNECT-IP 中断。
        [ipFlow setFailureHandler:nil];
        [conn cancel];
        return 0;
    }
}
