//
// BoringTLSECHEchoServer
// 最小 ECH 测试服务端（BoringSSL）。
//
// 只用于自检：生成一对 HPKE 密钥 → SSL_marshal_ech_config 生成 ECHConfigList
// → 打印 base64 给客户端测试用（相当于 DNS HTTPS 记录）→ 起 TCP 服务端，
// 对每个连接 SSL_accept，然后回显收到的明文。
//
// 每个连接打印一行：
//   CONNECTION ECH_ACCEPTED=<0|1> SNI=<服务端看到的名字>
// ECH accepted 时 BoringSSL 的 SSL_get_servername 已经是解密后的 inner name；
// 被拒/未开 ECH 时是外层 public name。测试脚本据此断言。
//
// --trojan-echo：握手后先吃掉 Trojan 请求头（hex(SHA224(pass)) CRLF CMD ATYP
// ADDR PORT CRLF），之后回显 payload。这样 ECH 可以用真实协议（Trojan）验证，
// 而不是只测裸 TLS。
//
// 用法：
//   BoringTLSECHEchoServer --port 8443 --cert cert.pem --key key.pem \
//       --public-name public.example [--no-ech] [--trojan-echo]
//

#import <Foundation/Foundation.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/hpke.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>

static void ServerLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    printf("%s\n", message.UTF8String);
    fflush(stdout);
}

static NSString *ErrorText(void) {
    NSMutableString *text = [NSMutableString string];
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        if (text.length > 0) { [text appendString:@"; "]; }
        [text appendString:[NSString stringWithUTF8String:buf]];
    }
    return text;
}

static void Usage(const char *program) {
    fprintf(stderr,
            "用法：%s --port N --cert cert.pem --key key.pem "
            "--public-name name [--no-ech]\n",
            program);
    exit(2);
}

/// 生成 ECHConfigList（2 字节长度前缀 + ECHConfig），打印 base64。
static BOOL SetupECH(SSL_CTX *ctx, NSString *publicName, SSL_ECH_KEYS **outKeys) {
    EVP_HPKE_KEY key;
    EVP_HPKE_KEY_zero(&key);
    if (EVP_HPKE_KEY_generate(&key, EVP_hpke_x25519_hkdf_sha256()) != 1) {
        fprintf(stderr, "EVP_HPKE_KEY_generate 失败：%s\n", ErrorText().UTF8String);
        return NO;
    }
    uint8_t *echConfig = NULL;
    size_t echConfigLen = 0;
    if (SSL_marshal_ech_config(&echConfig, &echConfigLen, /*config_id=*/0, &key,
                               publicName.UTF8String,
                               (size_t)publicName.length) != 1) {
        fprintf(stderr, "SSL_marshal_ech_config 失败：%s\n", ErrorText().UTF8String);
        EVP_HPKE_KEY_cleanup(&key);
        return NO;
    }

    // ECHConfigList = u16 长度 + ECHConfig。
    NSMutableData *list = [NSMutableData data];
    uint8_t lengthBytes[2] = {(uint8_t)(echConfigLen >> 8),
                              (uint8_t)(echConfigLen & 0xff)};
    [list appendBytes:lengthBytes length:2];
    [list appendBytes:echConfig length:echConfigLen];
    ServerLog(@"ECH_CONFIG_BASE64=%@",
              [list base64EncodedStringWithOptions:0]);

    SSL_ECH_KEYS *keys = SSL_ECH_KEYS_new();
    if (keys == NULL) {
        fprintf(stderr, "SSL_ECH_KEYS_new 失败\n");
        OPENSSL_free(echConfig);
        EVP_HPKE_KEY_cleanup(&key);
        return NO;
    }
    // is_retry_config=1：SSL_CTX_set1_ech_keys 要求 keys 里至少有一个 retry
    // config，服务端才会在密钥不匹配时下发 retry configs 给客户端。
    if (SSL_ECH_KEYS_add(keys, /*is_retry_config=*/1, echConfig, echConfigLen,
                         &key) != 1) {
        fprintf(stderr, "SSL_ECH_KEYS_add 失败：%s\n", ErrorText().UTF8String);
        SSL_ECH_KEYS_free(keys);
        OPENSSL_free(echConfig);
        EVP_HPKE_KEY_cleanup(&key);
        return NO;
    }
    if (SSL_CTX_set1_ech_keys(ctx, keys) != 1) {
        fprintf(stderr, "SSL_CTX_set1_ech_keys 失败：%s\n", ErrorText().UTF8String);
        SSL_ECH_KEYS_free(keys);
        OPENSSL_free(echConfig);
        EVP_HPKE_KEY_cleanup(&key);
        return NO;
    }
    OPENSSL_free(echConfig);
    // 不 cleanup key：握手期间 SSL_CTX 可能还引用它（测试工具，进程退出回收）。
    *outKeys = keys;
    return YES;
}

/// 一条连接：握手 → 打印 ECH/SNI → 回显。
/// 读满 n 字节（TLS_read）。返回实际读到的字节数，0 表示 EOF/错误。
static size_t TLSReadExact(SSL *ssl, uint8_t *buffer, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = SSL_read(ssl, buffer + got, (int)(n - got));
        if (r <= 0) { return got; }
        got += (size_t)r;
    }
    return got;
}

/// 吃掉 Trojan 请求头。返回 NO 表示格式不对或连接已断。
static BOOL ConsumeTrojanHeader(SSL *ssl) {
    uint8_t passwordLine[58];
    if (TLSReadExact(ssl, passwordLine, sizeof(passwordLine)) != sizeof(passwordLine)) {
        return NO;
    }
    if (passwordLine[56] != '\r' || passwordLine[57] != '\n') { return NO; }
    uint8_t cmdAndAtyp[2];
    if (TLSReadExact(ssl, cmdAndAtyp, 2) != 2) { return NO; }
    uint8_t atyp = cmdAndAtyp[1];
    uint8_t address[256];
    size_t addressLen = 0;
    if (atyp == 0x01) {
        addressLen = 4;
    } else if (atyp == 0x04) {
        addressLen = 16;
    } else if (atyp == 0x03) {
        if (TLSReadExact(ssl, address, 1) != 1) { return NO; }
        addressLen = address[0];
    } else {
        return NO;
    }
    if (addressLen > 0 &&
        TLSReadExact(ssl, address, addressLen) != addressLen) {
        return NO;
    }
    uint8_t portAndTail[4];
    if (TLSReadExact(ssl, portAndTail, sizeof(portAndTail)) != sizeof(portAndTail)) {
        return NO;
    }
    if (portAndTail[2] != '\r' || portAndTail[3] != '\n') { return NO; }
    return YES;
}

static void HandleConnection(SSL_CTX *ctx, int fd, BOOL trojanEcho) {
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        fprintf(stderr, "SSL_new 失败\n");
        close(fd);
        return;
    }
    SSL_set_fd(ssl, fd);
    int rc = SSL_accept(ssl);
    if (rc != 1) {
        ServerLog(@"HANDSHAKE_FAILED %@", ErrorText());
        SSL_free(ssl);
        close(fd);
        return;
    }
    int accepted = SSL_ech_accepted(ssl);
    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    ServerLog(@"CONNECTION ECH_ACCEPTED=%d SNI=%@", accepted,
              sni != NULL ? [NSString stringWithUTF8String:sni] : @"(none)");

    if (trojanEcho) {
        if (!ConsumeTrojanHeader(ssl)) {
            ServerLog(@"TROJAN_HEADER_ERROR");
            SSL_free(ssl);
            close(fd);
            return;
        }
        ServerLog(@"TROJAN_HEADER_OK");
    }

    uint8_t buffer[16384];
    for (;;) {
        int n = SSL_read(ssl, buffer, (int)sizeof(buffer));
        if (n <= 0) { break; }
        int written = 0;
        while (written < n) {
            int w = SSL_write(ssl, buffer + written, n - written);
            if (w <= 0) { break; }
            written += w;
        }
        if (written < n) { break; }
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    ServerLog(@"CONNECTION_CLOSED");
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);
        int port = 0;
        NSString *certPath = nil;
        NSString *keyPath = nil;
        NSString *publicName = nil;
        BOOL enableECH = YES;
        BOOL trojanEcho = NO;
        for (int i = 1; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if ([arg isEqualToString:@"--port"] && i + 1 < argc) {
                port = atoi(argv[++i]);
            } else if ([arg isEqualToString:@"--cert"] && i + 1 < argc) {
                certPath = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--key"] && i + 1 < argc) {
                keyPath = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--public-name"] && i + 1 < argc) {
                publicName = [NSString stringWithUTF8String:argv[++i]];
            } else if ([arg isEqualToString:@"--no-ech"]) {
                enableECH = NO;
            } else if ([arg isEqualToString:@"--trojan-echo"]) {
                trojanEcho = YES;
            } else {
                Usage(argv[0]);
            }
        }
        if (port <= 0 || certPath == nil || keyPath == nil || publicName == nil) {
            Usage(argv[0]);
        }

        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (ctx == NULL) {
            fprintf(stderr, "SSL_CTX_new 失败：%s\n", ErrorText().UTF8String);
            return 1;
        }
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        if (SSL_CTX_use_certificate_chain_file(ctx, certPath.UTF8String) != 1) {
            fprintf(stderr, "加载证书失败：%s\n", ErrorText().UTF8String);
            return 1;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, keyPath.UTF8String,
                                        SSL_FILETYPE_PEM) != 1) {
            fprintf(stderr, "加载私钥失败：%s\n", ErrorText().UTF8String);
            return 1;
        }
        if (SSL_CTX_check_private_key(ctx) != 1) {
            fprintf(stderr, "证书与私钥不匹配\n");
            return 1;
        }
        SSL_ECH_KEYS *keys = NULL;
        if (enableECH) {
            if (!SetupECH(ctx, publicName, &keys)) { return 1; }
        }

        int listenFD = socket(AF_INET, SOCK_STREAM, 0);
        if (listenFD < 0) {
            perror("socket");
            return 1;
        }
        int one = 1;
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons((uint16_t)port);
        if (bind(listenFD, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            perror("bind");
            return 1;
        }
        if (listen(listenFD, 16) != 0) {
            perror("listen");
            return 1;
        }
        ServerLog(@"READY port=%d ech=%@", port, enableECH ? @"on" : @"off");

        for (;;) {
            int fd = accept(listenFD, NULL, NULL);
            if (fd < 0) { continue; }
            HandleConnection(ctx, fd, trojanEcho);
        }
        (void)keys;
        return 0;
    }
}
