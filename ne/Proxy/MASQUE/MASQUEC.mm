// MASQUE 客户端的 ObjC 包装层。
//
// 真正的协议实现（HTTP/3 帧与 QPACK、HTTP/2 帧与 HPACK、CONNECT /
// CONNECT-UDP / CONNECT-IP、CAPSULE 解析）都在 Swift：
//
//   ne/Proxy/SwiftQUIC/QUICH3.swift       HTTP/3 客户端（构建于 SwiftQUIC）
//   ne/Proxy/SwiftQUIC/QUICH3QPACK.swift  QPACK（静态表 + literal）
//   ne/Proxy/HTTP2Client.swift            HTTP/2 客户端（HPACK + 扩展 CONNECT）
//   ne/Proxy/HTTP2TLS.h/.mm               h2 的 TCP + TLS（BoringSSL）
//   ne/Proxy/MASQUETransport.swift        h3/h2 到 MASQUE 的适配
//   ne/Proxy/MASQUECore.swift             流状态机、CAPSULE、CONNECT-IP
//
// 本文件只保留与 C 层自检兼容的 ObjC 类型，并把回调转发到 Swift 核心
// （通过 `MASQUECore.h` 里的协议）。这里不再有 ngtcp2 / nghttp3 / nghttp2
// 的任何调用。

#import "MASQUEC.h"
#import "MASQUECore.h"

NSErrorDomain const MASQUEErrorDomain = @"MASQUEErrorDomain";

@interface MASQUEStream (Core)
- (instancetype)initWithCore:(id<MQCoreStream>)core;
@end
@interface MASQUEUDPFlow (Core)
- (instancetype)initWithCore:(id<MQCoreUDPFlow>)core;
@end
@interface MASQUEIPFlow (Core)
- (instancetype)initWithCore:(id<MQCoreIPFlow>)core;
@end

#pragma mark - MASQUEConnection

@implementation MASQUEConnection {
    id<MQCoreConnection> _core;
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify {
    return [self initWithHost:host port:port sni:sni privateKey:privateKey
                   publicKey:publicKey skipCertVerify:skipCertVerify
                      network:nil];
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network {
    return [self initWithHost:host port:port sni:sni privateKey:privateKey
                   publicKey:publicKey skipCertVerify:skipCertVerify
                      network:network congestionControl:nil cwnd:0
                  bbrProfile:nil];
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network
           congestionControl:(nullable NSString *)congestionControl
                        cwnd:(NSInteger)cwnd
                  bbrProfile:(nullable NSString *)bbrProfile {
    return [self initWithHost:host port:port sni:sni privateKey:privateKey
                    publicKey:publicKey skipCertVerify:skipCertVerify
                      network:network congestionControl:congestionControl
                         cwnd:cwnd bbrProfile:bbrProfile
                     username:nil password:nil];
}

- (instancetype)initWithHost:(NSString *)host
                        port:(uint16_t)port
                         sni:(nullable NSString *)sni
                  privateKey:(nullable NSString *)privateKey
                   publicKey:(nullable NSString *)publicKey
              skipCertVerify:(BOOL)skipCertVerify
                     network:(nullable NSString *)network
           congestionControl:(nullable NSString *)congestionControl
                        cwnd:(NSInteger)cwnd
                  bbrProfile:(nullable NSString *)bbrProfile
                    username:(nullable NSString *)username
                    password:(nullable NSString *)password {
    self = [super init];
    if (self) {
        Class coreClass = NSClassFromString(@"MQCoreConnectionImpl");
        id creator = [coreClass alloc];
        if (creator) {
            _core = (id<MQCoreConnection>)
                [(id<MQCoreConnectionCreating>)creator
                    initWithHost:host
                            port:port
                             sni:sni
                      privateKey:privateKey
                       publicKey:publicKey
                  skipCertVerify:skipCertVerify
                         network:network
               congestionControl:congestionControl
                            cwnd:cwnd
                      bbrProfile:bbrProfile
                        username:username
                        password:password];
        }
    }
    return self;
}

- (BOOL)usable {
    return _core != nil && _core.usable;
}

- (void)openTCPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(MASQUEStream *, NSError *))completion {
    if (!_core) {
        completion(nil, [NSError errorWithDomain:MASQUEErrorDomain
                                            code:MASQUEErrorConnectionClosed
                                        userInfo:@{
            NSLocalizedDescriptionKey: @"MASQUE 核心未加载"
        }]);
        return;
    }
    [_core openTCPToHost:host port:port
             completion:^(id<MQCoreStream> stream, NSError *error) {
        if (!stream) {
            completion(nil, error);
            return;
        }
        completion([[MASQUEStream alloc] initWithCore:stream], nil);
    }];
}

- (void)openUDPToHost:(NSString *)host
                 port:(uint16_t)port
           completion:(void (^)(MASQUEUDPFlow *, NSError *))completion {
    if (!_core) {
        completion(nil, [NSError errorWithDomain:MASQUEErrorDomain
                                            code:MASQUEErrorConnectionClosed
                                        userInfo:@{
            NSLocalizedDescriptionKey: @"MASQUE 核心未加载"
        }]);
        return;
    }
    [_core openUDPToHost:host port:port
             completion:^(id<MQCoreUDPFlow> flow, NSError *error) {
        if (!flow) {
            completion(nil, error);
            return;
        }
        completion([[MASQUEUDPFlow alloc] initWithCore:flow], nil);
    }];
}

- (void)openIPWithURI:(NSString *)uri
           completion:(void (^)(MASQUEIPFlow *, NSError *))completion {
    if (!_core) {
        completion(nil, [NSError errorWithDomain:MASQUEErrorDomain
                                            code:MASQUEErrorConnectionClosed
                                        userInfo:@{
            NSLocalizedDescriptionKey: @"MASQUE 核心未加载"
        }]);
        return;
    }
    [_core openIPWithURI:uri completion:^(id<MQCoreIPFlow> flow, NSError *error) {
        if (!flow) {
            completion(nil, error);
            return;
        }
        completion([[MASQUEIPFlow alloc] initWithCore:flow], nil);
    }];
}

- (void)getRTTMilliseconds:(void (^)(double))completion {
    if (!_core) {
        completion(0);
        return;
    }
    [_core getRTTMilliseconds:completion];
}

- (void)cancel {
    [_core cancel];
}

- (void)dealloc {
    [_core cancel];
}

@end

#pragma mark - MASQUEStream

@interface MASQUEStream () {
    id<MQCoreStream> _core;
    MASQUECompletion _failureHandler;
}
- (instancetype)initWithCore:(id<MQCoreStream>)core;
@end

@implementation MASQUEStream

- (instancetype)initWithCore:(id<MQCoreStream>)core {
    self = [super init];
    if (self) { _core = core; }
    return self;
}

- (void)sendData:(NSData *)data completion:(MASQUECompletion)completion {
    [_core sendData:data completion:completion];
}

- (void)receiveMaximumLength:(NSUInteger)length
                  completion:(MASQUEReadCompletion)completion {
    [_core receiveMaximumLength:length completion:completion];
}

- (void)finishSend {
    [_core finishSend];
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    _failureHandler = [failureHandler copy];
    [_core setFailureHandler:failureHandler];
}

- (MASQUECompletion)failureHandler {
    return _failureHandler;
}

- (void)cancel {
    [_core cancel];
}

- (void)dealloc {
    [_core cancel];
}

@end

#pragma mark - MASQUEUDPFlow

@interface MASQUEUDPFlow () {
    id<MQCoreUDPFlow> _core;
    void (^_receiveHandler)(NSData *payload);
    MASQUECompletion _failureHandler;
}
- (instancetype)initWithCore:(id<MQCoreUDPFlow>)core;
@end

@implementation MASQUEUDPFlow

- (instancetype)initWithCore:(id<MQCoreUDPFlow>)core {
    self = [super init];
    if (self) { _core = core; }
    return self;
}

- (void)sendPayload:(NSData *)payload completion:(MASQUECompletion)completion {
    [_core sendPayload:payload completion:completion];
}

- (void)setReceiveHandler:(void (^)(NSData *))handler {
    _receiveHandler = [handler copy];
    [_core setReceiveHandler:handler];
}

- (void (^)(NSData *))receiveHandler {
    return _receiveHandler;
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    _failureHandler = [failureHandler copy];
    [_core setFailureHandler:failureHandler];
}

- (MASQUECompletion)failureHandler {
    return _failureHandler;
}

- (void)cancel {
    [_core cancel];
}

- (void)dealloc {
    [_core cancel];
}

@end

#pragma mark - MASQUEIPFlow

@interface MASQUEIPFlow () {
    id<MQCoreIPFlow> _core;
    void (^_packetHandler)(NSData *packet);
    void (^_configurationHandler)(NSArray<NSString *> *addresses,
                                  NSArray<NSString *> *routes,
                                  BOOL addressesAssigned,
                                  BOOL routesAdvertised);
    MASQUECompletion _failureHandler;
}
- (instancetype)initWithCore:(id<MQCoreIPFlow>)core;
@end

@implementation MASQUEIPFlow

- (instancetype)initWithCore:(id<MQCoreIPFlow>)core {
    self = [super init];
    if (self) { _core = core; }
    return self;
}

- (NSUInteger)maxPacketSize {
    return _core ? _core.maxPacketSize : 0;
}

- (void)sendPacket:(NSData *)packet completion:(MASQUECompletion)completion {
    [_core sendPacket:packet completion:completion];
}

- (void)sendPackets:(NSArray<NSData *> *)packets {
    [_core sendPackets:packets];
}

- (void)setPacketHandler:(void (^)(NSData *))packetHandler {
    _packetHandler = [packetHandler copy];
    [_core setPacketHandler:packetHandler];
}

- (void (^)(NSData *))packetHandler {
    return _packetHandler;
}

- (void)setConfigurationHandler:(void (^)(NSArray<NSString *> *,
                                          NSArray<NSString *> *,
                                          BOOL, BOOL))handler {
    _configurationHandler = [handler copy];
    [_core setConfigurationHandler:handler];
}

- (void (^)(NSArray<NSString *> *, NSArray<NSString *> *, BOOL, BOOL))
    configurationHandler {
    return _configurationHandler;
}

- (void)setFailureHandler:(void (^)(NSError *))failureHandler {
    _failureHandler = [failureHandler copy];
    [_core setFailureHandler:failureHandler];
}

- (MASQUECompletion)failureHandler {
    return _failureHandler;
}

- (void)cancel {
    [_core cancel];
}

- (void)dealloc {
    [_core cancel];
}

@end
