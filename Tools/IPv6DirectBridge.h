// IPv6 DIRECT 自检的桥接头：hev C 入口 + MITM TLS 服务端 + 通用 TLS 客户端。
// StreamProxyEngine 现在会引用 MITMRuntime，所以自检必须把 MITM 一起链进来。
#include "hev_shim.h"
#include "lwip_bridge.h"
#import "MITM/MITMTLSServer.h"
#import "Proxy/Core/BoringTLS.h"
#import "flame_js.h"
