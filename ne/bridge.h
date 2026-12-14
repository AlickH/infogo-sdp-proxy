#ifndef SDPNE_BRIDGE_H
#define SDPNE_BRIDGE_H
// 让 swiftc 在混合编译时能看到 hev 与 lwip_bridge 的 C 函数声明
#include "hev_shim.h"
#include "lwip_bridge.h"
#include "../Vendor/QuickJS/flame_js.h"
// Hysteria2 / Hysteria v1 原生客户端（QUIC + HTTP/3 认证，ObjC++ 实现）
#import "Proxy/Hysteria/HysteriaQUICC.h"
// MASQUE 原生客户端（HTTP/3 CONNECT / CONNECT-UDP，ObjC++ 实现）
#import "Proxy/MASQUE/MASQUEC.h"
// SSH 原生客户端（libssh2，ObjC++ 实现）
#import "Proxy/SSH/SSHClient.h"
// VLESS REALITY 的外层传输（自写 TLS 1.3 + REALITY 认证，ObjC++ 实现）
#import "Proxy/Reality/RealityTLS.h"
// VLESS Encryption 的 ML-KEM-768 混合密钥交换（C shim，ObjC++ 实现）
#import "Proxy/VLESS/VLESSHybridKEM.h"
// OpenVPN 控制通道的 TLS（BoringSSL + memory BIO，ObjC++ 实现）
#import "Merged/OpenVPNTLS.h"
// SwiftQUIC：Swift 自实现 QUIC 传输层 + BoringSSL TLS 桥
#import "Proxy/SwiftQUIC/QUICTLSBridge.h"
// MASQUE 的 Swift 核心协议（HTTP/3 / h2 实现都在 Swift）
#import "Proxy/MASQUE/MASQUECore.h"
// 通用 TLS 客户端（BoringSSL + memory BIO：mTLS / ECH / pinning）
#import "Proxy/Core/BoringTLS.h"
// HTTP/2 的 TCP + TLS（BoringSSL），也给 HTTP/3 生成客户端自签证书
#import "Proxy/HTTP2/HTTP2TLS.h"
// MITM 的 BoringSSL TLS 服务端（per-SNI 现场签证书，非阻塞）
#import "MITM/MITMTLSServer.h"
// 原生 WG / TS / ZT 共享 C 密码学原语（HChaCha20 / ChaCha20 / Salsa20 / Poly1305 / XSalsa20-Poly1305）
#include "Proxy/Core/NativeCryptoC.h"
#import "ETZstdShim.h"
#endif
