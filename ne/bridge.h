#ifndef SDPNE_BRIDGE_H
#define SDPNE_BRIDGE_H
// 让 swiftc 在混合编译时能看到 hev 的 C 函数声明
#include "hev_shim.h"
// ShadowQuic 原生客户端（QUIC + JLS，ObjC++ 实现）
#import "Proxy/ShadowQUICC.h"
// Hysteria2 / Hysteria v1 原生客户端（QUIC + HTTP/3 认证，ObjC++ 实现）
#import "Proxy/HysteriaQUICC.h"
// MASQUE 原生客户端（HTTP/3 CONNECT / CONNECT-UDP，ObjC++ 实现）
#import "Proxy/MASQUEC.h"
// SSH 原生客户端（libssh2，ObjC++ 实现）
#import "Proxy/SSHClient.h"
// VLESS REALITY 的外层传输（自写 TLS 1.3 + REALITY 认证，ObjC++ 实现）
#import "Proxy/RealityTLS.h"
// OpenVPN 控制通道的 TLS（BoringSSL + memory BIO，ObjC++ 实现）
#import "Merged/OpenVPNTLS.h"
// SwiftQUIC：Swift 自实现 QUIC 传输层 + BoringSSL TLS 桥（阶段 1，尚未接入拨号）
#import "Proxy/SwiftQUIC/QUICTLSBridge.h"
#endif
