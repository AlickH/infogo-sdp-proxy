# Proxy 公共基础设施

不是协议，是协议实现共用的一层。任何 `ProxyDialer` / `TunnelEngine` 都可能用到。

## 文件

| 文件 | 职责 |
|---|---|
| `Dialer.swift` | `ProxyDialer` 协议 + `DialerRegistry`（策略名 → 拨号器，含 18 种实现注册与延迟探测） |
| `ProxyStream.swift` | `ProxyStream` 协议：连接建立后的原始字节流（send / receive / finishSend / cancel） |
| `ProxyTransport.swift` | 传输层抽象：把「一条 TCP/UDP 通道」与「协议上层」解耦 |
| `TransportLayer.swift` | 传输层选择与装配（TCP / WebSocket / gRPC / HTTP2 等） |
| `SOCKS5Address.swift` | SOCKS5 地址编码/解码（ATYP 三种形态） |
| `WebSocket.swift` | WebSocket 帧编解码，供 ws/wss 传输使用 |
| `GRPCTransport.swift` | gRPC 传输（基于 HTTP/2） |
| `NativeRelay.swift` | 中继转发辅助 |
| `AESECB.swift` | AES-ECB，部分协议（SSR 等）的遗留密码学原语 |
| `Blake3.swift` | BLAKE3 哈希，ShadowQUIC / Hysteria 等使用 |

## 判断标准

放进这里的东西必须**与具体协议无关**。如果某个文件只被一种协议引用，它属于那个协议的目录，不属于这里。

## 与协议目录的关系

```
ne/Proxy/
├─ Core/            公共基础设施（本目录）
├─ SwiftQUIC/       QUIC 底层，被 Hysteria / TUIC / ShadowQUIC 共用
├─ SDP/             SDP
├─ Hysteria/        Hysteria v1 + v2
├─ MASQUE/          MASQUE
├─ SSH/             SSH
├─ HTTP2/           HTTP/2 客户端与 TLS 桥接
└─ ...              其余按协议
```
