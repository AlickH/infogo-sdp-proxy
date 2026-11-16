# SDP 模块

中建通企业网关的完整协议实现。**自成一体**：对外只暴露两个入口，其余都是内部细节。

## 对外 API

```swift
// 当普通流式代理节点用（规则命中一个 sdp 节点时）
SDPDialer(config:).connect(host:port:queue:completion:)

// 当独立 L3 引擎用（SDP 节点声明了网段，走 hev/lwIP）
SDPEngine(config:).prepare / start / deliver
```

两者都注册在 `DialerRegistry` / 引擎列表里，由 `MergedProvider` 按配置装配。**调用方不需要知道 Gateway、resid、token 这些细节。**

## 文件

| 文件 | 职责 |
|---|---|
| `Gateway.swift` | **协议核心**。TLS 连网关 → SOCKS5 协商（0x80 自定义 auth）→ 认证帧（token + resid）→ CONNECT 帧。返回一条到内网资源的 TCP 流。 |
| `RuleStore.swift` | **资源表**。把「域名 / IP / 端口」映射到 `resid`。网关只认 resid，不认域名，所以这是必经的一步。 |
| `SDPDialer.swift` | `ProxyDialer` 实现：把 Gateway 的流适配成 `ProxyStream`，供流式引擎使用。 |
| `SDPEngine.swift` | `TunnelEngine` 实现：自带 SOCKS 监听（11097）+ SNI 嗅探，把 L3 流量终结到 Gateway。 |

## 协议要点

```
TCP → TLS(SNI=sdp.cscec5b.com.cn) → SOCKS5(no-auth 0x80)
    → [0x80 | len(token) | token | len(resid) | resid]   ← 认证
    → CONNECT [host:port]                                ← 建立到内网资源的流
```

`resid` 是这套系统独有的概念，其他协议没有。它由 `RuleStore` 根据目标反查得出。

## 为什么有两个入口

这是历史演进的结果，两者都保留有明确理由：

- **SDPDialer**（流式）：把 SDP 当成普通节点，由 `StreamProxyEngine` 统一调度。轻量，不占用 lwIP。
- **SDPEngine**（L3）：`hev`/lwIP 每进程只能跑一份，SDP 若要与其它引擎并存，必须走流式；但如果配置里只有 SDP 且需要按网段转发，L3 形态更直接。

`MergedTunnel.swift` 里有一句注释概括：**SDP 就是 SDP，用原生 dialer，不是本地 SOCKS5 代理。**

## 已废弃的用法

早期为了让 Surge/Clash 与本 App 共存，曾用本地 SOCKS5 端口（11095）把企业内网流量交给外部代理软件。App 现在自己完成分流，那套入口已删除。
