# SDP 模块

中建通企业网关的完整协议实现。**自成一体**：对外只暴露一个入口，其余都是内部细节。

## 对外 API

```swift
// 当普通流式代理节点用（规则命中一个 sdp 节点时）
SDPDialer(config:).connect(host:port:queue:completion:)
```

`SDPDialer` 注册在 `DialerRegistry`，由共享的 `StreamProxyEngine` 调度。**调用方不需要知道 Gateway、resid、token 这些细节。**

## 文件

| 文件 | 职责 |
|---|---|
| `Gateway.swift` | **协议核心**。TLS 连网关 → SOCKS5 协商（0x80 自定义 auth）→ 认证帧（token + resid）→ CONNECT 帧。返回一条到内网资源的 TCP 流。 |
| `RuleStore.swift` | **资源表**。把「域名 / IP / 端口」映射到 `resid`。网关只认 resid，不认域名，所以这是必经的一步。 |
| `SDPDialer.swift` | `ProxyDialer` 实现：把 Gateway 的流适配成 `ProxyStream`，供流式引擎使用。 |
| `TokenRefresher.swift` | NE 侧 token 续期。 |
| `PolicyRefresher.swift` | NE 侧企业资源表刷新。 |

## 协议要点

```
TCP → TLS(SNI=sdp.cscec5b.com.cn) → SOCKS5(no-auth 0x80)
    → [0x80 | len(token) | token | len(resid) | resid]   ← 认证
    → CONNECT [host:port]                                ← 建立到内网资源的流
```

`resid` 是这套系统独有的概念，其他协议没有。它由 `RuleStore` 根据目标反查得出。

## 为什么只有流式

SDP 曾经有 L3 形态（`SDPEngine`：自带 hev/lwIP + SOCKS 监听 11097），现在已经删除：

- `hev`/lwIP 每进程只能跑一份；合并架构里所有流式代理共用一个 `StreamProxyEngine`，
  再起 `SDPEngine` 就会在 `netif_add` 断言崩溃。
- SDP 网关本质就是 TLS + SOCKS5 + auth + CONNECT，做成 `ProxyDialer` 少一层 L3/hev，
  还能直接复用策略组、请求记录和 `NativeRelay`。
- 企业网段仍然可用：节点配置里的 `routes` 会编译成 `IP-CIDR,...,<SDP 节点名>` 规则，
  命中后交给 `SDPDialer`，由 `RuleStore` 按域名/IP/CIDR 反查 resid。

`MergedTunnel.swift` 里有一句注释概括：**SDP 就是 SDP，用原生 dialer，不是本地 SOCKS5 代理。**

## 已废弃的用法

早期为了让 Surge/Clash 与本 App 共存，曾用本地 SOCKS5 端口（11095）把企业内网流量交给外部代理软件。App 现在自己完成分流，那套入口已删除。
