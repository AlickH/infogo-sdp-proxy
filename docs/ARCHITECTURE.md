# 架构：数据面与主 App 的职责边界

本文是**约束性**的：新增功能前先对照这里的边界，放错位置会造成具体故障，不只是"不够优雅"。

## 一句话原则

> **一切持续运行的东西属于 NE；主 App 只是可随时退出的配置界面。**

NE（`FlameNE.appex`，Bundle ID `com.alick.flame.tunnel`，App Group `KLU8GF65GP.com.alick.flame`）是唯一常驻进程。主 App（`Flame.app`，`com.alick.flame`）可以被用户随时关闭、崩溃、被系统回收——**它退出后，隧道必须仍然完整工作**。

## 数据面拓扑

![数据面拓扑](images/architecture-topology.png)

> 矢量版：[architecture-topology.svg](images/architecture-topology.svg)（改布局直接改 SVG，再导出 PNG）。图较宽，正文里会被缩小，建议点开原图看细节。

读图要点：

- **配色**：蓝底是 App，黄底是 NE，绿底是引擎，紫底是协议/传输；橙色是流式代理特有的 socketpair / SOCKS 交接，虚线是控制、回程或外部节点。
- **一条 utun，两个入口**：TUN 路径（`PacketDispatcher`）和 NE 内的 `LocalProxyServer`（11095 / 11096）。后者复用同一套 `RuleEngine`，握手完成后直接解包为原生 `ProxyStream` 走回调驱动的 `ProxyStreamRelay`（零每块 Task/Continuation 分配），与 TUN 侧 `NativeRelay` 共享一致的有界背压与半关闭语义。
- **多引擎而不是单栈**：`TunnelEngine` 让 WG / TS / ZeroTier / EasyTier / OpenVPN / MASQUE 与共享流式引擎并存于同一条 utun；SDP 等流式协议由共享引擎承载。`RouteTable` 按引擎声明的网段做最长前缀兜底。
- **流式代理多一跳（含 P3 可选直连）**：默认 `tcpStack = "hev"` 下，TCP 由 hev/lwIP 终结后，经 socketpair（`deliver` 用零拷贝 `sendmsg`，回程复用 64 KiB 缓冲）和本地 SOCKS5（`InternalSocksHandshake` 基于 `DispatchSourceRead` + 15s `DispatchSourceTimer` 非阻塞状态机，不阻塞 GCD 线程池）回到 `StreamProxyEngine` 的拨号器。P3 新增可选灰度模式 `tcpStack = "lwip-direct"`（`ne/lwip_bridge.h`/`.c` 单线程串行驱动同源 `liblwip.a` raw API，250ms 定时器驱动 `tcp_tmr()`，彻底去除 `socketpair` 与本地回环 SOCKS5，以 5-tuple 精确上下文直接将 `LwIPTCPStream` 接入 `ProxyStreamRelay`；与 `hev` 强制进程级互斥，严禁同进程双初始化）。纯代理模式下 `utun` MTU 默认 `4064`（macOS `nesessionmanager` 上限，含 L3 隧道时自动按 L3 MTU 封顶）。并发流上限 macOS `1024` / iOS `256`（`listen(fd, SOMAXCONN)`）；达上限时先异步驱逐空闲 ≥ 10s 的最久未活跃中继（计入 `evictedTcpConnections`），仅当全忙时才拒绝并计入 `rejectedTcpConnections`。UDP 并发会话上限 macOS `1024` / iOS `256`（超限回 ICMP unreachable 并计入 `rejectedUDPFlows`）：异步建立流（`PendingUDPFlow` 暂存 ≤ 16 包 / 64 KiB + `udpSetupQueue`），支持 Endpoint-Independent NAT 的协议（DIRECT / SS / Trojan / HY2 / HY1 / TUIC / SOCKS5 / VLESS XUDP）按 `policy|srcIP:srcPort` 合并会话（DNS/53 除外）并通过 `startReceiving` 推送式回程，配合 512 项 LRU `peerMap` 还原应用视角源地址（含 Full Cone 新对端与假 IP 分配）；分级空闲超时（53/853/5353/123 为 10s，443 为 120s，其余 60s，10s 扫描）。没有原生 UDP 实现就没有回退，未支持的类型/变体在注册阶段明确失败。
- **网络切换 / 休眠唤醒复位与策略组**：`MergedProvider.resetNetworkState(reason:)`（2s 去抖）统一覆盖 `sleep`、`wake` 与 `NWPathMonitor` 物理路径变化，取消活跃代理 TCP 中继与 UDP 流、调用 `DialerRegistry.shared.resetAllPooledConnections()` 及 `H2UpstreamPool.shared.closeAll()`，清空 DNS 缓存与连接池，并遍历通知所有 L3 `TunnelEngine.resetForNetworkChange()`（ET5：`EasyTierEngine` 清空旧链路/NAT/P2P 退避并立刻重拨）。策略组支持 `url-test` 容差防抖（默认 50ms）与 `isFailing` 过滤、`disconnectOnPolicyChange`（默认 `true` 断开切换组旧连接），以及基于 `GroupProbeScheduler` 的组级 `interval` / `lazy` / 跨组去重与回调式 ≤ 16 并发健康探测。
- **假 IP 的去向**：流式 / DIRECT 出口**保留假 IP** 进入 hev，SOCKS 交接按假 IP 反查域名、策略和真实 IP；回程由 hev 直接以假 IP 作源地址，不需要反向 NAT。只有 L3 隧道在投递前还原真实 IP，并保留 `SourceRewriter` 与回程映射。
- **决策输入**：假 IP 流量会把反查到的真实 IP 放进 `MatchContext.realIP`；`IP-CIDR` / `GEOIP` 用真实 IP 匹配，避免拿 198.18/16 去查。
- **NE 自持**：token 续期、订阅刷新、企业资源表、GeoIP 更新都在 NE；主 App 只写配置，并通过统一后台观察器 `NEStateStore`（`stat()` 指纹 + `DispatchSourceFileSystemObject` 目录事件监听，按可见性引用计数启停）读取 `state.json`。
- **回程**：L3 引擎经 `onOutbound` 回到 `PacketDispatcher.installOutboundHandler`；共享流式引擎走零锁直通的 `onOutboundBatch` → `FlowWriteback.enqueueBatch`（每批最多 64 包一次加锁）再批量 `flow.writePackets` 写回 utun；RST / ICMP 也走这条回程。

## 边界

| 职责 | 归属 | 理由 |
|---|---|---|
| TUN 接管、路由规划 | **NE** | 需要常驻 |
| 分流规则匹配 | **NE** | 每个包都要用 |
| 各协议引擎（WG / TS / 流式代理，含 SDP） | **NE** | 维持连接 |
| **本地 SOCKS5 / HTTP 代理监听** | **NE** | 见下方「为什么」 |
| **上游拨号（直连 / 经隧道）** | **NE** | 同上 |
| 配置文件的读写与校验 | 主 App | NE 只读 |
| 订阅拉取与缓存 | 主 App | NE 启动时网络未就绪 |
| 登录流程、二维码、UI | 主 App | 需要用户交互 |
| 日志展示 | 主 App | 只读 NE 落盘的文件 |
| 系统级操作（进程反查、DHCP/DNS 服务、pf、sysctl） | **FlameHelper** | 沙盒内 App/NE 无权直接执行；Mach XPC 服务，peer 代码签名校验 |

配置文件与缓存是**唯一**的跨进程契约：主 App 写，NE 读。

### 沙盒与 helper 的权限边界

权限来源分为两类，新增功能先归类再选落点：

- **系统级操作归 FlameHelper**：查询其他进程的 socket 归属、修改系统网络参数（sysctl、pf）、提供系统级服务（DHCP、:53 DNS）均超出沙盒内 App/NE 的权限，经 `FlameHelper` 的 Mach XPC 服务执行（`helper/daemon/XPCServer.swift`，连接建立时校验 peer 代码签名与 Hardened Runtime）。现行职责：端口→进程映射（驱动 `PROCESS-NAME`/`PROCESS-PATH` 规则与按应用归因，见 `HelperProcessLookup`）、DHCP 与本地 DNS 服务、pf anchor 与 sysctl 的建立和恢复。新增方法扩展 `FlameHelperXPCProtocol`，沿用 peer 签名校验。
- **App 自有数据归 App 进程**：`UserDefaults`、Keychain 条目、App Group 共享文件按 App 签名身份隔离。Keychain 条目按创建者签名 ACL 控制，helper 以 root 运行同样无法读取 App 创建的条目。独立进程（命令行工具等）无法直接读取这些数据，与 App 的交互经 `ExternalController` HTTP API 或 App Group 共享文件（`state.json`、`ne-config.json`，由 App 以自身身份写入）完成；CA 导出等密钥操作由 App 进程代行。

### 配置来源与优先级

配置分三份，职责不同，不能混写：

| 来源 | 内容 | 写入方 |
|---|---|---|
| `profiles/<id>.yaml` / `profile.yaml` | 用户静态配置：proxies、proxy-groups、rules、sub-rules、rule-providers | 主 App（订阅 + 本地编辑） |
| `secrets.json` | 敏感字段（密码 / 私钥 / token），0600；NE 读后按节点名合并 | 主 App |
| `ne-config.json` | 运行时状态：DNS / 接管模式 / skip-proxy / selections / MITM / capture / rewrite，以及登录流程写入的节点运行时字段（SDP token/routes、WG endpoint 等） | 主 App |

**优先级**：NE 先用 profile 的静态字段建节点，再用 `ne-config.json` 里同名节点的运行时字段覆盖（`MergedProvider.runtimeConfig`）。运行时配置赢，因为它是登录/探测得到的**更新**状态（例如 SDP 的企业网段、WG 的 endpoint），用户不该也不需要把这些抄回订阅。

代价是同一个字段可能有两个来源：用户改 profile 里的 `server` / `password` 后，如果该节点同时有运行时配置，运行时字段仍会覆盖，直到 App 重新同步 `ne-config.json`。因此：

- 节点字段的权威来源是 `ne-config.json`；profile 里的同名值是初始值/兜底。
- 配置级 `[General]` 项（如 `takeover-mode`、`dns-server`、`encrypted-dns-server`、`skip-proxy`、`geoip-maxmind-url` 等）已与本地配置双向同步，由主 App 解析后写入 `ne-config.json` 供 NE 运行时读取；应用级偏好（如本机日志级别覆盖、最近请求保留条数、MITM 开关等）仅保存在本机 `UserDefaults` / `ne-config.json`，不随配置切换变化。
- 运行时字段与静态字段的边界由各协议的 `runtimeConfig` 使用点决定；新增字段时要明确它属于哪一侧。

这解决的是「两套来源」的可见性。若要进一步收敛，应把「运行时专属字段」显式白名单化，而不是让整个字典无条件覆盖。

### 本地代理

- HTTP / SOCKS5 端口可在设置页改（默认 11096 / 11095），系统代理的
  `proxySettings` 用 HTTP 端口；端口变化在热更新时重建网络设置。
- 默认只绑回环（v4/v6）。「允许局域网连接」绑 `0.0.0.0` / `::`，并**强制**
  要求用户名/密码：HTTP 走 `Proxy-Authorization: Basic`，SOCKS5 走 RFC 1929
  用户名密码子协商。没有凭据时会退回仅回环并记日志，绝不静默开成开放代理。
- 设置来自 ne-config 的 `localProxy`（`httpPort` / `socksPort` / `allowLAN` /
  `username` / `password`）；端口、绑定或凭据变化时自动重启监听。

### DNS 分流

- 默认上游：App 设置里的明文/加密 DNS（DoH / DoT / DoQ），全异步回调式查询（`askAsync`：UDP / TCP / `DoTConnectionPool` / `DoHConnectionPool` 复用 `HTTP2Client` h2 并支持 HTTP/1.1 keep-alive 池降级 / `DoQConnectionPool` 复用 `NWConnectionGroup` + bootstrap IP 缓存），带健康探测、失败冷却和可选的物理 DNS 回落。
- 响应缓存与单飞：`DNSResponseCache`（4096 项 O(1) LRU）按 `qname|qtype|qclass` 缓存真实上游应答（命中时改写 txID 并按已过时间递减非 OPT RR TTL；NXDOMAIN/NODATA 按 SOA minimum ≤ 300s 负缓存）；支持 `serve-stale`（过期 ≤ 1h 返回 TTL=1 并后台刷新）与同 key 并发 `singleflight` 合并。策略性应答（fake-IP / fake-IPv6、AAAA→NODATA、HTTPS ECH 剥离、SERVFAIL、TC=1）不入缓存。
- **Fake-IP 池（P1 / P2）**：`FakeIPPool` 采用 O(1) 双向链表 LRU（热路径锁内零 `Date()`），IPv4 池（`198.18.3.0`–`198.18.255.255`，64,768 项）满时向前扫描最多 64 步跳过活跃流 IP 后淘汰复用；可选 IPv6 Fake-IP（`ne-config.json` 中 `fakeIPv6`，默认 `false`）使用 `fdfe:dcba:9876::/64`（65,536 项独立 O(1) LRU），开启时对代理域名 AAAA 返回合成假 IPv6 并注入 TUN IPv6 路由与规范化 IPv6 `domainHints`，关闭时保持回 NODATA。
- `nameserver-policy`（轻量版）：设置页「域名分流 DNS」一行一条
  `<域名后缀> <上游[,上游]>`；最长后缀优先，命中的域名只问策略里的上游，
  不再混用默认列表。适合企业内网域名。不支持 geosite / fallback 过滤。
- 解密名单内的 HTTPS(65) 查询回 NODATA，用于剥离 ECHConfig（见 `docs/MITM.md`）。
### DNS fallback / 污染过滤

- 主上游应答像被污染时才问 `fallback` 上游；fallback 全失败保留主应答。
- 触发条件（可组合）：`fallback-filter.domain` 域名后缀命中、
  应答 A 记录落在 `ipcidr`、或 `geoip: true` 时出现非 CN 地址
  （GeoIP 库未加载则 geoip 规则关闭并记日志）。
- nameserver-policy 命中的域名不走 fallback（策略是权威的）。
- 设置页「Fallback / 污染过滤」配置；自检覆盖过滤器纯逻辑与
  两个真实 DoT 源站（主 203.0.113.7 非 CN → fallback 198.51.100.9）的 E2E。

## 为什么本地代理必须在 NE

这不只是"职责清晰"的问题，放错位置会造成两个真实故障。

### 故障一：主 App 退出后代理消失

`ProxyServer` 原先放在主 App，`applicationWillTerminate` 里调 `server.stop()`。
用户关掉主界面后：

- 隧道还在跑（NE 独立）
- 但 11095 / 11096 两个本地代理端口**全部停止监听**
- 如果系统代理指向它们，**整个系统断网**

### 故障二：代理自身出站与 TUN 回环

主 App 进程的 socket 走在 TUN 的接管范围内。代理要访问目标时：

```
主 App dialDirect 建立到目标的连接
  → 目的地址落在 includedRoutes 的 0.0.0.0/0 内
  → 被自己的 TUN 再次接管
  → NE 无法区分「代理的上游连接」与「普通流量」
  → 超时
```

实测症状：开启系统代理后全系统断网，直连返回 200，走代理超时。

**两条常规出路都不成立**：

- `excludedRoutes` 按**目的地址**排除，而目标恰恰是要被代理的那个地址
- `NEPacketTunnelProvider` 拿不到源进程（那是 `NEFilterDataProvider` 的能力）

NE 进程**在隧道之外**——它自己发出的连接天然绕过自己的 TUN。所以代理放进 NE，回环问题从根上消失。

## 迁移状态

### 已完成

| 组件 | 位置 | 说明 |
|---|---|---|
| 本地 HTTP/SOCKS5 代理 | `ne/Merged/Net/LocalProxyServer*.swift` | 主 App 的 `ProxyServer` 已删除；11095 / 11096 由 NE 提供 |
| SDP 协议实现 | `ne/Proxy/SDP/` | `Gateway`、`RuleStore` 一并迁入 |
| 各协议实现 | `ne/Proxy/<协议>/` | 13 个模块目录 |

### 有意留在主 App

| 组件 | 理由 |
|---|---|
| **扫码登录** | 需要 UI 与用户交互，无法在 NE 里做。 |
| **订阅首次拉取** | NE 启动时网络未就绪、DNS 接管正在初始化，此时拉订阅会全部超时（实测 4 个源全返回 0）。主 App 在网络正常时把缓存写好，NE 起来直接读。之后**的定期刷新由 NE 负责**（见下）。 |

### token 续期已迁入 NE

原先记在「已知限制」里的「主 App 退出后 token 无法续期」是**错误判断**：续期只是带旧 token 发两个 HTTP 请求，不需要登录能力，也不需要 UI。

现由 `ne/Proxy/SDP/TokenRefresher.swift` 每 60 秒执行一次，结果写回 `SharedToken`（App Group 文件）。主 App 保留同样的检查用于界面状态显示，`Engine.checkSession` 与 `TokenRefresher.refreshOnce` 是两条独立路径，**任意一侧续到新 token 都会写回共享文件**，另一侧下一轮读到新值自然同步。

实测：主 App 退出后隧道保持连接，续期日志持续输出「检查正常」。

### 企业资源表也已迁入 NE

`PolicyRefresher` 每 600 秒拉一次 `distributeConfig`，写入共享的
`RuleStore.shared`（SDPDialer 使用同一个实例），结果条数
通过 `state.json` 上报，主 App 只读展示。

这张表把「域名 / IP / 网段」映射到 `resid`——网关只认 resid，不认域名。
没有它 SDP 对所有目标都报 `badConfig: 无可用路由`，所以它属于**数据面依赖**，
不是界面数据。

此前它在主 App 的 `Engine.fetchPolicy()` 里，经 `buildNEConfig()` 写进
ne-config.json 让 NE 读。主 App 一退出链路就断：企业新增的内网资源访问不到，
已有的还能用——这种「部分失效」比全断更难察觉。

主 App 现在只在登录后拉一次作为 NE 的**初始**表（NE 冷启动手里必须有映射），
之后不再周期性拉取，避免两边争着写。

### 订阅与规则集的定期刷新也已迁入 NE

`ProviderRefresher` 每 300 秒检查一次各源的 TTL（`isStale`），过期才拉，
不是到点必拉。首次拉取仍归主 App——NE 刚启动时网络与 DNS 都没就绪，
这是当年把刷新放在 App 的**真实原因**；现在用「NE 侧延迟 60 秒再开始
检查」解决，而不是把它留在 UI 进程。

刷新后发出 `neProvidersRefreshed`：清掉 profile 缓存、清规则表输入指纹、
重建规则表。走热替换而不是重建隧道——订阅换节点 / 规则集加域名都不需要
重建会话。

### 规则集在下载时预处理成落盘索引

`RULE-SET` / `DOMAIN-SET` 不在扩展里解析原文：

- App 或 NE 下载/刷新规则集时，`RuleSetLoader` 把它预处理成 `<缓存文件>.txt.idx`：
  域名（`DOMAIN` / `DOMAIN-SUFFIX`）排序后存进一块字节 + 偏移表，非域名行
  （`IP-CIDR` / `DOMAIN-KEYWORD` / ...）原样作为 extras；
- 扩展启动时 `RuleSetLoader.cachedIndex` 只读这个索引（mtime/size 与缓存文件
  对不上才重建），`RuleEngine` 里一条规则集只占一条规则，匹配按字节二分查找；
- 索引带内容指纹（`RuleSetIndex.fingerprint`），`signature()` 同时计入规则行与
  指纹：缓存刷新但 `RULE-SET` 行不变时也会重建规则表；
- Loyalsoldier `direct.txt` 的 110,250 条：索引文件 2.0MB，扩展内常驻约 2MB；
  逐条展开时的 24MB 结构体数组 + 17MB String + 6MB 哈希索引全部消失。

### 至此 NE 完全自持

| 常驻职责 | 位置 |
|---|---|
| 分流规则与匹配 | `Merged/Core/RuleEngine` |
| 各协议引擎 | `Proxy/<协议>/` |
| 本地代理 | `Net/LocalProxyServer` |
| 外部控制 API（Clash 兼容 REST + WS） | `Net/ExternalController`（默认关闭，非回环强制 secret） |
| SDP token 续期 | `SDP/TokenRefresher` |
| 企业资源表 | `SDP/PolicyRefresher` |
| 订阅与规则集刷新 | `Core/ProviderRefresher` |
| GeoIP 数据库更新 | `Net/GeoIPRefresher` |

主 App 是可随时退出的配置界面。

### GeoIP 数据库：自建分发

GeoIP 是**数据面依赖**（`GEOIP` 规则每个连接都要用），所以更新归 NE，
理由同订阅：主 App 退出后数据仍不能停更，而 NE 在隧道之外、出站不被
自己的 utun 吞掉。

分发链路：

```
GeoIPRefresher（NE，启动后 60s 首次检查，之后每 6h）
  → 文件缺失或超过 7 天 → 下载（两个库**都成功才落盘**，避免半更新态）
  → 失败保留旧文件，state.json 的 geoIP.lastError 记录原因
  → 成功 → loadMaxMind 热重载，不重启隧道

来源：https://geoip.663407.xyz（自建）
  服务器由 cron 每天从 MaxMind 官方拉取，同时产出预压缩的 .gz。
  部署与换机迁移见 docs/GEOIP-SERVICE.md。
```

**为什么要自建而不是 App 直连 MaxMind**：官方 API 要凭证且每天限 30 次下载，
凭证不该硬编码进要分发的 App（GeoLite EULA 是个人使用条款）。自建镜像没有
这两项限制，也便于以后换源。

**为什么必须预压缩 `.gz`**：MMDB 的 `Content-Type` 是
`application/vnd.maxmind.maxmind-db`，不在 Caddy / 多数 CDN 的可压缩类型
表里，中间件压缩不生效。服务端预压缩后 3.4M+9.1M → 2.2M+5.2M。

**为什么不能靠裁剪库体积**：体积的 99% 是搜索树（node_count 54 万），
字段只占几百字节。实测把前缀粒度截断到 /16，与原库的一致率只有 41%——
IP 分配太碎，合并会大面积误判。要小只能牺牲精度，不可接受。

### 不内置 GeoIP 数据

**没有任何 GeoIP 数据随包分发**，包括早先那份 37KB 的 `geoip-cn.txt`
（已删除）。理由：

- `GEOIP` 规则的契约是**任意 ISO 国家码**（`GEOIP,US` / `GEOIP,JP` 同样合法），
  只内置 CN 等于让其余 200 多个国家码静默失效
- 首次启动由 `GeoIPRefresher` 在 60 秒后自动补齐（实测：清空目录后启动，
  VPN 连上 60 秒内两个库就位并热重载）
- 首装到首次更新之间若真有 GEOIP 规则命中，结果是**不命中**——规则表继续
  走到 FINAL。这比"用只有 CN 的表猜一个结果"更可预期：后者会把
  `GEOIP,US` 判成"不是美国"，直接走错出口

因此 `GeoIPStore` 只剩 MMDB 一条路，`contains` 在数据库缺失时返回 false。

### 仍需注意

登录（扫码）必须在主 App 完成，NE 无法替代。

## 新增功能时的自检

写代码前问三个问题：

1. **主 App 退出后，这个功能还需要工作吗？** 需要 → 放 NE
2. **它需要建立网络连接吗？** 需要 → 放 NE（主 App 的连接会落进隧道）
3. **它只在用户点按钮时跑一次吗？** 是 → 可以放主 App

## 反例记录

这些是已经踩过的坑，写在这里避免重复：

- **系统代理优先（旧形态：代理在主 App）**：曾因「代理进程的 socket 落在自己的 TUN 接管范围内」而必然回环，该形态已废弃。
  **现在的实现不同**：`LocalProxyServer` 已迁入 NE，NE 在隧道之外，自身出站天然绕过自己的 TUN，
  回环问题从根上消失，因此这一档可用（见「接管模式」一节）。
- **UA 规则**：判定逻辑放在主 App 的 HTTP 代理里，同样受上述限制。迁入 NE 后才谈得上完整可用。

## 协议模块的组织

**每个协议是一个自成一体的目录**，对外只暴露 dialer / engine 接口，调用方不碰内部细节。

### 正确形态

```
ne/Proxy/SDP/              ← 已整理
├─ README.md               协议说明与 API 边界
├─ Gateway.swift           协议核心
├─ RuleStore.swift         resid 解析
├─ SDPDialer.swift         → ProxyDialer
├─ TokenRefresher.swift    token 续期
└─ PolicyRefresher.swift   企业资源表刷新
```

### 审计结果（2026-11）

整理前 `ne/Proxy/` 有 67 个文件平铺，目录已失去组织意义。各协议实际规模：

| 目录 | 内容 |
|---|---|
| `Core/` | 公共基础设施：Dialer/ProxyStream/Transport/AESECB/Blake3/WebSocket/gRPC 等 10 个文件 |
| `WireGuard/` | WGEngine + WGProbe |
| `Tailscale/` | TSEngine + TailscaleRuntime（Go 桥） |
| `ZeroTier/` | ZeroTierEngine + Runtime + Transport |
| `EasyTier/` | EasyTierEngine |
| `OpenVPN/` | Engine (2021 行) + Protocol + LZO |
| `SwiftQUIC/` | QUIC 底层 19 个文件，被 Hysteria / TUIC / ShadowQUIC 共用 |
| `SDP/` | Gateway / RuleStore / SDPDialer / TokenRefresher / PolicyRefresher |
| `Hysteria/` | v1+v2 共 7 个文件（含 QUICC C++ 桥接） |
| `MASQUE/` | 9 个文件（含 C/C++ 与 Swift 混合） |
| `TrustTunnel/` | Dialer + 纯协议（H2/H3 CONNECT / UDP 分帧） |
| `Shadowsocks/` | 含 2022 变体与 UDP 传输 |
| `Trojan/` `VLESS/` `VMess/` `Snell/` `AnyTLS/` `Sudoku/` `Mieru/` `ShadowQUIC/` `Reality/` `SSH/` `HTTP2/` `KCPTun/` | 各自的完整实现 |
| 平铺单文件 | `HTTPProxyDialer` / `SOCKS5Dialer` / `SSRDialer` / `TUICDialer` — 无需分包 |

整理后平铺文件从 67 个降到 4 个。

### 一个反面教材

`SDPDialer.swift` 原本 **2772 行**，里面同时塞着 SDP、Sudoku、Mieru 三套互不相关的协议。已拆为：

```
ne/Proxy/SDP/SDPDialer.swift        127 行   只有 SDP
ne/Proxy/SudokuMieruDialers.swift  2650 行   Sudoku + Mieru（待继续拆）
```

文件名暗示的内容与实际内容严重不符，是模块边界失控的直接后果。

### 一个协议，两种形态

同一个协议可能有两种出口形态，**它们属于同一个模块目录**：

| 形态 | 接口 | 用途 |
|---|---|---|
| 流式代理 | `ProxyDialer` → 输出 `ProxyStream`（字节流） | 由 `StreamProxyEngine` 调度 |
| L3 隧道 | `TunnelEngine` → 收发 IP 包 | 由 `PacketDispatcher` 调度 |

例：`MASQUE/` 同时有 `MASQUEDialer`（流式 h3-l4proxy）和 `MASQUEEngine`（L3 CONNECT-IP）；`SDP/` 现在只有流式 `SDPDialer`（旧的 L3 `SDPEngine` 已删除，避免第二个 hev 实例）。
按接口分目录会让同一个协议被拆散在两处（MASQUEEngine 原先就在 `Merged/` 里），
所以统一按协议归拢。

### ne/Merged/ 按职责分三组

隧道协议抽走后，`Merged/` 只剩 NE 运行时骨架，按职责分子目录（4 个原大文件均已按职责拆分）：

| 目录 | 内容 |
|---|---|
| `Core/` | MergedProvider（+Policy / +Nodes）/ PacketDispatcher（+Pump）/ FlowWriteback / EngineProtocol / StreamProxyEngine（+HevBridge / +UDP）/ Diag / LatencyStore / RefresherScheduler |
| `Rule/` | RuleEngine（分流判定）/ RuleHitStore（命中计数）/ UserAgentRules / GeoIP / ProtocolSniffer |
| `Net/` | DnsProxy / DnsDoTConnection / DnsMessage / SystemDNS / EndpointResolver / DirectEgress / SourceRewriter / RejectResponder / UDPFlow / LocalProxyServer（+SOCKS5 / +Routing） / ExternalController |

### App / NE 共享层（`Shared/`）与协议共用层（`ne/Proxy/Core/`）

- **`Shared/`**（15 个文件）：主 App（`SDP`）与 `FlameNE` 共用的配置模型、YAML/规则解析、App Group 存储与基础流定义（`Profile`、`ProfileYAML`、`RuleSet`、`RuleText`、`ProxyProviderLoader`、`SharedStore`、`SharedToken`、`TakeoverMode`、`NativeProxyTypes`、`Config`、`DNS`、`ApiClient`、`TLSHTTP`、`SessionNum`、`Streams`）。`project.yml` 两个 target 均通过 `- path: "Shared"` 整目录引用。
- **`ne/Proxy/Core/`**：不归属单一协议的传输与转发基建，含 `ProxyStream`、`ProxyStreamRelay`（LocalProxyServer 回调中继）、`NativeRelay`（TUN/hev fd 回调中继）、`Dialer`、`ProxyTransport`、`Blake3`、`AESECB`、`HTTP2Client`、`GRPCTransport`、`SOCKS5Address` 等。

### 整理顺序

改目录会牵动 `SDP.xcodeproj/project.pbxproj`（显式文件列表，不是自动同步），每批必须能构建通过再提交。

三个实际踩到的坑：

1. **group 相对路径会算错**。`path = Foo.swift; sourceTree = "<group>"` 依赖 group 层级，移动文件后算出的路径不对，报 `Build input files cannot be found`。统一改成 `path = ne/Proxy/<模块>/Foo.swift; sourceTree = SOURCE_ROOT`。
2. **`lastKnownFileType` 要跟着扩展名**。批量改路径时如果沿用旧值，`.swift` 被标成 `sourcecode.c.h`，文件不进编译，报 `cannot find X in scope`。
3. **`ne/bridge.h` 里的 `#import "Proxy/Xxx.h"` 要同步改**。这是桥接头文件，路径写死，移动 C++ 头文件后会报 `file not found`。

### 工程文件不在 git 里：重建的唯一依据

`SDP.xcodeproj` 在 `.gitignore` 中，**从未入库、也没有备份**。它被覆盖就找不回来。
（2026-11 实际发生过一次：误跑 `xcodegen` 覆盖，只能从构建缓存反推。）

误覆盖后的恢复途径——**Xcode 的 PIFCache 保存了它自己解析后的完整工程描述**：

```
build/DerivedData/Build/Intermediates.noindex/XCBuildData/PIFCache/
  project/PROJECT@v11*   # group 树（含全部文件）、buildConfigurations
  target/TARGET@v11*     # 每个 target 的 buildPhases 与成员
```

注意 PIF 的 GUID 是 **64 位**，pbxproj 用 24 位；按完整 64 位匹配 `fileReference`
才能取到成员关系。文件的 `sourceTree` 为 `SOURCE_ROOT` 时 `path` 已是仓库相对路径，
**不要按 group 层级再累积**（会得出 `ne/Proxy/ne/Proxy/...` 这种重复前缀）。

重建后必须核对：两个 target 的成员清单与实际磁盘文件一一对应、且 `SDP` 与 `FlameNE`
都能编译。**只改 `project.yml` 不验证等于没做**——它曾漏掉 `ApiClient`/`TLSHTTP`/
`SessionNum`（NE 内 `TokenRefresher` 依赖）、`Gateway`/`RuleStore`（`Streams` 依赖）、
以及 `assets/AppIcon.icon`（漏掉会没有 App 图标）和两个 NE 资源文件。

> 生成工程后请立刻检查产物里有 `Assets.car`、`FlameNE.appex` 以及资源文件，
> 而不是只看 `BUILD SUCCEEDED`——资源漏登记不会报错，只会静默缺失。



## 接管模式

`TakeoverMode`（`Packages/FlameShared/Sources/FlameShared/TakeoverMode.swift`，App 与 NE 共用）定义了三种模式。
通用页「接管模式」是下拉菜单，选中项的下方逐行显示该模式的说明与代价，并与配置 `[General]` 中的 `takeover-mode` 双向同步。

| 模式 | UI 名称 | 路由范围 | 系统代理 | 说明 |
|---|---|---|---|---|
| `full`（默认） | 全局接管 | **标准默认路由** `0.0.0.0/0` + L3 隧道精细网段 + 假 IP 段 | 关 | 全部流量进隧道 |
| `proxyFirst` | 系统代理优先 | 同上 | **开** | 在 TUN 全接管之上叠加系统代理，省一层转发，UA 规则可用 |
| `standard` | 按需接管 | 引擎声明的网段 + 规则隧道网段 + 假 IP 段 | 关 | 不把隧道设为默认路由 |

### 为什么 `full` 使用标准默认路由 `0.0.0.0/0` 而不是 `0/1` + `128/1`

`PacketDispatcher.buildSettings(takeover:)` 在 `installsDefaultRoute` 为 `true` 时使用 `NEIPv4Route.default()`（`0.0.0.0/0`），而不是 `0/1` + `128/1` 分割路由：

macOS 只有在 `utun` 声明标准默认路由 `0.0.0.0/0` 时，才会把物理网卡（`en0`）的原默认路由降级为 scoped 路由（`UGScIg en0`）；若改为 `0/1` + `128/1`，`en0` 只保留 unscoped default（`UGScg`），导致所有绑定物理网卡（`IP_BOUND_IF = en0`）的直连与外联 socket 查表返回 `not in table`（`ENETUNREACH`）。

同时，L3 隧道（WireGuard / Tailscale 等）的精细网段与规则网段也会显式加入 `includedRoutes`，确保按最长前缀匹配优先于 `excludedRoutes` 里更宽泛的 `/8`、`/16` 私网段；假 IP 段 `198.18.0.0/16` 在所有模式下都会显式加入 `includedRoutes`。

### `full` 的排除列表：只排除「隧道里到不了的对端」

全接管下漏掉任何一个必须直连的目标，NE 自己的出站就会被自己的 utun 吸回去，
表现为整机断网。但**不能笼统排除私有地址空间**——SDP 是自描述的，企业内网就在
`10.240.0.0/12`、`172.30.0.0/16` 里，排掉会把企业资源一起挤出隧道。

因此排除项包括：

- `PhysicalPath.allLocalSubnets()`：**本机当前活跃的物理局域网网段**（含主网卡与次级网卡）
- `169.254.0.0/16`、`224.0.0.0/4`、`255.255.255.255/32`：链路本地、组播、广播（`fullTakeoverExcludes`）
- 引擎声明的 `excludeRoutes` 与用户配置的 `tun-excluded-routes`（同时保护 `claimedTunnelCIDRs` 不被覆盖，并过滤 `127.0.0.1`）

### 配置兼容

- **运行时配置（`ne-config.json`）**：键名为 `takeoverMode`（字符串）。旧版本只有布尔 `proxyTakeover`，`true` 迁移为 `proxyFirst`，`false` 与缺省回退 `full`（TUN 模式）。
- **静态配置（`[General]`）**：自有键名为 `takeover-mode`（`full` / `proxyFirst` / `standard`）。未显式声明 `takeover-mode` 时，自动兼容映射 Surge 的 `compatibility-mode`（`0`/`3`/`5` → `full`，`1`/`2`/`4` → `proxyFirst`）。

`networkFingerprint` 必须包含**模式本身**而不是「是否下发系统代理」：`standard`
与 `full` 都不下发系统代理，但路由完全不同，只比对布尔会把两者当成没变化、
导致切换不生效。

## 本地代理监听范围

`LocalProxyServer` 只绑定回环地址：

- HTTP：`127.0.0.1:11096`
- HTTP：`[::1]:11096`
- SOCKS5：`127.0.0.1:11095`（无认证）

不提供 LAN 监听，也不提供对外的 SOCKS5 端口。连接建立后还会再检查来源是否为回环，防止系统/API 把 socket 绑到通配地址时变成开放代理。最大并发 macOS 1024 / iOS 256，头部读取 10 秒超时。

**这两个端口是「本机接入点」，不是「把分流外包出去」的接口。** 它们复用
`RuleEngine` 做与 TUN 路径相同的判定（`openUpstream` → `matchedRule`）。
存在意义只有两个：让只认显式代理、不认系统代理的程序能进来；以及在没有
TUN 的条件下单独验证分流结果。

**仍然存在的差异**：

- 本地代理的 `.stream` 出站只走原生 `DialerRegistry`。没有原生实现时直接
  返回 502，不再有 mihomo/Go 回退；SOCKS5 UDP ASSOCIATE 仍只支持有原生
  `udpTransport` 的节点。
- 命中 WG / Tailscale / MASQUE / OpenVPN 等 L3 引擎的目标会返回 403（`needsTunnel`）。
  `NEProxySettings.exceptionList` 只加了 `skipProxy` 的域名，没有引擎 CIDR，
  所以这些目标不会自动回落到 TUN。
- 域名请求的 `MatchContext`：TCP 在规则含 `IP-CIDR` / `GEOIP` 时会按需通过
  物理上游解析一次真实 IP（60 秒缓存，见 `DnsProxy.resolveDirectIPv4`）；
  SOCKS5 UDP ASSOCIATE 仍不解析，只能按 IP 字面量命中。TUN 路径则用假 IP
  反查的真实地址。

**端口是硬编码的**（`LocalProxyServer.port` / `.socksPort`），主 App 配置里的
`listen` / `http_listen` 字段当前不被消费——改它们不会生效。若要变成可配，
必须同时改 NE 侧读取方式（从共享配置取端口），否则只会误导。

### proxyFirst + L3 目标的决定：明确 403，不做 PAC / 不做流式兜底

`proxyFirst` 下系统代理只覆盖「显式走代理」的程序，而大部分 L3 隧道
（Tailscale / ZeroTier / EasyTier / OpenVPN / MASQUE-CONNECT-IP）没有流式
拨号接口——一条 `connect(host, port)` 无法表达「把包塞进某条隧道」。
**WireGuard 是例外**：它在自己的 device 上挂了 gVisor netstack（见
`docs/L3-DIALSTREAM.md`），`LocalProxyServer` 会按节点名找到自定义 dialer，
可以走系统代理 / MITM / dialer-proxy 链。规则命中这些
引擎时，`LocalProxyServer` 抛 `needsTunnel`：

- HTTP(S)：回 `403 Forbidden`；SOCKS5：`REP=0x02`（connection not allowed by
  ruleset）。与规则 `REJECT` 同一个语义分支，**不伪装成 502**，避免客户端把
  「不接管」当成上游抖动反复重试。
- **不**生成 PAC 去把这批目标改成 DIRECT：PAC 只能表达「直连 / 走代理」，无法
  表达「进某条 L3 隧道」，写 DIRECT 等于绕过用户规则把内网流量送出去。
- **不**做流式兜底：L3 引擎没有 `ProxyStream`，强行直连是更危险的行为。

这些目标继续由 TUN 路径处理（`NEProxySettings.exceptionList` 只排除
`skipProxy` 域名，不排除引擎 CIDR，所以系统代理不会吞掉它们；它们本就不经过
HTTP/SOCKS 入口时需要 TUN 负责）。映射逻辑集中在
`LocalProxyServer.httpStatus(for:)` / `socks5Reply(for:)`，回归断言在
`scripts/run-local-socks-udp-selftest.sh`（REJECT / needsTunnel / 拨号失败
三条分支的 403/502 与 0x02/0x04）。

## macOS 系统代理的 per-service 残留

当前版本不再把代理写进 `NETunnelProviderProtocol.proxySettings`，而是在 provider 运行时通过 `NEPacketTunnelNetworkSettings.proxySettings` 下发/撤销。

- `scutil --proxy` 表示**当前会话生效值**，是判断“现在是否接管”的依据。
- `networksetup -getwebproxy <service>` 读的是系统服务配置，可能保留历史值，**不能**据此判断当前是否生效。
- macOS 在同一个 tunnel session 内不会撤销已生效的代理：关闭接管需要 stop/start 隧道一次；App 已实现该重启并用 token 防止用户随后断开时被自动拉起。
- `exceptionList` 只接受域名后缀；IP/CIDR 排除属于 TUN 的 `excludedRoutes`，两者不能混用。


## 参考 mihomo 实现（仅作协议参考，不再链接）

遇到协议/拨号/DNS 瓶颈时，先读本机 mihomo 源码；mihomo 已从产物中移除，
这里只用于理解线上格式：

```text
~/go/pkg/mod/github.com/metacubex/mihomo@v1.19.34
```

依赖小、协议清晰的模块优先按源码用 Swift 实现；依赖大或语义复杂的模块明确记录为未实现，不硬复刻。详细原则见 `docs/MIHOMO-REFERENCE.md`。

隧道形态、TCP 栈、UDP 平面与 MITM 的工程取舍，另见 `docs/ANYWHERE-REFERENCE.md`
（同样是 GPLv3：可读实现思路，但不能复制代码或表达）。MITM/HTTP 处理的具体设计见
[MITM.md](MITM.md)（设计稿，尚未实现）。

代理数据面改造计划（对标 Surge / mihomo / sing-box）见 [PROXY-ARCH-REMEDIATION.md](PROXY-ARCH-REMEDIATION.md)。

二期架构优化与 EasyTier 进阶改造计划（ET5–ET9 / P1–P4）见 [ROADMAP-PHASE2-REMEDIATION.md](ROADMAP-PHASE2-REMEDIATION.md)。
