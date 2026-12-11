# MITM 与 HTTP 处理：实现设计

> **状态：已实现。** 本文记录设计依据与实现现状，内容与代码不一致时以代码为准并同步更新本文。
> 本文定义 NE 内新增的 MITM/HTTP 子系统，以及围绕它的最近请求、抓包、
> HTTP 重写、`USER-AGENT` / `URL-REGEX` 规则。
>
> 进程边界和常驻约束仍以 [ARCHITECTURE.md](ARCHITECTURE.md) 为准：本文不改变
> “NE 是唯一常驻进程，主 App 只是配置界面”。本文只回答 NE 内部怎么加这一层。
>
> Anywhere 是 GPLv3。可以阅读它的实现来理解行为与取舍，但**不要复制代码、
> 常量表、ASN.1 编码顺序、类名/注释/文件结构**；本文引用它只做规模与坑位对照。

阅读顺序：0–4 是设计与不变式；5–9 是模块、数据、功能、配置与 UI；
10–15 是安全、性能、阶段、测试与开放问题。

---

## 0. 结论摘要

这不是“加一个 MITM 开关”，而是新增一个 **TLS 终结 + HTTP 事务处理** 子系统，
并把 TUN 和本地代理两个入口都改成它的 ingress。

五条不变式：

1. **两个入口，一个引擎。** TUN（hev）和 `LocalProxyServer`（11095/11096）
   都只产出“字节流 + 目标 host:port”，MITM/TLS/HTTP 只实现一份。
2. **先读 ClientHello，再决定 MITM，字节不能丢。** 决策前不能把客户端字节
   消费掉；决定透传就原样重放，决定 MITM 就喂给 TLS 服务端。
3. **连接默认 + 请求覆盖。** 外层规则决定默认出口，MITM host list 决定是否
   解密；HTTP 规则在请求级覆盖出口或阻断，改写走独立的 rewrite 规则。
   `pinnedFlows` 只钉默认，不钉每个请求。
4. **解析范围、解密范围、记录范围是三件事。** HTTP 引擎范围由明文/force
   host 决定；HTTPS 解密由 MITM host list 决定；最近请求和抓包会话由各自的
   filter 决定。抓包开关不是“请求级开关”。
5. **上游证书必须校验。** `skip-server-cert-verify` 是本机 UI 的显式开关
   （默认关闭），profile 不得设置该开关，也不得因为 MITM 失败静默降级成
   不安全连接。

首期范围：

- TLS over TCP；HTTP/1.1；MITM host list；命中 host 的 QUIC 阻断；请求级最近
  列表（头 + 状态 + 耗时）；`USER-AGENT` / `URL-REGEX` 规则；CA 安装与信任状态；
  per-host bypass。
- HTTP/2、抓包会话、body、重写、pcap 分阶段加入。

明确不做（首期）：

- HTTP/3 / QUIC MITM、脚本、浏览器扩展级的 cosmetic 去广告、按进程归因、
  iOS、破解 certificate pinning、把 L3 隧道（WG/TS）变成流式出口、
  SOCKS5 入口上的 UA/URL 规则。

---

## 1. 术语与三种“抓包”

“抓包”在本项目里必须区分成三件事，否则 UI、配置和数据模型会互相打架。

| 名称 | 是什么 | 需要 MITM | 生命周期 | 典型用途 |
|---|---|---|---|---|
| **最近请求**（recent） | 内存里的滚动列表：连接 + HTTP 事务；默认不存 body | HTTPS 需要 | 进程内，容量有限 | 看“刚才谁去了哪、为什么走了这个节点” |
| **HTTP 抓包会话**（capture session） | 落盘的请求/响应、头、可选 body；有过滤和限额 | HTTPS 需要 | 用户显式开始/结束，或到限额 | 调试、导出 HAR、复现问题 |
| **数据包捕获**（pcap） | TUN 上的原始 IP 包，pcapng | 不需要 | 用户显式开始/结束；4 MiB 缓冲 / 256 MiB 文件上限 | 看 QUIC/UDP、TLS 握手、非 HTTP 流量 |
| **连接列表** | TCP/UDP 五元组级别的记录 | 不需要 | 同最近请求 | 看 host、策略、规则、流量、时长 |

对应到 Surge：`Requests` 是“最近请求”，`HTTP Capture` 是“抓包会话”，
pcap 是另一条能力。Surge 的 capture 会在会话期间把 MITM override 列表里的
host 也解密，所以看起来“抓包一开就全是请求级”；实际解密范围和记录范围是
两个维度。([HTTP Capture](https://manual.nssurge.com/tools/http-capture.html))

---

## 2. 现状与可复用

### 2.1 现有链路

```text
TUN → PacketDispatcher（fake-IP / 规则 / pinnedFlows）
    → hev/lwIP 重组 TCP
    → 内部 SOCKS5 + socketpair
    → StreamProxyEngine（按连接拨号）
    → NativeRelay / DirectEgress / DialerRegistry

LocalProxyServer（NE 内，127.0.0.1:11096 / 11095）
    → HTTP 头 / CONNECT / SOCKS5
    → 复用 RuleEngine
    → 直接 relay 或拨号
```

关键事实：

- `StreamProxyEngine` 已经有 hev 的用户态 TCP 栈，且会在目标为 IP 字面量时
  peek 首段数据嗅探 SNI/Host（[StreamProxyEngine.swift:855](../ne/Merged/Core/StreamProxyEngine.swift#L855)）。
- 分流是**连接级**的：`pinnedFlows` 把首包规则结果钉在五元组上
  （[PacketDispatcher.swift:27](../ne/Merged/Core/PacketDispatcher.swift#L27)）。
- `RequestLog` 按连接记录（[RequestLog.swift:14](../ne/Merged/Net/RequestLog.swift#L14)），
  `RequestsPane` 按连接展示（[RequestsPane.swift:3](../macapp/RequestsPane.swift#L3)）。
- `USER-AGENT` 只在本地 HTTP 代理里判一次（[LocalProxyServer.swift:736](../ne/Merged/Net/LocalProxyServer.swift#L736)），
  TUN 路径的 `RuleEngine` 明确丢弃它（[RuleEngine.swift:511](../ne/Merged/Rule/RuleEngine.swift#L511)）。
- 本地代理的 CONNECT 在返回 200 后只做字节 relay
  （[LocalProxyServer.swift:222](../ne/Merged/Net/LocalProxyServer.swift#L222)）。

### 2.2 可以直接复用

| 能力 | 位置 | 复用方式 |
|---|---|---|
| 用户态 TCP 重组 | hev / lwIP（`StreamProxyEngine`） | 保持，MITM 接在 TCP 流之后 |
| 出站拨号 | `DialerRegistry` / `DirectEgress` / `ProxyStream` | 按请求拨号；L3 目标除外 |
| 字节流桥接 | `NativeRelay`、socketpair 模式 | TLS 通道的 fd 桥接 |
| BoringSSL + X509 | `Vendor/SDPTransport`、`HTTP2TLS.mm` | 拆出 TLS 会话/服务端；CA 签发 |
| HTTP/2 HPACK | `HTTP2Client.swift` 的 `HPACKDecoder` / `HPACKEncoder` | 抽共享；补服务端帧状态机 |
| ClientHello 解析 | `ProtocolSniffer.tlsSNI` | 扩展成 SNI/ALPN/ECH 完整解析 |
| 规则解析 | `ProfileRule.parse` | 增加 `URL-REGEX`；HTTP 规则单独编译 |
| 连接记录/UI | `RequestLog`、`RequestsPane` | 保留连接层；新增事务层 |
| 配置/热更新 | `Profile`、`MergedProvider` | 增加 MITM/capture/rewrite 配置 |
| 自检工具 | `Tools/*SelfTest` | 新增 MITM/HTTP/证书自检 |

### 2.3 缺口

- 没有 CA、leaf 证书生成和信任管理。
- 没有 TLS 服务端；`HTTP2TLS.mm` 只有“TCP 连接 + 客户端 TLS”。
- 没有 HTTP/1.1 服务端 codec；`HTTP2Client` 是客户端，不能直接当服务端。
- 没有连接级 → 请求级的数据模型。
- 没有抓包存储、过滤器、HAR 导出和请求详情 UI。
- 没有 `URL-REGEX` 规则、HTTP 重写、Map Local、抓包会话。

### 2.4 规模参照

Anywhere 的 `MITM/` 是 16,178 行，占它 NE 的 69.6%，覆盖 TLS 终结、
h1/h2 重写和 JS 脚本（[ANYWHERE-REFERENCE.md:38](ANYWHERE-REFERENCE.md#L38)）。
这还不含本项目的抓包 UI、存储、规则编辑器和进程归因。**它不是一个迭代能完成的
功能点，而是一个子系统。**

---

## 3. 总体架构

```text
TUN (hev) ── StreamProxyEngine ──┐
                                 ├─ IngressStream
LocalProxy (CONNECT / HTTP) ─────┘   （bytes + host:port + source）
                                        ↓
                          ClientHello 解析（SNI / ALPN / ECH）
                                        ↓
                          MITM 决策（host list / 端口 / bypass）
                             ├─ 否 → 原透传（replay + relay）
                             └─ 是 → TLS 服务端（BoringSSL，按 SNI 选证书）
                                        ↓
                                  HTTP 引擎（h1 / h2）
                                        ↓
                  capture → filter → map local → rewrite → egress
                                        ↓
                  上游：TLS 客户端 + DialerRegistry / DirectEgress
                                        ↓
                          响应：capture → rewrite → 客户端
```

### 3.1 IngressStream

新增一个统一入口抽象，避免 TUN 和本地代理各写一套：

```text
IngressStream
  read(max:) / write(data) / close()
  onReadable / onWritable / onClose
  target: host, port, realIP?
  source: localAddress
  meta: isTLS?, initialBytes?
```

- TUN 侧：`StreamProxyEngine` 已有的 fd（hev socketpair）适配。
- 本地代理侧：`NWConnection` 适配；CONNECT 返回 200 后把流交给同一个引擎。
- 明文 HTTP：跳过 TLS，直接进 HTTP 引擎。
- 非 HTTP / raw TCP：走现有 relay，不经过 HTTP 引擎。

### 3.2 决策点

决策必须在**消费 ClientHello 之前**完成，且要允许两种结局：

1. **透传**：把缓存的 ClientHello 原样写给上游，然后双向 relay。
2. **接管**：把缓存的 ClientHello 注入 TLS 服务端的输入，开始 `SSL_accept`。

不能用 `NWConnection` 先做 TLS：一旦它发了 ServerHello，就回不到透传。
也不要在决策前把字节读丢；`ClientHello` 可能跨 TCP 段、跨 TLS record。

### 3.3 上游

MITM 之后，每条 HTTP 事务都要能回答“这条请求走哪个出口”：

- DIRECT：`DirectEgress.dial(realIP)`，TLS 的 SNI 仍用原始 host。
- 流式代理：`DialerRegistry` 拿 `ProxyStream`，在其上跑 TLS 客户端。
- L3 隧道（WG/TS/ZeroTier/OpenVPN 等）：没有流接口。**MITM 不接这类连接**，
  在连接级 bypass；不要在请求级假装能塞回去。

---

## 4. 关键设计决策

### 4.1 两个入口，一个引擎

不要在 `LocalProxyServer` 里再写一套 MITM。否则会出现：

- TUN 路径支持的重写，走系统代理的浏览器不支持；
- 两套 TLS/证书缓存/抓包，行为不一致；
- 同一个站点在“代理接管”开关前后表现不同。

正确形态：`StreamProxyEngine` 和 `LocalProxyServer` 都只做 ingress，后面接同一个
`HTTPEngine`。系统代理从此只是一个可选入口，不再是功能入口。

### 4.2 TLS 用 BoringSSL，不用 `NWConnection`

两个硬原因：

1. **per-SNI 动态证书**：MITM 服务端要在 ClientHello 后按域名选/签证书。
   `NWListener` 的 TLS 只接受一个 `sec_identity`，没有现成的 per-SNI 证书回调。
2. **TLS over proxy stream**：上游可能是 `ProxyStream`，不是 TCP socket。
   `NWConnection` 的 TLS 只能跑在它自己建立的 TCP 上。

实现路径：

- 拆分 `HTTP2TLS.mm`：现在的“TCP 连接 + TLS 握手”拆成 `TLSConnection` 和
  `TLSSession`。
- 新增 `TLSServer`：`SSL_CTX_new(TLS_server_method())` + SNI 回调 + ALPN 回调。
- 新增 `TLSClient`：`TLS_client_method()` + SNI/ALPN + 真实证书校验。
- 首期用 **socketpair + fd** 把任意流桥到 BoringSSL：与现有 hev 桥一致，
  实现快；代价是多一次拷贝和 fd。性能不够再换自定义 BIO。

`HTTP2TLS.mm` 现在是阻塞握手（全局队列 + 超时）。服务端要加并发上限或改成
非阻塞握手，不能所有连接堵在一个队列。

### 4.3 连接默认 + 请求覆盖

```text
连接建立
  → 外层 RuleEngine：默认出口
  → MITMCoordinator：host list / bypass → 是否 MITM
  → 请求到达
    → HTTPRuleEngine：命中则覆盖出口 / 阻断
    → 未命中则用连接默认
```

- 外层规则决定**默认出口**；MITM host list 决定**是否解密**。两者独立：
  一条 DIRECT 的 HTTPS 连接仍然可以被 MITM，只要有 URL/UA 规则要看。
- REJECT 在连接层直接结束，不进入 MITM。
- `pinnedFlows` 只钉“默认出口”；HTTP 规则可以覆盖它。
- HTTP 规则不能把一条已经透传的连接变成 MITM。
- `FINAL` 只属于外层规则；HTTP 规则没有 FINAL。
- 请求级出口只支持 DIRECT / 流式 dialer / REJECT；L3 目标在连接级 bypass。
- 请求改写由 rewrite 规则处理，不是 HTTP 路由规则的一部分。

### 4.4 MITM 范围

- 用 Surge 风格的 host list：`*`、`?`、`-` 排除；bare host 默认 443；
  `host:port` 或 `:0` 指定端口。
- 下游 ALPN 支持 `h2` 与 `http/1.1`（服务端偏好按客户端顺序选）：h2 走
  `HTTP2MITM`，h1 走 `HTTP1Engine`。上游仍是 HTTP/1.1，每个 h2 stream 翻译
  成一次独立的单事务请求——规则、改写、抓包因此只有一套实现。
- h2 上游多路复用、trailers、优先级、服务端推送都不做（见 7.8）。
- 对 MITM 命中的 host **阻断 QUIC**（Surge 的 `auto-quic-block` 默认行为），
  否则浏览器走 HTTP/3 绕过。可以在 UDP 平面按 SNI/端口丢，或封这些 host 的
  UDP 443。QUIC 用 ECH 或没有 SNI 时只能按 IP/端口策略，不能保证只影响目标 host。
- ECH：DNS 层已处理。解密名单内的域名，HTTPS(65) 查询直接回 NODATA——
  客户端拿不到 ECHConfig 就不会用 ECH，TLS 的 SNI 保持明文。其它 SvcParam
  （h3 提示等）一并丢掉，MITM 本来就会阻断 QUIC。名单外的域名不受影响。
  解密名单内的域名同时 AAAA 回 NODATA、A 查询分配假 IP（规则判定为
  REJECT 时除外），使 IPv6 优先栈回落到进隧道的 IPv4 路径，数据面再以
  域名复核规则决定出口；纯 IPv6、无 A 记录的名单域名会因此无地址可用。
  已经在 DNS 缓存里的旧 ECHConfig 仍会让首次连接走 bypass；`decideInterception`
  的 ECH 透传分支保留，作为兜底。
- mTLS / 客户端证书：无法代理，bypass。
- certificate pinning：握手会失败；per-host bypass，并记录“疑似 pinning”提示。
- L3 引擎：连接级 bypass，不 MITM。

### 4.5 解析 / 解密 / 记录三分离

| 范围 | 由什么决定 | 影响 |
|---|---|---|
| HTTP 引擎范围 | 明文 HTTP 自动；`force-http-engine-hosts`；`always-raw-tcp-hosts` | 能不能解析成请求 |
| MITM 范围 | `[MITM] hostname` / capture override | HTTPS 能不能解密成请求 |
| 记录范围 | in-memory / on-disk capture filter | 哪些请求被保留/落盘 |

抓包 filter 不决定解密；MITM host list 不决定记录。UI 必须分别展示。

`force-http-engine-hosts` / `always-raw-tcp-hosts` 是本项目要新增的配置名，
语义对齐 Surge，不是现有字段。

### 4.6 安全底线

- 上游证书必须校验；`skip-server-cert-verify` 仅本机 UI 可显式开启（默认关闭），profile 不可设置。
- CA 私钥进 Keychain（NE 自动生成的 CA；显式 `ca-key-path` 时由用户自行管理文件）；不写日志、不进网络、不导出。证书 PEM 是公开材料，留在共享容器里供用户安装信任。主 App 侧的 `ca-p12`/`ca-passphrase` 与门服务证书私钥只存主 App Keychain，不写入 profile 导出文本。
- 抓包 body 默认关闭；开启后脱敏、截断、限容量。
- CA 未信任时 MITM 关闭并暴露状态，不能假装工作。
- rewrite/filter 规则加载时校验；非法正则不能静默跳过。

### 4.7 性能底线

- 数据面只做流式转发；body 只在需要改写/抓包时缓冲，且有上限。
- capture 是旁路：队列满时丢记录，不阻塞数据面。
- 证书按 host 缓存；leaf key 复用；会话复用（TLS ticket / 上游连接池）后置。
- MITM 按 host list 懒开启；不是全量解密。

---

## 5. 模块与文件

### 5.1 新增

```text
ne/MITM/
  MITMCoordinator.swift       MITM 总开关、host list、bypass、QUIC 阻断、状态
  CertificateAuthority.swift  CA 生成/加载/签发/信任检查/轮换
  ClientHello.swift           SNI / ALPN / ECH / 版本解析（不消费字节）  ✅ 已有
  MITMHostList.swift          解密范围：Surge host list 语义、顺序敏感  ✅ 已有
  TLSSession.swift            BoringSSL 会话（client/server 共用封装）
  TLSServer.swift             TLS 服务端：SNI 选证书、ALPN、handshake
  TLSClient.swift             TLS 客户端：SNI/ALPN、系统根校验
  TLSChannel.swift            TLS over fd/stream、socketpair 桥

ne/HTTP/
  HTTP1Head.swift             h1 请求头解析/序列化（不碰 body）         ✅ 已有
  HTTP1Codec.swift            h1 响应头 + body 分帧（下一步）
  HTTP2Codec.swift            h2 帧、HPACK、流控、stream 状态
  HTTPTransaction.swift       请求/响应事务模型
  HTTPEngine.swift            每连接 h1/h2 循环 + pipeline
  UpstreamPool.swift          按 (policy, host, port, ALPN) 复用上游连接

ne/Pipeline/
  CaptureSink.swift           只读事件 → TransactionStore
  HTTPFilter.swift            host/URL/header/status 阻断
  HTTPRewrite.swift           URL/header/body/Map Local
  EgressResolver.swift        请求级出口解析

ne/Capture/
  TransactionStore.swift      最近请求（内存 ring）
  CaptureSession.swift        磁盘会话、限额、过滤、生命周期
  BodyStore.swift             body 落盘、截断、脱敏
  HARExport.swift             HAR 1.2 导出

ne/Merged/Rule/               （复用现有规则目录，不新开 ne/Rules）
  WildcardMatch.swift         通配符匹配，UA/host list/域名共用            ✅ 已有
  HTTPRuleEngine.swift        USER-AGENT / URL-REGEX 编译与匹配           ✅ 已有
  FilterList.swift            域名/URL 过滤列表（ABP 子集）
  RewriteRule.swift           重写规则编译与匹配
```

`METHOD` / `HEADER` 规则暂不做：先用 UA + URL 覆盖实际需求，避免规则种类先于
事务层铺开。

首期只落 `MITM/`、`HTTP/` 的 h1 部分、`Capture` 的最近请求、`Rules` 的
UA/URL-REGEX；h2、会话、重写按阶段加。

现有 `HPACKEncoder` 只做静态表 + literal，合法但编码体积大；首期可接受，
需要时再补 Huffman/动态表。`HPACKDecoder` 已支持动态表和 Huffman 解码，可以复用。

### 5.2 已完成（P0 纯逻辑）

| 文件 | 内容 | 验证 |
|---|---|---|
| `ne/MITM/ClientHello.swift` | SNI/ALPN/ECH/版本解析，支持跨 TCP 段与跨 TLS record，越界不崩 | `Tools/MITMSelfTest.swift`，并用真实 OpenSSL ClientHello（1572 字节）手测 |
| `ne/MITM/MITMHostList.swift` | Surge host list：`-` 排除、`*`/`?`、裸主机默认 443、`:0`、顺序敏感 | 同上 |
| `ne/HTTP/HTTP1Head.swift` | 请求行 + 头解析、大小写不敏感查找、`fullURL` 还原、序列化 | 同上 |
| `ne/Merged/Rule/WildcardMatch.swift` | 一份通配符实现，替换三处各自为政的版本 | 同上 |
| `ne/Merged/Rule/HTTPRuleEngine.swift` | `USER-AGENT` / `URL-REGEX` 编译与匹配，正则含逗号、非法正则报错 | 同上 |
| `ne/MITM/MITMTLSServer.h/.mm` | CA 生成、per-SNI 叶子证书签发、TLS 1.2+ 握手、ALPN 只给 h1.1、非阻塞读写 | `Tools/MITMTLSSelfTest.swift`，Python/OpenSSL 作独立校验方 |
| `ne/MITM/MITMTLSStream.swift` | TLS 连接 → `HTTP1Engine.Stream` 适配（非阻塞 + poll + 锁外等待） | `Tools/MITMProxySelfTest.swift` |
| `ne/HTTP/HTTP1Engine.swift` | 单事务 HTTP/1.1 转发：读头 → 规则 → 拨上游 → 读响应头 → 双向搬运 | 同上（端到端 8 项） |
| `ne/HTTP/HTTP1Head.swift` 的响应部分 | 状态行/头解析、Content-Type、Content-Length、chunked 识别 | `run-mitm-selftest.sh`（76 项） |
| `ne/HTTP/HTTPTransaction.swift` | 事务模型：请求/响应快照、TTFB、耗时、字节、规则与备注 | 同上 |
| `ne/Capture/TransactionStore.swift` | 最近事务环形缓冲（O(1) 淘汰）、id 更新、快照转 state.json | 同上 |
| `ne/Capture/CaptureFilter.swift` | 记录范围：关键词/通配符/方法/状态、Apple 与崩溃上报噪声过滤 | 同上 |
| `ne/Capture/CaptureSession.swift` | 磁盘抓包会话：目录布局、meta.json、时间/条数/大小限额、过滤计数 | 同上（含注入时钟的时间限额） |
| `ne/Capture/HARExport.swift` | HAR 1.2 导出：URL/状态/耗时/TTFB/自定义 `_rule` `_policy` 字段 | 同上（导出后重新解析校验） |
| `ne/Capture/BodyStore.swift` | body 落盘：单条/会话限额、超限截断、文本判定、重启恢复已用量、保留期清理 | 同上 + 端到端自检（真实响应 body 回读） |
| `ne/Capture/HeaderStore.swift` | 头存储与脱敏：默认关闭、默认对 Authorization/Cookie/Set-Cookie 等替换为 `***`、超限整侧不存 | 同上 + 端到端自检（真实凭证头脱敏，导出无明文） |
| `ne/MITM/MITMInterceptor.swift` | 数据路径：客户端 TLS → HTTP 引擎 → 上游 TLS（BoringTLS）→ 源站；`ProxyStream` → 引擎闭包流适配 | `run-mitm-datapath-selftest.sh`（11 项，两段真实 TLS） |
| `ne/MITM/MITMRuntime.swift` | 运行时组装：解析三段配置、读 PEM 形式的 CA、创建 TLS 服务端与抓包存储；失败降级为关闭并把原因写进 state.json | 全量 SDPNE 源码 `-typecheck`（见下） |
| `MITMRuntime.decideInterception` | `MSG_PEEK` 读 ClientHello 后裁决：只支持 h2 / 带 ECH / 无 SNI / SNI 不在名单 / 非 TLS / 无首包，全部**透传且不消费字节** | `run-mitm-datapath-selftest.sh`（裁决 14 项） |
| 抓包会话接线 | 运行时按 `capture` 配置开会话目录（先清过期会话）、body/头 store 建在会话目录下；事务收尾后整条记录交给 `CaptureRecorder` | datapath 自检通过 `CaptureReader` 读回记录/body/头/meta.json |
| 上游信任根 | `mitm.upstream-ca-path`：显式信任自签/内网上游的根（链校验与主机名校验照常），**不提供 skip-verify**；`BoringTLSOptions.rootCADER` + `MITMTLSCertificateDERFromPEM` | datapath 50 项（含自签源站直连握手）；VM 端到端 |
| CA 自举 | NE 在 `mitm.enabled` 且没有显式 CA 路径时自动生成 CA：证书 PEM 落共享容器，私钥进 NE 自己的 Keychain（不落盘）；旧版本的 `ca-key.pem` 首次启动迁入 Keychain 并删除；半边缺失时整对重生成 | datapath 自检 12 项（生成/复用/Keychain/迁移/重生成） |
| 证书安装引导 | 主 App `MITMCA`：读共享容器的证书、查用户信任域、`security add-trusted-cert` 安装/移除；设置页有状态与按钮 | `xcodebuild` 通过（SDP + SDPNE） |
| 抓包页 | 主 App `CapturePane`：会话选择、记录列表、详情（头/body/规则/耗时）、打开目录、导出 HAR；设置页入口 | `xcodebuild` 通过；HAR 导出走读侧 API，datapath 自检断言导出行数与 body |
| 改写规则配置 | 设置页 JSON 编辑器 → `MITMSettings.parseRewrites()` 校验（JSON 结构 + 正则合法性）→ 写 `ne-config.json` 的 `rewrite` | 构建通过；解析失败不下发、界面报错 |
| 系统代理入口 | `LocalProxyServer` 的 CONNECT 在回 200 后用 socketpair 把 `NWConnection` 桥到 fd，复用同一套裁决与拦截器；透传时字节不丢 | `run-mitm-bridge-selftest.sh`（9 项：双向搬运 / peek 不消费 / 适配层保序） |
| 开关与名单 | `MITMSettings`（UserDefaults）→ `MergedTunnel` 写 `ne-config.json` 的 `mitm` / `capture` 段；设置页可开关、编辑解密名单、开抓包 | 构建通过；NE 侧 `MITMConfig` 解析已有 150 项自检覆盖 |
| 请求级换出口 | URL/UA 规则命中的策略传上游工厂：`DIRECT` 强制直连，代理名按 `DialerRegistry` / `openUpstream` 解析；解析不到回退连接默认并记日志 | datapath 自检：规则 `DIRECT` 传到工厂的断言 |
| 改写执行 | `Map Local → URL 改写 → 请求头改写 → 请求体替换` 在建连前执行；响应头改写重编码响应头；`Name:`（空值）删除指定请求/响应头；请求/响应体替换在长度已知、≤4MB、未压缩时生效（否则流式透传并记日志）；`Expect: 100-continue` 由引擎先回 100 再读 body；事务记录反映改写后的实际目标 | datapath 自检：源站回显改写后的路径/请求头、客户端看到改写的响应头、删头后源站/客户端均看不到、请求/响应体替换后 Content-Length 同步、Expect 100、Map Local 不建上游连接 |
| CA 与私钥匹配校验 | `MITMTLSCreateServerFromPEM` 用 `X509_check_private_key` 拒绝错配的 CA（否则要等第一次握手才发现） | 自检运行时可用性断言 |
| `StreamProxyEngine` 接入 | `handleSocks` 在「回 SOCKS 成功之后、任何拨号之前」判定 MITM；命中则由拦截器接管，上游走 `DirectEgress` 或原生拨号器 | VM 端到端 59 项通过（真实工程 xcodebuild + 起隧道，见下文）；真机（非 VM）待验证 |
| `MergedProvider` 接入 | 启动与热更新各创建一次 `MITMRuntime` 并注入共享流式引擎；state.json 增加 `mitm` 状态（active / transactions / issues） | 同上 |
| `ne/Capture/CaptureReader.swift` | 读侧：按记录读回头/body 详情，供会话浏览与 HAR 导出；坏文件跳过不拖垮整表 | 同上（写入→读回→导出闭环） |
| `ne/MITM/MITMConfig.swift` | `mitm` 配置解析与校验：host list、h2、QUIC 阻断、capture override；空 hostname / 非法条目 / 类型错误全部报出 | `run-mitm-selftest.sh`（配置解析 20 项） |
| `ne/Capture/CaptureConfig.swift` | `capture` 配置：filter/limits/bodies/headers/retention；交叉校验矛盾限额 | 同上 |
| `ne/Pipeline/RewriteConfig.swift` | `rewrite` 规则解析与编译：id 唯一、正则预编译、host 匹配、与 MITM 名单的「不可达」检查 | 同上 |

跑法：

```bash
./scripts/run-mitm-selftest.sh         # 150 项纯逻辑断言
./scripts/run-mitm-tls-selftest.sh     # 7 项，真实 TLS 握手 + 证书链校验 + 超时
./scripts/run-mitm-proxy-selftest.sh   # 20 项，端到端 + 规则拒绝 + 事务 + body 落盘 + 头脱敏
./scripts/run-mitm-datapath-selftest.sh  # 11 项，客户端 TLS → MITM → 上游 TLS → 源站
```

端到端自检的链路：`Python 客户端 —HTTPS(本项目 CA)— MITM 代理 —HTTP— Python 源站`。
客户端用 Python 的 OpenSSL 独立验证证书链；代理侧是真实实现；`URL-REGEX`
命中 REJECT 时验证「回 403 且没有建立上游连接」。

两个脚本都用 swiftc/clang++ 直接编译，不启动 VPN、不经过 `project.yml`。
这些文件**还没有加进 NE target**，等接入阶段再登记工程。

数据路径的实测结论（2026-11-21）：

- 两段 TLS 全链路跑通：客户端证书由 MITM CA 签发、上游用 BoringTLS 重新握手，
  事务/body/头全部按预期落到抓包层；
- **`MITMConnection` 的所有权只能有一处**：`MITMTLSStream` 的 deinit 已经负责
  `MITMTLSCloseConnection`，调用方再 defer 关一次就是 double free。ASAN 报
  heap-use-after-free，但无 ASAN 时表现为几十毫秒后的 malloc heap corruption，
  栈已远离现场——新增数据路径时**先跑一遍 ASAN** 比读代码快；
- X509 扩展改为按 RFC 5280 自己拼 DER 再 `d2i_X509_EXTENSION`：所有权明确
  （DER 缓冲归我们，解析出的对象归 `X509_EXTENSION_free`），不依赖
  `X509_EXTENSION_create_by_NID` 未写明的 OCTET STRING 所有权语义。

TLS 桥的实测结论（2026-11-18）：

- BoringSSL 的 `X509V3_EXT_conf_nid`、`sk_GENERAL_NAME_push` **在这个构建里
  没有导出符号**，链接会失败。可用的只有 `X509_add1_ext_i2d` /
  `X509_EXTENSION_create_by_NID`，所以扩展（SAN / basicConstraints /
  keyUsage / EKU / SKI / AKI）是手写 DER 拼的；
- OpenSSL 严格校验要求 **SKI 与 AKI 成对**，只加 AKI 会报
  `Missing Authority Key Identifier`；
- ALPN 列表是「长度前缀」线格式，传裸字符串会导致协商失败；
- 只给 `h2` 的客户端协商出 `h2`，交给 `HTTP2MITM`；两个协议都不给才拒绝；
- 握手与读写已经是**非阻塞 + 事件驱动**：`MITMTLSAcceptStart` /
  `MITMTLSHandshakeStep` / `MITMTLSReadTry` / `MITMTLSWriteTry` 返回
  `OK / WantRead / WantWrite / Closed / Error` 五态，由持有 fd 的一方
  （hev / dispatch source）在就绪时推进，不为每条连接占线程；
  阻塞版 `MITMTLSAccept(…, timeout, …)` 只是内部 poll 驱动的便利包装；
- 已覆盖「客户端连上不发数据」的超时行为：0.8 秒内返回失败，不会挂住。

### 5.3 改造

| 模块 | 改造 |
|---|---|
| `StreamProxyEngine` | 增加“peek ClientHello → 透传或交给 MITM”的分支；拨号延后到请求级；非 MITM 保持原路径 |
| `LocalProxyServer` | CONNECT 200 后把流交给 `HTTPEngine`；HTTP 分支复用 h1 codec；不再自己 dial |
| `PacketDispatcher` | 外层规则和路由保留；`pinnedFlows` 语义改为“连接默认出口”；L3 目标 bypass |
| `RuleEngine` | 继续管连接规则；`USER-AGENT`/`URL-REGEX` 交给 `HTTPRuleEngine`，不再丢弃 |
| `ProtocolSniffer` | 扩展 `ClientHello`：SNI、ALPN、ECH、TLS 版本；给 MITM 决策用 |
| `RequestLog` | 保留连接记录；增加连接↔事务关联；容量按新模型调整 |
| `RequestsPane` | 连接/请求双列表；详情；过滤；导出；抓包会话入口 |
| `Profile` | 增加 `mitm`、`capture`、`rewrite`、HTTP 规则字段与校验 |
| `MergedProvider` | 起 `MITMCoordinator`；CA/配置热更新；状态上报 |
| `HTTP2Client` | 抽出 HPACK/帧共享；h2 服务端另写；上游 h2 后续 |
| `HTTP2TLS.mm` | 拆连接/会话；加服务端；支持 over-stream |
| `project.yml` | 新增文件同步到 NE target；不需要共享 Keychain access group（CA 私钥只由 NE 读写，App 只读证书文件）；验证两个 target 编译 |

### 5.4 依赖方向

```text
MergedProvider / StreamProxyEngine / LocalProxyServer
        ↓
MITMCoordinator → TLSServer/TLSClient → HTTPEngine → Pipeline
        ↓                                   ↓
     CertificateAuthority              TransactionStore / Rules
```

禁止反向依赖：`HTTPEngine` 不直接读 profile；`MITM` 不直接拨号；`Capture` 不反压
数据面。

---

## 6. 数据模型

### 6.1 ConnectionRecord

保留现有连接记录的字段，新增 MITM 状态：

```swift
struct ConnectionRecord {
    let id: UUID
    let host: String
    let port: UInt16
    let remoteAddress: String?
    let localAddress: String?
    let policy: String?
    let rule: String?
    let kind: Kind          // stream / direct / reject / tunnel
    let mitm: MITMState     // passthrough / intercepted / failed / excluded
    let startedAt: Date
    var endedAt: Date?
    var bytesIn: UInt64
    var bytesOut: UInt64
    var error: String?
}
```

`MITMState` 必须如实显示“未解密”，不能给 HTTPS 连接编造 URL。

### 6.2 HTTPTransaction

```swift
struct HTTPTransaction {
    let id: UUID
    let connectionID: UUID
    let streamID: UInt32?       // h2；h1 为 nil
    let sequence: Int           // h1 keep-alive 序号
    let request: HTTPRequest
    var response: HTTPResponse?
    let startedAt: Date
    var firstByteAt: Date?
    var endedAt: Date?
    var policy: String?
    var rule: String?
    var notes: [String]         // rewrite / filter / script 命中记录
    var error: String?
}
```

`HTTPRequest` / `HTTPResponse` 包含 method、scheme、host、path、query、headers、
body 引用、status、contentType、sizes。body 只有抓包或改写需要时才落盘。

### 6.3 CaptureSession

```swift
struct CaptureSession {
    let name: String            // 2026-11-18-221756
    let startedAt: Date
    var endedAt: Date?
    var endReason: EndReason    // stopped / time / count / size
    let filter: CaptureFilter
    let limits: CaptureLimits
    var requestCount: Int
    var bytes: UInt64
}
```

### 6.4 生命周期与字节

- 连接开始 → `ConnectionRecord`；事务开始 → `HTTPTransaction`。
- 响应结束 → 事务结束；连接结束 → 连接结束。
- 字节：连接字节包含 TLS 握手/流控开销；事务字节只算该请求/响应。
  UI 两个都显示，不混。
- 一个连接 0..N 个事务；h1 keep-alive、h2 多 stream 都成立。

### 6.5 传输与持久化

- 最近请求：NE 内存 ring（建议 500 条事务 + 500 条连接），通过
  `state.json` 快照给主 App；沿用现有 2 秒轮询，但控制容量。
- 抓包会话：磁盘目录 + 索引；body 单独文件；主 App 按需读取。
- 不要把每个请求都塞进 2 秒一次的 JSON；会话数据走文件/增量接口。
- 文件权限：目录 `0700`，文件 `0600`；默认保留 7 天，可手动删除。

---

## 7. 功能设计

### 7.1 MITM 与证书

**CA**

- NE 生成 CA（EC P-256）：证书 PEM 写 App Group 供安装，私钥进 NE 自己的
  Keychain（不共享 access group、不落盘；旧版本的 `ca-key.pem` 首次启动迁移）。
- macOS 安装/信任需要用户确认；不静默改系统信任，不做 admin 提权脚本。
- 主 App 负责安装/信任检查，并把 `caTrusted` 写入共享状态；NE 只读自己的
  Keychain 和这个状态，不自行弹窗或改信任设置。App 不读私钥、也不检查私钥
  文件（私钥只在 NE 的 Keychain 里）；证书文件在就允许安装。
- CA 未信任：不启用 MITM，流量按原路径透传，UI 明确提示。实现以 `mitm.ca-trusted` 为准：主 App 按用户信任域检测结果下发，NE 在未信任时 `isActive=false` 并记 issue。
- 轮换：新 CA → 清 leaf 缓存 → 提示用户重新信任 → 删除旧信任。
- 首期 Keychain 软件密钥；Secure Enclave 作为后续加固。

**Leaf**

- 每个 host 一张证书；SAN 为 DNS 或 IP；EKU serverAuth；ECDSA-SHA256。
- 只保留一把 leaf 私钥（按 CA/安装），证书按 host 缓存（LRU）。
  复用一把 key 降低握手 CPU，但泄露会影响所有 host；这是明确的取舍。
  leaf 私钥只存在内存，不落盘；CA 私钥在 NE 的 Keychain。
- 证书链：leaf + CA；有效期 30–365 天；序列号随机。
- host 规范化：小写、去尾点、IDN punycode。

**TLS**

- 最低 TLS 1.2，优先 1.3；ALPN 提供 `h2` + `http/1.1`（客户端偏好决定）。上游
  只提供 `http/1.1`。
- 服务端：SNI 回调选证书；ALPN 回调；握手超时；并发上限。
- 客户端：SNI/ALPN；用系统根 + `SecTrust` 校验证书和 hostname；失败返回 502/关闭。
- 不支持 renegotiation；session ticket 可选；OCSP 不做。
- 客户端证书（mTLS）不代理；bypass。
- 只提供 `h2` 的客户端（gRPC 等）现在会被接管并说 h2；不认识 ALPN 的
  客户端直接透传（不假装能处理）。

**Host list**

```text
-*.apple.com
-*.icloud.com
*.example.com
api.example.com:8443
example.com:0        # 所有端口
*                    # 全部（谨慎）
```

匹配顺序：前面的先命中；`-` 排除。bare host 默认只匹配 443；其他端口必须写
`host:port`（或 `:0`）。TLS 只在 80/443 或已显式命中的端口上解析 SNI，其他
端口按 raw TCP 透传。

### 7.2 最近请求详情与导出

**列表**

- 两个 scope：请求 / 连接；或一个列表用类型图标区分。
- 请求行：时间、method、scheme://host/path、status、大小、耗时、policy、rule、
  MITM 状态。
- 连接行：host:port、policy、rule、上下行、时长、远端 IP。
- 未解密 HTTPS：显示连接行（本地代理入口为 CONNECT），标注“未解密，仅连接级”。
- raw TCP 首包有 HTTP 头：显示注解“仅首个请求/响应头”，不是完整请求。

**详情**

- Overview：method/URL/status、时间线、字节、policy/rule、MITM 状态。
- Request/Response headers：原始 + 格式化；敏感头默认打码。
- Body：只有抓包开启且有 body 时显示；文本/二进制/十六进制；解压预览。
- Timing：DNS/connect/TLS/TTFB/total（连接级 + 请求级）。
- TLS：版本、ALPN；客户端侧证书（本地 CA 签发）和上游真实证书分开显示，
  不要把本地证书当成源站证书。
- Notes：命中的 filter/rewrite/script；被跳过原因（body 超限、未解密等）。

**导出**

- HAR 1.2：每个事务一条 entry；body 可选；自定义字段用 `_` 前缀。
- JSON：与内部模型一致，便于脚本消费。
- CSV：列表字段，不含 body。
- Copy as cURL：只在有完整请求头时可用（body 可选）；敏感头默认不复制。

### 7.3 流量捕获与数据包捕获

**HTTP 抓包会话**

- 用户显式开始/结束；默认限额 3 分钟 / 100 请求 / 50 MB（可调）。
- 默认排除 Apple / iCloud / App Store CDN / Facebook / Instagram / Twitter /
  Dropbox 和裸 IP，避免误伤；可在会话选项里改。
- 过滤：`hideApple`、`keywords`、`pattern`、method、
  status；区分 in-memory 和 on-disk 两套 filter。
- body：默认关闭；开启后单 body 上限 4 MiB、总会话上限、截断标记。
- 会话期间可临时把 capture override host 加入解密范围；会话结束恢复。
  前提是 CA 已安装并被信任，否则只能记录连接级。
- 开启/结束是否断开连接：一期**不主动断开**，只捕获新请求；UI 提供
  “重启连接以完整捕获”按钮。Surge 会主动关闭连接，这是产品差异，需在 UI 说明。
- 结束条件：手动、时间、条数、大小；到期通知。
- 抓包有 CPU/IO 开销，按会话临时开启；不要把全量 body 记录做成常驻功能。

**pcap（2026-11-23 已实现）**

- TUN 层旁路抓原始 IP 包，pcapng（SHB + 两个 IDB：`utun-in`/`utun-out`，
  LINKTYPE_RAW）；不需要 MITM，与 HTTP 抓包会话相互独立。
- 抓包页有「开始/停止 pcap」，走 provider message；文件写在共享容器
  `pcap/pcap-<时间>.pcapng`，同秒重复开始加 `-2` 后缀。
- 数据面只把 EPB 追加到内存缓冲，256 KiB 批量落盘；写队列总字节上限
  8 MiB，文件超过 256 MiB 自动停止。队列满时丢新包并计数，不阻塞转发。
  新文件创建时清扫 `pcap/` 目录：删除 7 天外文件，总量超 1 GiB 时最旧优先删除。
- 能看 QUIC/UDP/TLS 握手；不能看 HTTPS 明文。
- pcap 看到的是 utun 内地址（可能是假 IP），域名要结合连接记录/DNS 记录还原。
- 与 HTTP 抓包分开命名，避免用户以为 pcap 里能看到 URL/body。
- 自检：`scripts/run-pcap-selftest.sh` 9 项（块结构、双向 interface、IPv4/IPv6
  内容、短包忽略、字节统计）；生成的文件可用 tcpdump 直接读取。

### 7.4 HTTP 重写

**能力**

| 类型 | 说明 | 阶段 |
|---|---|---|
| URL 重写 | 改写请求 URL（host/path/query），可重定向 | P4 |
| Header 重写 | 增删改请求/响应头 | P4 |
| Map Local | 命中规则直接返回本地文件/响应 | P4 |
| Body 重写 | 文本替换/正则替换，需解压/重压 | **部分（请求体/响应体）** |
| 脚本 | JS 请求/响应脚本 | P5 |

**顺序**

```text
capture 请求 → filter/block → Map Local → URL rewrite → header rewrite
→ body rewrite（请求）→ egress → upstream
→ capture 响应 → header rewrite（响应）→ body rewrite（响应）→ 客户端
```

**现状（2026-11-23）**

- 响应体：`body-response` 已实现。只在 `Content-Length` 已知且 ≤ 4 MiB、
  `Content-Encoding` 为空或 identity、非 HEAD/204/304/101 时替换；替换后
  重写 `Content-Length`、去掉 `Transfer-Encoding` / `Content-Encoding`。
  chunked、gzip/br、超大响应按原样流式转发并记日志（不假装改写）。
- 请求体：`body-request` 已实现，约束同上；`Expect: 100-continue` 时引擎先
  回 100、读完原 body 再替换，去掉上游请求里的 Expect。请求体不完整回 400；
  替换内容读不到时继续按原样转发。
- h2 下游的请求/响应最终都收敛到 `HTTP1Engine`，因此 h2 stream 也走同一套
  响应头/体改写；h2 上游仍是 h1（见 7.8）。

**约束**

- 只对 HTTP 引擎接住的流量生效；HTTPS 需要 MITM。
- 改写 body 要处理 gzip/br/deflate、chunked、Content-Length、Range；
  超过上限直接跳过并记录“未改写”。
- h2 改 header 要重编码 HPACK；改 body 要处理 DATA/流控；阻断用
  `RST_STREAM`，不能关整条连接。
- 响应体改写会撞 CSP/SRI/JS；必须有 per-site 开关和 bypass。
- 改写失败要明确记录；默认不静默伪装成功。是否 fail-open 由产品配置决定，
  但必须在 UI/日志可见。

**过滤与去广告**

- 域名/SNI 级：不需要 MITM，DNS/TUN 层就能做，覆盖所有应用（包括 pinning）。
- URL 路径级：需要 MITM；用 `FilterList` + `URL-REGEX`，先按 host 预筛。
- 响应体/元素级：需要 body 改写；会撞 CSP/SRI；只对目标站点开启。
- 透明代理拿不到完整的 initiator 上下文，ABP 的 `$third-party` / `$document` /
  cosmetic 规则做不到浏览器扩展级；不要这样承诺。

### 7.5 `USER-AGENT` 规则

语法（沿用 Surge 风格）：

```text
USER-AGENT,MyApp/*,DIRECT
USER-AGENT,*Chrome*,PROXY
USER-AGENT,*curl*,REJECT
```

语义：

- 大小写敏感；`*` 任意多字符，`?` 单字符（与现有 `UserAgentRules` 一致）。
- 在 HTTP 请求头里匹配；每个请求都可以判，不是每条连接只判一次。
- HTTPS 需要 MITM；没有 MITM 的 HTTPS，只有走本地代理入口的 CONNECT UA 可用，
  且只对首个请求/整条连接生效。明文 HTTP 不受此限。
- 空/缺失 UA 不命中。
- 明文 HTTP 不需要 MITM；h2 的 `user-agent` 在 HPACK 头里，MITM 后可见。
- 动作：DIRECT / 代理名 / 策略组名 / REJECT；不能指向 L3 引擎。

限制：

- 系统代理入口的 CONNECT UA 可能缺失，也可能与源站 UA 不同；不能把它当作
  真实请求 UA。
- iOS 15+ 系统代理的 CONNECT 不再提供 UA（Surge 文档已说明）；macOS 也要
  按客户端实际行为处理。([User Agent Rules](https://kb.nssurge.com/surge-knowledge-base/technotes/user-agent))

### 7.6 `URL-REGEX` 规则

语法：

```text
URL-REGEX,^https://api\.example\.com/v1/,REJECT
URL-REGEX,^https://example\.com/(ad|track),DIRECT
```

语义：

- 匹配完整 URL：`scheme://host[:port]/path?query`；不含 fragment。
- 正则用 `NSRegularExpression`，编译一次；默认大小写敏感，需要时用 `(?i)`。
- 只在 HTTP 引擎接住的请求上生效；HTTPS 需要 MITM；CONNECT/未解密流量没有 URL。
- 动作：DIRECT / 代理 / REJECT；不改写（改写走 rewrite 规则）。
- 规则顺序：HTTP 规则列表内首条命中；与 UA 规则同一层，按配置顺序。
- 解析：`URL-REGEX,<regex>,<policy>` 用**第一个逗号**和**最后一个逗号**切分，
  允许 regex 里出现逗号；不要用简单 `split(",")`。
- 性能：先按 host 预筛，再跑 regex；限制单请求 regex 数量；避免灾难性回溯。
  `NSRegularExpression` 没有超时接口，加载时只能对明显危险的模式（如嵌套量词）
  至少给出警告；运行时靠 host 预筛、规则数量和慢匹配日志控制风险。

**HTTP 规则优先级**

```text
连接建立：外层规则（DOMAIN/IP/PORT/PROTOCOL/RULE-SET/FINAL）
  → 默认出口；MITMCoordinator 按 host list / bypass 决定是否解密
请求到达：HTTP 规则（USER-AGENT / URL-REGEX / METHOD / HEADER）
  → 首条命中覆盖出口 / 阻断
  → 未命中用连接默认
响应到达：STATUS 只用于抓包/改写/记录，不回头改请求出口
```

跨层顺序是**覆盖**，不是混排：HTTP 规则不能把已经透传的连接变成 MITM，
也不能覆盖 L3 引擎。要让 URL 规则生效，必须把 host 放进 MITM list。

### 7.7 上游与出站

- `EgressResolver`：事务 + 连接默认 → 最终出口。
- DIRECT：用假 IP 反查的真实 IP 拨号；TLS SNI 用原始 host。
- 流式代理：`DialerRegistry` 返回 `ProxyStream`；TLS 跑在其上。
- L3 引擎：不支持；连接级 bypass，或 HTTP 规则报错。
- 连接池：按 `(policy, host, port, ALPN)` 复用；h1 串行，h2 多 stream。
- 重试：只对幂等请求和连接建立失败做有限重试；POST 不自动重试。
- 超时：连接、TLS、响应头、body idle 分别配置；默认保守。

**错误语义**

| 场景 | 行为 |
|---|---|
| 客户端 TLS 握手失败 | 关闭连接并记录原因；不重试 |
| 上游 TLS 校验/握手失败 | h1 返回 502；h2 `RST_STREAM` 或 GOAWAY；记录 |
| HTTP 解析失败 | 400 或关闭；不猜测 |
| 上游超时 | 504 或关闭；按请求类型决定是否重试 |
| rewrite 失败 | 记录并标记；按配置 fail-open/fail-closed，UI 可见 |
| capture 写失败/队列满 | 丢记录并计数；不阻塞数据面 |

### 7.8 WebSocket / SSE / gRPC

- WebSocket：h1 `Upgrade: websocket` 101 后转为隧道；抓包记录握手，后续帧
  可选；不再改写。
- SSE：响应体是流；按流式转发，抓包有上限；不要整段缓冲。
- gRPC：h2 + trailers；默认透传；body 改写不支持；抓包记录 headers/trailers。
- CONNECT：MITM 内部一般不再出现；若出现，按隧道处理。

### 7.8.1 HTTP/2 下游（已实现）

```text
客户端 ──TLS(ALPN=h2)──▶ HTTP2MITM ──每 stream 一次──▶ HTTP1Engine ──TLS(h1)──▶ 上游
```

- **帧层**自己实现（`HTTP2Client` 是 CONNECT 隧道语义，不适用请求/响应）：
  SETTINGS（含 ACK）/ HEADERS / CONTINUATION / DATA / WINDOW_UPDATE /
  PING / RST_STREAM / GOAWAY；PADDED、PRIORITY 标志位正确处理。
- **HPACK** 复用同模块实现（`HPACK.swift`：静态表 + 动态表 + Huffman 解码；
  编码只用静态表 + literal，不做 Huffman——合规且够快）。
- **请求翻译**：`:method` / `:path` / `:authority` + 普通头 → 一条
  `HTTP/1.1` 请求；连接相关头（`connection` / `transfer-encoding` /
  `upgrade` / `te`）丢掉；`content-length` 由请求体重新计算；
  `Expect: 100-continue` 在 h2 层直接回 `:status 100`（否则客户端会等 100
  才发 body，而我们等 END_STREAM 才开始事务，互相死锁）。
- **响应翻译**：`HTTP1Engine` 写出的 h1 原始字节 → 解析响应头 → h2 HEADERS
  （**头名必须小写**，否则 nghttp2 判协议错误、客户端 RST_STREAM）→ DATA。
  上游 `Transfer-Encoding: chunked` 先就地解帧再发 DATA；1xx 先发
  informational HEADERS 再等最终响应。
- **流控**：入站 DATA 立即回 WINDOW_UPDATE（连接级 + 流级）；出站按对端
  SETTINGS 的 `INITIAL_WINDOW_SIZE` 初始化每个 stream 窗口（curl 是 1GB），
  窗口不足时挂起并等 WINDOW_UPDATE。**不能把 stream 初始窗口写死 65535**，
  否则大响应第一窗后必卡死。
- **并发**：每个 stream 一个 Task 跑一次 `HTTP1Engine`，各自独立上游连接。
- **生命周期**：合成的引擎客户端流在请求字节发完后**不能返回 nil**——那会被
  h1 引擎当成客户端半关闭，给上游发 close_notify，响应直接丢失；应挂起等
  `cancel`。响应收尾（closeWrite 与 cancel 两条路径）必须幂等，否则会发两条
  END_STREAM。

已知边界：不做上游 h2 多路复用（每 stream 一条上游连接）、trailers、
优先级、服务端推送、h2c；响应体大于窗口时依赖客户端及时回 WINDOW_UPDATE。

### 7.9 边界

| 场景 | 处理 |
|---|---|
| certificate pinning | 握手失败；per-host bypass；记录疑似 pinning |
| ECH | 无法选证书；bypass；后续 DNS 剥离 ECHConfig |
| mTLS | 无法代理客户端证书；bypass |
| QUIC/HTTP3 | 对 MITM host 阻断，逼回 TCP；不做 h3 MITM |
| L3 隧道（WG/TS/ZeroTier/OpenVPN/MASQUE） | 无流接口；连接级 bypass，命中解密名单时记日志标明该连接未解密 |
| SOCKS5 入口 | TCP 经 SOCKS 成功后桥接裁决，与 CONNECT 同口径进 MITM；UDP ASSOCIATE 按名单阻断 QUIC；不做 UA/URL 规则 |
| h2-only 客户端（首期） | 用 `MSG_PEEK` 读到 ALPN 后**透传**（不消费字节）——已实现，见 `decideInterception` |
| 非标准端口 HTTP | 需 `force-http-engine-hosts`；否则按 raw TCP |
| 裸 IP + 无 SNI | 用 IP SAN 或 bypass；不猜域名 |
| 按进程归因 | packet tunnel 没有 PID；需要 `NEFilterDataProvider` 或别的机制，首期不做 |

---

## 8. 配置格式

> 解析入口已实现（`MITMConfig.parse` / `CaptureConfig.parse` /
> `RewriteConfig.parse`），输入是 `ne-config.json` 里的 `[String: Any]`——与
> 现有 `cfg` 的用法一致，NE 不需要理解 YAML。主 App 负责把 profile 的
> MITM/capture/rewrite 段展开成这几个对象。

Profile 仍是 Clash 兼容 YAML；新增顶层块：

```yaml
mitm:
  enabled: true
  hostname:
    - "-*.apple.com"
    - "-*.icloud.com"
    - "*.example.com"
  h2: true
  auto-quic-block: true

rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - USER-AGENT,MyApp/*,DIRECT
  - URL-REGEX,^https://api\.example\.com/v1/,REJECT
  - MATCH,DIRECT

rewrite:
  - id: api-host
    type: url
    match: "^https://old\\.example\\.com/(.*)$"
    replace: "https://new.example.com/$1"
    hosts: ["old.example.com"]
    enabled: true

capture:
  enabled: false
  filter:
    hideApple: true
    keywords: ["example.com"]
  limits:
    seconds: 180
    requests: 100
    bytes: 52428800
  bodies: false
```

要点：

- 没有 `mitm` 块或 `enabled: false` = 关闭；老配置行为不变。
- `rules` 里继续写 Surge 风格行；加载时把 `USER-AGENT` / `URL-REGEX` 提取到
  `HTTPRuleEngine`；连接引擎忽略它们。**不要依赖跨层顺序**。
- `mitm.hostname` 是 Host List：顺序匹配、`-` 排除、bare host 默认 443。
- `capture.filter` 只决定记录，不决定解密。
- 非法 regex / 非法 host list：加载时明确报错或警告；不能静默。
- CA 不放进 YAML；CA 由 App 管理，YAML 只有 `enabled` 和 host list。

---

## 9. UI

- **设置 → MITM**：总开关、host list 编辑器、CA 状态/安装/轮换、
  auto QUIC block、per-site bypass。
- **请求**：请求/连接双列表；搜索；进行中/已完成；详情；导出。
- **抓包**：开始/结束、会话列表、filter、限额、body 开关、HAR 导出、删除。
- **重写**：规则列表、测试 URL、per-site 开关。
- **状态提示**：
  - CA 未信任 / MITM 未生效；
  - 某 host 未解密（仅连接级）；
  - 疑似 pinning；
  - QUIC 已阻断；
  - 命中 L3 引擎、无法 MITM；
  - body 因超限未抓/未改写。

UI 必须能回答“为什么这条请求没有 URL/没有 body”，而不是只显示空白。

---

## 10. 安全与隐私

- **CA 私钥**：Keychain，访问控制；不导出、不日志、不进网络；Secure Enclave 后续。
- **上游校验**：系统根 + hostname；失败明确报错；不提供跳过开关。
- **敏感头**：Authorization、Cookie、Set-Cookie、Proxy-Authorization 默认打码。
- **Body**：默认不存；开启后按规则脱敏；文件 0600；保留期可配。
- **抓包数据**：只在本机；不做遥测/上传；删除要彻底。
- **规则**：加载时校验；重写失败可见；不允许静默绕过安全策略。
- **解析器**：h1/h2/ClientHello/HPACK 都要有大小上限和 fuzz 测试。
- **威胁模型**：本机恶意进程、CA 私钥泄露、恶意配置、解析器漏洞。

---

## 11. 性能与资源

- 现状：macOS NE 实测 47–51 MB；MITM 会显著增加，必须设预算。
- 连接上限、并发 stream 上限、header 上限、body 上限、capture 队列上限。
- 流式转发；只在改写/抓包时缓冲；backpressure 双向。
- 证书缓存；leaf key 复用；TLS session ticket；上游连接池。
- 首期 ALPN 降级 h1.1，避免 h2 服务端复杂度；h2 后续。
- capture 旁路：队列满丢记录并计数，不能阻塞请求。
- 基准：吞吐、p99 延迟、CPU、内存、并发连接、握手 QPS；与透传对比。

---

## 12. 分阶段实施

| 阶段 | 内容 | 验收 |
|---|---|---|
| **P0 基础设施** | `IngressStream`、ClientHello 解析 ✅、host list ✅、h1 头解析 ✅、HTTP 规则 ✅、TLS 连接/会话拆分、连接/事务双模型、配置骨架 | 非 MITM 透传字节不变；两个入口不回归；纯逻辑部分由 `run-mitm-selftest.sh` 覆盖 |
| **P1 h1 MITM** | CA/leaf、TLS 服务端/客户端、h1 codec、host list、ALPN h1.1、命中 host 的 QUIC 阻断、上游 h1.1、请求级最近列表（头/状态/耗时）、UA/URL-REGEX | curl/Safari HTTPS 能看到 URL/状态；URL 阻断生效；pinning host bypass 正常 |
| **P2 h2** | h2 服务端/客户端、HPACK、流控、RST_STREAM、trailers、上游 h2、h2 请求行 | 浏览器 h2 正常；单 stream 阻断不影响其他请求 |
| **P3 抓包** | 会话 ✅、过滤器 ✅、HAR ✅、body、请求详情、pcap ✅ | 1000 请求会话稳定；限额/截断/脱敏生效；不拖慢数据面 |

P3 的「会话 / 过滤 / HAR / body 存储 / 头存储 / 读侧详情」已作为纯逻辑模块完成
（自检覆盖限额、截断、保留期、真实 body 回读、凭证头脱敏、写入→读回→导出闭环）；
剩下请求详情 UI（pcap 已实现）。

头的边界：默认**不保存**；开启后默认对 `Authorization` / `Proxy-Authorization` /
`Cookie` / `Set-Cookie` / `X-Api-Key` 等替换成 `***`，并记录被脱敏的字段名。
脱敏是替换而不是截断——截断会泄露长度和前缀，足以判断是不是同一个 token。

body 抓取的边界：默认关闭；开启后引擎在内存里缓冲到单条上限（默认 4 MiB）
再落盘，存的是**传输中的字节**（不解 chunked、不解 gzip）；超过上限存前缀并
标记 `truncated`，真实长度记在 `originalSize`。不做内容级脱敏——无法可靠识别
body 里的密码，界面必须明确提示明文落盘。
| **P4 重写/过滤** | URL/header 重写、Map Local、过滤列表、per-site 开关 | 改写测试集通过；CSP/SRI 站点可 bypass |
| **P5 进阶** | body 重写、脚本、h3/QUIC MITM、per-app 归因 | 按需求单独立项 |

P0 先做三个 spike，任何一个不通就先停下：

1. BoringSSL 服务端 + per-SNI leaf 证书跑在 socketpair 上，Safari/curl 能完成握手；
2. CA 安装、信任检查、撤销在 macOS 上可重复执行；
3. h1 codec 在 keep-alive、chunked、gzip 上稳定，且透传路径字节不变。

首期不建议同时做 h2 和抓包会话：先把“h1 + 请求列表 + UA/URL 规则”跑通，
再上 h2；抓包和重写都依赖 h1/h2 事务层稳定。

---

## 13. 测试计划

**单元**

- ClientHello：分片、多 record、SNI/ALPN/ECH、无 SNI、IP。
- 证书：CA/leaf 签发、SAN、链、过期、轮换。
- h1：keep-alive、chunked、gzip/br、100-continue、trailers、HEAD、Upgrade。
- h2：SETTINGS、HPACK 动态表、CONTINUATION、流控、RST_STREAM、GOAWAY、trailers。
- 规则：UA 通配符、URL-REGEX（含逗号）、优先级、per-site bypass。
- capture：filter、限额、截断、脱敏、HAR。

**集成**

- 本地 TLS 源站 + 自签/CA 证书；客户端信任测试 CA。
- `curl --http1.1` / `--http2`、Safari、Chrome、Python requests。
- pinning 测试 App；mTLS 测试；ECH 测试；QUIC 回落测试。
- 两个入口：TUN 与 11096 结果一致。
- 非 MITM 透传回归：字节级比对。

**性能**

- 吞吐、p99、CPU、内存、并发连接、握手 QPS。
- 抓包开启 vs 关闭；body 开启 vs 关闭。

**UI（host，进程内渲染）**

`2026-11-22` 起有 `scripts/run-mitm-ui-smoke.sh`：用 App 内置的 `SnapshotTour`
（`cacheDisplay` 在进程内渲染，不依赖窗口可见）截取设置页与解密抓包页，再用
脚本校验非空白、尺寸、页面互异性。覆盖：

- 设置页 MITM 整段：根证书状态、安装/移除按钮（无 CA 时禁用）、解密开关、
  名单编辑器、落盘开关、上游信任根、改写 JSON、「应用 MITM 设置」；
- 解密抓包页：用真实磁盘格式的假会话渲染会话选择、记录列表（含 200/403、
  规则命中的行）、详情区与「导出 HAR」。

限制：Agent 会话里启动的 GUI 进程不可见（`System Events` 报
`visible=false`、窗口数 0），无法做 AX 点击，所以「安装证书」的系统确认
对话框与真实点击流程没有自动化；按钮禁用态由截图验证，信任写入命令本身
（`security add-trusted-cert`）仍只能人工验证。

**安全**

- 上游证书校验不可跳过；CA 私钥不落日志。
- 解析器 fuzz；超长 header/body；慢速攻击；正则回溯。

**接管裁决（2026-11-21）**

MITM 不是「命中 host list 就一定能解」：客户端可能只支持 h2、可能带 ECH、
可能根本不是 TLS。进入 TLS 握手前用 `MSG_PEEK` 读一眼 ClientHello（**不消费
字节**），不满足条件就原样透传：

| 情况 | 处理 |
|---|---|
| SNI 有、ALPN 含 `http/1.1` 或 `h2` | 接管（h1 走 `HTTP1Engine`，h2 走 `HTTP2MITM`） |
| 两个 ALPN 都不支持 | 透传 |
| 带 ECH | 透传（看不到真实 SNI，无法签对应证书） |
| 无 SNI | 透传 |
| SNI 不在解密名单 | 透传（fake-IP 的域名与 SNI 不一致时以 SNI 为准） |
| 非 TLS / 首包超时 | 透传 |

**改写规则怎么配（2026-11-21）**

设置页「解密范围」里的「改写规则」是一个 JSON 数组编辑器，内容直接对应 NE 侧
`RewriteConfig.parse` 的 `[[String: Any]]`：

```json
[
  {"id": "url1", "type": "url",
   "match": "^https://a\\.com/x$", "replace": "https://b.com/y",
   "hosts": ["a.com"]},
  {"id": "h1", "type": "header-request",
   "match": "^https://a\\.com/", "replace": "X-Test: 1"},
  {"id": "h2", "type": "header-request",
   "match": "^https://a\\.com/", "replace": "User-Agent:"},
  {"id": "m1", "type": "map-local",
   "match": "^https://a\\.com/local$", "replace": "inline:OK"},
  {"id": "rh1", "type": "header-response",
   "match": "^https://a\\.com/", "replace": "X-Rewritten: yes"},
  {"id": "b1", "type": "body-response",
   "match": "^https://a\\.com/api$", "replace": "inline:{\"ok\":true}"},
  {"id": "b2", "type": "body-request",
   "match": "^https://a\\.com/upload$", "replace": "inline:REPLACED"}
]
```

为什么是 JSON 而不是自造行语法：规则里同时有正则、替换模板和 host 列表，
自定义分隔符迟早和用户的正则冲突；JSON 直接对应 NE 的结构，解析失败还能指出
是第几条。校验包含「JSON 结构」与「正则合法」两层，不合法就不下发——
避免出现「看起来配了、实际没生效」。

**系统代理入口怎么接（2026-11-21）**

系统代理这条路径拿到的是 `NWConnection`，而 MITM 的两块逻辑都只认 fd：
`SSL_set_fd` 握手、`recv(MSG_PEEK)` 裁决。`NWConnection` 既不暴露 fd 也不支持
peek。解法是 socketpair 桥：

```text
客户端 ──NWConnection──▶ pump(conn→fd) ──▶ socketpair A ──▶ MITM/裁决（fd）
         ◀──pump(fd→conn)── B ◀──
```

- **写 A 的数据只有读 B 拿得到**，所以 MITM 侧用一端、pump 用另一端，
  不能用同一个 fd（第一版就踩过：测试写进去 pump 永远读不到）；
- 裁决在回 `200 Connection Established` 之后做（客户端看到 200 才开始 TLS）；
- fd 上的字节用 `MSG_PEEK` 读，判为透传时一个不少地交给 `FDByteStream` 继续
  relay；判为接管时 fd 直接交给 TLS 层；
- pump 有背压：fd→conn 方向等上一块 `NWConnection.send` 完成再读下一块。

**请求级换出口（2026-11-21）**

HTTP 规则（`URL-REGEX` / `USER-AGENT`）命中的策略不再只写日志，而是作为
「请求级出口覆盖」传给上游工厂：

```text
HTTP 规则命中 policy
  → HTTP1Engine 把 policy.uppercased() 传给 upstream(host, port, override)
  → 上游工厂：
       override == "DIRECT"      → 强制直连（绕过连接级策略）
       override == 代理/节点名   → DialerRegistry 找原生实现（TUN）/ openUpstream（系统代理）
       解析不到                  → 回退连接默认出口并记日志
```

**同时修了一个跨域改写的 bug**：拦截器的上游工厂原来用连接建立时的
SNI/host 拨号，URL 改写把请求换到另一个域名时仍会连旧域名。现在用工厂传入的
host/port（也是上游 TLS 的 SNI），datapath 自检里加了跨域改写断言。

**配置从哪来（2026-11-21）**

MITM 的两个开关是**本机能力**，不放 profile YAML（换机场配置不该改变这台机器解不解密）：

```text
设置页「HTTPS 解密（MITM）」
  → MITMSettings（UserDefaults：enabled / hostnames / capture）
  → MergedTunnel.providerConfigurationLocked()
  → ne-config.json 的 "mitm" / "capture"
  → NE 配置热更新重建 MITMRuntime（不用重连隧道）
```

随配置档案走的是另外两类：`rules` 里的 `URL-REGEX` / `USER-AGENT`（本来就存在），
以及之后要接的改写规则。证书路径不进配置：NE 生成后回报到 `state.json`。

**CA 的生命周期（2026-11-21）**

```text
用户在配置里开 MITM
  → NE 启动：共享容器 mitm/ 下有 ca-cert.pem + ca-key.pem？
      有 → 直接加载（X509_check_private_key 校验匹配）
      缺 → 生成一对，私钥 0600，再加载
  → NE 写 state.json 的 caCertificatePath
  → 主 App 设置页读 state.json / 证书文件：
      未生成 → 提示先连一次隧道
      已生成未信任 → 「安装证书」→ security add-trusted-cert（用户信任域）
      已信任 → 可「移除信任」
```

要点：

- **生成放 NE、安装放 App**：CA 不需要交互，NE 生成能保证「配置一开就有证书」；
  安装必须用户知情（会弹系统确认），只能由 App 引导。
- 不自动信任：没有任何代码路径会静默写信任域；用户不点安装，MITM 就不生效，
  普通上网不受影响。
- 只写用户信任域，不碰系统钥匙串，不需要 root。
- 私钥只在共享容器里，权限 0600；App 只做存在性检查，不读内容。

**改写的执行语义（2026-11-21）**

`rewrite` 规则在 HTTP 引擎里按固定阶段执行，不参与「改写顺序」这种用户配置：

```text
Map Local（命中就回本地内容，不建上游）
  → URL 改写（改变拨号目标 + Host + 请求行 target）
    → 请求头改写（set/add；Value 为空则删除该头）
      → 请求体替换（Content-Length 已知、≤4MB、未压缩时）
        → 上游
        → 响应头改写（set/add/删除；改了头就重新编码，不再转发原始字节）
          → 响应体替换（Content-Length 已知、≤4MB、未压缩时）
```

- 事务记录在 URL 改写后同步更新 host/port/path：抓包记录要反映**实际发出去**
  的请求，否则和源站收到的对不上；
- Map Local 支持 `inline:文本` 与文件路径（按扩展名给 Content-Type）；
- 头改写只支持 set/add，不提供删除：删掉 `Content-Length`/`Transfer-Encoding`
  会让上游无法判断 body 边界，属于要显式设计的能力；
- `RewriteRuleSet` 暴露 `replacing(_:in:)`，用 `NSRegularExpression` 的模板
  替换（`$1` 等写法与常见工具一致）。

**抓包会话的接线方式（2026-11-21）**

`capture.enabled` 为真时，`MITMRuntime` 在初始化里：

1. 清掉超过 `retention-days` 的旧会话（按会话名里的时间，不看目录 mtime）；
2. 开一个新会话，拿到 `<sessionsRoot>/<yyyy-MM-dd-HHmmss>/`；
3. 把 `BodyStore` / `HeaderStore` 建在该会话目录下（`bodies/`、`headers/`）；
4. 事务收尾（body/头都落盘后）把整条记录交给 `CaptureRecorder`，由它做过滤、
   限额与落盘；到限额会自己结束会话并写 `meta.json`。

**会话控制**：`capture.enabled` 时隧道启动会自动开一个会话；抓包页顶部有
「开始/停止抓包」，通过 provider message 让 NE 运行时开/停会话，不重连隧道、
不重建引擎。停止时写最终 `meta.json`；限额到点 recorder 自己收尾，runtime 在
下一次查询时清掉活动会话。同秒内重复开始会在目录名后加 `-2` 后缀，避免覆盖
上一个会话的 meta。

**VM 端到端验收（2026-11-21）**

在 Parallels 的 macOS 27.2.1 VM 里装 dev 签名 App + NE 扩展，跑真实数据面：

| 项 | 结果 |
|---|---|
| 隧道 Connected、MITM 启用、CA 在 NE 内生成 | ✅ |
| TUN 路径：curl 信任 MITM CA → 200，源站回显（上游 TLS 用 `upstream-ca-path` 信任测试 CA） | ✅ |
| 客户端看到的证书 issuer = `SDP MITM CA` | ✅ |
| 不信任 MITM CA 时 curl 失败（证明确实被解密） | ✅ |
| Map Local 改写（不建上游连接） | ✅ |
| URL 改写（源站收到改写后的 `/index.html`） | ✅ |
| 响应头改写（客户端看到 `X-Mitm-E2E: yes`） | ✅ |
| 抓包落盘 3 条（body/头/notes 完整） | ✅ |
| 系统代理入口（`curl -x 127.0.0.1:11096`） | ✅ 200，抓包里也有一条 `/sysproxy` 记录 |
| 大 body（200KB）完整性 | ✅ 客户端 sha256 与源站 `X-Sha256` 一致 |
| POST 300KB 上传 | ✅ 源站回显 `len=300000 sha=…` 一致 |
| gzip 响应透传 | ✅ 客户端解压后内容正确（引擎原样转发，不解压） |
| 并发 8 条 HTTPS | ✅ 8/8 200，抓包 15 条记录（事务存储/抓包写入并发安全） |
| chunked/流式响应（SSE 同形） | ✅ 3 个事件块完整到达 |
| WebSocket 升级 + 回显 | ✅ `101 Switching Protocols`，文本帧回显 `WS-OK` |
| 请求头改写 | ✅ 源站日志看到 `X-Mitm-E2E-Request: 1` |
| HTTP 规则 REJECT | ✅ 403，且源站没有收到该请求（不建上游连接） |
| 抓包落盘 | ✅ 17 条（含 REJECT 事务） |

VM 里踩到并修掉的产品 bug：

1. **TUN 路径 MITM 永不命中**：判定用的是 SOCKS 目标（fake-IP 198.18.x），域名只在
   hint 里；改成 `h?.domain ?? host`；
2. **先 peek 后回 SOCKS 成功 → 永远「未收到 ClientHello」**：hev 要收到 SOCKS
   成功才转发客户端字节，顺序必须是「回成功 → peek → 裁决」；
3. 顺带修了 `socksSuccessSent` 的量：透传路径不能重复回 SOCKS 成功。

4. **系统代理入口上游 TLS 12s 超时**：MITM 上游走 `openUpstream`（ByteStream）
   再包回 `ProxyStream`，`ProxyStream→ByteStream→ProxyStream` 两层适配把数据卡住。
   改成「与 TUN 路径一致」：先规划出口（`plan`），MITM 上游直接拿原生 dialer 的
   `ProxyStream`；两条路径共用同一份出口规划，避免规则判定各自演化。

5. **WebSocket 升级被改坏**：请求头序列化强制 `Connection: close`，升级请求
   必须保留 `Connection: Upgrade`；另外 `101` 被当成 1xx 临时响应继续等下一个
   响应头，升级直接卡死。修成「升级请求保留原始 Connection/Upgrade」+
   「101 是最终响应」。
6. **大 body / `Expect: 100-continue` 死锁**：引擎原来「先读完响应头，再搬
   剩余请求 body」。大 POST 时客户端等上游 `100 Continue`、上游等 body，
   互相卡死（VM 表现为 `Empty reply from server`）。修成两个方向并发推进：
   请求方向起 upload pump，主流程读响应头（**1xx 临时响应原样转给客户端后
   继续读下一个头**），响应方向再 pump 回来。

环境坑（写进脚本注释）：VM 自带 Python 3.9/LibreSSL 2.8 当 HTTPS 服务端时
**ECDSA 证书握手直接 alert handshake_failure**，测试源站改用 RSA 2048 + TLS1.2；
每次跑必须重建 PKI（证书 SAN 要跟当次测试域名一致）且用新域名（清不了 DNS 缓存）。

**数据面接入的验证边界（2026-11-22）**

- VM 里用真实工程 `xcodebuild` 构建 SDP + SDPNE，装上 dev 签名 App 并起隧道，
  上述 59 项通过（见上一节的 VM 端到端验收）；
- **真机（非 VM）尚未做长期验证**：睡眠/唤醒、Wi-Fi ↔ 有线切换、真实宿主上的
  并发与内存，仍需按 `docs/SHIPPING.md` 的真机清单走一遍。

**工程文件**

`pbxproj` 是 gitignore 的手工生成物，`project.yml` 是唯一可重建的描述，
两者脱节的症状是「编译说找不到类型」。合并前后各跑一次：

```bash
./scripts/check-pbxproj.py        # 只读；0 = 无错误
./scripts/register-pbxproj.py ne/MITM/A.swift ne/MITM/B.swift
                                  # 按确定性 UUID 登记（幂等；不会覆盖别人）
```

它检查重复对象 ID、文件引用指向不存在的文件、`project.yml` 的源文件没进
对应 target 的 Sources 阶段、以及只有 FileReference 没有 BuildFile 的条目。
手工登记新文件时用 `--uuid "file:<路径>"` 生成确定性 ID，避免两个任务
各自随机生成、撞号后互相覆盖。

---

## 14. 不做什么

- 不做“全局默认解密”。MITM 按 host list 开启。
- 不做“抓包开关 = 请求级开关”。两者分离。
- 不做跳过上游校验的默认路径（本机显式开关默认关闭，profile 不可设置）。
- 不破解 certificate pinning。
- 不做浏览器扩展级的 cosmetic 去广告；透明代理拿不到完整 initiator 上下文。
- 不把 L3 隧道改造成流式出口。
- 不在首期做 h3 MITM、JS 脚本、per-app 归因、iOS。
- 不复制 Anywhere 的 GPL 代码。

---

## 15. 开放问题

1. CA 私钥是否必须 Secure Enclave？如果必须，BoringSSL 签名要改成 Security 回调。
2. 首期是否接受 ALPN 降级到 h1.1 的性能/兼容性代价？
3. capture 开启时是否主动断开现有连接（Surge 行为）？一期建议不主动断。
4. HTTP 规则的跨层顺序是否要完全兼容 Surge，还是采用本文的“覆盖层”语义？
5. 请求级出口切换与策略组选择如何避免每次请求都重选节点？
6. ~~是否提供 pcap？~~ 已实现，放在 MITM 之外（TUN 旁路，见 7.3）。
7. 是否支持导入 Surge 的 `[MITM]` hostname / `[Rule]` 语法？
8. 是否支持 per-app 归因（需要 `NEFilterDataProvider` 或别的机制）？
9. ECH 是否通过 DNS 剥离 ECHConfig 来解决，还是直接 bypass？
10. body 重写失败时 fail-open 还是 fail-closed？需要产品决策，但必须可见。

---

## 15. 脚本引擎（QuickJS）

mihomo 的 MITM 支持 `script` 重写；本项目用受限 QuickJS 实现：

- 引擎：vendored QuickJS-ng 0.10.1（MIT，`Vendor/QuickJS`），C 包装
  `sdp_js.c` 暴露 create/eval/call；Swift 封装 `MITMScriptEngine`。
- 限制：内存上限 8MiB + 每次调用 CPU 时间上限 100ms，死循环/大分配
  返回错误而不是拖死 NE；脚本报错时 fail-open 并记日志。
- 配置：`mitm.script-request` / `mitm.script-response`（App「解密范围」
  页有编辑器），随 ne-config 热更新。
- 脚本 API：
  ```js
  function processRequest(ctx) {
    ctx.url = ...; ctx.method = ...;
    ctx.headers["X-Foo"] = "bar";
    return ctx;   // 必须返回对象
  }
  function processResponse(ctx) {
    ctx.status = ...; ctx.headers[...] = ...;
    return ctx;
  }
  ```
- 接入点：`HTTP1Engine` 在 URL/头改写之后、建上游之前跑请求脚本；
  响应头改写之后、发给客户端之前跑响应脚本。**body 不进入脚本**
  （流式 body 不缓冲，避免破坏语义）。
- 自检：
  - `scripts/run-mitm-script-selftest.sh`（8 项：URL/头/状态改写、
    语法错误、死循环超时、内存上限）。
  - `scripts/run-mitm-script-engine-selftest.sh`（Swift 封装 8 项）。
  - MITM 数据面自检新增 QuickJS 请求/响应脚本断言（总计 83 PASS）。

> **2026-11-23 macOS VM 真实 NE 验收**：`scripts/run-mitm-vm-e2e.sh` 全部通过（TUN HTTPS、系统代理、Map Local、URL/请求/响应头改写、POST、gzip、chunked、WebSocket、HTTP/2、8 并发、抓包 26 条记录；QuickJS 请求/响应脚本头均生效）。

## 16. 参考

- [架构：数据面与主 App 的职责边界](ARCHITECTURE.md)
- [Anywhere 参考：MITM 体量与坑位](ANYWHERE-REFERENCE.md)
- [Surge HTTP Processing](https://manual.nssurge.com/http/overview.html)
- [Surge HTTPS Decryption (MITM)](https://manual.nssurge.com/http/mitm.html)
- [Surge HTTP Capture](https://manual.nssurge.com/tools/http-capture.html)
- [Surge HTTP Rules](https://manual.nssurge.com/rules/http.html)
- [Surge Host List](https://manual.nssurge.com/profile/host-list.html)
- RFC 9110 / 9112 / 9113 / 7541 / 8446 / 5246 / 5280 / 9001
- [HAR 1.2](http://www.softwareishard.com/blog/har-12-spec/)
- [Adblock Plus filters](https://adblockplus.org/filters)
