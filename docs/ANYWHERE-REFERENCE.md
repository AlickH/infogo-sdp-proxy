# 参考 Anywhere 实现的原则

## 源码位置与版本

本机克隆（**不要放进工程目录**，只作为只读参考）：

```text
/tmp/anywhere-src     # 浅克隆，读完即可删
```

- 仓库：`https://github.com/NodePassProject/Anywhere`
- 版本：`2.6(419)`，commit `8b1ec05`
- 规模：619 个 Swift 文件，123,822 行

重新拉取：

```bash
git clone --depth 1 https://github.com/NodePassProject/Anywhere.git /tmp/anywhere-src
```

## 许可证边界（先读这一节）

**GPLv3。** 与本项目（闭源分发）不兼容，见 `LICENSE-AUDIT.md`。

**阅读源码本身不触发 GPL。** GPL 管的是复制、修改、分发衍生作品；思想、行为、
协议、性能取舍通常不受版权保护。因此允许：

- 阅读源码，理解行为、状态机、边界与工程取舍；
- 按公开技术原理（RFC 等）独立实现；
- 用自己的话记录结论，用于设计文档。

禁止：

- 复制代码、常量表、ASN.1 编码顺序、类名、注释措辞、文件结构；
- 逐行翻译，或在实现时逐行对照源码；
- 把阅读笔记写成能机械翻译回原实现的伪代码。

判定标准：**实现时应当能不查它的源码就写出来**。若要逐行对照才写得出来，那就是复制，不是借鉴。闭源分发场景下，非字面复制（结构、顺序、组织方式高度相似）同样有被主张为衍生作品的风险；这是产品风险，不是“读过就有罪”。

本文件记录的每一条都可以对应到公开的技术原理（RFC 9000/9001/9002/9221、RFC 9113、RFC 5280、Aho-Corasick、LRU、背压），因此可安全参考。

---

## 一、体量分布（最重要的一个观察）

| 层 | 行数 | 说明 |
|---|---|---|
| **Anywhere Network Extension** | **23,253** | 其中 **MITM 16,178（占 NE 的 69.6%）** |
| Shared | 62,760 | 协议、TLS、路由、DNS |
| Packages | 18,668 | AnywhereIP 4,089 / AnywhereQUIC 11,383（Sources 内 11,359） |
| App / TV / Widget / Tests | 19,141 | SwiftUI 与测试（与本项目无关） |

> 行数口径：`find <目录> -name '*.swift' -print0 | xargs -0 wc -l`。
> **必须用 `-print0`/`-0`**：仓库根目录名「Anywhere Network Extension」含空格，
> 用裸 `xargs` 会把路径拆开、整目录漏计（曾因此把总数算成 92,794）。
> 分项合计 123,822，与全仓一致。
>
> 本项目对照值：`ne/` 52,269 行，其中 `ne/Proxy/SwiftQUIC` 8,260 行。

NE 内部细分：

| 目录 | 行数 | 职责 |
|---|---|---|
| `MITM/` | 16,178 | TLS 终结、h1/h2 重写、JS 脚本 |
| `Tunnel/` | 3,425 | PacketTunnelProvider、TunnelStack、UDPPlane |
| `Network/` | 2,178 | TCPConnection、UDPFlow、缓冲账本 |
| `Routers/` | 596 | 五级规则匹配 |
| `Sniffers/` | 367 | TLS ClientHello / HTTP 请求行 |
| `Phonographs/` | 338 | 统计与请求日志 |
| `Packet/` | 119 | DNS 包处理 |

**结论：隧道与 TCP 栈只占 1/5 工作量，其余大头在应用层可观测性。**

这直接回答了本项目「要不要补 MITM」的决策：不是「顺带做一个」，而是「再造一个相当于现有 NE 七成体量的子系统」。MITM 的 16,178 行，相当于本项目整个 `ne/`（52,269 行）的 31%、`ne/Proxy`（41,707 行）的 39%。

---

## 二、可直接借鉴的工程模式

以下每一条都是**通用技术**，独立实现不受 GPL 约束。

### 1. 握手前判定（`synFilter`）

TCP 栈在完成三次握手**之前**就交出裁决权，三态：`accept` / `reset` / `drop`。

用途两个：
- REJECT 规则不必建立连接再踢掉
- 连接数打满时丢弃新 SYN，同时驱逐最空闲的连接（压力驱逐）

本项目没有同形的栈内 `synFilter`，但 IPv4 的 IP、端口和已知假 IP 域名规则可以在 SYN 进入 hev 前拒绝；此时还不能依赖 TLS SNI。拒绝回包现在用原包（假 IP）构造，TCP 的 SYN/已建立分支按 RFC 修正；仍需真机验收，见第四节。

### 2. 栈直接交出连接对象，不经本地端口

`accept()` 返回一个可读写的 `Stream`（`send` / `receive` / `finishSending` / `waitUntilAcknowledged`），上层完全不知道自己在跟用户态栈打交道。

本项目流式 TCP 方向是 `packetFlow → 分流（流式/直连保留假 IP，L3 还原真实 IP）→ socketpair（IP 包）→ hev/lwIP → 本地 SOCKS5（TCP 流）→ 拨号器`。socketpair 传包，SOCKS 监听端接收 hev 建立的连接；三层隧道仍按包转发，支持原生 UDP 的出站可[绕过 hev](../ne/Merged/Core/StreamProxyEngine.swift#L391)。

mihomo 的 gVisor 栈和 Anywhere 都能按连接交付上下文。对本项目，优先问题是 SOCKS 交接后还能否认出原始连接，见第四节。现有[回环基准](../scripts/run-relay-bench.sh#L2)测 NativeRelay，不经过 NE，不能证明 hev 这段是或不是瓶颈。

### 3. 包处理：分别评估背压、批处理和桥接成本

- **背压**：Anywhere 的 `PacketFlowBridge` 先接收整批，再检查 2 MiB 高水位，降到半水位才恢复读取。高水位是暂停阈值，不是硬上限。本项目已在[当前批处理完后再发起下一次读取](../ne/Merged/Core/PacketDispatcher.swift#L1423)，仍需看下游是否接得住。
- **批处理**：Anywhere 会合并批次，写队列入队有锁，并非无锁逐包处理。本项目 `bae162a` 回滚的是导致启动后流量停滞的一次写入实现，不是所有批处理都不可用的证据。
- **桥接**：`readPacketsWithCompletionHandler:` 与 `writePackets:withProtocols:` 均声明在 Apple SDK 的公开头 `NEPacketTunnelFlow.h`。直接调用 ObjC IMP 的问题是类型签名和维护成本；是否能降低实际开销，要用完整链路测量。

### 4. 路由匹配：tier + 冻结 matcher

- **分 tier 顺序匹配，首条命中即生效**（adBlock → builtIn → user → neutral → bypass）
- tier 内：后缀优先于关键词，最深后缀 / 最长关键词胜出，后插入者打破平局
- 关键词用 **Aho-Corasick 自动机**，构建期可变、`finalize()` 后扁平化成数组、构建器丢弃
- payload **interning 成 `Int16`**，让 matcher 节点保持小尺寸

**verdict 版本号缓存**（本节最值得抄的一条）：

```swift
if entry.verdictVersion == domainRouter.currentRulesVersion {
    match = entry.verdict          // 直接复用
} else {
    match = domainRouter.matchDomainVersioned(domain).match
    syntheticAddressPool.cacheVerdict(domain: domain, match: match, version: version)
}
```

规则一变版本号加一，可使旧的域名匹配结果失效。本项目每包反查假 IP，但[已钉住出站的流跳过规则匹配](../ne/Merged/Core/PacketDispatcher.swift#L1254)。新流还可能按端口和协议分流，不能仅按域名缓存最终出站。

### 5. 假 IP 池：偏移编码 + LRU

- 基址 `0xC612_0000`（`198.18.0.0/16`），**分配量直接就是 offset**：`ip32 = base + offset`
- 淘汰用 O(1) 双向链表 LRU（`lruHead` / `lruTail` / `offsetToNode`）

对比本项目 `FakeIPPool.allocate`：

```swift
// 现在的实现
for i in 0..<capacity {
    let idx = (cursor &+ i) % capacity
    ...
}
```

本项目[已按 `base + idx` 生成候选地址](../ne/Merged/Net/DnsProxy.swift#L63)，探测用于跳过已占用地址；换整数表示不会消除池满扫描。池满时本项目返回 SERVFAIL，保留已有映射；Anywhere 淘汰最久未用项。是否回收应按长连接和应用 DNS 缓存的实际需要决定。

### 6. UDP：挂起等解析 + ICMP 告诉真相

Anywhere 的 `ConnectionRouter` 在域名已知、但匹配 IP 规则所需的真实 IP 未知时，可让 `UDPPlane` 暂存报文等待解析。不是所有 UDP 首包都需要等待反查域名。已有流超字节额度时丢当前报文；新流遇挂起表满时继续路由。

Anywhere 阻断 QUIC 时可返回 ICMP Port Unreachable，以便客户端尽早尝试其他传输；是否回退由客户端决定。本项目的 IPv4 流式出站已有针对 UDP/443 的拒绝路径，假地址场景需验收 ICMP 引用的原始报文，见第四节。

`UDPFlow` 用 actor，生命周期分四支：bypass（直连）/ multiplexer（共享 QUIC 会话）/ shadowsocks / proxyClient。**按协议能力选路径，而不是一条路走到底。**

### 7. QUIC 引擎：TLS 不经过记录层

QUIC 不复用 TLS 记录层，而是把**握手消息**直接映射到 CRYPTO 帧，只在 ClientHello 里插入 `quic_transport_parameters`（0x0039）。

引擎侧只依赖一个 4 方法的协议（`startHandshake` / `receiveCryptoData` / `exportKeyingMaterial` / `completePeerVerification`），**TLS 实现完全可替换**。这个接口划分值得学：QUIC 引擎不该知道 TLS 是自研还是系统的。

还要强校验「握手消息不得跨加密级别」，以及「消息类型 → 期望加密级别」的对应表（RFC 9001 §4.1.3）。

拥塞控制四种（NewReno / CUBIC / BBR / Brutal）都在 Recovery 层，共 760 行，可插拔。

丢包恢复常数与 RFC 对齐，但包阈值自适应（3 ~ 256，按 in-flight 字节数缩放）。

### 8. MITM 的若干关键取舍

若要补 MITM，这些是必须提前想清楚的：

- **h2 客户端 → h1.1 上游的降级 = 每条 stream 一条独立 TCP+TLS**，最多 128 条。复用全丢，连接数与握手超时面剧增。
- **ALPN 缓存只存负结论**：「这个 host:port 谈不出 h2」。未知时乐观允许 h2。容量 256、进程级共享。
- **证书 DER 自己拼**（不走 `SecIdentity`），避免每次握手调同步 Security API。CA 私钥进 Keychain（Secure Enclave 优先），叶子证书按 host 缓存。
- **叶子私钥全局只有一把**，只有证书按域名缓存。CPU 极省，但一旦泄露可伪造所有站点。
- **流控做「消费耦合」**：客户端真正把数据发走后才给上游回 WINDOW_UPDATE。这是防止慢 peer 把内存堆在中间的正解。
- **body 缓冲上限 4 MiB 是全局第一原则**，超限就从「缓冲改写」降级为「流式透传」，而不是拒绝或 OOM。

---

## 三、需要避开的坑

以下都是从代码结构识别出的**真实设计债**，不是理论风险。

### 观察 1：本机 TCP 段的发送窗口不等于公网拥塞窗口

它的 `AnywhereIP` 完整实现了 TCP 语义（窗口缩放、RTO 退避、persist probe），但**没有 cwnd、没有 ssthresh、没有慢启动**。全包搜索 `congest|cwnd|ssthresh|slow.?start` 零命中，发送只受对端通告窗口限制。

丢包只走固定退避表 `[1,2,3,4,5,6,7,7,...]`，最多重传 8 次，无窗口收缩。

上述行为属于应用到用户态栈的本机 TCP 段。直连时 Anywhere 另建 `TCPTransport`，公网侧由系统 `NWConnection` 承担；本机栈缺少 `cwnd` 不能推出公网丢包必然导致拥塞崩溃。应按各段实际承担的传输评估。

### 坑 2：两套缓冲账本语义相反、互不感知

| 账本 | 位置 | 上限 | 超限行为 |
|---|---|---|---|
| `FlowBufferLedger` | NE 侧 | 16 MiB | **驱逐占用最大的流**并 abort |
| `BufferBudget` | 栈内 | 6 MiB | **静默放弃窗口增长**，无日志无驱逐 |

两者各自持有预算，峰值可能叠加；后者的失败完全静默。这是会长期潜伏的 bug 源。

本项目目前**没有全局缓冲账本**，NE 内存只在文档里记了实测值（47–51 MB）。要加就只加一套，不要学它加两套。

### 坑 3：脚本失控 = 杀进程

同步执行超过 30 秒的脚本直接 `fatalError`，**整个 NE 进程崩溃**（无法只杀脚本）。而 async 路径超时是温和地透传原消息。

同一个脚本作者无法预测「慢」会被透传还是被崩溃。

更隐蔽的是**配额打满时 fail-open 静默透传**：脚本以为改写生效了，实际没有。语义上应当至少记一条 warning，不能静默。

### 坑 4：串行 executor 上的 head-of-line blocking

一个 session 的所有腿共享一个串行 executor，脚本和正则 hop 都落在它上面。一条流的 gate 解析慢，会直接影响同 session 内其它 h2 流的帧处理。

### 坑 5：h2→h1 降级后永不升级

`upstreamProtocol` 一旦绑定 `.h1` 就是终态，同一 session 内不切换。首连接「过户」给第一个 stream 依赖瞬时状态，若该 stream 恰好被 abort，连接会被浪费或悬挂。

另外：h1 上游**丢弃请求 trailers**；h2 上的 `CONNECT` 直接返回 `http11Required`；h2 请求体的流式脚本被显式禁用。

### 坑 6：CONTINUATION 期间任何帧插入 = 整连接失败

符合 RFC（HEADERS 序列中不得插入其它帧），但**恢复能力为零**——客户端腿整条连接 GOAWAY。控制帧队列满（8192）也是取消整个 session，而不是丢控制帧。

### 坑 7：明确未实现的能力

对照 README 的宣传，这些实际没有：

| 能力 | 状态 |
|---|---|
| 0-RTT / early data | 明确排除（有 1-RTT PSK 恢复） |
| anti-amplification | 未实现（纯客户端，可接受） |
| 服务端 ECH | 未实现（只做客户端 ECH） |
| 跨 session 的 h2 上游连接池 | 不存在 |
| h2 请求体流式脚本 | 显式禁用 |
| 脚本文件系统访问 | 完全没有（这是对的） |

---

## 四、对本项目的可行动清单

2026-11-18 复核，基线为本项目 `c756a0c`、Anywhere `8b1ec05` 和 mihomo `v1.19.34`。下列是待验证或待修事项，不是已完成的修复。

### 先验连接身份：两种相互独立的冲突

| 位置 | 源码能确认什么 | 验收方法 |
|---|---|---|
| 出站：包 → hev → SOCKS | 流式 / DIRECT 出口现在**保留假 IP** 到 hev；[提示表](../ne/Merged/Core/StreamProxyEngine.swift#L83)按假 `IP:port` 索引（假 IP 与域名 1:1），SOCKS 交接用它拿[域名、策略和真实 IP](../ne/Merged/Core/StreamProxyEngine.swift#L902)。同一真实 IP 的并发域名不再串用。L3 隧道仍还原真实 IP，不使用这张表。 | 让两个域名共享一个真实 IP，指定不同策略，并发建立 TCP 连接；从两个受控出口核实各自收到的目标域名和连接。 |
| 回程：真实 IP → 客户端假 IP | 流式 / DIRECT：hev 的回程包源地址本来就是假 IP，不需要反向表。L3：仍还原并登记 realIP→fakeIP/流键；回包源不是 `firstReal` 时才落首映射。 | 两个假 IP 指向同一真实 IP，以不同源端口并发收发；分别覆盖流式和 L3。流式逐流校验回包源地址；L3 还要测远端 IP 不等于 `firstReal` 的情况。 |

出站串用已通过保留假 IP 修掉（流式/直连）；剩余的是 L3 回程首映射，以及地址转换后五元组完全相同的情形，仍需按上面的方法验收。mihomo 可借鉴的是 `tunnel/tunnel.go:289` 的 `preHandleMetadata`：反查命中后将域名放进当前连接的 `Metadata`，确认为假地址时清掉 `DstIP`，缺少映射则显式报错。Anywhere 可借鉴的是直接交付流对象，使裁决能随连接传递。这两种做法都不要求三层隧道也改成流式接口。

### 再验拒绝响应和 DNS 报文边界

- **TCP / UDP 拒绝**：[构造函数](../ne/Merged/Net/RejectResponder.swift#L45)现在对普通 `SYN seq=100` 回 `RST|ACK, ack=101`，已建立连接回纯 `RST`（seq=SEG.ACK）；流式/直连的 RST/ICMP 用[原包（假 IP）构造](../ne/Merged/Core/PacketDispatcher.swift#L1361)，客户端能匹配。[IPv6 的 REJECT](../ne/Merged/Core/PacketDispatcher.swift#L1201)仍静默丢弃。验收看客户端是否立即收到属于原连接的错误，UDP 还要核对 ICMP 引用的原始目的地址。
- **DoT 分段读取**：已改为先精确读 2 字节长度，再按长度读满正文（[收包逻辑](../ne/Merged/Net/DnsProxy.swift#L730)）；验收覆盖分段读满成功、正文提前 EOF 失败。连接复用仍未做，它不是分帧修复的替代。

### 最后量完整 TUN 链路

先记录[非阻塞 socketpair 发送](../ne/Merged/Core/StreamProxyEngine.swift#L411)的失败次数及 errno，再测短连接建立延迟、并发下丢包和 CPU。只有确定哪个环节受限后，才决定是否调整背压、桥接方式或移除本地 SOCKS。MITM 是单独的产品决策：Anywhere 从 TUN 接受流后即可启动 MITM，并不要求接管系统代理。

---

## 五、与现状的差异一览

| 维度 | Anywhere | 本项目 |
|---|---|---|
| TCP 栈 | 自研 `AnywhereIP` 4,089 行（**无拥塞控制**） | hev / lwIP（C 库） |
| 连接交接 | 直接给 `Stream` 对象 | 内部 SOCKS5 + socketpair |
| 握手前判定 | 栈内 `synFilter` 三态 | 可在包层按已知信息拒绝 SYN，IPv4/IPv6 都回 RST/ICMP；不是栈内准入钩子 |
| 假 IP | 偏移编码 + LRU | 顺序探测 + 不回收 |
| 缓冲账本 | 两套（16 MiB + 6 MiB，互相独立） | 无全局账本 |
| 连接上限 | 128（TCP/UDP 各） | 本地代理 256；流式引擎 TCP 256（超限关闭内部 SOCKS 连接）、UDP 256（超限回 ICMP，均计入 `rejected*` 指标） |
| TLS | 自研 7,701 行（35 文件），含 ECH + ML-KEM | 系统 Security + 静态链接的 BoringSSL（`Vendor/SDPTransport`，35MB）；`ne/` 内自写 TLS 相关仅 610 行 |
| QUIC | 自研 11,383 行（Sources 11,359），BBR/CUBIC/Brutal | SwiftQUIC 目录 8,260 行 |
| MITM | 有（16,178 行） | **无** |
| 协议覆盖 | 按该版本实现统计 | 区分 lite/full、原生实现与实际通过互操作验证的协议，不以配置类型数直接排名 |
| 平台 | iOS / iPadOS / macOS / tvOS | 仅 macOS 26+ / arm64 |
| 许可证 | GPLv3 | 区分构建产物；含 mihomo 的 full 不适用 lite 的闭源分发结论，见[许可证审计](LICENSE-AUDIT.md) |

**证据边界**：Anywhere 和 mihomo 的上述行为可核对源码。本机 Surge 样本是 iOS 5.23.0（3867）的 Packet Tunnel 扩展；二进制能确认部分库标记，不能仅凭字符串证明其拨号路径不经本地 SOCKS，也不能由此排名吞吐。

**结论**：本项目保留三层隧道、流式 TCP 和原生 UDP 分路。先验证连接身份和回包正确性，再量额外交接的成本。MITM / 脚本是可选择的产品能力，不是数据面代际或性能的指标。
