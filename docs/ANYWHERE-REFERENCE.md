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

允许：读架构思想、理解工程取舍、按公开技术原理独立实现。
禁止：抄代码、抄常量表、抄 ASN.1 编码顺序、沿用其类名/注释措辞。

判定标准：**实现时应当能不查它的源码就写出来**。若要逐行对照才写得出来，那就是复制，不是借鉴。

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

本项目现状：包进 TUN 之后才判，REJECT 也要走完握手。要改需动 hev 或自研栈。

### 2. 栈直接交出连接对象，不经本地端口

`accept()` 返回一个可读写的 `Stream`（`send` / `receive` / `finishSending` / `waitUntilAcknowledged`），上层完全不知道自己在跟用户态栈打交道。

对比本项目：`StreamProxyEngine` 让 hev 起一个内部 SOCKS5 端口，再把连接经 socketpair 绕回来。**这是多出的一整跳。**

同一思路在 mihomo 的 gVisor 栈里也有（`gonet.NewTCPConn`）。两处印证：这是减少一跳的正解。

但注意 hev 是 C 库，公开接口只有 SOCKS5，**改造成本不小**，而本项目回环转发实测 1.1–1.7 GB/s，说明这跳不是当下瓶颈。优先级需自己权衡。

### 3. 包处理：不要批处理，要降低单次调用成本

本项目 `bae162a` 回滚过包批处理。Anywhere 走的是另一条路：

**a. 私有 selector 绕过 Swift 桥接**

`NEPacketTunnelFlow` 有 `writePackets:withProtocols:` 和 `readPacketsWithCompletionHandler:`，直接走 ObjC 运行时可以避免 `[Data] → [NSData]` 装箱。用 `responds(to:)` 判可用性后再 `unsafeBitCast`。

这是公开的 ObjC 运行时技巧，但**是私有 API**，上架审核有风险，需自行评估。建议先在本地量出收益再决定。

**b. 读端纯拉，天然背压**

读完一批 → 交给 `deliver` → **只有 `deliver` 返回 true 才继续读下一批**。`InboundQueue` 按字节数（2 MiB）判超限，超了就返回 false，读循环自然停住，没有地方堆积。

这比「读进来再丢」或「无界队列」都干净。

**c. 写出独立 task + continuation 唤醒**

不在数据路径上加锁：写出 task 被 `CheckedContinuation` 唤醒，按 64 包分批，失败重试 8 次、间隔 `50µs × attempt`。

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

规则一变版本号加一，旧缓存自动失效。本项目 `FakeIPPool` 目前没有这个，每次都要重查规则表。**加一个 version 字段成本极低。**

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

线性探测、池满返回 nil（SERVFAIL）、明确不回收。两者在池满时的行为不同——本项目是「保证长连接不被抢地址」，Anywhere 是「淘汰最久未用」。**各有道理，不要盲目替换**；但偏移编码本身无争议，可以换。

### 6. UDP：挂起等解析 + ICMP 告诉真相

UDP 首包只有 IP 没有域名。做法是**把数据报挂起、等域名解析完成后重放**，并有 32 KiB / 64 条双重上限，超限就放弃挂起。

**阻断 QUIC 返回 ICMP Port Unreachable，而不是静默丢包**，并记 30 秒 block 墓碑（上限 256）。客户端会立刻回退到 HTTP/2，而不是干等。

本项目的 HY2 UDP 有类似的 5-tuple → flow 映射，但缺「等域名」这一步（假 IP 场景下目标可能只有假地址）。值得对照检查。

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

### 坑 1：TCP 没有拥塞控制（最严重的架构缺口）

它的 `AnywhereIP` 完整实现了 TCP 语义（窗口缩放、RTO 退避、persist probe），但**没有 cwnd、没有 ssthresh、没有慢启动**。全包搜索 `congest|cwnd|ssthresh|slow.?start` 零命中，发送只受对端通告窗口限制。

丢包只走固定退避表 `[1,2,3,4,5,6,7,7,...]`，最多重传 8 次，无窗口收缩。

- **为什么它能接受**：隧道内那一段（本机 → 对端）几乎不丢包。
- **为什么危险**：TCP 是兜底路径。一旦真实链路丢包，会持续灌满窗口，自我拥塞崩溃。
- 它自己在 QUIC 上实现了 BBR / CUBIC / Brutal，说明这是**取舍而非疏忽**。

**本项目若自研栈，这一项绝对不能省。**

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

按性价比排序：

| # | 动作 | 依据 | 成本 | 收益 |
|---|---|---|---|---|
| 1 | `FakeIPPool` 加版本号缓存 | 规则变更自动失效 | 低 | 省每包规则查询 |
| 2 | `FakeIPPool` 换偏移编码 | `ip32 = base + offset` | 低 | 去掉线性探测 |
| 3 | 加全局缓冲账本（**只一套**） | 字节记账 + 超限驱逐 | 中 | 内存可预测 |
| 4 | 读端改纯拉 + 字节暂停 | `deliver` 返回 false 就不继续读 | 中 | 重做批处理失败的问题 |
| 5 | 试私有 selector 绕过装箱 | `readPacketsWithCompletionHandler:` | 低（先量） | 降单次调用成本 |
| 6 | 握手前 `synFilter` | 需改 hev 或自研栈 | 高 | 省握手往返 |
| 7 | MITM | 16,178 行参照 | 极高 | 应用层可观测性 |

**第 4、5 项最值得先试**：它们直接针对 `bae162a` 回滚的那个问题，且不需要改架构。

第 1、2 项是纯机械改动，风险最低。

第 7 项要先回答一个战略问题：**要不要为了 MITM 引入「系统代理入口」那半边**。`ARCHITECTURE.md` 已记录过那条路会撞上 TUN 回环，且与当前「不接管系统代理」的取向有张力。在回答之前，不该动工。

---

## 五、与现状的差异一览

| 维度 | Anywhere | 本项目 |
|---|---|---|
| TCP 栈 | 自研 `AnywhereIP` 4,089 行（**无拥塞控制**） | hev / lwIP（C 库） |
| 连接交接 | 直接给 `Stream` 对象 | 内部 SOCKS5 + socketpair |
| 握手前判定 | `synFilter` 三态 | 无 |
| 假 IP | 偏移编码 + LRU | 顺序探测 + 不回收 |
| 缓冲账本 | 两套（16 MiB + 6 MiB，互相独立） | 无全局账本 |
| 连接上限 | 128（TCP/UDP 各） | 本地代理 256；流式引擎**只统计不限制** |
| TLS | 自研 7,701 行（35 文件），含 ECH + ML-KEM | 系统 Security + 静态链接的 BoringSSL（`Vendor/SDPTransport`，35MB）；`ne/` 内自写 TLS 相关仅 610 行 |
| QUIC | 自研 11,383 行（Sources 11,359），BBR/CUBIC/Brutal | SwiftQUIC 目录 8,260 行 |
| MITM | 有（16,178 行） | **无** |
| 协议数 | 9 | 20+ |
| 平台 | iOS / iPadOS / macOS / tvOS | 仅 macOS 26+ / arm64 |
| 许可证 | GPLv3 | 自有，可闭源 |

**结论**：协议的广度本项目占优；应用层可观测性（MITM / 脚本）是明确的代际差距，且是架构选择导致的、不是工作量问题。隧道与 TCP 栈本身，两者的实现代际接近，差距集中在「少一跳」和「握手前判定」两个具体设计上。
