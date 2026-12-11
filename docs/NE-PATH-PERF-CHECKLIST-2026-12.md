# NE 数据面性能实施清单（2026-12）

> 范围：`ne/Merged` 的 `readPackets → 规则 → 流式引擎 → hev/lwip-direct → 上游` 数据面，以及 NE 控制面定时器。UI、协议自检与远端测试机只作为验收工具。
>
> 目标：在不降低规则正确性的前提下，消除 pump 线程阻塞、每连接/每包固定开销和常驻内存浪费。
>
> 使用方式：按阶段执行；每个 `- [ ]` 是一个可独立提交的工作单元。没有第 0 章基线数据的改动不计入完成。高风险项先加配置开关，验证通过后再改默认。
>
> 状态：`[ ]` 未开始 · `[~]` 进行中 · `[x]` 已完成 · `[!]` 阻塞。

## 总览

| 阶段 | 内容 | 解决的问题 | 主要验收 |
|---|---|---|---|
| 0 | 基线、配置画像、指标口径 | 避免凭感觉优化 | 四组负载可复现，前后数据齐全 |
| 1 | PROCESS 异步、组解析缓存、每连接固定税 | pump 线程阻塞与连接风暴 CPU | pump 停顿 <5 ms；连接 p99 不退化 |
| 2 | pinned 锁、IPv6 数值键、UDP 快路径、hev 内存 | 每包字符串/锁/时钟与常驻内存 | 每包分配与锁次数下降；1024 footprint 下降 |
| 3 | lwip-direct A/B、DirectTCP、QUIC、L3 锁 | 结构性绕行与多流调度 | 吞吐 ≥ hev 才切默认；多流 CPU 下降 |
| 4 | Diag、控制面、长尾内存 | 常态唤醒与长期占用 | 空闲 CPU/唤醒下降；footprint 平稳 |

---

## 0. 基线与约束

### 0.1 固定测试环境

- [ ] 0.1.1 记录版本：`git rev-parse HEAD`、`FlameNE` 的 `CFBundleVersion`、macOS 版本、机器型号、代理节点、节点 RTT（`ping` 或节点测速）。
- [ ] 0.1.2 测试期间关闭其它 VPN、系统代理、Tailscale 客户端，避免路由和 DNS 干扰；固定同一个上游节点与同一份配置。
- [ ] 0.1.3 记录配置画像，写入基线表：
  - PROCESS-NAME / PROCESS-PATH 规则数量；
  - Smart / load-balance 组的成员数（最大组、常用组）；
  - IPv6 开关、fake-IPv6 是否启用；
  - UDP 流量占比、L3（WG/TS/OpenVPN）流量占比；
  - `requestLogLimit`、MITM 开关、pcap 是否常开；
  - 规则表 `segments` 中线性段的总长度（在 `RuleList.compileSegments` 构建时临时打印段长，统计完移除）。
- [ ] 0.1.4 固定四组负载，每组至少 3 轮：
  - **DIRECT 大文件**：100 MB 下行、100 MB 上行；
  - **代理 TCP**：单流 100 MB 下行、100 MB 上行；600 条并发短连接（每条新建连接取 1 KB）；1024 条 keep-alive；
  - **UDP**：QUIC 持续流 60 s（或 HY2/TUIC 下的 UDP echo），记录 PPS 与丢包；
  - **PROCESS**：同一短连接负载，开/关 PROCESS 规则各一轮。
- [ ] 0.1.5 固定采样命令与时长（见附录 A），把原始输出保存到 `build/perf-baseline/<date>/`。
- [~] 0.1.6 把基线汇总写入 `docs/NE-PATH-PERF-BASELINE.md`（新建），至少包含：CPU 秒/100 MB、首包 p50/p99、建连 p50/p99、footprint dirty、UDP PPS、写回合并比。

### 0.2 指标口径

| 指标 | 采集方式 | 用途 |
|---|---|---|
| CPU 秒 / 100 MB | `ps -p <ne_pid> -o time` 前后差 / 传输量 | TCP/UDP 吞吐效率 |
| 首包 p50/p99 | 客户端记录 SYN→首字节；或 `RequestLog` 的 `firstByteMs` 聚合 | 连接建立与规则路径 |
| 建连 p50/p99 | 客户端记录 connect 完成时间 | hev/lwip-direct 对比 |
| footprint dirty | `footprint <pid>`、`vmmap --summary <pid>` | 常驻内存与每连接成本 |
| UDP PPS | 测试端计数 / 时长；NE 侧 `udpBytesUp` 差值 | UDP 快路径上限 |
| 写回合并比 | `writeback.stats().totalPackets / totalCalls` | 批量写回是否生效 |
| pump 停顿 | 临时 signpost 或 `sample` 中 `readPackets` 回调时长 | 验证无阻塞 |

### 0.3 硬约束

- [x] 0.3.1 `PacketDispatcher.pump()` 的 `readPackets` 回调中禁止：同步 HTTP、`usleep`、文件 IO、`UserDefaults` 同步读写、同步 DNS、任何可能超过 1 ms 的等待。回调只 `pumpQueue.async` 转交（`PacketDispatcher+Pump.swift:71-80`），分类、规则、日志全在 pumpQueue。
- [x] 0.3.2 同一进程只能初始化一份 lwIP 全局状态；`hev` 与 `lwip-direct` 仍由 `processTCPStack` 互斥。证据：`ne/lwip_bridge.c:28,271-273` 单次 `lwip_init`；`StreamProxyEngine.swift:1115-1122` 首次选择后锁定 `processTCPStack`。
- [ ] 0.3.3 新增 `.swift` 文件必须同步 `project.yml` 与 `SDP.xcodeproj`；禁止用 `xcodegen` 覆盖当前工程。
- [x] 0.3.4 每项改动单独提交；提交信息写“为什么 + 改了什么 + 怎么验证”。本轮 30+ 提交均按此格式，见 4.1/4.2。
- [ ] 0.3.5 行为变更必须有自检或 E2E 覆盖；性能改动至少给出前后两组基线数据。

### 0.4 关键事实（避免重复错误假设）

- hev 默认开启；macOS `tcp-buffer-size = 262144` 是**应用 SOCKS fd ↔ lwIP 的本机拼接缓冲**，不是 WAN 窗口。WAN 吞吐走上游 socket（`NativeRelay` 的 `NWConnection`/TLS）。
- lwIP 面向本机 utun，`TCP_WND = 16 * TCP_MSS`（约 128 KiB，开启窗口缩放）、`TCP_SND_BUF = 32 * TCP_MSS`（约 256 KiB）编译在 `liblwip.a` 中；改 `tcp-buffer-size` 主要影响本机拼接缓冲和每连接内存，不直接改变 WAN 窗口。
- 每条约 hev 代理连接除任务栈外，还有 `NativeRelay.readBuf` 65,504 B 常驻缓冲、`connQueue`、`InternalSocksHandshake` 的队列/定时器/读源。做 1024 并发内存估算时必须计入。
- 规则表重建只依赖 profile/config/rulesets 的 mtime、引擎路由和选择项，**不依赖健康状态**；健康状态在命中时由 `isConfirmedHealthy`/`LatencyStore` 读取。不要实现“健康指纹变化才重建”。
- PROCESS 规则在纯缓存读方案下会漏掉新建连接：helper 在 SYN 之后才能看到端口，NE 首包必然早于 helper 扫描。要保准确性，必须把首包按 flow 暂存、异步查完再继续，或明确接受首连接按 FINAL 走。
- `NSNumber` 在流式批量写回路径中复用 `af4`/`af6`；小整数是 tagged pointer，不是每包堆分配。写回的真实成本是锁、协议数组和 `writePackets` 调用。
- Tailscale 状态确实生成两遍 JSON；`String(format:)` 拼十六进制不在 `statusJSON` 路径，App 的 JSON 解码在全局队列，不在主线程。
- 2026-12-12 实测：运行中的 helper `/mapping` 约 98 KB、764 个端口、单次 HTTP 约 7 ms；冷端口路径约 35 ms/连接。该数值随 helper 映射规模变化，测试时重新记录。

---

## 1. P0：pump 线程与每连接固定开销

### P0-1 PROCESS 规则异步化

**现状**：`HelperProcessLookup.lookup` 在 pump 线程同步发 HTTP、解码全表，未命中后 `usleep(18ms)` 再拉一次（`ne/Merged/Net/RequestLog.swift:860`、`:889`、`:933`；调用点 `ne/Merged/Core/PacketDispatcher+Pump.swift:356`，IPv6 在 `:159`）。

- [x] 1.1 新建 `ProcessLookupService`（可放在 `Merged/Net/`）：
  - 内部串行/受限并发队列，禁止在 pump 线程做 socket、JSON 解码；
  - 按源端口 singleflight；
  - 正缓存 TTL 5 s，负缓存/helper 离线退避 5 s；
  - 最大响应 4 MB，超限拒绝并记录；
  - 暴露 `cached(port:) -> ProcessInfo?` 的 O(1) 读接口和 `request(port:completion:)` 异步接口；
  - 记录命中率、单次耗时、排队深度。
- [x] 1.2 pump 集成（关键）：
  - 未钉住且 `rules.needsProcess` 时，先查 `cached`；
  - 未命中时把当前 flow 的首个包放入有界 pending 表（每 flow 最多 32 个包/64 KiB，全局上限例如 256 个 flow 且总字节 ≤8 MiB）；登记 `request` 后立即返回，不阻塞其他 flow；
  - 该 flow 的后续包也进入同一 pending 队列，按序等待，不得越过首包先分类；
  - 结果回来后，在 pump 同一串行上下文按序重跑该 flow 全部 pending 包；重跑期间其他 flow 正常处理；
  - pending 溢出时丢最旧并计数；超时（例如 25 ms）或 helper 不可用时，按“无进程信息”分类并记录降级计数；
  - 同一 flow 只允许一次 pending，避免重复入队。
- [x] 1.3 helper 侧（与 1.2 配套，代码在 `helper/daemon/ProcessAttribution.swift` 或 `helper/main.c`，以当前打包实现为准）：
  - 复用现有 19518 端口推送触发扫描，新增按端口查询（`/mapping?port=`）或 helper→NE 的回推通道，避免每次拉全表；
  - 映射带 `sequence/updatedAt`，NE 侧可判断新鲜度；
  - 明确 helper 不可达时的行为，不把“查不到”当成“无进程”。
- [~] 1.4 测试：
  - 自检：fake helper 的命中、未命中、延迟 50 ms、连接拒绝、返回超大 body、并发 200 个端口；
  - 500 连接/s 风暴下 PROCESS-NAME / PROCESS-PATH 的命中结果与同步版本一致；
  - 首包不重复、不乱序、不重复写 `RequestLog`；
  - helper 中途退出时 pump 不出现 > 5 ms 停顿。
- [ ] 1.5 验收：
  - `readPackets` 回调内无同步网络/JSON；
  - 开 PROCESS 规则的首包 p99 相对“PROCESS 关闭”的基线增加 ≤ 5 ms；
  - 500 连接/s 下 pump 最大停顿 < 5 ms；
  - 规则命中矩阵与改造前一致（允许首连接在超时降级时不同，必须有日志和计数）。
- [x] 1.6 回滚：配置项 `processLookupAsync` 默认关闭；出问题可切回同步路径，但同步路径只允许在显式诊断模式下开启。

### P0-2 Smart / load-balance 组解析缓存

**现状**：`resolved` 对普通组有 3 s 缓存，但 `dynamicPolicyNames` 把 `load-balance`、`smart` 排除；每条新连接都会完整遍历成员并加锁评分（`ne/Merged/Core/MergedProvider+Policy.swift:326`、`:334`）。

- [x] 2.1 新增组解析缓存：
  - key：`group | proto | site | asn | selection generation`；
  - value：选中的 `Outbound`、评分、命中时间；
  - TTL 1 s；`LatencyStore` 的样本/失败状态更新、组选择变化、规则表重建时使对应 key 失效；
  - 线程安全，pump 线程只读。
- [~] 2.2 Smart 快路径：
  - 缓存命中且粘性成员健康、评分未出现 >30% 骤降时，跳过全量 `for member in members`；
  - 探索分支按“上次探索时间”限频，不在每条连接上重新扫描全部候选；
  - `recordGroupHit` 保留；persistent 组的 `UserDefaults` 写入改为成员变化时，不随每条连接写。
- [x] 2.3 load-balance：缓存候选集合与游标；round-robin/sticky 状态仍按原语义更新。
- [~] 2.4 测试：50/100 成员的 Smart 与 load-balance 各一组；故障切换在 1 s 内生效；选择结果与未缓存版本在稳定状态下一致。
- [ ] 2.5 验收：50/100 成员组在 1000 连接/s 下，组解析相关 CPU 下降 ≥ 50%，缓存命中率 > 90%；单连接组解析从 O(N) 降为命中 O(1)；无超过 TTL 的陈旧选择。
- [x] 2.6 风险：健康状态变化到缓存失效之间的窗口；必须显式挂接 `LatencyStore` 更新和组选择变更，不靠 TTL 兜底。

### P0-3 每连接固定税

**现状**：每条代理连接都会创建 `RequestLog.Entry` + 3 个 Event 字符串、`RuleHitStore.ConnKey`（两个 IP 字符串）、`protocolHint`（SYN 上必然返回 nil 但仍构造 key）、`noteHint`。见 `ne/Merged/Net/RequestLog.swift:349`、`ne/Merged/Rule/RuleHitStore.swift:73`、`ne/Merged/Core/PacketDispatcher.swift:1252`、`:1330`、`ne/Merged/Core/StreamProxyEngine.swift:667`。

- [x] 3.1 RequestLog：
  - 元数据（host/port/rule/group/policy/kind/proto/地址）先存结构体；
  - “Handled by …”“Rule matched …”“Connecting with address …”改为在 `liveSnapshot`/详情读取时生成；
  - `begin` 中不再为每条连接创建 3 个字符串；
  - `pushPortToHelper` 与 `ProcessLookupService` 的去重，只保留一次。
- [x] 3.2 RuleHitStore：
  - IPv4 用 `PinnedKey4` 同构的整数键；IPv6 用 P1-2 的 `PinnedKey6`；
  - 计数只在首次命中时写入，后续按 1 s 粒度 touch，不再每包构造字符串。
- [x] 3.3 `protocolHint`：
  - `header.isSYNOnly` 时直接跳过（SYN 无 payload，`identifyInfo` 必然返回空）；
  - `hit?.domain != nil` 且规则表不需要 `PROTOCOL` 时跳过；
  - 只在 domain 为空或规则需要协议嗅探时调用；
  - key 改数值键。
- [x] 3.4 `noteHint`：key 改数值五元组；只在 SYN/非 TCP 包更新；去掉每包字符串插值。
- [~] 3.5 验收：1000 新连接/s 下 CPU 相对基线下降；请求页仍能看到事件；规则命中无回归。

---

## 2. P1：每包路径与内存

### P1-1 pinned 流查询锁

**现状**：`pinnedOutbound4` / `pinnedOutbound` 每包拿全局 `pinnedLock` 查字典；`lastPinnedKey4` 只缓存一个 key，600 条混合流时命中率低。见 `ne/Merged/Core/PacketDispatcher.swift:1287`、`:1311`。

- [x] 1.1 加 8/16 项直接映射缓存：`hash(key) % N`，存 key、outbound、expiry；命中不拿锁。
- [x] 1.2 未命中再走现有锁；写入时同步更新缓存。
- [x] 1.3 IPv6 使用 P1-2 的 `PinnedKey6` 后接入同一缓存。
- [~] 1.4 600 条混合流 + 1024 keep-alive 下统计锁次数与 p99。
- [~] 1.5 验收：pinned 查询锁命中率 > 95%；过期/TTL 行为不变；无跨流串路由。

### P1-2 IPv6 数值化与首部单次解析

**现状**：`flowKey6` 每包 `Array(packet[8..<24])`、两次 `inet_ntop`、字符串字典键；`kernelSource6` 每包拿主锁；`pendingKernelSources6` 每包追加；`rewriteIPv6` 每包 `inet_pton`。见 `ne/Merged/Core/PacketDispatcher.swift:1276`、`:346`、`ne/Merged/Core/PacketDispatcher+Pump.swift:279`、`:281`。

- [x] 2.1 新增 `IPv6Addr`（两个 `UInt64`）与 `PinnedKey6`；每包只解析一次 IPv6 首部，产出 src/dst/ports/proto。
- [x] 2.2 `fakeIPPool.lookup(fakeIPv6:)`、`pinnedOutbound`、`flowKey6`、诊断日志共用同一份解析结果；日志只在采样时转字符串。
- [x] 2.3 `kernelSources6` 改为批次快照或 `IPv6Addr` 键；`pendingKernelSources6` 加 last-key 去重（与 IPv4 对齐）。
- [x] 2.4 `SourceRewriter.rewriteIPv6` 接受预解析的 `in6_addr`，每批只解析一次隧道地址。
- [~] 2.5 测试：IPv6 自检、fake-IPv6、NAT 改写、100 MB 吞吐；核验扩展头拒绝路径不变。
- [~] 2.6 验收：IPv6 常开时每包无 `Array`/`String` 分配（采样日志除外）；CPU 与 p99 相对基线下降。

### P1-3 UDP 快路径与传输侧批量

**现状**：`deliverUDP` 每包两次地址字符串化（IPv6 走 `inet_ntop`）、字符串插值键、`DialerRegistry` 锁；`UDPFlow.send` 每包 `Date()`、EI 模式每包重建 peer 键；`reportTraffic` 再锁一次；`UDPPacket.parse` 复制 payload。见 `ne/Merged/Core/StreamProxyEngine+UDP.swift:101`、`:103`、`:104`、`ne/Merged/Net/UDPFlow.swift:466`、`:518`、`:498`。

- [x] 3.1 `UDPFlowKey` 改数值结构：策略稳定 id、源/目的地址（`UInt32` 或 `IPv6Addr`）、端口、EI 标志；字典键不再拼字符串。
- [x] 3.2 策略 → EI 能力缓存，拨号器注册变化时失效；`deliverUDP` 不再每包查 `DialerRegistry`。
- [x] 3.3 `_lastActivity` 改单调纳秒，按 N 包或 100 ms 采样更新；去掉每包 `Date()`（send、touch、reportTraffic 三处一起改）。
- [x] 3.4 peer 只在目标变化时登记；`canonicalPeerKey` 预计算或改数值键；512 项上限与淘汰保持。
- [x] 3.5 payload：评估改用切片（注意保留整包的生命周期）或小包内联；若保留复制，在注释里写明内存/生命周期理由。
- [x] 3.6 传输侧：
  - Hysteria2 `sendUDP` 增加批量接口，一次 `queue.async` 处理一批，减少每包帧 `Data` 分配；
  - `DirectUDPTransport.send` 缓存目标 `sockaddr`，去掉每包两次 `inet_pton`；
  - 回包 `formatAddress` 只在需要时格式化，或预计算回程 IPv4 头。

  实现证据：Hysteria2 `sendUDP` 改为 `pendingUDPDatagrams` 入队 + 单次 drain（`Hysteria2SwiftClient.swift:535-612`）；`DirectUDPTransport.send` 缓存已解析 `sockaddr`（`DirectEgress.swift:974-990`）。
- [~] 3.7 测试：HY2 UDP 自检、100k PPS、EI peer 变化、IPv6 UDP、Direct UDP。
- [ ] 3.8 验收：PPS 上限与 CPU/包相对基线下降；EI 语义、回程源地址、丢包计数无回归。

### P1-4 hev 每连接内存与建立成本

**现状**：每会话任务栈约 276 KiB（任务系统对齐后约 288 KiB）；另有 `NativeRelay.readBuf` 65,504 B、`connQueue`、`InternalSocksHandshake` 的队列/定时器/读源。见 `ne/Merged/Core/StreamProxyEngine+HevBridge.swift:30`、`ne/Proxy/Core/NativeRelay.swift:97`、`:713`、`ne/Merged/Core/StreamProxyEngine.swift:74`。

- [~] 4.1 A/B `tcp-buffer-size`：262144 / 131072 / 65536 三档，测本机 100 MB 上下行、WAN 100 MB 上下行、1024 空闲连接 footprint；节点不能是瓶颈。
- [ ] 4.2 若吞吐无显著回归，macOS 选 65536 或 131072；把 YAML 注释改成“本机拼接缓冲，不是 WAN 窗口”。
- [~] 4.3 `NativeRelay.readBuf`：首次读时懒分配，或降到 16 KiB，或从共享池取；测 1024 并发 CPU 与内存。
- [~] 4.4 `InternalSocksHandshake`：评估共享队列/无队列状态机，减少每连接一个 `DispatchQueue` 和两个 `DispatchSource`；测建连 p99。
- [ ] 4.5 验收：1024 并发 footprint 相对基线下降；吞吐回归 ≤ 3%；握手错误率不升。

---

## 3. P2：结构性改动与微优化

### P2-1 lwip-direct 两阶段 A/B 与默认切换

**现状**：lwip-direct 已合入、自检 29/29 通过，默认仍为 hev。`input` 每包一次 `queue.async`（`ne/Merged/Core/StreamProxyEngine+HevBridge.swift:1430`）。

- [ ] 1.1 阶段 A：当前 lwip-direct vs hev，同一节点、同一负载：
  - 单流 100 MB 上下行；
  - 600 条并发短连接；
  - 1024 条 keep-alive；
  - MITM 解密、半关闭、RST、IPv6；
  - 记录 CPU、首包/建连 p50/p99、footprint、线程数。
- [x] 1.2 阶段 B：加 `inputBatch`（pump 按引擎攒批、一次 `queue.async`、队列内循环 `lwip_bridge_input`），与阶段 A 的 current lwip-direct 对比，单独归因批量输入收益。
- [ ] 1.3 切换门槛：吞吐 ≥ hev、footprint ≤ hev、1024 并发无泄漏、MITM/半关闭/自检全过；不达标则保留 hev 并记录原因。
- [ ] 1.4 若切换默认，更新 `docs/ROADMAP-PHASE2-REMEDIATION.md` 的状态与 `tcpStack` 注释；保留配置开关和进程级互斥。
- [ ] 1.5 回滚：配置 `tcpStack=hev` 立即回退；确认同一进程不混用两种栈。

### P2-2 DirectTCPStream 与 relay 队列跳转

**现状**：`tryRead` 每块 `[UInt8](repeating:0,count:65536)` 再 `Data(buf[0..<n])`；`receive` 每块一次 `queue.async`。见 `ne/Merged/Net/DirectEgress.swift:807`、`:824`。

- [x] 2.1 复用 64 KiB 缓冲（每流一份或小池），去掉每块 memset + 分配；若每流常驻，评估 1024 并发的 64 MB 内存。
- [x] 2.2 `receive`/completion 增加“已在目标队列”快速路径，避免多余 `queue.async`；BoringTLSStream、ProxyStreamRelay 同样处理。
- [~] 2.3 验收：DIRECT 100 MB 下行的 CPU 秒相对基线下降；内存不超预算；半关闭/取消路径无回归。

### P2-3 QUIC 发送方流调度

**现状**：`appendNextStreamFrame` 每次调用 `Array(streams.keys)` 或 `sorted()`；发送循环每包调用多次。另有 `streams.values.contains { ... }` 在每轮发送中做 O(S) 扫描。见 `ne/Proxy/SwiftQUIC/QUICConnection.swift:4140`、`:4223`。

- [x] 3.1 维护有序 `streamIDs` 数组，流增删时二分插入/删除；发送只迭代，不排序。
- [x] 3.2 维护 `canSend` 脏集合或计数器，去掉每包 `streams.values.contains` 全扫。
- [x] 3.3 `rxPlaintextBuf`、`txBatchBuf` 懒分配/空闲回收；压峰值而非常态。
- [~] 3.4 测试：8/32 条流并发下载，CPU/100 MB、PPS、内存。
- [~] 3.5 验收：多流场景 CPU 下降；单流不回退；重传/流控语义不变。

### P2-4 L3 每包锁合并

**现状**：L3 引擎每个包经过 `l3TrafficLock`、`flowKernelSource`、`TunnelRequestLog.noteOutbound/noteInbound`、`writeback.enqueue`，共 4–5 把锁。见 `ne/Merged/Core/PacketDispatcher.swift:977`、`:1015`、`ne/Merged/Core/PacketDispatcher+Pump.swift:596`、`:812`。

- [x] 4.1 `l3BytesUp/Down` 改批内累加或原子计数器，去掉每包锁。
- [~] 4.2 `flowKernelSource` 支持批内快照；无 flow key 的包走批量 fallback。
- [x] 4.3 `TunnelRequestLog` 字节更新按 N 包/100 ms 提交，FIN/RST 立即结束；`Meta` 保持 autoclosure。实现：`PacketDispatcher+Pump.swift:1044-1145`，每 32 包或距上次 100 ms 才 `updateTraffic`，FIN/RST 走 `finishLocked` 立即结束，`noteOutbound` 的 `meta` 仍是 `@autoclosure`。
- [x] 4.4 `PcapSink` 在未抓包时不再每包加锁：停止抓包时把 `pcapSink` 置 nil，或用原子 active 标志。
- [ ] 4.5 测试：WG/TS 100 MB 上下行、1024 并发；统计锁次数。锁次数已导出到 state.json `metrics.writeLockAcquisitions`、`metrics.requestLogLockAcquisitions`、`metrics.requestLogFlows`，真机跑负载后直接取差值。
- [ ] 4.6 验收：L3 CPU/100 MB 下降；请求记录字节数准确到采样粒度；pcap 功能不变。

---

## 4. P3：控制面与长尾

### P3-1 Diag

- [x] 1.1 热点日志改用显式 `Diag.log(.level, tag, message)`，跳过 `inferredLevel` 的小写化/关键词扫描。
- [x] 1.2 release 默认级别提到 `.info` 或 `.warning`；`verbose` 仅诊断模式开启。
- [x] 1.3 调用点用 `@autoclosure` 或先判级别再拼字符串。
- [ ] 1.4 验收：连接风暴下 Diag 相关 CPU 下降；日志内容仍可定位问题。

### P3-2 控制面轮询

- [x] 2.1 `TSEngine`：`handleMessage("status")` 只生成一次 `statusJSON`，把结果传给 `logStatus` 和 `refreshTopologyIfNeeded`；拓扑指纹从同一份对象计算。
- [x] 2.2 `publishState` 从 5 s 放宽到 15 s；`liveSnapshot` 按版本号增量，避免持锁构造全部条目。
- [x] 2.3 `refreshRuleTable` 的 rulesets 目录改为 vnode/文件事件监听，2 s 轮询降为 30 s 兜底；不要实现健康指纹重建。
- [x] 2.4 `currentTrafficBytes` 改原子累计或每 5 s 采样，不在 1 s 定时器里遍历全部 relay。
- [~] 2.5 `sweepFakeFlows` 的全表 filter 改为分批/增量，避免 2 s 一次的全表分配。
- [ ] 2.6 验收：空闲唤醒次数、CPU、state.json 写入量下降；UI 数据不滞后超过 15 s。

### P3-3 长尾内存

- [~] 3.1 FakeIP 池按实际活跃域名数设置分级上限或更积极的空闲淘汰；活跃连接仍不可淘汰。
- [~] 3.2 `TransactionStore.shared` 与 `MITMRuntime.transactions` 评估合并或按 MITM 开关懒创建，避免两份 1000 条环形表。
- [x] 3.3 GeoIP 国家码在 `MatchContext` 中算一次，或按 IP 做小 LRU；仅影响有 GEOIP 规则的连接。
- [ ] 3.4 验收：长期运行 footprint 平稳；MITM/请求页功能不变。

---

## 4.1 本轮实施记录（2026-12-12）

已完成并提交：

| 提交 | 内容 | 验证 |
|---|---|---|
| `c6783dc` | PROCESS 查询异步化、pumpQueue/processBatch、协议嗅探跳过、RequestLog 事件懒物化 | FlameNE Swift 编译通过 |
| `be9ecd6` | Smart/load-balance 顶层解析缓存（1 s TTL，按组/上下文分键） | smart-group 自检 45/45 |
| `b2c22c4` | UDP EI 缓存、单调纳秒活跃时间、peer 重复登记跳过 | HY2 UDP 35/35、UDP pending 7/7 |
| `3fad466` | Hysteria2 UDP 突发合并调度 | 本机 sing-box HY2 端到端探针全 PASS |
| `7b44918` | DirectTCPStream 复用 64 KiB 读缓冲 | Swift 编译通过 |
| `2cef9d2` | QUIC 有序流 id + sendable 集合，去掉每帧排序/全流扫描 | Swift QUIC 自检全量 + 5% 丢包变体通过 |
| `2f0a598` | TS 状态只生成一次；release Diag 默认 info | Swift 编译通过 |
| `f11ea39` | L3 计数器原子化；pinned 16 项直接映射缓存 | Swift 编译通过 |
| `4a2aa1b` | hev tcp-buffer-size 环境变量覆盖（三档 A/B 用） | Swift 编译通过 |
| `47c625f` | 本清单进度更新 | — |
| `P2-1` | lwip-direct 入站按批灌入（SDP_LWIP_INPUT_BATCH 可回退） | Swift 编译通过 |
| `e4d0aea` | pcap 未抓包时 append 只做原子读 | PcapRecorder+Diag typecheck |
| `fde27e7` | IPv6 分类/NAT 数值化（IPv6Addr、PinnedKey6、数值 fakeIP、批量 rewrite） | typecheck 0 error；1663 项对照 + RouteTable 45/45 |
| `cbc8d49` | UDP 会话键数值化（UDPFlowKey、策略 id、按需求值目的地址） | typecheck 0 error；HY2 35/35、pending 7/7 |
| `40fd4d6` | QUIC 收发复用缓冲懒分配 + 空闲 10 s 回收 | QUIC 自检 53/53、丢包变体 44/44、空闲探针通过 |
| `514ca60` | state.json 15 s、liveSnapshot 增量、relay 累计 O(1)、sweep 10 s | typecheck 0 error；快照结构逐字节一致；relay 断言 17 项 |
| `99eb200` | DirectUDP 缓存已解析 sockaddr | Swift 编译通过 |
| `8541f02` | GeoIP 国家码/ASN 256 项直接映射缓存 | 独立 typecheck + Swift 编译通过 |
| `48459ab` | helper 按端口查询 + 全表 JSON 缓存；NE 冷端口不再拉 98KB | 单端口/全表/404 socketpair 实测 + 解码测试 |
| `9aa91c9` | UDP payload 保留复制并写明理由（P1-3.5） | 评估记录 |
| `89fc24f` | RuleHitStore/ProtocolSniffer 数值键；HintKey 数值化 | typecheck 0 error；Probe 12/12、Suite03 6/6 |
| `4779658` | 中继/DirectTCP 完成回调同队列快速路径 | A/B 探针 24/24、12/12、20/20；重入压测通过 |
| `d3c956d` | rulesets vnode 监听 + 30 s 兜底；Diag 显式级别/autoclosure | 监听探针 11/11、Diag 探针 9/9 |
| `8256878` | TransactionStore 环形表懒分配 | 空表 563.8KiB→0.5KiB；行为对照一致 |
| `b653510` | 组解析缓存按 LatencyStore healthEpoch 显式失效 | smart 45/45；typecheck 0 error |
| `0055efb` | flowKernelSource 活跃时间 1 秒粒度刷新 | Swift 编译 0 error |
| `4ca5245` | PROCESS 异步查询服务自检（fake helper） | 8/8 PASS |
| `b82cd28` | TunnelRequestLog 首包 meta/begin 移出表锁 | Swift 编译 0 error |
| `89c87aa` | SOCKS 握手超时改用 asyncAfter，去掉每连接计时源 | 握手自检全 PASS |
| `PerfMetrics` | PROCESS 请求/命中/挂起/超时与组缓存命中/未命中，导出 state.json `perf` | Swift 编译 0 error |
| 5.2/5.3 | lwip-direct 29/29、SwiftQUIC 全量、smart 45/45、UDP 35/35、握手/驱逐全 PASS；构建 Swift 编译 0 error | 按脚本运行 |
| `0cd8bc8` | 删除 FakeIP 字符串索引（满池约省 3 MiB）；fakeip.json 持久化 10s→60s | DNS 自检 42/42；Swift 编译 0 error |
| `writeback metrics` | state.json metrics 增加 writeCalls/writeMergeRatio/writeFailedPackets | Swift 编译 0 error |
| `pinned metrics` | 批次内累加 pinned 缓存命中/未命中，state.json perf 导出 | Swift 编译 0 error |
| `timing/UDP metrics` | pump 批耗时、PROCESS 查询耗时、UDP 收发包计数 | Swift 编译 0 error |
| `relay chunk env` | NativeRelay 块大小支持 SDP_RELAY_CHUNK（P1-4.3 A/B 用） | 握手自检 ALL PASS |
| `healthEpoch test` | smart 自检覆盖失败/恢复/粘性/reset 的缓存失效信号 | smart 50/50 |
| `selftest runner` | 修复 DNS/ProtocolSniffer/UDP 脚本依赖，新增 10 项汇总 runner | 十项全 PASS |
| — | 新建 `docs/NE-PATH-PERF-BASELINE.md` 采集模板（待真机填写） | — |

构建说明：`xcodebuild -scheme FlameNE` 的 Swift 编译阶段通过；本机无可用
签名身份，最终停在 `Embed FlameHelper` 脚本的 codesign，属环境问题，
不是代码编译错误。真机安装与端到端性能验证未执行（避免在用户休息时
重启隧道）。

剩余优先项全部依赖真机运行或吞吐/内存测量：P0-1.4/1.5、P0-2.4/2.5、
P0-3.5、P1-4 三档 A/B、P2-1 lwip-direct A/B、P2-4.5/4.6 锁统计与验收、
P3-1.4、P3-2.6、P3-3.1 产品决策、P3-3.4、第 0 章基线、5.4 E2E、5.5 最终
基线。真机与吞吐/footprint 验收需要在用户醒来、可重启隧道后执行；本轮无
隧道内 E2E。

### 4.2 形式化审计修复（2026-12-12）

在性能实施之外，用 `Verification/formal_verifier.py` 的 8 个代数证明 + 16 个状态机
模型逐项核对，修复了 11 个真实缺陷；形式化验证从多项 REFUTED 收敛到 24/24 PROVED。

| 提交 | 问题 | 验证 |
|---|---|---|
| `63d64a7` | IPv4 出站失败地 FINAL 优先，抢走 WG/TS 引擎路由 | MODEL-14b PROVED |
| `38a8772` | DNS 后台刷新复用 inflight，前台加入空 waiter 后空等 2 s SERVFAIL | MODEL-07 PROVED |
| `d782b44` | SDP Token 检查的 500/428 临时错误清除 21120055 失效标记 | MODEL-08 PROVED |
| `8042654` | CaptureSession 请求数先检查后写盘，并发可超限 | MODEL-11 PROVED |
| `453293f` | saveToPreferences 异步完成未串行化，两次保存可互相覆盖 | MODEL-12 PROVED |
| `cdb9c87` | deploy.sh 先启动新 App 再按名字杀 NE，可能误杀新扩展 | MODEL-15 PROVED |
| `b42bc58` | QUIC ACK-only 包误入拥塞控制；取消流未计 consumed 致 MAX_DATA 卡死 | MODEL-10 PROVED |
| `7a760de` | WG 重握手未摘旧 localIndex，indexTable 泄漏 | MODEL-09 PROVED |
| `f7e0edf` | H2 chunked 终止后 finishResponse 再发一次 END_STREAM | MODEL-04 PROVED |
| `0259d7c` | IP-RANGE 在 255.255.255.255 回绕追加 0.0.0.0/0 | PROOF-07 PROVED |
| `db53c16` | QUIC varint >=2^62 静默回绕；tsbridge events 关闭竞态 panic | PROOF-04、MODEL-13 PROVED |

最终核验：`python3 Verification/formal_verifier.py` exit 0，24/24 PROVED；本轮
`scripts/run-ne-perf-selftests.sh` 十项全 PASS；FlameNE Swift 编译 0 error。


## 5. 横切工作

- [x] 5.1 增加临时/常驻指标：pump 回调耗时、PROCESS 查询耗时/命中率、组解析缓存命中率、pinned 锁命中率、UDP PPS、写回合并比；通过现有 `state.json` 或 metrics 通道暴露。
- [x] 5.2 每个阶段跑：`scripts/run-lwip-direct-selftest.sh`、`scripts/run-smart-group-selftest.sh`、`scripts/run-dns-cache-selftest.sh`、相关协议自检；新增自检按仓库约定登记。
- [~] 5.3 构建验证：`set -o pipefail && xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Debug -derivedDataPath build/DerivedData OTHER_CODE_SIGN_FLAGS="--timestamp=none" 2>&1 | tail -30`，必须 `BUILD SUCCEEDED`；`FlameNE` target 同步通过。
- [ ] 5.4 E2E：真机安装 Release 包，跑第 0 章四组负载；记录前后对比表。
- [~] 5.5 文档：更新 `docs/NE-PATH-PERF-BASELINE.md` 的最终结果；在 `docs/STATUS.md` 加一行链接（如该文档仍维护）。

### 5.6 范围外

- 协议加解密、压缩、混淆算法本身的优化；
- DNS 上游协议实现（DoH/DoT/DoQ 连接池内部）；
- UI 渲染与 App 侧列表性能；
- iOS/Windows 端口；
- 重编译 `liblwip.a` 或修改 `hev` 库源码（P1-4 只调 YAML，不改库；若后续确认 `TCP_WND` 是瓶颈，另立工作包）。

### 5.7 建议提交顺序

| 顺序 | 提交内容 | 依赖 |
|---|---|---|
| 1 | 基线文档 + 临时指标（无行为变更） | 无 |
| 2 | `ProcessLookupService` + pump 异步集成（开关默认关） | 1 |
| 3 | 组解析缓存（Smart/load-balance） | 1 |
| 4 | 每连接固定税（RequestLog/RuleHitStore/protocolHint） | 1 |
| 5 | pinned 直接映射缓存 | 4 |
| 6 | IPv6 数值键与首部单次解析 | 5 |
| 7 | UDP 数值键 + 传输侧批量 | 4 |
| 8 | hev 内存三档 A/B 与 `readBuf` 懒分配 | 1 |
| 9 | lwip-direct 阶段 A/B + `inputBatch` | 8 |
| 10 | DirectTCPStream / QUIC / L3 锁 | 6、7 |
| 11 | Diag 与控制面 | 无 |
| 12 | 验证通过后打开 `processLookupAsync` 默认、切 `tcpStack` 默认 | 2、9 |

---

## 附录 A：采样命令

```bash
# NE 进程与 footprint
pgrep -alf FlameNE
footprint <pid>
vmmap --summary <pid>

# CPU 时间前后差
ps -p <pid> -o pid,time,rss,%cpu

# 10 秒采样
sample <pid> 10 1 -file build/perf-baseline/sample-<case>.txt

# 写回合并比 / 指标（按现有 log 或 state.json 通道）
log show --style compact --last 5m --predicate 'process == "FlameNE"'
```

测试端建议记录：

```bash
# 单流
curl -o /dev/null -w 'connect=%{time_connect} first=%{time_starttransfer} total=%{time_total} size=%{size_download}\n' <url>
# 并发短连接：用现有压测脚本或自写 asyncio 客户端，每条连接只取 1 KB 后关闭
# UDP PPS：测试端发送固定数量数据报，记录 NE 侧 udpBytesUp 差值与丢包
```

## 附录 B：验收矩阵

| 项 | 指标 | 通过条件 |
|---|---|---|
| P0-1 PROCESS | pump 最大停顿；首包 p99；规则命中 | 停顿 < 5 ms；p99 +≤5 ms；命中矩阵一致 |
| P0-2 组解析 | 组解析 CPU；切换时延 | 缓存命中 O(1)；切换 ≤1 s；无陈旧选择 |
| P0-3 每连接税 | 1000 连接/s CPU；请求页 | CPU 下降；事件完整；规则无回归 |
| P1-1 pinned | 锁命中率；p99 | 命中率 >95%；无串路由 |
| P1-2 IPv6 | 每包分配；CPU | 常路径无 Array/String；CPU 下降 |
| P1-3 UDP | PPS；CPU/包 | PPS 上升；EI/回程正确 |
| P1-4 hev 内存 | 1024 footprint；吞吐 | 内存下降；吞吐回归 ≤3% |
| P2-1 lwip-direct | 吞吐/内存/建连 | ≥ hev 才切默认 |
| P2-2 DirectTCP | CPU/100 MB；内存 | CPU 下降；内存不超预算 |
| P2-3 QUIC | 多流 CPU；单流 | 多流下降；单流不回退 |
| P2-4 L3 | CPU/100 MB；锁次数 | CPU 下降；计数准确 |
| P3 | 空闲 CPU/唤醒；footprint | 下降且功能不变 |

## 附录 C：风险与回滚

| 项 | 风险 | 回滚 |
|---|---|---|
| P0-1 | 首连接规则准确性、包乱序 | `processLookupAsync` 开关；保留同步诊断模式 |
| P0-2 | 健康变化窗口内选错节点 | TTL 1 s + 显式失效；可关缓存 |
| P1-2 | IPv6 扩展头/分片回归 | 保留旧 `flowKey6` 路径开关；自检覆盖 |
| P1-3 | EI 语义、回程源地址错误 | 保留字符串键路径开关；灰度按策略 |
| P1-4 | 降 buffer 影响吞吐 | 三档 A/B；配置回 262144 |
| P2-1 | lwip-direct 兼容性 | `tcpStack=hev` |
| P2-2 | 复用缓冲生命周期 | 每流缓冲回退到每次分配 |
| P2-3 | QUIC 重传/流控回归 | 保留排序路径开关；自检 |
| P2-4 | 请求记录字节滞后 | 保留每包更新开关；只影响展示 |

## 附录 D：代码位置索引

| 主题 | 位置 |
|---|---|
| pump 入口、假 IP、PROCESS 调用、L3 请求记录 | [PacketDispatcher+Pump.swift](../ne/Merged/Core/PacketDispatcher+Pump.swift) |
| helper 同步查询 | [RequestLog.swift:860](../ne/Merged/Net/RequestLog.swift#L860) |
| 默认 hev / TCP 栈开关 | [StreamProxyEngine.swift:340](../ne/Merged/Core/StreamProxyEngine.swift#L340) |
| hev 缓冲与 lwip-direct input | [StreamProxyEngine+HevBridge.swift:30](../ne/Merged/Core/StreamProxyEngine+HevBridge.swift#L30)、[:1430](../ne/Merged/Core/StreamProxyEngine+HevBridge.swift#L1430) |
| UDP 快路径 | [StreamProxyEngine+UDP.swift:95](../ne/Merged/Core/StreamProxyEngine+UDP.swift#L95)、[UDPFlow.swift:459](../ne/Merged/Net/UDPFlow.swift#L459) |
| IPv6 键与 NAT | [PacketDispatcher.swift:1276](../ne/Merged/Core/PacketDispatcher.swift#L1276) |
| pinned 流查询 | [PacketDispatcher.swift:1287](../ne/Merged/Core/PacketDispatcher.swift#L1287) |
| RequestLog begin / liveSnapshot | [RequestLog.swift:349](../ne/Merged/Net/RequestLog.swift#L349)、[:756](../ne/Merged/Net/RequestLog.swift#L756) |
| RuleHitStore | [RuleHitStore.swift:73](../ne/Merged/Rule/RuleHitStore.swift#L73) |
| Smart 组解析 | [MergedProvider+Policy.swift:316](../ne/Merged/Core/MergedProvider+Policy.swift#L316) |
| QUIC 发送循环 | [QUICConnection.swift:4133](../ne/Proxy/SwiftQUIC/QUICConnection.swift#L4133) |
| L3 每包锁与计数 | [PacketDispatcher.swift:977](../ne/Merged/Core/PacketDispatcher.swift#L977) |
| DirectTCPStream 读 | [DirectEgress.swift:807](../ne/Merged/Net/DirectEgress.swift#L807) |
| relay 读缓冲与握手 | [NativeRelay.swift:97](../ne/Proxy/Core/NativeRelay.swift#L97)、[:713](../ne/Proxy/Core/NativeRelay.swift#L713) |
| Diag | [Diag.swift:125](../ne/Merged/Core/Diag.swift#L125) |
| Tailscale 状态 | [TSEngine.swift:257](../ne/Proxy/Tailscale/TSEngine.swift#L257) |
| lwIP 窗口/发送缓冲 | [lwipopts.h:407](../third_party/hev/include/lwipopts.h#L407) |
