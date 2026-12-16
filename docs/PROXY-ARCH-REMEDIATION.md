# 代理数据面改造计划（对标 Surge / mihomo / sing-box）

> 状态：已完成（2026-11-27，W1–W8 见 STATUS.md） · 来源：2026-11 架构审查 · 适用：macOS NE（`FlameNE`）
>
> 本文是**给实施 agent 的施工指南**。每个工作包（W1–W8）自成一体：现状证据、目标、设计、改动点、验收、坑。
> 不包含代码风格与非必要的抽象重构；只为解决下列具体缺陷引入最小必要的接口变化。

---

## 0. 全局约束（所有工作包必须遵守）

1. **先读 [ARCHITECTURE.md](ARCHITECTURE.md)**。常驻逻辑在 NE；本计划全部改动都在 `ne/` 内。
2. **禁止运行 `xcodegen generate`，也禁止运行 `scripts/build-xcode.sh`**（它内部会跑 xcodegen）。`SDP.xcodeproj` 不在 git 里、没有备份，被覆盖就找不回来。
   - 构建验证用：`xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Debug -derivedDataPath build/DerivedData 2>&1 | tail -30`，必须 `BUILD SUCCEEDED`，且 `SDP` 与 `FlameNE` 两个 target 都参与编译。
   - **新增 .swift 文件**必须同时：登记到 `SDP.xcodeproj/project.pbxproj`（`path = ne/...; sourceTree = SOURCE_ROOT`，`lastKnownFileType = sourcecode.swift`，加入 FlameNE 的 Sources build phase）**和** `project.yml`。能不新增文件就不新增（优先放进现有文件）。
3. **每个工作包单独提交**，提交前工作区干净；提交信息格式沿用 `perf(proxy): ...` / `fix(proxy): ...`。
4. **自检脚本模式**：参考 [run-hy2-udp-flow-selftest.sh](../scripts/run-hy2-udp-flow-selftest.sh)——`swiftc` 只编译被测文件 + `Tools/<Name>SelfTest.swift`，mock 掉网络。新增纯逻辑都要配一个这样的自检脚本（`scripts/run-<name>-selftest.sh` + `Tools/<Name>SelfTest.swift`；这两类文件不进 Xcode 工程）。
5. **热路径纪律**：`PacketDispatcher.pump()` 的 `readPackets` 回调里**禁止任何阻塞**（信号量 wait、同步网络 I/O、`DispatchQueue.sync` 到可能繁忙的队列）。这是 W1 要修的问题，后续改动不得再引入。
6. 已有指标（`rejectedTcpConnections` / `rejectedUDPFlows` 等，见 `state.json`）要保留；新增行为补对应计数器，便于真机对账。

---

## 1. 总览与排期

| ID | 工作包 | 优先级 | 依赖 | 预估规模 |
|---|---|---|---|---|
| W1 | UDP 新流异步建立（解除 TUN 读循环阻塞） | P0 | — | 中 |
| W2 | 网络切换 / 睡眠唤醒统一复位 | P0 | — | 中 |
| W3 | UDP Endpoint-Independent NAT（Full Cone）+ 去掉每流一线程 | P0 | W1 | 大 |
| W4 | DNS：响应缓存 + DoH 长连接 + 去阻塞 | P1 | — | 大 |
| W5 | TCP 入口：并发上限与压力驱逐 | P1 | — | 小 |
| W6 | 内部 SOCKS 握手非阻塞化 | P1 | W5 | 中 |
| W7 | UDP 分级空闲超时 | P2 | W1（同文件） | 小 |
| W8 | 策略组补齐：url-test tolerance/失败剔除、切换断开旧连接、按组健康检查 | P2 | — | 中 |

**并行建议**（按文件冲突划分）：
- 组 A（`StreamProxyEngine+UDP.swift` / `UDPFlow.swift`）：W1 → W7 → W3，串行，一个 agent。
- 组 B（`DnsProxy.swift` 及 DNS 相关）：W4，一个 agent。
- 组 C（`StreamProxyEngine+HevBridge.swift`）：W5 → W6，一个 agent。
- 组 D（`MergedProvider+Policy.swift` / `LatencyStore.swift`）：W8，一个 agent。
- W2 跨文件（MergedProvider、StreamProxyEngine、各 Dialer），**在组 A 完成 W1 后**由单独 agent 做，或最后做。

明确**不在本计划内**（记录为后续）：IPv6 fake-IP（fake-ip6）、fake-IP 池 LRU 回收、Clash 兼容 external-controller API、用 lwIP 直接交付连接替代本地 SOCKS 回环（W6 之后再评估）。

---

## W1. UDP 新流异步建立（P0）

### 现状
- 调用链：[`pump()`](../ne/Merged/Core/PacketDispatcher+Pump.swift) 的 `flow.readPackets` 回调 → `deliverTo` → 流式引擎 `engine.deliver(...)`（同步）→ [`deliverUDP`](../ne/Merged/Core/StreamProxyEngine+UDP.swift) → `dialer.udpTransport(host:port:queue:)`。
- 多个 `udpTransport` 用信号量同步等握手：Trojan（[TrojanDialer.swift](../ne/Proxy/Trojan/TrojanDialer.swift) `udpTransport`，`sem.wait` 5s）、Hysteria2（[Hysteria2Dialer.swift](../ne/Proxy/Hysteria/Hysteria2Dialer.swift) `udpTransport`，10s；realm 下 `waitForRealmTunnel(timeout: 30)`）。其余 `udpTransport` 实现（VLESS/VMess/Snell/AnyTLS/TUIC/ShadowQUIC/Mieru/Sudoku/TrustTunnel/MASQUE/SOCKS5/SSR/Gost）同类风险需逐个确认。
- `pump()` 在回调处理完整批后才再次 `readPackets`，因此**一个新 UDP 流的握手期间整机 TUN 流量停摆**；节点不通时停 5–10 s。
- 对比：mihomo/sing-box 入站与拨号在不同 goroutine，拨号期间缓冲该流报文；Surge 同样异步。

### 目标
`deliverUDP` 在 pump 线程上只做：查表 → 已有流则 `send`；新流则登记 pending 并入队，**立即返回**。transport 创建在后台完成。

### 设计
在 `StreamProxyEngine` 内（`StreamProxyEngine+UDP.swift`）引入 pending 流状态，**不改 `ProxyDialer` 协议**（各协议的 `udpTransport` 仍可以阻塞，只是不再在 pump 线程上被调用）：

```swift
final class PendingUDPFlow {
    var queued: [(packet: Data, udp: UDPPacket.Parsed)] = []   // 上限 16 个包 / 64 KiB，超出丢最旧
    let createdAt = Date()
}
var pendingUDP: [String: PendingUDPFlow] = [:]   // 受 udpLock 保护，key 与 udpFlows 相同
```

`deliverUDP` 新流程：
1. `udpLock` 内：`udpFlows[key]` 命中 → 解锁后 `send`，返回。
2. `pendingUDP[key]` 命中 → 追加到 `queued`（超限丢最旧并计数 `droppedPendingUDPPackets`），解锁返回。
3. 上限检查改为 `udpFlows.count + pendingUDP.count < maxUDPFlows`（替代现有 `pendingUDPFlows` 计数器）；超限沿用现有 ICMP 拒绝逻辑。
4. 插入 `pendingUDP[key]`（首包入队），解锁，`Self.udpTransportQueue.async { self.establishUDP(key:...) }`。
   - `udpTransportQueue` 当前是串行队列（`sdp.udp.transport`）。**改为并发队列**（`attributes: .concurrent`）或新建并发的 `udpSetupQueue`，否则一个慢握手会串行阻塞其他新流。注意：现有 transport 把这个 queue 当回调队列使用，若改成并发需确认各 transport 内部不依赖其串行性——稳妥做法是**新建** `udpSetupQueue`（并发，`.utility`）只用于调用 `udpTransport(...)`，原 `udpTransportQueue` 原样作为 transport 的工作队列传入。
5. `establishUDP`：执行原有的 transport 选择逻辑（DIRECT / dialer.udpTransport / unsupported 行为 / LatencyStore 记账 / UDPFlow 构造 / onFirstReply 回调）。完成后在 `udpLock` 内：取出并删除 `pendingUDP[key]`；成功则 `udpFlows[key] = created`；解锁后 `created.start()`，按顺序 `send` 全部 `queued`。失败则丢弃队列，若 `RejectResponder.response(for: firstPacket)` 可用则回一条 ICMP unreachable，让应用快速失败。
6. `stop()` 与 W2 的复位路径要同时清空 `pendingUDP`；`establishUDP` 完成时若引擎已 stopped 或 key 已被清理，则 `transport.close()` 后返回。
7. pending 超时保护：`establishUDP` 自身依赖各 transport 的超时（≤30 s）；`sweepUDPFlows` 额外清理 `createdAt` 超过 35 s 的 pending 项（防御性）。

### 改动点
- `ne/Merged/Core/StreamProxyEngine+UDP.swift`：拆 `deliverUDP` 为「快路径 + establishUDP」。
- `ne/Merged/Core/StreamProxyEngine.swift`：新增 `pendingUDP`、`udpSetupQueue`；删除 `pendingUDPFlows`；`stop()` 清理。

### 验收
- 新增 `Tools/UDPPendingSelfTest.swift` + `scripts/run-udp-pending-selftest.sh`：mock 一个 `udpTransport` 阻塞 2 s 的 dialer；在其阻塞期间对**另一条**已建立流连续投递 100 个包，断言 `deliver` 每次调用耗时 < 5 ms，且阻塞流建立后其排队的包按序全部发出。若 `StreamProxyEngine` 依赖过多难以 swiftc 单独编译，则把 pending 队列逻辑抽成同文件内的小型纯类型（`PendingUDPTable`）单独测试——这是为可测性允许的最小抽取。
- `xcodebuild` 通过。
- 真机：配置一个 Trojan 节点承载 UDP，开启 `ping` 循环（走 TUN 的任意 TCP/ICMP 外流量）同时触发大量新 UDP 流（如 `for i in $(seq 1 50); do dig @1.1.1.1 example$i.com; done` 经代理），观察 ping 不再出现秒级尖峰。

### 坑
- `defer { pendingUDPFlows -= 1 }` 现有逻辑删除时，确认所有提前返回分支都改成删 `pendingUDP[key]`。
- 队列中的包是 `Data`，注意不要在入队时复制整包以外的大缓冲（只保留 `UDPPacket.Parsed` 需要的部分即可；`payload` 本身是切片）。

---

## W2. 网络切换 / 睡眠唤醒统一复位（P0）

### 现状
- [`MergedProvider+Policy.swift`](../ne/Merged/Core/MergedProvider+Policy.swift) 的 `pathUpdateHandler` → `refreshExcludesForPath()`：只刷新排除路由、`resetDNSUpstreamHealth()`、`reapplySettings()`。
- 未清理：Hysteria2 复用的 QUIC client（`preparedClient`）、TUIC/ShadowQUIC 等 QUIC 会话、`TransportLayer.closeAllGRPCPools()` 管理的 gRPC 池、MITM `H2UpstreamPool`、SingMux/VLESSMux 会话、所有 `UDPFlow`、W1 的 pending 流、DoT 长连接。
- `NEPacketTunnelProvider` 未覆盖 `sleep(completionHandler:)` / `wake()`。
- 后果：Wi-Fi↔蜂窝、合盖唤醒后，复用连接要等空闲超时才发现失效，表现为切网后数十秒「半断网」。
- 对比：sing-box `interface_monitor` → `ResetNetwork()` 关闭所有出站池；mihomo 接口变化时关闭连接；Surge 切网重建。

### 目标
一个统一入口 `MergedProvider.resetNetworkState(reason:)`，在「物理路径 key 变化（非首次）」和 `wake()` 时调用，清理所有绑定旧网络的长寿命状态。

### 设计
1. `StreamProxyEngine.resetForNetworkChange()`：
   - 关闭并清空 `udpFlows` 与 `pendingUDP`。
   - 让所有 dialer 丢弃复用连接：**首选**在 `ProxyDialer` 协议上增加一个带默认空实现的可选方法 `func resetPooledConnections()`（协议要求 + 扩展默认实现，注意 Dialer.swift 注释里提到的 existential 派发坑：**必须声明为协议要求**，否则不会派发到具体实现）。`DialerRegistry` 增加 `resetAllPooledConnections()` 遍历调用。
   - 需要实现 `resetPooledConnections()` 的 dialer（逐个 grep `client`、`pool`、`mux`、`session` 成员确认）：Hysteria2（`client?.cancel(); client = nil`）、Hysteria1、TUIC、ShadowQUIC、MASQUE（流式部分）、AnyTLS（会话池）、带 SingMux / VLESSMux / gRPC / H2 复用的 dialer、Mieru、Sudoku 多路复用。
   - 调 `TransportLayer.closeAllGRPCPools()`。
2. 已建立的 TCP 中继：**默认关闭全部活跃中继（代理与直连）**，与 Surge 默认行为一致（旧 socket 绑定旧接口，留着只会卡死）。实现方式：`NativeRelay` / `ProxyStreamRelay` 维护活跃集合（加锁），网络切换 / 唤醒复位时调用 `cancelAllRelays()` 逐个 `cancel()`；`cancelAllProxyRelays()` 仅作为只关闭代理中继的兼容接口保留。复位日志中的 `tcp` 计数现含直连中继。
3. DNS：`DnsProxy.resetUpstreamHealth()` 已存在；另外关闭 DoT 通道（`DnsDoTConnection.swift` 的 `DoTChannel`）和 W4 新增的 DoH 连接，并清空 DNS 响应缓存中**直连解析**结果（不同网络的 CDN 结果不同）。
4. MITM：`H2UpstreamPool.closeAll()`。
5. 调用点：
   - `pathUpdateHandler` 中 `guard !first, path.status == .satisfied` 之后，在 `refreshExcludesForPath()` 之前调用 `resetNetworkState(reason: "path")`。加 2 s 去抖（路径抖动时可能连续回调）。
   - Provider 子类（查 `ne/main.swift` 与 MergedProvider 定义中的 `NEPacketTunnelProvider` 子类）覆盖 `override func wake()` → `resetNetworkState(reason: "wake")`；`sleep` 只调用 completionHandler，不做清理。
6. 在 `state.json` 指标中加 `networkResets` 计数与最后一次原因、时间。

### 改动点
`ne/Merged/Core/MergedProvider+Policy.swift`、`MergedProvider.swift`、`StreamProxyEngine.swift`、`ne/Proxy/Core/Dialer.swift`（协议 + 注册表）、各协议 Dialer、中继文件（`ne/Proxy/Core/NativeRelay.swift` 及 ProxyStreamRelay 所在文件）、`ne/Merged/Net/DnsProxy.swift`、`DnsDoTConnection.swift`、`ne/MITM/H2UpstreamPool.swift`。

### 验收
- 自检：mock dialer 计数 `resetPooledConnections` 调用次数，断言 `DialerRegistry.resetAllPooledConnections()` 派发到具体类型（验证 existential 派发）。
- 真机：HY2 节点下持续 `curl` 循环，切换 Wi-Fi→手机热点，恢复时间从数十秒降到 ≤3 s；日志出现一次 `network reset (path)`，无重复风暴。
- 合盖 1 分钟后唤醒，首个请求成功。

### 坑
- 路径 key 只算物理接口（现有逻辑已规避 utun 自激循环），复位必须挂在同一个去重之后，**不要**挂在 `reapplySettings` 内部，否则会形成「设置下发 → 路径变 → 复位 → 设置下发」循环。
- `wake()` 时 `PhysicalPath` 可能尚未更新；复位只清状态，不要在 wake 里同步拨号。

---

## W3. UDP Endpoint-Independent NAT（Full Cone）+ 去掉每流一线程（P0）

### 现状
- 流 key = `policy|src:port|dst:port`（[`deliverUDP`](../ne/Merged/Core/StreamProxyEngine+UDP.swift)），每个目的地一条上游会话。
- [`UDPFlow`](../ne/Merged/Net/UDPFlow.swift) 回包源地址固定为 `targetIP:targetPort`，只能回给原目的地 → 对外表现为 Symmetric NAT：STUN/WebRTC/P2P 游戏/BT 打洞失败；Trojan/VLESS/VMess 每个新目的地都是一条新 TCP+TLS 连接；256 上限很快被占满。
- 每个 `UDPFlow` 有独立 `readQueue` 并在其上**阻塞**执行 `transport.receive()` 循环 → 每条活跃 UDP 流常驻一个线程，256 条即 256 个线程。
- 有利条件：`UDPFlowTransport.send(_:host:port:)` **已是逐包寻址**，`receive()` 已返回 `address`；Trojan / Shadowsocks / SS2022 / SS-UOT / TUIC 的 `send` 已经把 host/port 编进每个包。
- 对比：mihomo / sing-box 默认 endpoint-independent mapping：一个本地 `src:port` 对应一条上游 PacketConn，每包带目标地址。

### 目标
对支持逐包寻址的协议，流 key 改为 `policy|src:port`；回包按 `receive()` 返回的地址还原源地址；接收改为非阻塞或共享少量线程。

### 设计
1. **能力声明**：在 `UDPFlowTransport` 协议加 `var isEndpointIndependent: Bool { get }`（协议要求 + 扩展默认 `false`）。逐一核对并对以下实现返回 `true`：Shadowsocks（含 2022、UOT）、Trojan、TUIC、Hysteria2/1（确认会话层是否逐包带地址）、VLESS（仅 XUDP/mux 模式；纯 VLESS UDP 握手绑定单目标的保持 false）、VMess（同理）、SOCKS5 UDP ASSOCIATE、DIRECT（`DirectUDPTransport` 改为未 connect 的 socket，用 `sendto`/`recvfrom`）。不确定的一律 false。
2. **流表**：`deliverUDP` 根据目标 dialer 能力决定 key：能力未知时（transport 尚未创建）先按 dialer 类型查一张静态表 `endpointIndependentTypes: Set<String>`（与第 1 步保持一致，自检中断言两者一致）。
   - EI 流：key = `policy|src:port`。
   - 非 EI：保持现有 5-tuple key。
   - 注意同一 `src:port` 发往不同目的地可能命中不同策略——key 含 policy，天然隔离。
3. **UDPFlow 改造**：
   - `send(payload, dstIP: [UInt8], dstPort: UInt16, targetHost: String)`：每包使用自己的目标；维护 `peerMap: [String: (ip: [UInt8], port: UInt16)]`，键为「上游视角地址」（DIRECT 用真实 IP、代理用 `targetHost:port`，即传给 `transport.send` 的 host/port），值为应用视角的目的地址（可能是假 IP）。上限 512 项，LRU 淘汰。
   - 回包：用 `reply.address` 查 `peerMap` → 得到应用视角源地址；查不到时：若 address 是 IP 字面量且不在 198.18/16，则直接用它作源地址（Full Cone 的入站新对端）；若是域名，`FakeIPPool.allocate(domain:)` 取假 IP；都失败丢弃并计数。
   - 需要 `reply.address` 的格式统一为 `host:port`：逐个检查各 transport 的 `receive()` 返回格式（IPv6 带方括号与否），在 UDPFlow 内做一个解析函数，自检覆盖 IPv4/IPv6/域名三种格式。
4. **去阻塞接收**：给 `UDPFlowTransport` 增加可选的推送式接口 `func startReceiving(on queue: DispatchQueue, handler: @escaping ((payload: Data, address: String)?) -> Void) -> Bool`（默认返回 false = 不支持）。UDPFlow 优先用推送式；不支持的 transport 继续用阻塞 `receive()`，但改到一个**有上限的**并发队列上运行（`DispatchQueue(label:..., attributes: .concurrent)` 不能限并发——用 `OperationQueue` `maxConcurrentOperationCount = 32` 或信号量限流）。首批改造推送式的：DIRECT、Shadowsocks、Trojan、Hysteria2、TUIC（它们底层本就是回调式，阻塞 receive 是在适配层做的）。
5. **超时**：EI 流的 `lastActivity` 按整流计算；peerMap 项不单独计时（随流回收）。

### 改动点
`ne/Merged/Net/UDPFlow.swift`、`ne/Merged/Core/StreamProxyEngine+UDP.swift`、`ne/Merged/Net/DirectEgress.swift`（`DirectUDPTransport`）、各协议 `*UDPTransport`。

### 验收
- 扩展 `Tools/UDPFlowSelfTest.swift`：mock EI transport，同一 src:port 发往 3 个目的地 → 只创建 1 个 transport；三个目的地的回包源地址分别正确还原（含假 IP 目的地）；未知对端 IP 回包按 Full Cone 送达。
- 已有 UDP 自检全部仍通过：`ls scripts/run-*udp*-selftest.sh scripts/run-hy2-udp-flow-selftest.sh` 逐个执行。
- 真机：DIRECT 与 SS/Trojan 节点各测一次 NAT 类型（`pystun3` 或 `stunclient`，走 TUN），从 Symmetric 变为 Full Cone / Endpoint-Independent；视频通话（WebRTC）可建立 P2P。
- `xcodebuild` 通过。

### 坑
- **DNS over UDP/53 不要走 EI 合并**之外的特殊处理也要保留：被 `hijackDNS` 劫持的查询本就不进这里，确认未被劫持的 53 端口流仍可正常工作。
- `FakeIPPool.allocate` 在池满时返回 nil，回包路径必须容忍。
- 安全：Full Cone 意味着任意对端可向本地端口回包——这正是 mihomo/sing-box 的默认语义；仅对 EI 流生效，且只在该流存活期间。

---

## W4. DNS：响应缓存 + DoH 长连接 + 去阻塞（P1）

### 现状
- [`DnsProxy.swift`](../ne/Merged/Net/DnsProxy.swift) 未发现响应缓存：直连域名每次查询都打上游。
- `askDoH`：每次新建 TCP+TLS，HTTP/1.1 + `Connection: close`，每查询 ≥3 RTT。`askDoQSync`：每次新建 QUIC 连接。只有 DoT 有 `DoTChannel` 复用（[DnsDoTConnection.swift](../ne/Merged/Net/DnsDoTConnection.swift)）。
- `queryUpstream` 对每个上游 `DispatchQueue.global().async { Self.ask(...) }`，`ask` 内部信号量阻塞等待 → 突发查询 × 上游数个线程被占，触及 GCD 线程上限，且与内部 SOCKS 握手（同在 global 队列）互相拖累。
- 对比：mihomo / sing-box 有 TTL LRU 缓存，DoH 复用 HTTP/2（并支持 HTTP/3），全异步；Surge 额外过期预取。

### 设计
1. **响应缓存** `DNSResponseCache`（放在 `DnsProxy.swift` 内）：
   - key：`qname(lowercased)|qtype|qclass`；value：原始响应 `Data` + 插入时间 + 最小 TTL（answer 段最小 TTL；NXDOMAIN/NODATA 用 SOA minimum，缺失则 30 s，上限 300 s）。
   - 命中时：把响应的 transaction ID 改成本次查询的 ID，并把各 RR 的 TTL 减去已过时间（`DnsMessage` 里加 `rewriteIDAndDecrementTTL`）。
   - 容量 4096 项，LRU（双向链表 + 字典，O(1)）。
   - **serve-stale**：过期 ≤ 1 小时的项仍可返回（TTL 写 1 s），同时后台刷新；刷新失败保留旧值。可通过 ne-config 开关，默认开启。
   - 不缓存：fake-IP 应答（本地生成，无需缓存）、`rejectFakeAnswers` 丢弃的应答、SERVFAIL、截断（TC）应答。
   - 缓存位置：在 `queryUpstream` 外层（`handle` 内决定要查上游时）先查缓存；`nameserver-policy` / fallback 的结果同样缓存（key 不需要区分上游，因为同一域名的上游选择是确定的）。
   - W2 复位时清空。规则热重载不需要清空（缓存的是真实 DNS 结果，不含决策）。
   - 同一 key 的并发查询合并（singleflight）：第一个查询发上游，后续挂在等待列表上。
2. **DoH 改长连接 HTTP/2**：
   - 复用项目已有的 HTTP/2 客户端（`HTTP2Client`，在 `ne/Proxy/HTTP2/` 或 `ne/Proxy/Core/`，以实际位置为准）。每个 DoH 上游一个长连接，多路复用 stream；空闲 60 s 关闭；失败重建。连接必须 `requiredInterface = PhysicalPath.shared.interface`（与现有一致）。
   - 若 `HTTP2Client` 无法直接挂在 `NWConnection` TLS 上使用，则退而求其次：HTTP/1.1 keep-alive 连接池（每上游 ≤4 条），至少消除每查询握手。
   - ALPN 协商失败（服务端只支持 h1）时降级到 keep-alive 池。
3. **DoQ 复用**：一个 `NWConnectionGroup`（QUIC 多路复用）或保持一条 QUIC 连接、每查询开新 stream；参考 `askDoQSync` 现有参数（`requiredInterface`、SNI）。
4. **去阻塞**：新增 `askAsync(server:query:timeout:completion:)`，UDP/TCP/DoT/DoH/DoQ 全部回调式实现；`queryUpstream` 改用它，不再 `global().async { 阻塞 }`。保留旧的同步 `ask` 仅给健康探测（`scheduleHealthRefresh` 在 `healthQueue` 上，可接受）和 `resolveDirectIPv4` 用，或者也改为基于 `askAsync` + 信号量包装。
5. **指标**：`metrics()` 增加 `cacheHits` / `cacheMisses` / `staleServed` / `inflightMerged` / 各 DoH 连接复用次数。

### 改动点
`ne/Merged/Net/DnsProxy.swift`、`ne/Merged/Net/DnsMessage.swift`、`DnsDoTConnection.swift`（只在需要共享接口时）。

### 验收
- `Tools/DNSCacheSelfTest.swift` + `scripts/run-dns-cache-selftest.sh`：TTL 递减与 ID 改写正确；负缓存时长取 SOA minimum；LRU 淘汰；serve-stale 返回 TTL=1 并触发刷新回调；singleflight 合并（并发 50 个同名查询只发 1 次上游）。
- 现有 `scripts/run-dot-pool-selftest.sh` 仍通过。
- 真机：`for i in $(seq 1 20); do dig @198.18.0.2 www.apple.com +stats | grep 'Query time'; done`（DoH 上游、直连域名）——首次之后 Query time ≈ 0–1 ms；清缓存后首查耗时较改造前下降（不再每查握手）。日志可见 DoH 连接复用计数增长。
- `xcodebuild` 通过。

### 坑
- 缓存命中改写 TTL 时要正确跳过 name compression 指针；建议只改 answer/authority/additional 段 RR 的 TTL 字段，解析失败则不改 TTL 只改 ID。
- AAAA → NODATA 是本地合成的策略应答，不进缓存（否则规则变化后不会更新）。
- 不要缓存 ECH 剥离（HTTPS/65 NODATA）这类策略性应答。

---

## W5. TCP 入口：并发上限与压力驱逐（P1）

### 现状
- [`StreamProxyEngine.swift`](../ne/Merged/Core/StreamProxyEngine.swift) `maxConcurrentStreams = 256`、`maxUDPFlows = 256`，超限即 RST / ICMP。macOS 上浏览器 + IDE + 同步盘常态 200+ 连接，超限表现为「随机打不开」。
- 上限的理由是 hev 每连接 256 KB `tcp-buffer-size`（[StreamProxyEngine+HevBridge.swift](../ne/Merged/Core/StreamProxyEngine+HevBridge.swift) YAML）与 iOS 50 MiB 限制；macOS 无此限制。
- 内部 SOCKS 监听 `listen(fd, 64)`，突发时内核丢 SYN。

### 设计
1. 上限按平台：`#if os(macOS)` TCP 1024、UDP 1024；iOS 保持 256（项目当前只发 macOS，但保留分支）。
2. 压力驱逐：达到上限时不直接拒绝新连接，而是驱逐**空闲最久**的已建立连接（需要中继对象暴露 `lastActivity` 和 `cancel()`；与 W2 的活跃中继集合共用）。仅当最空闲连接空闲 < 10 s（说明真的都在用）时才拒绝新连接。计数 `evictedTcpConnections`。
3. `listen` backlog 改为 `SOMAXCONN`。
4. `tcp-buffer-size` 保持 256 KB（吞吐需要）；记录内存观测：W5 完成后用 1000 并发连接压测，确认 NE RSS（`footprint` 或 `vmmap --summary`）可接受（目标 < 400 MB），否则把 macOS 上限降到 768。

### 验收
- 本机脚本：通过 TUN 打开 800 条并发 keep-alive 连接（如 `wrk -c 800` 或 Python asyncio 客户端到远端测试机 `docs/TEST-ENV.md`），无 RST；超过上限时最空闲连接被驱逐、`evictedTcpConnections` 增长。
- `xcodebuild` 通过。

### 坑
- `admitStream()` 在 accept 线程上调用，驱逐要异步执行（`cancel()` 投递到各连接自己的队列），不要在 accept 循环里同步等待。

---

## W6. 内部 SOCKS 握手非阻塞化（P1）

### 现状
- hev（lwIP）→ 本地 TCP `127.0.0.1` SOCKS5 → `handleSocks`（[StreamProxyEngine+HevBridge.swift](../ne/Merged/Core/StreamProxyEngine+HevBridge.swift)）在 `DispatchQueue.global().async` 中用阻塞 `readExactly`（带 15 s deadline）完成握手 → 每个握手中的连接占一个 GCD 线程。突发建连（页面加载 100+ 连接）时与 DNS 阻塞任务（W4 前）共同挤占线程池。
- accept 循环本身是一个阻塞线程，可以保留。

### 设计
- 客户端 fd 设 `O_NONBLOCK`，用 `DispatchSource.makeReadSource(fileDescriptor:queue:)` 驱动一个小状态机：`greeting → auth(用户名密码) → request → dialing`。每步读入累积缓冲，凑够长度再推进；15 s 握手 deadline 用 `DispatchSourceTimer`。
- 进入 `dialing` 后取消 read source，后续逻辑（SmartDialCoordinator、NativeRelay 接管 fd）保持不变——它已经是回调式。
- 握手队列：每连接一个串行 `DispatchQueue(target: 共享的并发 handshakeQueue)`，避免每连接独立线程。
- hev 是本进程内唯一客户端，内部 SOCKS 协议子集固定（hev 配置的用户名/密码 + CONNECT/UDP），只需实现这一子集，非预期输入直接关闭。

### 验收
- 本机：500 条并发新建连接期间，`sample FlameNE 1` 或 `ps -M` 线程数不随并发线性增长（改造前后对比，目标线程数 < 64）。
- 已有回归：`scripts/run-local-socks-udp-selftest.sh`（若覆盖内部 SOCKS 则必须通过）；真机浏览常用网站正常。
- `xcodebuild` 通过。

### 坑
- `SO_NOSIGPIPE` 设置保留。
- 读事件可能一次带来 greeting + request 两段（hev 会流水线发送），状态机必须能在一次读中连续推进多个状态。

---

## W7. UDP 分级空闲超时（P2）

### 现状
`sweepUDPFlows`（[StreamProxyEngine+UDP.swift](../ne/Merged/Core/StreamProxyEngine+UDP.swift)）每 30 s 扫描，统一 60 s 空闲回收。DNS 类短流也占槽 60 s。

### 设计
- 超时按目的端口：53/853/5353 → 10 s；123（NTP）→ 10 s；443（QUIC）→ 120 s；其余 → 60 s（mihomo 默认 UDP 超时 60 s；sing-box `udp_timeout` 5 min）。EI 流（W3）按创建时首个目的端口判定，有多目的地时取最大值。
- 扫描间隔改为 10 s。
- 超时表可通过 ne-config `udpTimeouts` 覆盖（可选，默认值如上）。

### 验收
- 单测：构造不同端口的 flow，模拟时间推进，断言回收时机。
- `xcodebuild` 通过。

---

## W8. 策略组补齐（P2）

### 现状
- `url-test`（[MergedProvider+Policy.swift](../ne/Merged/Core/MergedProvider+Policy.swift)）只取最低 RTT：无 `tolerance`（频繁抖动切换）、不检查 `LatencyStore.shared.isFailing`（探测成功但实际连接持续失败的节点仍会被选）。`smart` 组已有这两项，url-test 未跟上。
- 修改 `selections`（手动切换 select 组）只影响新连接，无「切换后断开旧连接」选项（Surge / mihomo 均有）。
- 健康检查：`probeAll`（[StreamProxyEngine.swift](../ne/Merged/Core/StreamProxyEngine.swift)）全局统一调度，忽略组级 `interval` / `lazy`；`limit.wait()` 在 global 线程上阻塞（16 并发外的任务全部占线程等信号量）。

### 设计
1. **url-test**：
   - 维护每组当前选中成员 `urlTestSelected[group]`（放 `LatencyStore` 或 MergedProvider 内）。
   - 候选过滤掉 `isFailing(name)`；新最优 RTT 必须比当前选中成员低于 `tolerance`（组配置，默认 50 ms，与 mihomo 习惯一致）才切换；当前选中成员失败或无 RTT 时立即切换。
   - 全部成员 failing 时退回「最低 RTT」（不能无路可走）。
2. **切换断开旧连接**：新增 ne-config 布尔 `disconnectOnPolicyChange`（默认 true，对齐 mihomo 的 select 切换行为）。`MergedProvider` 热更新检测到 `selections` 变化时，找出受影响的组，关闭走这些组的活跃 TCP 中继与 UDP 流（中继需记录其「组名」——`SmartDialCoordinator` 已经有 `groupName`；利用 W2/W5 的活跃中继集合，给中继加 `groupName` 字段即可）。
3. **健康检查**：
   - 按组的 `interval`（缺省沿用现有全局周期）调度；`lazy: true`（默认 true，mihomo 语义）的组在最近 `interval` 内没有任何连接命中时跳过探测（命中时间可从 `LatencyStore.lastActivityTimestamp` 或 `RuleHitStore` 取）。
   - 同一节点被多个组引用时，同一轮只探测一次（按节点名去重）。
   - 连接失败触发的即时重测：`LatencyStore.recordFailure` 连续失败达到阈值时，对该节点安排一次 5 s 后的单点探测（同节点 30 s 内最多一次）。
   - `probeAll` 去掉 `limit.wait()` 阻塞：改为「同时最多 16 个 in-flight，完成一个回调里再发下一个」的回调式调度。

### 验收
- 单测：url-test 在成员 RTT 抖动（120/100/130 ms 交替）且 tolerance=50 时不切换；当前成员 failing 时立即切换；全部 failing 时退回最低 RTT。
- 真机：手动切换 select 组节点后，已有长连接（如 `curl` 下载大文件）被断开并在新节点上重连；关闭开关后不再断开。
- 日志：lazy 组在无流量时不再出现探测记录。
- `xcodebuild` 通过。

---

## 2. 完成定义（整体）

- 每个工作包：自检脚本通过 + `xcodebuild` 通过 + 文中真机验收项有记录（写入 `docs/STATUS.md` 的「已经完成的修改」表，含提交哈希）。
- 全部完成后更新 [ARCHITECTURE.md](ARCHITECTURE.md) 中与本计划冲突的描述：
  - 「并发流有全局上限 256」「UDP 5-tuple 会话另有 256 上限」（W5、W3）
  - 「UDP 在有原生 `udpTransport` 时按 5-tuple 直接分路」（W3）
  - DNS 段落补充缓存与 DoH 复用（W4）
- 不得回退的现有行为：fake-IP 持久化、直连 `IP_BOUND_IF` 绑定、`needsTunnel` 的 403 / 0x02 语义、MITM 的 HTTPS NODATA 剥离、SmartDialCoordinator 透明故障转移。

## 3. 需要交回规划者的情况

实施 agent 遇到以下任一情况应停下报告，不要自行改设计：
- 某协议的 UDP 会话层实际**不能**逐包寻址，但在 W3 的 EI 名单里（需要调整名单与验收）。
- `HTTP2Client` 不能复用于 DoH，且 keep-alive 降级方案也遇到阻碍。
- 中继对象没有可安全取消的入口，加 `cancel()` 需要动到 NativeRelay 的背压 / 半关闭语义。
- 1000 并发下 NE 内存超过 400 MB（W5 上限需要重新定）。
- 任何需要运行 `xcodegen` 才能继续的情况。
