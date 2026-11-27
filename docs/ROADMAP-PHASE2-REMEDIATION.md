# 二期改造计划：EasyTier 进阶（ET5–ET9）与代理架构演进（P1–P4）

> 状态：7/9 已完成，1 项部分完成（ET9 UPnP/NAT-PMP 已合入，`TcpHolePunchRpc` 阻塞待核对官方 v2.6.4 源码），1 项触发第 3 节阻塞交回（P3 `liblwip.a` 缺 `lwipopts.h` 且未导出 `_sys_check_timeouts`） · 前置已完成：[PROXY-ARCH-REMEDIATION.md](PROXY-ARCH-REMEDIATION.md)（W1–W8）、[EASYTIER-CLIENT-REMEDIATION.md](EASYTIER-CLIENT-REMEDIATION.md)（ET1–ET4）
>
> 本文是**给实施 agent 的施工指南**。9 个工作包彼此边界清晰，每包自含现状证据、设计、改动点、验收、坑与交回条件。
> 原则：不做代码风格与非必要的抽象重构；仅围绕具体缺陷与能力缺口做最小必要设计。

---

## 0. 全局约束（所有工作包必须遵守）

1. **先读 [ARCHITECTURE.md](ARCHITECTURE.md)**。常驻数据面全部在 `FlameNE`。
2. **严禁运行 `xcodegen generate` 与 `scripts/build-xcode.sh`**（会覆盖未入库的 `SDP.xcodeproj`）。
   - 构建验证命令：`set -o pipefail && xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Debug -derivedDataPath build/DerivedData OTHER_CODE_SIGN_FLAGS="--timestamp=none" 2>&1 | tail -30`，必须 `BUILD SUCCEEDED`。
   - **能不新增 `.swift` 文件就不新增**（优先放入现有文件）；确需新增（如 P3 的 C 桥接或 P4 控制面独立文件）时，必须同步登记到 `SDP.xcodeproj/project.pbxproj`（`sourceTree = SOURCE_ROOT`）和 `project.yml`，并立即验证 `SDP` 与 `FlameNE` 两个 target 均能编译。
3. **每包独立提交**，提交前工作区干净；不要改动无关文件。
4. **热路径纪律**：`PacketDispatcher.pump()` 的 `readPackets` 回调里禁止任何阻塞操作。
5. **Swift Existential 派发纪律**：新增给 `TunnelEngine` / `ProxyDialer` / `UDPFlowTransport` 的带默认实现方法，**必须声明在 protocol 本体中**（不能只写在 extension 里），否则通过协议存在类型调用不会派发到具体子类。

---

## 1. 总览与并行排期

| ID | 模块 | 工作包 | 优先级 | 依赖 | 状态 / 提交 |
|---|---|---|---|---|---|
| **ET5** | EasyTier / L3 | L3 引擎接入 W2 切网/唤醒统一复位 | P0 | — | ✅ 已完成 (`1a14551`) |
| **ET6** | EasyTier | KCP 代理源侧 TCP 栈补 Window Scale（RFC 7323） | P0 | — | ✅ 已完成 (`3e179e8`) |
| **ET7** | EasyTier | P2P `DirectConnector` 补 `quic://` 直连 | P1 | — | ✅ 已完成 (`90d436b`) |
| **ET8** | EasyTier | Secure Mode 补齐（Noise_XX Join/Sync、Relay 30s 清理、SharedNode/公钥 Pin） | P1 | — | ✅ 已完成 (`76ff127`) |
| **ET9** | EasyTier | NAT 穿透增强（TCP 打洞 + UPnP / NAT-PMP） | P2 | — | 🟡 部分完成 (`99cc310` UPnP/NAT-PMP；`TcpHolePunchRpc` 阻塞待核对 v2.6.4 源码) |
| **P1** | 代理 DNS | Fake-IP 池 O(1) LRU 淘汰（防 65k 耗尽 SERVFAIL） | P0 | — | ✅ 已完成 (`1ba9f45`) |
| **P2** | 代理 TUN/DNS | IPv6 Fake-IP（`fake-ip6`，`fdfe:dcba:9876::/64`） | P1 | P1 | ✅ 已完成 (`8a4a9ab`) |
| **P3** | 代理 TCP 栈 | 去掉内部本地 SOCKS5 回环跳（lwIP raw API 直接交付流） | P1 | — | ⛔ 触发第 3 节交回（`liblwip.a` 无 `lwipopts.h` 且未导出 `_sys_check_timeouts`） |
| **P4** | 控制面 | Clash 兼容外部控制 API（`external-controller` REST + WS） | P2 | — | ✅ 已完成 (`93287c9`) |

**推荐并行分组**（按文件冲突划分，可开 5 个 agent 同时推进）：
- **组 1（EasyTier 数据面/复位）**：`ET5` → `ET6` → `ET7`（改动量小、可快速连续交付；1 个 agent）。
- **组 2（EasyTier 安全与穿透）**：`ET8` → `ET9`（均在 `Vendor/SpotierCore/EasyTierWire/`；1 个 agent，待组 1 完成 `ET5`/`ET7` 后开干避免冲突）。
- **组 3（DNS & Fake-IP 栈）**：`P1` → `P2`（集中在 `DnsProxy.swift`、`DnsMessage.swift`、`PacketDispatcher+Pump.swift`；1 个 agent）。
- **组 4（TCP 协议栈演进）**：`P3`（独立 C 桥接 + `StreamProxyEngine` 切换开关；1 个 agent，建议先独立完成原型与压测再合入）。
- **组 5（外部控制面）**：`P4`（独立监听服务 + 只读对接 `MergedProvider`/`RuleEngine`/`RequestLog`；1 个 agent）。

---

## Part A：EasyTier 进阶工作包（ET5–ET9）

### ET5. L3 引擎接入 W2 切网/唤醒统一复位（P0）

#### 现状
- [`MergedProvider.resetNetworkState(reason:triggerProbe:)`](../ne/Merged/Core/MergedProvider.swift) 只复位了 `streamEngine` 和 `DnsProxy`，未通知 `engines` 中的 L3 隧道引擎（`EasyTierEngine` / `WGEngine` / `OpenVPNEngine` / `ZeroTierEngine` / `MASQUEEngine` / `TSEngine`）。
- Wi-Fi 切热点或合盖唤醒后，EasyTier 内部旧 `ETPeerLink`（UDP/QUIC/WG/TCP）、STUN NAT 缓存和 P2P 退避计时器保持旧态，往往要等到路由 90s 过期或心跳超时才恢复。

#### 设计
1. **`ne/Merged/Core/EngineProtocol.swift`**：
   - 在 `protocol TunnelEngine` 本体中新增 `func resetForNetworkChange()`，并在 `extension TunnelEngine` 提供空默认实现 `{}`。
2. **`ne/Merged/Core/MergedProvider.swift`**：
   - 在 `resetNetworkState(reason:triggerProbe:)` 中，遍历 `engines`（跳过已在上方单独复位的 `streamEngine`），调用 `engine.resetForNetworkChange()`，并在日志中记录复位的 L3 引擎数量。
3. **`Vendor/SpotierCore/EasyTierWire/ETWireEngine.swift` + `ne/Proxy/EasyTier/EasyTierEngine.swift`**：
   - `ETWireEngine.resetForNetworkChange()`：
     - 持 `stateLock` 拍取并清空 `links`、`directPeers`、`announcedPeers`、`peerAdjacency`、`nextHopTable`、`p2pStates`、`pendingDials`、`natInfo = nil`；
     - 锁外逐一 `link.close()`，调用 `relayPeerMap.reset()`；
     - 若处于 `.running`，立刻重跑 `startNATDetection()` 与 `dialConfiguredPeers()`，触发 `routesChanged?()`。
   - `EasyTierEngine.resetForNetworkChange()` 直接调用 `engine.resetForNetworkChange()`。
4. **其余 L3 引擎按实际底层能力最小接入**：
   - `OpenVPNEngine`、`MASQUEEngine`：若已存在内部重连/重置连接方法，直接调用；
   - `WGEngine` / `ZeroTierEngine` / `TSEngine`：检查对应 `tsbridge` / Swift 包装是否有 rebind/reset 接口；无则暂保留默认空实现并在注释注明原因，不强行重启整个引擎导致丢配置。

#### 验收
- `Tools/EasyTierCoreUnitTest.swift` 新增用例：构造含活跃 mock/回环 link 和 backoff 状态的 `ETWireEngine`，调用 `resetForNetworkChange()` 后断言 link 关闭、`directPeerIDs().isEmpty`、`p2pStates` 清空且引擎保持 `.running`。
- `Tools/NetworkResetSelfTest.swift` 补一条校验 `TunnelEngine` existential 派发到自定义 L3 引擎的断言。
- `bash scripts/run-easytier-core-unit.sh && bash scripts/run-network-reset-selftest.sh` + `xcodebuild` 通过。

#### 坑
- `ETWireEngine.resetForNetworkChange()` 中关闭旧 `link` 会异步触发 `linkClosed(_:)` 回调——确保 `linkClosed` 检查 `links[link.remotePeerID] === link`（已有），避免误删刚刚重拨建立的新链路。

---

### ET6. KCP 代理源侧 TCP 栈补 Window Scale（RFC 7323）（P0）

#### 现状
- [`ETKCPProxy.swift`](../Vendor/SpotierCore/EasyTierWire/ETKCPProxy.swift) 的 `ETKCPProxyFlow` 把 `receiveWindow` 写死为 `UInt16 = 65535`，`appWindow` 为 `UInt16`，`sendPayload` 中 `windowEnd = sendUna &+ UInt32(appWindow)`。
- 150ms RTT 下 64 KB 窗口把单流 KCP 吞吐硬锁死在 ~3.5 Mbps；本机 macOS 内核发来的 SYN 本身携带 TCP Window Scale 选项，但当前被忽略。

#### 设计
全部改动在 `Vendor/SpotierCore/EasyTierWire/ETKCPProxy.swift` 内：
1. **解析 SYN 选项（`ETKCPIPv4TCP.parse`）**：
   - 在 `Segment` 新增 `var windowScale: UInt8? = nil`（仅当 `flags & SYN != 0` 且 `tcpHeaderLength > 20` 时扫描 options）。
   - 解析循环遵循 RFC 793/7323：`kind == 0`（EOL）结束、`kind == 1`（NOP）步进 1、其余读 `len = bytes[i+1]`（`len < 2` 或越界则终止）；遇到 `kind == 3 && len == 3` 时取 `min(bytes[i+2], 14)` 写入 `windowScale`。
2. **SYN-ACK 协商回复（`ETKCPIPv4TCP.build`）**：
   - 新增可选参数 `windowScale: UInt8? = nil`。
   - 当同时有 `mss` 和 `windowScale` 时，options 为 8 字节（TCP 头 28 字节）：`[0x02, 0x04, mssHi, mssLo, 0x01, 0x03, 0x03, shift]`；仅 `mss` 保持原 24 字节。
3. **`ETKCPProxyFlow` 窗口缩放状态**：
   - 新增 `private let peerWindowScale: UInt8`（若客户端 SYN 带 `windowScale`，启用缩放并取该值；否则为 0，且 SYN-ACK **不**发送 WScale 选项——严格遵守 RFC 7323 §2.2）。
   - 新增 `private let localWindowScale: UInt8`（客户端支持 WScale 时取 `6`，本端缓冲上限 `localReceiveWindow = 1 * 1024 * 1024` = 1 MiB；否则取 `0`，上限保持 `65535`）。
   - `appWindow` 类型改为 `UInt32`：
     - **RFC 7323 坑**：SYN 段本身的 `window` 字段**绝不左移**（初始化 `appWindow = UInt32(clientWindow)`）；后续非 SYN 段的 ACK 才用 `appWindow = UInt32(segment.window) << UInt32(peerWindowScale)`。
     - SYN-ACK 发出的 `window` 同样不缩放（传 `UInt16(min(localReceiveWindow, 65535))`）；后续 `availableWindowLocked()` 返回 `UInt16(min((localReceiveWindow - used) >> localWindowScale, 65535))`。

#### 验收
- 扩充 `Tools/EasyTierKCPUnitTest.swift`（或 `scripts/run-easytier-kcp-unit.sh` 入口测试）：
  - 解析带 MSS + NOP + WScale(7) 的 SYN 包，断言 `segment.windowScale == 7`；
  - 构造 SYN-ACK 带 `mss: 1200, windowScale: 6`，断言 TCP header length = 28、校验和正确、重新 parse 可读出 `windowScale == 6`；
  - 验证客户端不带 WScale 时 SYN-ACK 不携带 WScale（兼容极简栈）；
  - 验证启用 WScale 后 `appWindow` 可突破 65535（如 `window=4096, shift=7` → `524288`），支持超过 64 KB 在途数据不阻塞。
- `bash scripts/run-easytier-kcp-unit.sh && bash scripts/run-easytier-kcp-proxy-selftest.sh` + `xcodebuild` 通过。

---

### ET7. EasyTier P2P `DirectConnector` 补 `quic://` 直连（P1）

#### 现状
- [`ETDirectConnector.swift`](../Vendor/SpotierCore/EasyTierWire/ETDirectConnector.swift) 的 `attempt()` 已处理 `udp` / `tcp` / `ws` / `wss` / `wg`，未处理 `quic`，遇到对端 `quic://` listener 直接掉入 `default` 日志跳过。
- 底层 `ETQUICTunnel.connect(host:port:timeout:)` 已在 `ETQUICTransport.swift` 实现并通过官方互通。

#### 设计
- 在 `ETDirectConnector.swift` 的 `switch scheme` 中新增 `case "quic":`：
  - 候选主机展开与 `case "wg":` 一致（`0.0.0.0`/`::` 展开为 `[publicHost] + interfaceHosts` 去重，否则 `[host]`）；
  - 逐个调用新增的 `connectQUICLink(engine:peerID:host:port:)`：调用 `ETQUICTunnel.connect(host:port:timeout: 4)` → `ETPeerLink.connect(engine:tunnel:remoteDescription: "quic://\(host):\(port)")` → 校验 `link.remotePeerID == peerID` → `engine.addDirectLink(link)`。
- 候选排序优先级建议：`udp` > `quic` > `wg` > `tcp` > `ws`/`wss`（与现有 UDP 优先一致）。

#### 验收
- `Tools/EasyTierCoreUnitTest.swift` 或 `run-easytier-wire-quic-interop.sh` 新增场景：Node A 连中继、Node B 监听 `quic://127.0.0.1:<port>`，验证 A 通过 `DirectConnector` 建立 `quic://` 直连且日志打印 `P2P：quic 直连成功`。
- `bash scripts/run-easytier-core-unit.sh` + `xcodebuild` 通过。

---

### ET8. EasyTier Secure Mode 补齐（P1）

#### 现状
- [`ETSecureHandshake.swift`](../Vendor/SpotierCore/EasyTierWire/ETSecureHandshake.swift#L300) 服务端在 Noise_XX 直连握手时总是硬编码 `action: ETProto.sessionActionCreate` + 新 root key，两端同时互拨会互相覆盖 `ETSecureSession` 造成瞬时解密失败。
- [`ETRelayHandshake.swift`](../Vendor/SpotierCore/EasyTierWire/ETRelayHandshake.swift) 的 `ETSecureSessionStore` **已经**实现了完整的 `upsertResponder`（Join=0 / Sync=1 / Create=2）与 `applyInitiator`，只是未接入 Noise_XX 直连握手；且 Relay 会话不做空闲过期清理（官方 30s evict idle）。
- 不支持官方的 `SharedNode` / `Credential`（无 `network_secret`，仅按信任静态公钥列表鉴权）与静态公钥 Pin。

#### 设计
1. **Noise_XX 接入 Join/Sync/Create**：
   - 将 `ETWireEngine.relayPeerMap.sessions`（`ETSecureSessionStore`）传入 `ETSecureHandshake.client` / `server`：
     - `server` 在解开 msg1 拿到 `remotePeerID` 和 `remoteStaticPublicKey` 后，调用 `store.upsertResponder(peerID:remoteStaticPublicKey:...)` 得到 `action`（`.join` / `.sync` / `.create`）、`rootKey`、`generation`、`initialEpoch`，写入 `PeerConnNoiseMsg2`（不再硬编码 `Create`）；
     - `client` 收到 `PeerConnNoiseMsg2` 后调用 `store.applyInitiator(peerID:action:...)` 决定复用现有 session、同步 epoch 还是新建 session。
   - 保持现有单向拨号与官方 `easytier-core --secure-mode` 逐字节兼容。
2. **Relay 会话 30s 空闲清理**：
   - 在 `ETSecureSession` 补充 `lastActivity: Date`（`seal` / `open` 成功时更新，用锁保护）。
   - 在 `ETSecureSessionStore` 新增 `pruneIdle(olderThan: TimeInterval = 30, excluding activeDirectPeers: Set<UInt32>) -> Int`，由 `ETWireEngine.tick()` 每 10s 调用一次（跳过仍有活跃直连 `links[peerID]` 的 peer）。
3. **Trusted Public Key Pin / SharedNode（可选配置）**：
   - `MeshEngineConfiguration` 增加 `var trustedPeerPublicKeys: [String] = []`（base64/hex X25519 公钥，默认空 = 不启用）；
   - 当 `trustedPeerPublicKeys` 非空时：
     - `ETSecureHandshake` 校验对端 `remoteStaticPublicKey` 必须在白名单内（公钥 Pin），否则拒绝；
     - 若 `networkSecret` 为空且 `trustedPeerPublicKeys` 非空，允许无 secret 的 `role_hint = 2`（Credential/SharedNode）握手，跳过 `secret_proof` 校验，仅靠公钥白名单鉴权。

#### 验收
- `Tools/EasyTierCoreUnitTest.swift` 新增：
  - 双端同时发起 Noise_XX 握手（模拟两个 `ETWireEngine` 同时互拨），断言双方最终持有相同的 `generation`/session、双向密文互通零失败；
  - `ETSecureSessionStore.pruneIdle` 模拟超时 31s 后清理无直连会话，保留有直连会话；
  - `trustedPeerPublicKeys` 命中放行、不命中拒绝。
- `bash scripts/run-easytier-core-unit.sh` + `xcodebuild` 通过。

#### 坑
- `PeerConnNoiseMsg2` 的 protobuf field 编号与 `RelayNoiseMsg2` 不同，改之前必须逐行核对 `ETSecureHandshake.swift` 第 58–110 行与官方 `easytier/src/proto/peer_rpc.proto` 中的 `PeerConnNoiseMsg2Pb`。

---

### ET9. EasyTier NAT 穿透增强：TCP 打洞 + UPnP / NAT-PMP（P2）

#### 现状
- [`ETUDPHolePunch.swift`](../Vendor/SpotierCore/EasyTierWire/ETUDPHolePunch.swift) 仅实现了 `UdpHolePunchRpc`；运营商限制 UDP 或双对称 NAT 时无法直连。
- 无 UPnP / NAT-PMP 端口映射，家庭宽带路由器下无法主动向网关申请映射端口写入 `mappedListeners`。

#### 设计
1. **TCP 打洞（`TcpHolePunchRpc`）**：
   - 对照官方 `easytier/src/connector/tcp_hole_punch.rs` 与 `peer_rpc.proto` 的 `TcpHolePunchRpc`（先查官方 v2.6.4 确认精确 service 名、method 号与消息字段，严禁猜测）。
   - 在 `ETUDPHolePunch.swift`（或同目录）实现 TCP 打洞服务端与客户端：
     - 用 `SO_REUSEADDR` + `SO_REUSEPORT` 绑定同一本地端口先探测外网映射（通过已连接的 relay 或 STUN-TCP），再通知对端同步向各自公网映射地址执行 TCP simultaneous open（3 次重试，每次 2s 超时）；
     - 建连成功后复用 `ETTCPSocket` + `ETPeerLink.connect`/`accept`（按 `peerID` 大小决定 client/server 角色，避免双方同时当 client 握手卡死）。
   - 接入 `ETWireEngine.attemptP2P`：顺序为 `DirectConnector` → `UdpHolePunch` → `TcpHolePunch`（受 `disableP2P` 控制，新增 `disableTCPHolePunching: Bool = false`）。
2. **UPnP IGD + NAT-PMP/PCP**：
   - 在 `Vendor/SpotierCore/NAT/` 新增纯 Swift 轻量映射客户端（不引入外部库；注意同步 pbxproj 与 `project.yml`，或直接放在现有 `NATDetector.swift` 内避免改工程文件）：
     - **NAT-PMP（RFC 6886）**：向默认网关 UDP:5351 发 version=0 op=0（取公网 IP）与 op=1/2（映射 UDP/TCP listener 端口，lifetime 3600s）；
     - **UPnP IGD**：向 `239.255.255.250:1900` 发 SSDP `M-SEARCH`（`urn:schemas-upnp-org:device:InternetGatewayDevice:1` / `WANIPConnection:1`），拉取控制 URL，发最小 SOAP `AddPortMapping`；
     - 映射成功得到 `publicIP:mappedPort`，写入 `ETWireEngine` 的动态 `mappedListeners`，在 `ETDirectConnector.ipList` 中随候选地址通告给对端；每 30 分钟续租一次，停止引擎时发送 `DeletePortMapping`（best-effort）。
     - 失败或超时（≤2s）静默跳过、退回 STUN，绝不阻塞引擎启动。

#### 验收
- 单元测试：mock NAT-PMP UDP 响应（op=0 / op=1）与 SSDP + SOAP 响应解析，验证正确产出 `mappedListeners`；TCP 打洞 RPC 消息编解码与 client/server 角色判定单测。
- 真机：家庭支持 UPnP/NAT-PMP 的路由器下启动 EasyTier，日志出现 `UPnP/NAT-PMP 映射成功 udp://...`，对端通过 `DirectConnector` 直接连入。
- `xcodebuild` 通过。

---

## Part B：整机代理架构二期工作包（P1–P4）

### P1. Fake-IP 池 O(1) LRU 淘汰（P0）

#### 现状
- [`DnsProxy.swift`](../ne/Merged/Net/DnsProxy.swift) 的 `FakeIPPool` 容量为 `198.18.3.0 ~ 198.18.255.255`（64,768 项）。当前只增不减，池满后 `allocate` 直接返回 `nil` → `DnsProxy` 回 `SERVFAIL`，长期运行或爬虫/重度浏览后新域名全部打不开。
- 80% 处目前只有一条告警日志。

#### 设计
全部在 `ne/Merged/Net/DnsProxy.swift` 的 `FakeIPPool` 内完成（复用 W4 `DNSResponseCache` 已验证过的双向链表 LRU 模式）：
1. **数据结构**：
   - 每个分配项封装为双向链表节点 `FakeIPNode`（`domain`、`ip`、`ipU32`、`realIPs`、`firstRealU32`、`lastUsedAt`、`prev`、`next`），`byDomain: [String: FakeIPNode]`、`byFakeIP: [String: FakeIPNode]`、`byFakeIPv4: [UInt32: FakeIPNode]`。
   - `allocate(domain:)` 命中已有域名时 `moveToHead(node)` 并更新 `lastUsedAt`；`lookup(fakeIP:)` / `lookup(fakeIPv4:)` 命中时同样 `moveToHead(node)`（热路径只需更新指针，O(1) 零分配）。
2. **淘汰策略**：
   - 未满（`byFakeIP.count < capacity`）时仍按游标分配未使用槽位，与现有行为完全一致。
   - 池满时从链表尾（最久未用）向前扫描（最多扫 64 步）：
     - 若注入了 `isIPInUse: ((UInt32) -> Bool)?` 回调（由 `PacketDispatcher` / `StreamProxyEngine` 提供，检查是否有活跃 TCP/UDP 流钉住该假 IP），跳过仍在活跃使用的地址；
     - 找到首个非活跃节点，摘除其旧映射（`byDomain` / `byFakeIP` / `byFakeIPv4`），复用它的 `ip` / `ipU32` 分配给新域名，计数 `evictions += 1`；
     - 极端情况 64 步全在活跃使用中，才退回 `nil`（`SERVFAIL`）并记告警日志。
3. **持久化兼容**：
   - `fakeip.json` 读写保持向后兼容：新增可选字段 `lastUsed`（timestamp），加载旧文件无此字段时按加载顺序初始化 LRU，并按 `lastUsed` 降序插回链表。
4. **指标**：`DnsProxy.metrics()` 增加 `fakeIPEvictions` 与 `fakeIPUsed` / `fakeIPCapacity`。

#### 验收
- 扩充 `Tools/DNSCacheSelfTest.swift`（或新建 `Tools/FakeIPPoolSelfTest.swift` + `scripts/run-fakeip-pool-selftest.sh`）：
  - 构造小容量池（如测试注入 `capacity = 4`），分配 4 个域名 → `lookup` 触发 touch 改变顺序 → 分配第 5 个域名时淘汰真正最久未用的那条；
  - 模拟 `isIPInUse` 标记最旧项活跃时，跳过它淘汰次旧项；
  - 持久化 `writeToDisk` → `loadFromDisk` 后映射与活跃顺序保持一致。
- `xcodebuild` 通过。

#### 坑
- `lookup(fakeIPv4:)` 在 `PacketDispatcher.pump()` 热路径高频调用：`moveToHead` 在已有 `lock` 内只改 4 个指针，禁止在锁内调 `Date()`——改用单调自增序号或 `DispatchTime.now().uptimeNanoseconds`（或仅在 `allocate` 时记时间戳，LRU 顺序本身靠链表位置表达，完全不需要每包取时间）。

---

### P2. IPv6 Fake-IP（`fake-ip6`）（P1）

#### 现状
- [`DnsProxy.swift`](../ne/Merged/Net/DnsProxy.swift) 对代理域名的 AAAA 查询一律返回 `NODATA`；[`PacketDispatcher+Pump.swift`](../ne/Merged/Core/PacketDispatcher+Pump.swift#L77-L165) 的 IPv6 分支没有假地址反查，`ctx6.domain` 始终为 `nil`。
- 在纯 IPv6 或 NAT64 网络下，代理域名无法通过 AAAA 访问。

#### 设计
1. **地址段与开关**：
   - 假 IPv6 网段采用业界事实标准 `fdfe:dcba:9876::/64`（与 mihomo / sing-box 一致），低 32 位作为偏移编码（复用与 IPv4 同构的 O(1) LRU 容量 65,536，跳过 `::0` 与 `::1`）。
   - `ne-config.json` 新增布尔开关 `fakeIPv6`（默认 `false`，平滑灰度，不影响现有仅 IPv4 行为；开启后生效）。
2. **`FakeIPPool` 扩展（`ne/Merged/Net/DnsProxy.swift`）**：
   - 新增 `static func isFakeIPv6(_ bytes: [UInt8]) -> Bool`（前 8 字节匹配 `fd fe dc ba 98 76 00 00`）。
   - 新增 `allocateIPv6(domain: String) -> [UInt8]?`、`lookup(fakeIPv6: [UInt8]) -> (domain: String, realIPs6: [String])?`、`setRealIPv6s(domain:ips:)`（独立 LRU 链表，逻辑同 P1）。
3. **DNS 响应合成（`DnsMessage.swift` + `DnsProxy.swift`）**：
   - `DnsMessage` 新增 `rewriteAAAARecord(_ query: Data, ip6: [UInt8], ttl: UInt32) -> Data?`（TYPE=28, CLASS=1, RDLENGTH=16, RDATA=16B）。
   - `DnsProxy.handle` 在 `qtype == 28 && decision == .proxy` 时：若 `fakeIPv6Enabled`，分配假 IPv6 并调用 `rewriteAAAARecord` 返回（同时异步查真实 AAAA 用于 `IP-CIDR6` / `GEOIP` 匹配，可选）；未开启时保持现有 `NODATA`。
   - 策略性伪造的 AAAA 响应**不入** `DNSResponseCache`。
4. **TUN 路由与数据面（`EngineProtocol.swift`、`PacketDispatcher+Pump.swift`、`StreamProxyEngine+HevBridge.swift`、`StreamProxyEngine+UDP.swift`）**：
   - `makeIPv6Settings`：当 `fakeIPv6Enabled` 时，为 `utun` 补充 `fdfe:dcba:9876::1/64`（若无其他 IPv6 地址）并将 `fdfe:dcba:9876::/64` 加入 `includedRoutes`。
   - `PacketDispatcher+Pump.swift` IPv6 分支：先检查 `FakeIPPool.isFakeIPv6(dst6)`，命中则反查 `domain` 与 `realIP6` 填进 `MatchContext`，使 `DOMAIN` / `DOMAIN-SUFFIX` / `RULE-SET` 规则对 IPv6 生效；投递给 `StreamProxyEngine` 时把 `domain` / `policy` / `rule` / `realIP` 写入 `domainHints`（键统一规范化 IPv6 字符串，与 `hev` 交接时的 `IPv6Prefix.string` 一致）。
   - `hev` 已在配置里声明 `ipv6: 'fc00::1'`，确认 `StreamProxyEngine+HevBridge.swift` 在 `ATYP == 0x04` 时能通过规范化 IPv6 字符串查回 `domainHints` 并优先用域名拨号代理、用真实 IPv6 拨号 DIRECT。

#### 验收
- 单元测试：`rewriteAAAARecord` 构造合法 DNS AAAA 响应且 `DnsMessage.parseAnswers` 可解析；`FakeIPPool` IPv6 分配、反查与 LRU 淘汰；`IPv6Prefix` 与 `FakeIPPool.isFakeIPv6` 边界测试。
- 真机：开启 `fakeIPv6: true` 后 `dig @198.18.0.2 AAAA google.com` 返回 `fdfe:dcba:9876::...`，`curl -6 https://www.google.com` 经代理正常返回 200；关闭 `fakeIPv6` 后回归为 `NODATA`。
- `xcodebuild` 通过。

#### 坑
- IPv6 文本表示不唯一（`fdfe:dcba:9876::3` vs `fdfe:dcba:9876:0:0:0:0:3`），`domainHints` 的 key **必须**统一走 `IPv6Prefix.string`（`inet_ntop` 规范形式）或 16 字节 `[UInt8]`，否则 `hev` 交接时会查不到 hint！

---

### P3. 去掉内部 TCP 本地 SOCKS5 回环跳（lwIP 直接交付流）（P1）

#### 现状
- 当前流式 TCP 链路：`NEPacketTunnelFlow` → `PacketDispatcher` → `socketpair` → `hev-socks5-tunnel`（内嵌 `liblwip.a`）→ `127.0.0.1:<port>` 本地 TCP SOCKS5 → `InternalSocksHandshake` → `NativeRelay` → 代理拨号器。
- 每条 TCP 连接额外消耗：一对回环 socket、两次内核态拷贝、SOCKS5 认证/请求解析，以及依赖 `domainHints` 临时表（按 `dst:port` 猜回上下文，多流同时连同目标时可能互相覆盖 hint）。
- 注意：`third_party/hev/lib/` 目前只有预编译的 `liblwip.a`（304 KB），仓库内**不含 lwIP 头文件**。

#### 设计（两阶段渐进替换，不破坏现有稳定路径）

**阶段 3A：构建独立 C 桥接层（`ne/lwip_bridge.h` / `ne/lwip_bridge.c`）**
1. 核对 `third_party/hev/lib/liblwip.a` 导出符号（`nm -gU third_party/hev/lib/liblwip.a | grep -E 'tcp_new|tcp_listen|tcp_accept|tcp_recv|tcp_write|tcp_output|tcp_sent|tcp_recved|netif_add|sys_check_timeouts'`），从与 `liblwip.a` 同版本的 lwIP（`hev-socks5-tunnel` submodule 版本）引入最小公开头文件集到 `third_party/hev/include/lwip/`（注意许可证：lwIP 为 BSD-3-Clause，同步登记 `NOTICE.md`）。
2. 在 `ne/lwip_bridge.c` 封装**单线程串行驱动**的 lwIP raw API（所有 lwIP 调用必须在同一个串行 `DispatchQueue` 上执行，杜绝线程安全问题）：
   - `lwip_bridge_init(mtu, on_output_packet, on_tcp_accept)`：注册虚拟 `netif`、`tcp_new_ip_type(IPADDR_TYPE_ANY)`、`tcp_bind(IP_ANY_TYPE, 0)`、`tcp_listen_with_backlog`、`tcp_accept`；起 250ms 定时器驱动 `sys_check_timeouts()`；
   - `lwip_bridge_input(const uint8_t *pkt, size_t len)`：直接把来自 `PacketDispatcher` 的 IP 包拷贝进 `pbuf` 调 `netif.input`（**彻底去掉 `socketpair` 和 `hev` 线程**）；
   - `on_tcp_accept(conn_handle, src_ip, src_port, dst_ip, dst_port, is_v6)`：直接把**完整五元组**与 `conn_handle` 交给 Swift，构造实现 `ProxyStream` 的 `LwIPTCPStream`（`read` 由 `tcp_recv` 回调喂入有界缓冲并按背压延迟调 `tcp_recved`，`write` 调 `tcp_write` + `tcp_output` 并按 `tcp_sndbuf` 与 `tcp_sent` 做背压，半关闭调 `tcp_shutdown(pcb, 0, 1)`，取消调 `tcp_abort`）。
3. **五元组精确传递上下文**：`PacketDispatcher` 在投递 TCP SYN 时以完整五元组 `(src, srcPort, dst, dstPort)` 记入短期路由上下文表，`on_tcp_accept` 精确取出 `(domain, policy, rule, realIP)` 后即删除，彻底消除 `dst:port` 冲突。
4. **直接中继**：`LwIPTCPStream` 与上游 `ProxyStream` 直接走现有回调式 `ProxyStreamRelay`（零 fd、零本地回环 socket、零 `InternalSocksHandshake`）。

**阶段 3B：灰度开关与验收切换**
- 在 `StreamProxyEngine` 新增可配开关 `tcpStack`（`"hev"` | `"lwip-direct"`，首期默认 `"hev"`）。
- `project.yml` 与 `SDP.xcodeproj/project.pbxproj` 同步加入 `ne/lwip_bridge.c`、`third_party/hev/include` 头文件搜索路径与 `ne/bridge.h` 引入。
- 压测达标（吞吐 ≥ hev、RSS ≤ hev、半关闭与 1024 并发压测零泄漏）后再将默认切为 `"lwip-direct"`。

#### 验收
- 独立自检脚本 `scripts/run-lwip-direct-selftest.sh`：无需 TUN，在内存里把两个 lwIP 栈或一个真实 TCP 包序列灌入 `lwip_bridge_input`，验证三次握手、10MB 双向流吞吐、背压暂停/恢复、两端半关闭（FIN）、RST 与并发 500 连接释放后无内存泄漏。
- VM 实测对比（`lwip-direct` vs `hev`）：记录单流吞吐、600 并发连接内存与线程数、以及 MITM 路径兼容性。
- `xcodebuild` 通过。

#### 坑
- **`liblwip.a` 与 `hev-socks5-tunnel` 不能在同一进程里同时初始化两份 lwIP 全局状态**：运行时只能根据配置二选一启动（`tcpStack == "lwip-direct"` 时绝不启动 `hev_socks5_tunnel_main_from_str`）。
- lwIP `tcp_write` 长度受 `tcp_sndbuf(pcb)` 限制，超长写必须切片并挂起等 `tcp_sent` 回调继续，不可返回错误断流。
- MITM 路径（`MITMRuntime.intercept(clientFD:)`）当前接受 POSIX `fd`——灰度期遇到命中 MITM 的连接，要么补一个 `intercept(stream: ProxyStream)` 入口，要么在切换默认前先仅对非 MITM 流启用或补齐 `ProxyStream` 版 MITM 入口。

---

### P4. Clash 兼容外部控制 API（`external-controller`）（P2）

#### 现状
- 目前只有 App Group 下的 `state.json` 文件轮询与 `NETunnelProviderSession.sendProviderMessage`；不支持 Clash / mihomo 标准的 REST + WebSocket 控制面，无法接 yacd / metacubexd 或 CLI 脚本实时控制。

#### 设计
1. **配置与安全纪律（对齐 `LocalProxyServer`）**：
   - `ne-config.json` 新增 `externalController`（字符串如 `"127.0.0.1:9090"`，空 = 关闭，默认关闭）与 `externalControllerSecret`（字符串）。
   - 若绑定地址不是回环（`127.0.0.1` / `::1`），**强制要求** `externalControllerSecret` 非空，否则回退回环并记日志，绝不暴露无鉴权控制面。
   - 鉴权：HTTP 校验 `Authorization: Bearer <secret>`；WebSocket 同时支持 Header 或查询参数 `?token=<secret>`。
   - CORS 响应头支持浏览器版 yacd / metacubexd（`Access-Control-Allow-Origin`、`Access-Control-Allow-Methods`、`Access-Control-Allow-Headers: Authorization, Content-Type`，处理 `OPTIONS` 预检）。
2. **核心端点（最小实用子集）**：
   - `GET /version` → `{"version": "Flame-2.0.0", "meta": true}`
   - `GET /configs` / `PATCH /configs`（查询/切换模式、接管开关等允许热改的字段）
   - `GET /proxies` / `GET /proxies/:name`：返回所有节点与策略组（类型、`all`、`now`、历史延迟 `history`）
   - `PUT /proxies/:name`（body `{"name": "<member>"}`）：切换 `select` 组当前选择，持久化写回 `selections` 并复用 W8 的 `disconnectOnPolicyChange` 断开受影响组的旧连接
   - `GET /proxies/:name/delay?url=...&timeout=...`：复用 `DialerRegistry.shared.probe(...)` 实测单节点延迟并返回 `{"delay": ms}`
   - `GET /rules`：返回当前 `RuleEngine` 规则列表与 `RuleHitStore` 命中数
   - `GET /connections`：返回活跃中继（来自 `NativeRelay` / `ProxyStreamRelay` 活跃表 + `RequestLog` 元数据）与总上下行字节数
   - `DELETE /connections` / `DELETE /connections/:id`：调用对应中继 `cancel()` 强制断流
   - `GET /traffic`（WS，每秒推送 `{"up": B/s, "down": B/s}`）与 `GET /logs`（WS，实时流式推送 `Diag` 日志）
3. **实现落点**：
   - 新增 `ne/Merged/Net/ExternalController.swift`（需同步登记 `project.yml` 与 `SDP.xcodeproj/project.pbxproj`），复用项目已有的 `NWListener` + HTTP/1.1 请求解析与 RFC 6455 WebSocket 握手代码，不引第三方 HTTP 框架。
   - 由 `MergedProvider` 按 `ne-config.json` 生命周期启停与热更新监听地址/密钥。

#### 验收
- 自检脚本 `scripts/run-external-controller-selftest.sh` + `Tools/ExternalControllerSelfTest.swift`：
  - 未带/错误 Bearer token 返回 401；
  - 非回环无 secret 拒绝监听并回退；
  - `GET /version`、`GET /proxies`、`PUT /proxies/:group`、`GET /connections`、`DELETE /connections/:id`、`OPTIONS` CORS 与 `/traffic` WS 推送断言全部通过。
- 真机：开启 `127.0.0.1:9090` 后用 `curl` 或本地 yacd 面板查看节点、测速、切换策略组并断开单条连接均生效。
- `xcodebuild` 通过。

---

## 2. 整体完成定义

- 每包：独立自检脚本通过 + `xcodebuild` 双 target 编译通过 + 记录到 [STATUS.md](STATUS.md) 的「已经完成的修改」表（含提交哈希与实测指标）。
- 全部完成后同步更新 [ARCHITECTURE.md](ARCHITECTURE.md) 与 [EASYTIER-WIRE.md](EASYTIER-WIRE.md)。

## 3. 需要交回规划者的情况

实施 agent 遇到以下情况应停下报告，不要自行改设计：
- **P3**：`third_party/hev/lib/liblwip.a` 的编译期宏配置（`lwipopts.h` 结构体布局）无法与导入的 lwIP 头文件完全对齐（结构体偏移错位会导致内存破坏，必须重编 `liblwip.a` 与头文件同源产出）。
- **ET9**：官方 v2.6.4 的 `TcpHolePunchRpc` 依赖当前未实现的额外传输或内核 socket 选项在 macOS NE 沙箱内返回 `EPERM`。
- **P2**：开启 `fakeIPv6` 后在 macOS `NEPacketTunnelNetworkSettings.ipv6Settings` 上下发 `fdfe:dcba:9876::/64` 触发系统路由异常或影响官方 Tailscale / 本机物理 IPv6。
- 任何需要运行 `xcodegen` 才能继续的情况。
