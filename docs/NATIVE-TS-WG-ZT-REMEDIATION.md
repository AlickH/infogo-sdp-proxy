# 原生 Swift Tailscale / WireGuard / ZeroTier 缺陷修复方案

本文档汇总了对原生 Swift + C 重写版（移除 `Tsbridge` 后）Tailscale、WireGuard 与 ZeroTier 引擎的全面代码审查结果，并结合 [NATIVE-PROTO-BENCH-REPORT.md](file:///Users/alick/Developer/infogo-sdp-proxy/docs/NATIVE-PROTO-BENCH-REPORT.md) 的基准实测数据，给出一套「先通、再稳、再快」的合并修复指导方案与验证清单。

> [!NOTE]
> **关于 Tailscale 重启后无需重新登录的说明**：
> `TSStateStore` 已将 `machineKey`、`nodeKey`、`discoKey`、`loggedIn` 与 `selfIPs` 持久化在 App Group 容器的 `tsnet/native-ts-state.json` 中；重启 App 后控制面会自动恢复为 `Running` 状态。重启后连不上其他端点的真实原因并非登录态丢失，而是控制面端点/DERP 信息未上报、WireGuard Roaming 破坏 `.virtual` 调度以及 DERP 首包丢弃等传输层缺陷。

### 基准实测结论与盲区摘要

- **已验证的数据面底座**：纯内存 WG 加解密可达 **891 Mbps**，公网直连 WG / TS Direct / ZT 均可跑满 **~100 Mbps** 下行，说明原生 Swift + C 数据面底座可靠，无需退回 Go 桥。
- **已定位的重合性能热点**：
  - `WGNetstack` 固定 64 KiB 窗口且无乱序重组，公网 TCP 仅 **7.1–9.6 Mbps**。
  - `WGUDPTransport` 逐包 `sendto`/`recvfrom` 与 `inet_ntop`/`String` 分配，使本地回环上限从 891 Mbps 降至 **~507 Mbps**。
  - `WGPeer` 持 `peer.lock` 同步加解密，双向满速时收发线程互斥。
  - `TSDERPClient` 每帧 `recvBuf.removeFirst` 造成 $O(N^2)$ 拷贝且无发送背压，DERP 突发丢包率达 84%。
  - `ZTPacket` 每包无条件 LZ4 压缩尝试与多次堆分配，随机载荷本地吞吐仅为 WG 的 47%（239 Mbps）。
- **基准测试盲区**：基准脚本直连自建对端（`disco-fwd`、`zt-peer`），绕过了真实 `controlplane.tailscale.com`、30s 直连过期、ZeroTier COM 证书认证与多播 ARP 发现，以及切网/休眠等异常边界。因此必须**连通性与重合性能项合并落地**。

---

## 概述与优先级总览

| 编号 | 模块 | 问题摘要 | 严重度 | 优先级 |
| --- | --- | --- | --- | --- |
| TS-1 | Tailscale | `PreferredDERP` 与本地 `Endpoints` 从未上报给控制面 | 致命（阻断互通） | **P0** |
| TS-2 | Tailscale | WireGuard Roaming 覆写 `.virtual` 端点，破坏 DERP 回退与 DISCO 保活 | 致命（断流/失联） | **P0** |
| TS-3 | Tailscale | DERP 首包未就绪即被丢弃；动态 DERP 节点缺少外联排除路由 | 高 | **P0** |
| TS-4 | Tailscale | `NativeTSRuntime.probeLatency` 未接回入站解密包，测延迟必超时 | 中 | **P0** |
| WG-1 | WireGuard | `WGUDPTransport` 读循环脆弱、停机 `fd` 竞态、热路径同步 DNS | 高 | **P0** |
| WG-2 | WireGuard | `WGPeer.tick()` 15s 无回包重握手条件错误，空闲后首包误触发重握手 | 高 | **P0** |
| WG-3 | WireGuard | 空字符串输入导致 `split` 索引越界崩溃 | 中 | **P0** |
| WG-4 | WireGuard | `WGNetstack` TCP 栈缺 MSS 协商、流控、乱序重组与 `.finWait` 清理 | 中 | **P1** |
| WG-5 | WireGuard | AmneziaWG v3 参数声明未落地；`WGEngine` 仍拒绝 per-peer `reserved` | 低 | **P1** |
| ZT-1 | ZeroTier | 未发送 `VERB_NETWORK_CREDENTIALS`（COM 证书），私有网络无法通信 | 致命（无法互通） | **P1/P2** |
| ZT-2 | ZeroTier | 未实现 `MULTICAST_LIKE` / `MULTICAST_GATHER`，ARP 广播无法到达对端 | 致命（无法互通） | **P1/P2** |
| ZT-3 | ZeroTier | `onConfigUpdated` 为空闭包，拿到托管 IP/路由后不主动触发隧道刷新 | 高 | **P1/P2** |
| ZT-4 | ZeroTier | 缺少 `RENDEZVOUS` / `PUSH_DIRECT_PATHS` NAT 打洞与 `HELLO` 保活 | 高 | **P2** |
| ZT-5 | ZeroTier | 缺 VL1 分片重组、AES-GMAC-SIV、`orbit`/`tcpFallback`、托管 `via` 路由与 IPv6 NDP | 中 | **P2** |

---

## 第一部分：Tailscale（P0 — 阻断日常连通）

### TS-1：`PreferredDERP` 与本地 `Endpoints` 从未上报给控制面

- **问题位置**：
  - `ne/Proxy/Tailscale/Native/TSControlClient.swift`：`endpoints`（L42）、`preferredDERP`（L43）、`updateEndpoints(_:preferredDERP:)`（L84-94）、`makeHostinfo()`（L418）、`startMapStream()`（L524-532）。
  - `ne/Proxy/Tailscale/Native/TSMagicTransport.swift`：`updateDERPMap(_:preferredRegionID:)`（L65-84）、`localEndpoints`（L40）。
- **根因分析**：
  - `TSControlClient.updateEndpoints(_:preferredDERP:)` 在整个工程中没有任何调用方，导致 `makeHostinfo()` 上报的 `NetInfo.PreferredDERP` 恒为 `nil`，`startMapStream()` 上报的 `Endpoints` 恒为 `[]`。
  - `TSMagicTransport.updateDERPMap` 未做延迟探测，直接选取 `RegionID` 最小的区域作为 `homeRegionID`（而不是离本机最近的可用 DERP，如 `ali`），也未通知控制面。
  - 每次重启 App，底层的 `WGUDPTransport(listenPort: 0)` 会重新分配随机本地端口；对端既不知道新端口，也不知道该向哪个 Home DERP 发送包或 `CallMeMaybe`。
- **修复方案**：
  1. **暴露实际监听端口并采集本地候选端点**：在 `WGUDPTransport` 增加获取已绑定本地 UDP 端口（`getsockname`）的方法；在 `TSMagicTransport` 启动时枚举本机非回环、非 `utun` 网卡 IPv4/IPv6 地址，拼出 LAN endpoints；同时向首选 DERP 节点的 `STUNPort` 发送 STUN Binding Request 获取公网反射 `ip:port`，合并写入 `TSMagicTransport.localEndpoints`。
  2. **DERP Region 延迟选优**：在 `TSMagicTransport.updateDERPMap` 收到 `DERPMap` 后，对各 Region 的节点发起轻量延迟探测（STUN RTT 或 HTTPS/TLS 建连耗时），选出延迟最低的 Region 作为 `homeRegionID`（无探测结果时再回退首个 Region）。
  3. **回调同步上报控制面**：在 `TSMagicTransport` 中增加端点/Home DERP 变更回调；每当 `homeRegionID` 确定或 `localEndpoints` 变化时，由 `NativeTSRuntime` 调用 `TSControlClient.updateEndpoints(eps, preferredDERP: homeRegionID)`，触发 `sendMapUpdate()` 立即同步给控制面。

### TS-2：WireGuard Roaming 覆写 `.virtual` 端点，破坏 DERP 回退与 DISCO 探测

- **问题位置**：
  - `ne/Proxy/Tailscale/Native/NativeTSRuntime.swift`：`applyNetMapToWireGuard` 中对等端初始化（L419-424）。
  - `ne/Proxy/Tailscale/Native/TSMagicTransport.swift`：`handleUDPDatagram(_:from:)`（L220-229）、`send(_:to:)`（L126-158）、`PeerPathState.isDirect`（L18-22）。
  - `ne/Proxy/WireGuard/Native/WGPeer.swift`：`handleInitiation`（L199）、`handleResponse`（L235）、`handleTransport`（L309）。
- **根因分析**：
  - `NativeTSRuntime` 初始化 peer 时使用 `.virtual(id: pubHex)`，期望所有流量经由 `TSMagicTransport` 统一决定走直连 UDP 还是 DERP 中继。
  - 当 `TSMagicTransport.handleUDPDatagram` 收到直连 UDP 包时，将原始 `.udp(ip, port)` 直接传给 `NativeWGDevice`，导致 `WGPeer` 的 Roaming 逻辑将 `_endpoint` 永久覆写为 `.udp(...)`。
  - 此后 `TSMagicTransport.send` 在 `guard case let .virtual(nodeKeyHex) = endpoint` 分支直接短路走 `udpTransport.send`，彻底丧失 DERP 回退与 DISCO 探测能力。
  - 同时 `PeerPathState.isDirect` 在 30 秒未收到新 DISCO pong 后过期，而进入直连后 `send()` 提前 return 不再续发 DISCO ping，导致 30 秒后链路中断。
- **修复方案**：
  1. **保护 `.virtual` 端点不被覆写**：在 `NativeWGDevice` 增加 `allowEndpointRoaming: Bool = true` 配置（Tailscale 模式下传 `false`），或在 `TSMagicTransport.handleUDPDatagram` 中根据来源 `srcEP` 匹配已知 peer 并还原为 `.virtual(id: nodeKeyHex)` 后再递交给 `NativeWGDevice`，确保 `WGPeer._endpoint` 始终保持 `.virtual(...)`。
  2. **直连路径周期性 DISCO 保活**：在 `TSMagicTransport.send` 或独立保活定时器中，当 `isDirect == true` 且距上次收到 `directLastPong` 超过 15 秒（小于 30 秒过期阈值）时，异步补发一次 DISCO ping 续期；若超时未收到 pong 再降级回 DERP 并重新触发 `CallMeMaybe` 打洞。

### TS-3：DERP 首包静默丢弃与外联排除路由缺失

- **问题位置**：
  - `ne/Proxy/Tailscale/Native/TSMagicTransport.swift`：`send(_:to:)`（L146-153）、`ensureDERPConnected`（L172-207）。
  - `ne/Proxy/Tailscale/Native/TSRelayTransport.swift`：`TSDERPClient.sendPacket(_:toNodeKey:)`（L81-87）。
  - `ne/Proxy/Tailscale/TSEngine.swift`：`outboundTargets`（L151-160）。
- **根因分析**：
  - `TSMagicTransport.send` 遇到需要连接对端 `homeDERP` 时调用 `ensureDERPConnected` 异步建连，紧接着同步调用 `TSDERPClient.sendPacket`；此时连接尚未完成 HTTP Upgrade 与 `frameServerInfo`，`ready` 为 `false`，首包（通常是 WireGuard Handshake Initiation）被直接静默丢弃。
  - `TSEngine.prepare` 仅将 `controlURL` 加入 `outboundTargets` 外联排除，控制面下发的动态 DERP 服务器地址未被纳入排除路由，存在隧道回环风险。
- **修复方案**：
  1. **DERP 未就绪排队与背压控制**：在 `TSDERPClient` 内增加有界待发队列（例如最多保留 64 帧，附带入队时间戳清理超时旧包）；当收到 `frameServerInfo` 将 `ready` 置 `true` 时，立即按序冲刷队列中的包。同时增加有界在途帧计数（上限 128 帧）与接收游标 `recvOffset` 替代每帧 `recvBuf.removeFirst()`，消除 $O(N^2)$ 拷贝与 TCP 缓冲区膨胀。
  2. **动态更新 DERP 排除目标**：收到 `NetMap` 的 `DERPMap` 后，将活跃 DERP 节点（至少包含 `homeRegionID` 及当前 peers 的 `homeDERP` 对应 `HostName:DERPPort` 或已知 IPv4/IPv6）同步更新到 `TSEngine.outboundTargets`，并在变化时触发 `networkChange?()` 更新 NE `excludedRoutes`。

### TS-4：`NativeTSRuntime.probeLatency` 未接回入站解密包，测延迟必超时

- **问题位置**：
  - `ne/Proxy/Tailscale/Native/NativeTSRuntime.swift`：`probeLatency(target:timeoutMS:)`（L181-205）、`start` 中的 `device.start` 回调（L113-117）。
- **根因分析**：
  - `probeLatency` 临时构造了一个 `WGNetstack` 实例并发送 TCP SYN，但 `NativeWGDevice` 解密回调仅将包交给了 `emitOutbound`，从未调用该临时 `WGNetstack.handleInboundIPPacket(plaintext)`，导致 SYN-ACK 无法到达协议栈，延迟探测必然超时返回 `nil`。
- **修复方案**：
  - 在 `NativeTSRuntime` 中增加受锁保护的 `private var activeProbeStack: WGNetstack?` 引用；`probeLatency` 期间挂载该引用并在 `defer` 中置 `nil` 与 `stop()`。
  - 在 `device.start` 解密回调中先执行 `if let stack = activeProbeStack, stack.handleInboundIPPacket(plaintext) { return }`，命中探测连接则直接消费，不再送回系统 `utun`。

---

## 第二部分：WireGuard（P0/P1 — 稳定性与边界修复）

### WG-1：`WGUDPTransport` 读循环脆弱、停机 `fd` 竞态与热路径同步 DNS

- **问题位置**：
  - `ne/Proxy/WireGuard/Native/WGTransport.swift`：`startReadLoop`（L130-161）、`stop`（L111-128）、`send` / `resolve`（L89-91、L163-236）。
- **根因分析**：
  1. `startReadLoop` 在 `recvfrom <= 0` 时仅忽略了 `EINTR`；在 macOS 切网、休眠唤醒或对端端口不可达时常见 `ENETUNREACH`、`EHOSTUNREACH`、`ECONNREFUSED`、`ENOBUFS`，遇到即 `break` 退出读循环，导致隧道永久失聪。
  2. `stop()` 对未 `connect` 的 UDP socket 调用 `Darwin.shutdown(fd, SHUT_RDWR)` 在 macOS 上会返回 `ENOTCONN`，无法可靠唤醒阻塞中的 `recvfrom`，紧接着 `Darwin.close(fd)` 存在跨线程 fd 复用竞态。
  3. `send()` 在发包热路径上同步调用 `resolve()`，每 300 秒 DNS 缓存过期或解析异常时会同步执行 `getaddrinfo()`，直接阻塞发包线程。
- **修复方案**：
  1. **事件驱动读写与安全关停**：将 UDP socket 设为 `O_NONBLOCK`，改用 `DispatchSource.makeReadSource` 监听可读事件，并在 `setCancelHandler` 中统一 `Darwin.close(fd)`，彻底消除阻塞 `recvfrom` 唤醒与 fd 关闭竞态。
  2. **容错瞬时网络错误**：读循环遇到 `EINTR`、`EAGAIN`、`EWOULDBLOCK`、`ECONNREFUSED`、`ENETUNREACH`、`EHOSTUNREACH`、`ENOBUFS` 时继续保持监听，仅在 `running == false` 或 `EBADF` 时退出。
  3. **异步 DNS 解析与 `sockaddr_storage` 缓存**：缓存以 `WGEndpoint` 为键直接保存 `sockaddr_storage`（消除每包 `String` 拼接与 `inet_ntop` 分配）；缓存接近过期（如距过期不足 60 秒）时先返回旧地址并在后台队列异步 `getaddrinfo` 刷新；首次解析未命中时在后台队列异步解析，完成后回调重发，不阻塞分发器线程。

### WG-2：`WGPeer.tick()` 15 秒无回包重握手条件错误与加解密并发锁

- **问题位置**：
  - `ne/Proxy/WireGuard/Native/WGPeer.swift`：`tick(now:)`（L410-414）、`encapsulate` / `handleTransport`。
- **根因分析**：
  - 当前条件检查 `lastDataSentAt > lastPacketReceivedAt && now.timeIntervalSince(lastPacketReceivedAt) >= 15`。
  - 若隧道空闲超过 15 秒，此时本机刚发出 1 个业务数据包，`lastDataSentAt` 刚刚更新，但 `lastPacketReceivedAt` 仍是 15 秒前，导致 250ms 后的下一次 `tick()` 立即误判为“发包后 15 秒无响应”并触发多余的重握手。
  - 同时 `WGPeer` 在持有 `peer.lock` 期间同步执行 ChaCha20-Poly1305 加解密，双向满速时收发线程互斥。
- **修复方案**：
  - 对齐 `wireguard-go` 的 `newHandshake` 计时器语义：新增 `firstUnansweredDataSentAt: Date?` 字段；在首次发送数据且 `firstUnansweredDataSentAt == nil` 时记录当前时间；收到对端任何合法数据包时将其清零 `nil`；`tick()` 中仅当 `firstUnansweredDataSentAt` 非空且 `now.timeIntervalSince(firstUnansweredDataSentAt) >= (keepaliveTimeout + rekeyTimeout)` 时才触发重新握手。
  - 将 `kp.sealTransport` 与 `kp.openTransport` 移出 `peer.lock`（`WGKeypair` 内部已有独立的 `sendLock`/`recvLock`），缩短锁持有时间。

### WG-3：空字符串输入越界崩溃

- **问题位置**：
  - `ne/Proxy/WireGuard/Native/WGRoutingTable.swift`：`Prefix.init?(cidr:)`（L14-15）。
  - `ne/Proxy/WireGuard/Native/WGPacketCodec.swift`：`WGAmneziaConfig.UInt32Range.init?(string:)`（L15-16）。
- **根因分析**：
  - Swift `String.split(separator:)` 对空字符串或仅含分隔符的字符串（如 `""` 或 `"-"`）会返回空数组，直接访问 `parts[0]` 会触发 fatal error 崩溃。
- **修复方案**：
  - 在两处初始化器中访问 `parts[0]` 前加上 `guard let first = parts.first else { return nil }` 安全校验。

### WG-4：`WGNetstack` 用户态 TCP 栈加固

- **问题位置**：
  - `ne/Proxy/WireGuard/Native/WGNetstack.swift`：`resolveViaTunnelDNS`（L218-220）、`connect`（L376）、`send`（L379-404）、`handleSegment`（L490-530）、`tick`（L575）。
- **根因分析**：
  - SYN 报文未携带 TCP MSS 选项，对端按默认 1460B 发包时易超出隧道 1280 MTU 导致分片丢包卡死。
  - `send()` 无对端接收窗口（rwnd）与拥塞控制；`handleSegment` 不支持乱序段缓存；`rcvWindow` 硬编码 `65535` 不随 `recvBuffer` 变化。
  - `tick()` 对 `.finWait` 状态不做任何处理，若 FIN 丢包或对端不回 FIN，`NativeWGTCPConnection` 会永久滞留在 `tcpConns` 表中造成端口与内存泄漏；且 ACK 确认 FIN 时未计入 FIN 占用的 1 个序号。
  - UDP checksum 计算结果为 `0` 时未按 RFC 768 替换为 `0xFFFF`。
- **修复方案**：
  1. 在 SYN 报文中附加 MSS Option（Kind=2, Len=4, Value=`mss`）与 Window Scale Option（Kind=3, Len=3, Shift=4，支持 1 MiB 窗口），header 长度设为 `0x70`。
  2. 为 `.finWait` 增加超时计时（如 10 秒）与 FIN 重传机制，超时后强制关闭并调用 `unregisterTCP`；确认 ACK 时兼容 FIN 序号边界。
  3. 解析对端 Window Scale 与 `sndWnd` 并做发包限流，增加有界乱序重组缓存（最多 32 段）、3-dupACK 快速重传与动态 SRTT/RTO（0.2s–4.0s），并根据 `recvBuffer` 剩余容量动态计算 `rcvWindow`。
  4. `resolveViaTunnelDNS` 计算出 UDP checksum 为 `0` 时写入 `0xFFFF`。

### WG-5：AmneziaWG v3 与 `WGEngine` 配置校验对齐

- **问题位置**：
  - `ne/Proxy/WireGuard/Native/WGPacketCodec.swift`：`WGAmneziaConfig`（L48-58）、`encodeOutbound`/`decodeInbound`（L105-180）。
  - `ne/Proxy/WireGuard/WGEngine.swift`：`buildPlan(config:)`（L262-270）。
- **根因分析**：
  - `WGAmneziaConfig` 已解析 `contentPaddingAddition`、`randomTrailers`、`disableCookies`，但编解码逻辑尚未实现，属于静默不生效。
  - `WGEngine.buildPlan` 仍沿用旧 Go 桥的限制，直接拒绝 `peers[i].reserved`，而原生 `NativeWGDevice` 实际已支持 per-peer `reserved`。
- **修复方案**：
  - 在 `WGPacketCodec.swift` 中补齐 `contentPaddingAddition`、`randomTrailers`、`disableCookies` 的处理逻辑（或对暂未实现的字段显式抛出 `WGError.invalidConfig` 避免静默失效）。
  - 更新 `WGEngine.buildPlan`，允许 `peers[i].reserved` 校验通过并输出到对应 peer 的 UAPI `reserved=a,b,c` 行中。

---

## 第三部分：ZeroTier（P1/P2 — 补齐协议闭环，使其真正可用）

### ZT-1：实现 COM 成员证书推送与 `VERB_ERROR` 处理（致命）

- **问题位置**：
  - `ne/Proxy/ZeroTier/Native/ZTPacket.swift`：`ZTNetworkConfig.comRaw`（L412）、`ZTVerb.networkCredentials` / `.error`。
  - `ne/Proxy/ZeroTier/Native/ZTNode.swift`：`sendEthernetFrame`、`handleDatagram`（L338-380）。
- **根因分析**：
  - `ZTNetworkConfig` 已从控制器字典中解析出 `"C"`（Certificate of Membership, `comRaw`），但 `ZTNode` 从未向对端发送过 `VERB_NETWORK_CREDENTIALS (0x0A)`，也未处理对端返回的 `VERB_ERROR (0x02)`。
  - 官方 ZeroTier 节点加入私有网络后，若未收到合法 COM 证书，会直接丢弃一切二层帧并回送 `ERROR_NEED_MEMBERSHIP_CERTIFICATE`。
- **修复方案**：
  1. 在 `ZTNode.PeerState` 记录最近一次成功推送 COM 的时间与 `revision`；首次向对端发送 `FRAME` / `MULTICAST_FRAME` 前（或周期过期后），先发送 `VERB_NETWORK_CREDENTIALS` 携带 `config.comRaw`。
  2. 在 `handleDatagram` 中处理 `.error`：识别 `ERROR_NEED_MEMBERSHIP_CERTIFICATE` 时立即向该 `srcAddr` 补发 `NETWORK_CREDENTIALS`；同时处理入站 `.networkCredentials`，校验并记录对端证书有效状态。

### ZT-2：实现多播订阅与成员发现（`MULTICAST_LIKE` / `MULTICAST_GATHER`）（致命）

- **问题位置**：
  - `ne/Proxy/ZeroTier/Native/ZTNode.swift`：`sendEthernetFrame`（L248-267）、`tick()`（L147-154）。
  - `ne/Proxy/ZeroTier/Native/ZTIPLink.swift`：`sendARPRequest`（L111、L175-186）。
- **根因分析**：
  - IPv4 通信依赖 `ZTIPLink` 发送 ARP Request 到广播 MAC（`ff:ff:ff:ff:ff:ff`）。
  - `ZTNode.sendEthernetFrame` 仅把 `MULTICAST_FRAME` 发送给本地 `peers` 字典中已存在的节点；但刚加入网络时 `peers` 只有 Planet 根服务器和 Controller，没有其他 Leaf 成员，也从未向根服务器发送 `MULTICAST_LIKE` 订阅广播组或 `MULTICAST_GATHER` 拉取组成员列表，导致 ARP 请求永远到不了目标主机，业务包全部卡死在 `pendingIPv4`。
- **修复方案**：
  1. **订阅广播组**：在拿到 `ZTNetworkConfig` 后及定时 `tick()` 中，向 Planet/Controller 发送 `VERB_MULTICAST_LIKE (0x09)`，宣告订阅 `(networkID, ff:ff:ff:ff:ff:ff, ADI=0)`。
  2. **拉取并缓存组成员**：定时及发送广播帧前向根服务器发送 `VERB_MULTICAST_GATHER (0x0D)`，在 `handleOK` 中解析 `inReVerb == .multicastGather` 返回的成员地址列表；对尚未缓存身份的成员触发 `WHOIS`，身份就绪后将 `MULTICAST_FRAME` 精准投递给组成员。

### ZT-3：打通 `onConfigUpdated` 回调，主动刷新隧道地址与路由（高）

- **问题位置**：
  - `ne/Proxy/ZeroTier/ZeroTierRuntime.swift`：`start` 中 `ztNode.start(..., onConfigUpdated: { _ in })`（L49）。
  - `ne/Proxy/ZeroTier/ZeroTierTransport.swift`：`ZeroTierTransport` 协议（L7-14）。
  - `ne/Proxy/ZeroTier/ZeroTierEngine.swift`：`start`（L164-172）、`refreshFromStatus()`（L176-185）。
- **根因分析**：
  - `ZeroTierRuntime` 传入了空闭包 `{ _ in }`，导致 `ZTNode` 异步拉取到控制器下发的 `assigned` IP 与 `routes` 后，不会主动通知 `ZeroTierEngine` 更新网络设置，只能被动等待 App UI 轮询 `"status"` 时才顺带刷新。
- **修复方案**：
  - 在 `ZeroTierTransport.start`（或单独注册回调）中透传 `onConfigUpdated: @escaping () -> Void`；`ZTNode` 更新 `ZTNetworkConfig` 时立即回调 `ZeroTierEngine.refreshFromStatus()`，由其重算 `prepare` 并在路由/地址变化时触发 `networkChange?()` 下发系统 `utun` 配置。

### ZT-4：补齐 NAT 打洞信令（`RENDEZVOUS` / `PUSH_DIRECT_PATHS`）与 `HELLO` 保活（高）

- **问题位置**：
  - `ne/Proxy/ZeroTier/Native/ZTNode.swift`：`handleDatagram`（L338-380）、`tick()`（L147-154）。
- **根因分析**：
  - 当前 `ZTNode` 未处理 `.rendezvous (0x05)` 和 `.pushDirectPaths (0x10)`，也未在 `tick()` 中对 Leaf 对端定期发 `HELLO`/`ECHO`，导致 Leaf 之间只能一直依赖 Planet 中继或无法建立/维持直连路径。
- **修复方案**：
  - 在 `handleDatagram` 中实现 `.rendezvous`（向信令指示的对端候选地址发 UDP `HELLO` 打洞）与 `.pushDirectPaths`（记录对端直连候选地址并触发探测）。
  - 在 `tick()` 中对最近活跃的 Leaf 对端定期发送 `HELLO` 或 `ECHO` 维持直连 NAT 映射与路径活性。

### ZT-5：协议与功能补全（中）

1. **VL1 分片重组**：在 `ZTNode.handleDatagram` 中识别 `ZTPacket.flagFragmented (0x40)`，解析分片头并维护带超时清理的重组缓冲，支持大于单 UDP MTU 的以太网帧/控制报文。
2. **AES-GMAC-SIV（Cipher = 3）支持**：在 `ZTPacket.dearmor` 中补齐 `aesGMACSIV` 解密路径（或确认 `HELLO` 版本/能力协商行为），避免现代 ZeroTier 节点发来的加密包被 `unsupportedCipher` 丢弃。
3. **`orbit`（Moon）与 `tcpFallback` 配置落地**：在 `ZeroTierRuntime.start` 读取 `configuration["orbit"]`，解析对应的 Moon 世界定义并加入 `ZTNode` 根服务器集合；对 `tcpFallback` 明确实现或记录不支持告警，避免静默忽略。
4. **托管路由下一跳（`via`）与 IPv6 NDP**：在 `ZTIPLink` 中维护托管路由表（`(prefix, viaIP)`），访问经由网关路由的子网时对 `viaIP`（而非目的 IP）做 ARP 解析；按需补齐 IPv6 Neighbor Solicitation / Advertisement 处理，避免 IPv6 单播流量全部走广播泛洪。
5. **自适应跳过不可压缩载荷 LZ4**：在 `ZTNode` 发送路径统计连续压缩未缩小体积的包数（如连续 8 包无效），跳过后续 64 包的 `compressIfSmaller()` 调用后再试探，避免对随机/加密流量反复做无效压缩与堆分配。

---

## 推荐实施分期与验证清单

### Phase 1：立刻修复（解决 Tailscale 断联与 WireGuard 稳定性问题）
- **范围**：`TS-1`、`TS-2`、`TS-3`、`TS-4` + `WG-1`、`WG-2`、`WG-3`。
- **验证方法**：
  1. 执行工程编译与现有单测/自检（如 `xcodebuild` 与 WG 自检），确认无编译错误与回归。
  2. 实机启动 App 并登录 Tailscale 后，**完全退出 App 再重新打开**（不重新登录）：
     - 确认无需重新 SSO，控制面自动恢复 `Running`。
     - 连续 `ping` / `curl` tailnet 内多个对端超过 2 分钟，观察 `sdpne.log` 中 `ts-status` 是否稳定保持 `direct`（或正常经 `relay` 双向收发 `rx`/`tx`），不再出现“30 秒后掉线、只发 SYN 无回包”的现象。
     - 执行 Tailscale 延迟探测，确认可正常返回 RTT 而非超时。
  3. WireGuard 在 Wi-Fi 切换/休眠唤醒与空闲 20 秒后再发包场景下，确认读循环不退出、不触发无意义的频繁重握手。

### Phase 2：WireGuard 流式与扩展加固
- **范围**：`WG-4`、`WG-5`。
- **验证方法**：
  1. 通过 `WGStreamDialer` 经 `WGNetstack` 发起大文件 HTTP/HTTPS 下载与主动关闭连接，确认无分片卡死且 `tcpConns` 在连接关闭后归零无泄漏。
  2. 验证多 peer 独立 `reserved` 与 AmneziaWG v3 参数校验及编解码行为。

### Phase 3：ZeroTier 协议闭环与可用化
- **范围**：`ZT-1`、`ZT-2`、`ZT-3`、`ZT-4`、`ZT-5`。
- **验证方法**：
  1. 加入真实 ZeroTier 私有网络，观察无需手动触发 `status` 即可自动获取托管 IP 与路由并同步到 `utun`。
  2. 抓包/看日志确认向对端发送了 `NETWORK_CREDENTIALS` 与 `MULTICAST_LIKE`/`MULTICAST_GATHER`，能够完成 ARP 解析并与对端互相 `ping`/TCP 通信，大包（分片）与 Moon 节点工作正常。

---

## 第四部分：通用分发场景性能优化与全网兼容增强

面向通用分发 App（覆盖千兆宽带、内网 NAS、多网卡、对称 NAT 及禁 UDP 防火墙环境），补充以下通用优化项：

1. **WireGuard 通用传输层优化（`WGTransport.swift`）**：
   - `SO_RCVBUF`/`SO_SNDBUF` 按 `7 MiB -> 4 MiB -> 2 MiB -> 1 MiB` 阶梯设置，兼容不同 macOS `kern.ipc.maxsockbuf` 上限。
   - `DispatchSourceRead` 复用单份 64 KiB 接收缓冲，并在串行 `ioQueue` 维护 IPv4 `(addr, port) -> WGEndpoint` 缓存，消除每包堆分配与 `inet_ntop` 开销。
2. **Tailscale 多路径择优与切网自愈（`TSMagicTransport.swift`）**：
   - DISCO Pong 按实测 RTT 择优更新 `directEndpoint`（避免慢速公网路径覆写低延迟局域网直连）。
   - 首次切入 `isDirect = true` 时立即重发 5s 内在途的 WG Handshake Initiation，消除冷启动 5s 冷却等待。
   - 通过 `NWPathMonitor` 监听系统网络切换，自动清空 DNS/STUN 缓存并重新探测 `homeRegionID` 与本地端点上报控制面。
3. **ZeroTier 零拷贝收发、发送端 VL1 分片与 `tcp-fallback`（`ZTPacket.swift` / `ZTNode.swift`）**：
   - 使用 `withUnsafeTemporaryAllocation` 与原地缓冲区操作替代 `armor`/`dearmor`/`compressIfSmaller`/`uncompress` 中的每包堆分配。
   - 补齐发送端 VL1 分片（`> 1432B` 自动分片，最多 7 片）与接收端 Frag #0 + 续传分片（`byte[13] == 0xFF`）重组。
   - 落地 `tcp-fallback`：当 UDP 5 秒无根服务器响应时，通过 port 443 TLS 帧封装连接 Planet 根服务器兜底。
