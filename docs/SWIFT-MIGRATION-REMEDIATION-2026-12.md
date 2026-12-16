# 纯 Swift 迁移模块安全审计与网络复位复审修改清单（2026-12-15）

本清单汇总以下三轮独立审查与线上排障的交叉去重结论，可直接作为后续分批实施与验收的唯一依据：

1. **纯 Swift 迁移 10 文件只读安全审计**（多轮独立逐行审查 + 本机 `zstd` CLI / `ssh-keygen` 实测交叉核对）：
   - `ne/Proxy/EasyTier/EasyTierWire/ETZstdDecoder.swift`
   - `ne/Merged/Net/SwiftTCPStack.swift`、`ne/Merged/Core/StreamProxyEngine+HevBridge.swift`
   - `ne/Proxy/SSH/SSHClient.swift`、`ne/Proxy/SSH/SSHKeyParser.swift`
   - `ne/Proxy/Core/NativeCrypto.swift`、`ne/Proxy/VLESS/VLESSHybridKEM.swift`
   - `ne/Proxy/Hysteria/HQObfsCodec.swift`、`ne/Proxy/MASQUE/MASQUEConnection.swift`、`ne/Proxy/HTTP2/HTTP2Client.swift`
2. **网络路径监控 / 直连复位 / Hysteria2 空闲超时与线上运行收口**（`MergedProvider+Policy.swift`、`StreamProxyEngine.swift`、`Hysteria2SwiftClient.swift`、`MITMRuntime.swift`、`ETWireEngine.swift`）。
3. **直连域名间歇性打不开与跨协议耦合排障结论（2026-12-16 线上根因，含 P0 紧急止血与协议隔离方案）**（`TSRelayTransport.swift`、`TSMagicTransport.swift`、`DnsProxy.swift` 及全量 `NWConnection` 生命周期治理，见第五节）。

> **执行边界**：当前 `fix/proxy-lifecycle-crash` 工作区含约 398 项未提交改动（含纯 Swift 迁移及 `SwiftTCPStack` 默认栈切换）。按批次修复后统一编译、自测并执行 `./scripts/deploy.sh` 部署；未经明确指令不执行 `git commit`，不改动清单外无关文件。
>
> **工作区既有 SDP 修复记录（2026-12-16 独立复审确认已落地，本清单不修改该三处代码）**：
> 1. `ne/Proxy/Core/Dialer.swift` 独立 `policyTypes` 映射（约 :213 定义、:362 登记、:401/:411 注销、:482 `type(of:)` 查询）：策略名到协议类型（小写）的映射独立于拨号器注册表，测速按类型排除 SDP 专用隧道，避免对公网目标反复消耗网关连接。
> 2. `ne/Merged/Core/PacketDispatcher.swift`（约 :1327）与 `ne/Merged/Net/DnsProxy.swift`（约 :726 决策类型、:1227/:1229/:1318 应用点）的 `.proxyForceFake`：SDP 策略命中域名规则时强制分配假 IP 供 resid 查询，绕过 `always-real-ip` 退化为裸 IP 的路径。

---

## 〇、网络路径监控 / 直连复位 / Hysteria2 与线上运行收口

### 待补齐（10 项）

- [x] **N-1 路径监控 DHCP 落定时序竞态、整体去抖与初始化顺序**（`ne/Merged/Core/MergedProvider+Policy.swift:1361-1380, 1459`、`ne/Merged/Core/MergedProvider.swift:445, 480`）
  - **问题**：`NWPathMonitor.pathUpdateHandler` 到达时同步查 `getifaddrs()`，切网瞬间 DHCP 未落定会退化为纯接口名或漏检；2 秒去抖目前只包了 `resetNetworkState`，`refreshExcludesForPath` 里的 `invalidateCache`/`setExtraExcludes`/`reapplySettings` 在瞬态连续变化时会重复下发；`startPathMonitor()`（`MergedProvider.swift:445`）早于 `dispatcher = d`（`:480`），首个回调落在窗口内会丢弃刷新但推进 `lastPathKey`；`getifaddrs` 失败时退化为纯接口名会触发误复位。
  - **改法**：
    1. 将 `startPathMonitor()` 移到 `dispatcher = d` 之后；
    2. `getifaddrs` 失败时直接跳过本次路径更新（不覆盖 `lastPathKey`）并记日志；
    3. 当首选物理接口暂未拿到非链路本地 IP 时，在 `com.alick.flame.path` 队列调度一次 `1.5s` 延迟重采样；
    4. 将整个 `refreshExcludesForPath` 纳入统一去抖/稳定窗口，避免瞬态反复 `reapplySettings()`。
- [x] **N-2 IPv6-only 临时隐私地址误触发、`fe80::/10` 精确过滤与编译警告**（`ne/Merged/Core/MergedProvider+Policy.swift:1416, 1423, 1439-1442`）
  - **问题**：当前仅按字符串 `fe80:` 过滤链路本地地址（漏掉 `fe81::/10` 其余区段）；无 IPv4 回退到 IPv6 时纳入完整 128 位地址导致临时隐私地址轮换误触发；`L1416` `String(cString: host)` 产生弃用编译警告（`sdp-build.log:514`）。
  - **改法**：复用 `DirectEgress.swift:400` 同类字节判断严格排除 `fe80::/10`；回退 IPv6 时仅取前 8 字节（`/64` 网络前缀）参与签名；`String(cString: host)` 改为 `host.withUnsafeBufferPointer`。
- [x] **N-3 次级物理接口 IP 波动误触发全量复位**（`ne/Merged/Core/MergedProvider+Policy.swift:1368-1370`）
  - **问题**：对 `path.availableInterfaces` 全部物理接口都采集 IP，非默认路由的次级接口拿新地址时也会触发全量复位。
  - **改法**：利用 `path.availableInterfaces` 按系统路由偏好排序的特性，仅对**首选物理接口**（过滤后的第一个物理接口）附带 IP 签名，其余物理接口仅保留排序后的接口名。
- [x] **N-4 直连复位测试、注释与设计文档同步**（`Tools/NetworkResetSelfTest.swift:32-63`、`scripts/run-network-reset-selftest.sh`、`docs/PROXY-ARCH-REMEDIATION.md:112`、`ne/Proxy/Core/NativeRelay.swift:807`）
  - **问题**：`NetworkResetSelfTest.swift` 仍断言 `cancelAllProxyRelays()` 保留直连的旧语义，且 `scripts/run-network-reset-selftest.sh` 在当前工作区编译报 `no such module 'FlameShared'`；`PROXY-ARCH-REMEDIATION.md:112` 与 `NativeRelay.swift:807` 注释仍写仅关闭代理中继。
  - **改法**：修复 `run-network-reset-selftest.sh` 模块引入并补充 `resetForNetworkChange()` / `cancelAllRelays()` 同时取消代理与直连中继的断言，同步更新 `PROXY-ARCH-REMEDIATION.md:112` 与 `NativeRelay.swift:807` 注释（注明复位日志 `tcp` 计数现含直连中继）。
- [x] **N-5 消除 `QUICError` 空闲超时字符串耦合、补齐 `H3_NO_ERROR` 正常关闭降级 & 收紧 DATAGRAM 条件**（`ne/Proxy/SwiftQUIC/`、`ne/Proxy/Hysteria/Hysteria2SwiftClient.swift:234-236, 533-541`）
  - **问题**：两处调用点直接比对本地化字符串 `detail == "空闲超时"`；线上实测对端服务端优雅回收连接时发送的 HTTP/3 `H3_NO_ERROR`（`frame=app, code=256 / 0x100`）未纳入正常关闭判定，仍以 `E` 级错误日志输出；且 `startDatagramLoop()` 未判断 `sessions.isEmpty` 即无条件降级为 `.verbose`，有活跃 UDP 会话时会与 `fail()` 的错误级日志不一致。
  - **改法**：在 `QUICError` / `QUICConnection` 上提供类型化关闭原因（区分本端空闲超时与对端 `APPLICATION_CLOSE(code=0x100 / H3_NO_ERROR)` 正常关闭），消除中文字符串耦合；无活跃工作时两类正常关闭统一降级为 `.verbose`；`startDatagramLoop()` 仅在 `self.sessions.isEmpty` 时降级为 `.verbose`。
- [x] **N-6 Hysteria2 空闲超时与长流保活对齐（已建立 TCP 流 & 120s UDP 长流）**（`ne/Proxy/Hysteria/Hysteria2SwiftClient.swift:200-202, 410, 451`、`ne/Merged/Net/UDPFlow.swift:808`）
  - **问题**：部署后实测日志（23:53:41 / 23:53:50）显示，已建立且暂时无流量的 TCP 长流在 80–90s 时被 QUIC 空闲回收，触发上层 `lwip-direct 中继异常中断 ... QUIC 连接已关闭：空闲超时`（因 `openStreamNow` 未登记活跃流，客户端仍误判为无活跃工作）；同时 443 端口 UDP 流默认空闲超时为 120s，长于 QUIC 的 `keepAliveMaxIdle(60) + idleTimeout(30) = 90s`，导致空闲 UDP 长流仍在 `sessions` 中触发 `E` 级错误日志。
  - **改法**：将 `keepAliveMaxIdle` 与 UDP 最大空闲超时对齐（如提高至 `120s`，或在存在活跃流/会话期间维持保活），并在客户端统计活跃 TCP 流计数，避免把“有打开流的空闲关闭”误判成无活跃工作。
- [x] **N-7 `Hysteria1SwiftClient` 同步空闲超时处理**（`ne/Proxy/Hysteria/Hysteria1SwiftClient.swift:161, 186, 605`）
  - **问题**：`Hysteria1SwiftClient` 使用相同的 `idleTimeout = 30` / `keepAliveInterval = 10` / `keepAliveMaxIdle = 60`，但关闭原因未区分空闲超时，仍以 `"失败 ..."` 输出 `E` 级日志。
  - **改法**：复用 N-5 的类型化空闲超时判定，在无活跃工作时同步降级为 `.verbose`。
- [x] **N-8 明确接受的残余限制（不修改）**
  - **同网段漫游/常见热点拿到相同 IP**（`MergedProvider+Policy.swift:1434-1444`）：无额外网关/SSID 采样下的已知残余限制（如需彻底消除，可后续在签名中引入主接口网关或 `SCDynamicStore` 主接口身份）。
  - **休眠唤醒同时清理直连 TCP 中继**（`MergedProvider.swift:1026-1028`）：与同函数清理 UDP 流及连接池保持语义一致。
- [x] **N-9 MITM 客户端证书固定（SSL Pinning）归因降噪、内置系统钉扎域保护与自适应熔断**（`ne/MITM/MITMRuntime.swift:391-440`、`ne/MITM/MITMHostList.swift`、`ne/MITM/MITMInterceptor.swift:105-109`、`ne/Merged/Core/StreamProxyEngine+HevBridge.swift:1798-1800`）
  - **问题**：2026-12-16 线上实测显示，当 MITM 规则包含 `*.itunes.apple.com` 等通配项时，`bag.itunes.apple.com`、`init.itunes.apple.com`、`sandbox.itunes.apple.com` 会被 macOS `trustd` 的 `[root AnchorSHA256]` 证书固定策略拒连（`-9807`），导致重启后 App Store / Apple Music 无法拉取 `bag.xml` 而白屏，同时 `StreamProxyEngine+HevBridge.swift:1799` 的 `"接管失败"` 被 `Diag.swift:125` 升格为红字错误持续刷屏。
  - **改法**：
    1. **自适应 Pinning 熔断**：在 `MITMRuntime` 中按 `(host, port)` 记录客户端侧 TLS 握手被拒（收到服务端证书后立即断连）；短时间内连续触发（如 2 次）即自动加入会话级临时 MITM 绕过缓存（如 TTL 30 分钟），后续重试在消费字节前直接放行透传并记一条信息级提示；
    2. **默认内置系统钉扎域排除**：在 `MITMHostList` 预置常见不可解密的 Apple 系统钉扎域（如 `bag.itunes.apple.com`、`init.itunes.apple.com`、`sandbox.itunes.apple.com` 等）作为默认排除项（允许用户显式规则覆盖）；
    3. **精准归因与日志降噪**：将客户端握手拒连区分于内部异常，输出明确的“疑似客户端启用证书固定（SSL Pinning）”提示，避免被 `Diag.swift` 误判为红字 `错误`。
- [x] **N-10 EasyTier P2P 打洞失败回退中继日志降噪**（`ne/Proxy/EasyTier/EasyTierWire/ETWireEngine.swift:2614-2623`）
  - **问题**：P2P UDP/TCP 打洞失败后已自动回退中继转发并执行指数退避（`5 → 15 → 30 → 60 → 120s`），属于正常降级路径，但因文案含“失败”二字被 `Diag.swift:125` 标红为 `错误`。
  - **改法**：P2P 探测超时与回退中继日志显式使用非错误级别（如 `.info` / `.verbose`）或调整文案避免误触发错误告警，仅在连中继链路也不可用时输出 `错误` 级日志。

---

## 一、第一批修复（最高优先级：默认 TCP 栈与全量 HTTP/2 路径）

### 1.1 `SwiftTCPStack.swift` + `StreamProxyEngine+HevBridge.swift`

- [x] **B1-T1 `FIN_WAIT_2` 固定 30s 到期强发 RST 截断慢速半关闭下载（P0）**
  - **位置**：`SwiftTCPStack.swift:45, 310-326, 685-686, 740`
  - **根因**：进入 `FIN_WAIT_2` 时设置固定 30s `stateDeadlineMs`，后续正常收数据不顺延，到期直接发 `RST|ACK` 并 `removeConn` 回报 `ETIMEDOUT`。
  - **修复**：在 `processIncomingDataAndFin` 成功向应用交付数据时顺延 `FIN_WAIT_2` 期限，改为无数据活动空闲超时。
- [x] **B1-T2 `LwIPDirectBridge.stop() → start()` 竞态致 `inputStopped` 永久为 `true`（P0）**
  - **位置**：`StreamProxyEngine+HevBridge.swift:1406-1412, 1460-1466`
  - **根因**：`start()` 在调用线程同步置 `inputStopped = false`，而 `stop()` 在 `queue.async` 内置 `inputStopped = true`；连续 `stop(); start()` 时队列先执行 `stop()` 把标志翻回 `true`，再执行 `start()` 却不再改回 `false`，导致全量入站 TCP 黑洞。
  - **修复**：将 `inputStopped = false`、`pendingInput.removeAll(keepingCapacity: true)`、`inputDrainScheduled = false` 移入 `start()` 的 `queue.async` 闭包内（`stack.start` 之前）；同时 `stop()` 在调用线程即刻加 `inputLock` 置 `inputStopped = true` 阻断新包入队。
- [x] **B1-T3 `LwIPDirectBridge` 热更新所有权竞态 & 重入未清理旧 `streams`（P0）**
  - **位置**：`StreamProxyEngine+HevBridge.swift:1400-1483, 1586-1610`、`StreamProxyEngine.swift:565-580, 1170-1188`
  - **根因**：旧引擎 30s 排空结束后 `finishDrain → stop()` 会无条件调用共享单例 `LwIPDirectBridge.stop()`，直接停掉 30s 内新建引擎的栈并失败掉新流；且 `start()` 重入时只调 `stack.start` 未清理旧 `streams`。
  - **修复**：为桥引入 `owner/generation token`，仅允许当前 owner 执行 `stop()`；在 `start()` 的 `queue.async` 闭包内、调用 `stack.start` 之前先清空 `self.streams` 并对残留流调用 `handleErrOnLwIPQueue(code: -1)`，待 `stack.start` 完成后再开放入站。
- [x] **B1-T4 零窗口探测（ZWP）发 1 字节新载荷却不推进 `sndNxt` 致发送永久死锁（P0）**
  - **位置**：`SwiftTCPStack.swift:362-370, 706-770, 993-999`
  - **说明**：交叉核对确认——发 1 字节新数据但不递增 `sndNxt` 会导致对端确认 `sndNxt + 1` 时被 `processAck`（`L706 seqLE(segAck, conn.sndNxt)`）丢弃，且 `timerTick` 清零 `persistDeadlineMs`，触发永久死锁。
  - **修复**：改为以 `seq: conn.sndNxt &- 1` 发送 0 字节保活式 ZWP（对端必回 `ACK = sndUna` 命中窗口更新唤醒 `flushSend`）；若对端 `sndWnd == 0` 时延后纯 FIN 并同样纳入持久探测。
- [x] **B1-T5 零窗口 Persist 定时器无上限 & `ESTABLISHED`/`CLOSE_WAIT` 无空闲回收（P0/P1）**
  - **位置**：`SwiftTCPStack.swift:120-177, 302-372, 913-915, 938-944`
  - **修复**：为 `Conn` 增加 `persistRetries` 上限（如 15~20 次，窗口重开清零）及 `lastActivityMs`；超限时发 `RST|ACK`、移除连接并回调 `ETIMEDOUT`；为空闲过久的 `CLOSE_WAIT`/`ESTABLISHED` 增加兜底回收。
- [x] **B1-T6 `retransmitOldest` 按 `activeSendBytes` 而非 `dataInFlight` 重传（P0/P1）**
  - **位置**：`SwiftTCPStack.swift:982-987, 706`
  - **修复**：将 `L982-983` 改为 `if conn.dataInFlight > 0 { let segLen = min(conn.dataInFlight, conn.peerMSS) ... }`，防止小窗口丢包时重传超发越过 `sndNxt` 导致 8 次 RTO 后误杀连接。
- [x] **B1-T7 `drainInput` 无界循环饿死串行队列（P1）**
  - **位置**：`StreamProxyEngine+HevBridge.swift:1519-1534`
  - **修复**：单次 `drainInput` 限制最大批次数（如 4 批或 256 包），余量重新 `queue.async` 调度，防止满速入站饿死同队列的 50ms `timerTick()`、`stop()` 与 `cancel()`。
- [x] **B1-T8 ACK 窗口更新顺序、乱序队列字节上限与尾部截断、`peerClosed` 后投递、SYN 洪泛（P1/P2）**
  - **位置**：`SwiftTCPStack.swift:525-566, 614-690, 702-706, 757-763, 820-870, 885-907`
  - **修复**：
    1. `processAck` 先校验 `segAck` 合法性与序号窗口（`sndWl1`/`sndWl2`）再更新 `sndWnd`，且 `newWnd > oldWnd && unsentBytes > 0` 时唤醒 `flushSend`；
    2. 乱序队列 `ooo` 增加总字节上限（等于 `maxRcvWnd`），同 `seq` 保留较长 `data` 并合并 `fin`，排空遇 `rcvWnd == 0` 直接 `break`、部分交付时将剩余尾部回插 `ooo[0]`；
    3. `SYN_RECEIVED` 校验 `!isSYN && segSeq == conn.rcvNxt`，同步态拦截 `!isACK`，`peerClosed == true` 后丢弃新数据不再调 `onRecv`；
    4. 满表时优先回收最旧 `synReceived` 并设低于 4096 的半连接配额；
    5. 入站按伪首部校验 IPv4/TCP 校验和，RST 仅 `segSeq == rcvNxt` 重置（窗口内其他序号回挑战 ACK；注：`input` 仅收本机 utun 出站包，属协议健壮性加固）。
- [x] **B1-T9 `LwIPTCPStream.cancel` 误判 `graceful`、accept 同步阻塞、部分写整块拷贝 & 来源门控（P1/P2）**
  - **位置**：`StreamProxyEngine+HevBridge.swift:224-235, 1002-1017, 1169-1185, 1264-1266, 1425-1432, 1612-1920`
  - **修复**：
    1. `cancel()` 的 `graceful` 判定改为 `recvEOF && sendFinished && shutdownWriteIssued && txs.isEmpty`；
    2. `handleLwIPDirectAccept` 中 `admitStream()` 之后的 GeoIP/拨号异步派发至 `connQueue`，不阻塞 `LwIPDirectBridge.queue`；
    3. 部分写改传切片/偏移避免每次 `Data(...)` 整块复制；
    4. `isExternalLANSource` 改数值前缀解析，仅将回环（`127.0.0.0/8`、`::1`）与 TUN 网段（`198.18/15`、`fc00::/7`）视为内部（移除 `10.0.0.*` 特例避免绕过 `mitmExternal=false`）；裸 IPv6 地址不按 `:` 截断，`isIPLiteral` 补充 `AF_INET6`。

### 1.2 `HTTP2Client.swift`

- [x] **B1-H1 `H2DefaultTLSBridge.startTLS` 空 SNI 跳过证书主机名/IP 校验（P0）**
  - **位置**：`HTTP2Client.swift:129, 605-606`（真实可达链：`MASQUECore.swift:324-329` + `MASQUEH2Transport.swift:17`）
  - **修复**：`opts.serverName = (sni?.isEmpty == false) ? sni! : host`，对 IP 字面量显式校验 IP SAN；当 `!skipVerify && pinnedServerKeyDER == nil` 且无有效 SNI/host 时直接 fail-closed。
- [x] **B1-H2 bridge 回调未投递回 `HTTP2Client` 串行队列（P0 并发崩溃）**
  - **位置**：`HTTP2Client.swift:632-657`（调用方 `MITMInterceptor.swift:294, 301` 在 shard 队列直接回调）
  - **修复**：在 `handshake` / `data` / `failure` 三个 bridge 回调处理器入口统一通过 `self.queue.async` 投递（或 MITM 使用工厂传入的客户端队列构造桥），消除 `requests` 字典与 HPACK 解码器的跨队列数据竞争。
- [x] **B1-H3 流异常/正常关闭未排空 `pending` 写队列（P0）**
  - **位置**：`HTTP2Client.swift:375-392, 423-435, 511-513, 653-667, 1331-1332, 1370-1373`
  - **修复**：抽出 `drainPending(with:)`，在 `dispatch(.finish)`、`dispatch(.failure)`、`fail(_:)`、`close()`、`cancel()` 置 `closed = true` 的同一队列块内统一排空 `pending` 并回调每个 completion（避免 `H2UpstreamStream.sendChunkAndWait` 永久挂起），终态清空事件回调闭包。
- [x] **B1-H4 `bridge.write` 错误被 `{ _ in }` 静默吞掉，`BoringTLSStream` 超限静默丢帧（P0）**
  - **位置**：`HTTP2Client.swift:462-476, 862, 946-947, 1286`、`BoringTLSStream.swift:416-420`
  - **修复**：所有 `bridge.write` 回调检查 `error`，非空时投递回客户端队列触发 `self?.fail(err)` 并排空 pending 写（避免 `BoringTLSStream` 超过 4 MiB 写队列上限丢帧后，`HTTP2Request.flush` 仍误报成功）。
- [x] **B1-H5 `start()` / `open*()` 与 `close()` 生命周期竞态导致回调永久丢失（P1）**
  - **位置**：`HTTP2Client.swift:624-660, 667-710, 755-765, 1349-1380`
  - **修复**：`start()` 与三个 `open*()` 入口均同时检查 `failed || closing` 并立即错误回调；`close()` 写终态错误；将 `startCompletion` 改为数组避免并发 `start()` 覆写前序回调。
- [x] **B1-H6 流控窗口 `2^31 - 1` 溢出校验、入站资源上限与 DoH/NW 桥收尾（P0/P1）**
  - **位置**：`HTTP2Client.swift:225-253, 367-373, 488-491, 972-976, 1013-1040, 1074, 1093-1149, 1393-1614`
  - **修复**：
    1. 所有窗口累加使用溢出检查并校验 `<= 0x7fff_ffff`（连接级超限 `fail`，流级 `RST_STREAM(FLOW_CONTROL_ERROR)`）；
    2. 入站帧长上限收紧至本端广告值 `65536`；首 HEADERS 块与 CONTINUATION 共用 `256 KiB` 上限；`manualReceiveWindow` 模式下对 `PADDED` DATA 帧回补 `payload.count - data.count`；install 前缓冲设上限；
    3. 按 RFC 9113 §6 补齐 `SETTINGS`/`PING`/`WINDOW_UPDATE`/`RST_STREAM`/`GOAWAY`/`DATA` 的流号与长度校验；
    4. `H2DefaultTLSBridge` 补齐写/关队列同步；`H2NWConnectionBridge` 补 15s 握手超时、`.cancelled` 清理并透传 `skipVerify`；`DoHHTTP2ClientSession.post` 超时后调用 `req.cancel()`、`onBody` 入口检查 `once` 并限制 `respBody` 上限（如 `64 KiB`）。
- [x] **B1-H7 CONNECT / MASQUE 隧道流自动接收窗口无背压、接收缓冲无界（P1）**
  - **位置**：`HTTP2Client.swift:503-505, 1036-1039`、`TrustTunnelDialer.swift:898-899, 994-1022`、`MASQUECore.swift:752-770`
  - **修复**：对 CONNECT / MASQUE 隧道流启用手动接收窗口，数据实际交付上层消费后再 `acknowledgeConsumed`；为上层接收缓冲设硬上限并在超限时暂停窗口更新，同时校验对端未超出本端通告窗口。

---

## 二、第二批修复（SSH 协议安全与密钥解析）

> **待确认产品口径（B2-S2）**：当前 `Profile.swift:1731-1733` 明确提示「`host-key` 留空则不校验服务端公钥」。实施前需二选一：
> - **方案 A（严格 fail-closed）**：生产路径强制必填 `host-key`，空值直接拒绝拨号；
> - **方案 B（显式开关兼容）**：默认 fail-closed 拒绝空 `host-key`，仅当配置显式开启 `skipVerify`（或独立不安全开关）时放行，并在 UI 标明风险。

- [x] **B2-S1 补齐 Strict KEX（CVE-2023-48795 Terrapin）与 `EXT_INFO` 时机校验（P0）**
  - **位置**：`SSHClient.swift:768-769, 862-912, 923-950, 1059-1074`
  - **修复**：`kexAlgs` 追加 `"kex-strict-c-v00@openssh.com"` 与 `"ext-info-c"`；协商 `kex-strict-s-v00@openssh.com` 后，首次 `NEWKEYS` 前收到 `IGNORE (2)`/`DEBUG (4)`/`EXT_INFO (7)` 直接断开，并在 `NEWKEYS` 安装新 cipher 时重置 `txSeq = 0`、`rxSeq = 0`；限制 `EXT_INFO` 仅在首次 `NEWKEYS` 后接收一次（防止 AES-GCM 下明文注入 `EXT_INFO` 将 RSA 认证降级至 SHA-1）。
- [x] **B2-S2 Host Key 协商算法绑定验签 & 空 `host-key` 策略（P0）**
  - **位置**：`SSHClient.swift:96-107, 924-927, 974-976, 1024-1029, 1077-1090`、`SSHKeyParser.swift:230-238`
  - **修复**：保留协商出的 `negotiatedHKAlg` 并传入 `SSHHostKeyVerifier.verify`，强制绑定服务端公钥与签名算法；默认列表移除 `ssh-rsa`（仅显式配置允许）；按上述确认的方案 A/B 收口空 `hostKeys` 逻辑。
- [x] **B2-S3 `CHANNEL_CLOSE` / `socketClosed` / 致命失败统一终态清理并走 `wireOut`（P0/P1）**
  - **位置**：`SSHClient.swift:150-198, 273-300, 656-668, 695-705`
  - **修复**：`CHANNEL_CLOSE` 回复追加到 `wireOut` 并在退出前尽力 flush（禁止绕过 `wireOut` 裸调 `Darwin.send`）；所有退出路径统一置对后续调用可见的终态标志（`failed`/`finished` + terminal error）并调用 `failAllPending(...)`；终态下新发起的 `send`/`receive` 立即报错，`onFailure` 晚注册时立即补报。
- [x] **B2-S4 `keyboard-interactive` `numPrompts`/轮次上限 & 接收窗口强制执行 & `WINDOW_ADJUST` 防回绕（P0）**
  - **位置**：`SSHClient.swift:340-345, 639-651, 729-745, 1201-1234`
  - **修复**：限制 `numPrompts <= 32`、交互轮次 `<= 8` 并解析每条 `(prompt, echo)`，循环中检查 deadline/取消；维护 `localWindowRemaining`、校验 `recipient channel == 0`、拒绝超窗 `CHANNEL_DATA` 并为 `recvBuffer`/`wireOut` 设硬上限；`remoteWindow` 改用 `addingReportingOverflow(delta)`，溢出断开通道。
- [x] **B2-S5 `SSHKeyParser` 截断/RSA 参数/GCM Tag/`bcrypt` 上限（P0/P1）**
  - **位置**：`SSHKeyParser.swift:309-318, 376, 386-388, 454-482, 529-538, 561-566, 704-716, 764-774, 791-811`
  - **修复**：
    1. `padECDSACoord` / `padScalar` 校验去前导零后 `bytes.count <= len`，超长抛错不截断；
    2. 限制 RSA `mpint` 长度（`<= 2048` 字节）并校验 `p, q >= 2`、拒绝零模；
    3. 修复 `aes256-gcm@openssh.com` 私钥 16 字节 Tag 读取位置（从外层 `r.readRaw(16)` 读取而非 `privBlob` 内部切片，并校验无尾随字节）；补齐或显式拒绝 `aes128-gcm@openssh.com`；
    4. 限制 `bcrypt_pbkdf` `rounds <= 1_000_000` 并检查取消/deadline；认证后清零临时密钥与口令缓冲。
- [x] **B2-S6 SSH 其余 P1 兼容与并发项**
  - **位置**：`SSHClient.swift:219-221, 419-460, 686-688, 981-989, 1111-1179, 1257-1286, 1402-1414`
  - **修复**：`first_kex_packet_follows` 补 `sHK.first != negotiatedHKAlg` 判断；AES-CTR 无匹配 MAC 时拒绝握手；`dialTCP` 的 `poll` 监听 `wakeReadFD` 并统一由 I/O 线程关闭 `fd`；`authenticate` 区分传输错误与认证拒绝并解析 `USERAUTH_FAILURE` 可继续方法；拦截会话期 `SSH_MSG_KEXINIT (20)` 支持 Rekey（或明确 fail-closed 断开避免静默挂死）。
- [x] **B2-S7 `cancel()` / `wakeIOThread()` 解锁后操作 FD 的关闭与复用竞态（P1）**
  - **位置**：`SSHClient.swift:207-231, 240-247, 258-267`
  - **修复**：在所有权锁内完成 `shutdown(sockFD)` 与非阻塞 `wakeWriteFD` 写入（或由 I/O 线程独占关闭 FD 并先发布关闭状态），避免与 `closeFDs()` 并发导致误关或污染其他线程复用的 FD。
- [x] **B2-S8 预认证前导零 `O(n²)` CPU DoS 与 SEC1 ECDSA PEM 私钥解析失效（P1）**
  - **位置**：`SSHKeyParser.swift:286-288, 309-318, 336-338, 522-527, 611-617`
  - **修复**：
    1. `ASN1.integer` 与 `padECDSACoord` 改用索引扫描替代 `removeFirst()` 循环，并在验签前限制 RSA `e/n` 与 ECDSA `r/s` 长度上限，消除未认证 KEX 包的 `O(n²)` CPU 放大；
    2. `parseSEC1EC` 实现 SEC1 `ECPrivateKey` ASN.1 解析（按 OID 提取原始标量构造 CryptoKit 私钥），修复传统 `EC PRIVATE KEY` PEM 必败问题。

---

## 三、第三批修复（Zstd、HQObfsCodec 与底层原语 / MASQUE）

- [x] **B3-Z1 `ETZstdDecoder` 块/窗口上限、Literals 分配、帧尾与比特流校验（P1）**
  - **位置**：`ETZstdDecoder.swift:36-50, 64-85, 115-139, 182, 213, 220-234, 270-288, 318-352, 752-791, 931-963`
  - **修复**：
    1. `maxBlockSize` 修正为 `min(128 * 1024, windowSize)`，`Compressed_Block` 逐块校验输出增量 `<= maxBlockSize`；
    2. 将 `windowSize` 传入 `decodeAndExecuteSequences`，校验 `actualOffset <= windowSize`，`windowLog` 上限收紧至 27（128 MiB）；
    3. 初始 `reserveCapacity` 限 `min(expectedContentSize ?? 0, maxOutputSize, 64 * 1024)`；向 `decodeLiterals` 传入 `min(maxBlockSize, maxOutputSize - output.count)` 在分配前拦截（4 流模式补 `regenSize >= 6` 校验）；`L117` 改为 `UInt64(sz) > UInt64(maxOutputSize)`，容量判断统一用减法防加法溢出；
    4. 移除对 RFC `Unused_bit != 0` 的误拒；循环后校验 `br.bitsRemaining == 0`、`numSeq == 0` 校验 `pos == end`、空 Huffman 流校验 `end == start`；帧尾跳过 Skippable Frame 后校验 `pos == src.count`（或实现多帧循环）。
- [x] **B3-HQ1 `HQObfsCodec` 参数上限、并发加锁与 Gecko 重组防护（P0/P1）**
  - **位置**：`HQObfsCodec.swift:14, 34-58, 78-94, 128-186, 217-218, 272`
  - **修复**：
    1. `init?` 校验 `minPacket <= maxPacket` 并钳制 `maxPacket <= 65535`（防止 `UInt16` 溢出 trap），salamander/xplus 拒绝空 PSK；
    2. 为 `gecko`/`wechat` 可变状态增加 `OSAllocatedUnfairLock` / `NSLock`；
    3. Gecko 重组增加总字节硬上限、`total` 不一致时保留原条目仅丢弃新分片、`msgID` 起始随机化；
    4. `SecRandomCopyBytes` 失败回退 `SystemRandomNumberGenerator` 替代 `fatalError`。
- [x] **B3-NC1 `NativeCrypto` / `VLESSHybridKEM` / `MASQUEConnection` 参数与生命周期加固（P1）**
  - **位置**：`NativeCrypto.swift:62-90, 152-164, 203-212, 386-425`、`VLESSHybridKEM.swift:80-95, 128-137`、`MASQUEConnection.swift:181-314`
  - **修复**：
    1. `native_salsa20_xor` 校验 `rounds ∈ {8, 12, 20}`；`native_xsalsa20poly1305_seal` 拒绝 `len > 0 && plaintext == nil` 并在失败时清零输出；`native_hchacha20`（`NativeCrypto.swift:62-90`）移除对 16 元组的 `withMemoryRebound` 未定义布局假设，改用连续缓冲；
    2. `VLESSHybridKEM` 先校验两段长度再写入，失败清零已写入缓冲区；
    3. `MASQUEStream`/`MASQUEUDPFlow`/`MASQUEIPFlow` 的 `_xxxHandler` 镜像属性加锁保护并在 `cancel()` 时置 `nil`（防止强捕获自环与并发读写）。

---

## 四、低优先级 P2 性能优化与代码卫生（择机处理）

- **Zstd**：入口 `[UInt8](input)` 改为 `withUnsafeBytes` 零拷贝、`ReverseBitReader` 64 位位缓存、`actualOffset == 1` RLE 快速路径、`Int.bitWidth` 替代硬编码 `64`、非重叠 match 避免对自身 `ArraySlice` 调用 `append(contentsOf:)` 触发 COW `O(N²)` 拷贝（`ETZstdDecoder.swift:942-944`）。
- **TCP 栈**：`timerTick()` 改为活跃连接集合或动态调度（避免空闲每秒唤醒 20 次）、出站直写 `sendBuf` 消除中间 `chunk` 拷贝、`clientHelloLength` 改用 `d.startIndex`、`TIME_WAIT` 复用校验新 SYN 序号并限制重复 FIN 顺延次数；无 MSS 选项时按 RFC 默认值（IPv4 `536` / IPv6 `1220`）与 `localMSS` 取小、补齐 IPv6 扩展头与上层 `noteHint` 端口解析一致性；消除 `running` 数据竞争与 `admitStream` 驱逐期临时超卖。
- **SSH**：`wireIn`/`recvBuffer` 的 `removeFirst` 改为游标/环形缓冲、`sendChunks` 对 `startIndex != 0` 的 `Data` 切片做归一化或按 `startIndex + offset` 切片防越界 trap（`SSHClient.swift:163, 539`）、加密填充改随机字节并校验 `padLen >= 4`、`SecRandomCopyBytes` 查返回值、`SSHKeyParser` 校验 `numKeys == 1` 与 DER 通用长度编码。
- **HTTP/2**：记录对端 `MAX_CONCURRENT_STREAMS` 闸门、`nextStreamID` 达 `0x7fffffff` 优雅收口、注入型 bridge 协议暴露 `negotiatedALPN`、HPACK 解码前限制单字段/字符串增长。
- **NativeCrypto**：`native_chacha20_xor` / `native_salsa20_xor` / `native_poly1305_mac`（`NativeCrypto.swift:102-136, 214-255, 285-330`）改用 `withUnsafeTemporaryAllocation` 或复用缓冲，消除热路径每包堆分配。

> **待确认产品口径（迁移功能边界）**：
> 1. 旧 hev 的 SOCKS5/Smart 慢握手竞速、SNI 嗅探、`noDataTimeout`/`zero-reply`、`LatencyStore` 位于当前不可达的 `StreamProxyEngine+HevBridge.swift:100-996`——需确认迁移是否计划移除这些能力，否则属于功能回归；
> 2. IPv4/IPv6 分片当前一律丢弃（旧 lwIP 开启重组）——本地 TCP 通常不分片，若未来承载非本机转发流量需补齐重组；
> 3. 空 `host-key`（见第二节方案 A/B）、入站校验和与 Gecko 8-bit `msgID` 均属旧实现继承行为，实施时按最终产品兼容口径收口。

---

## 五、协议解耦与直连 DNS 稳定性修复（2026-12-16 线上故障根因）

> **线上现象与根因链（`FlameNE` PID `85557` 实测）**：
> - `baike.baidu.com` 等 `DIRECT` 域名频繁首包打不开、需重试多次才能恢复，而代理域名始终正常。
> - `lsof -nP -p 85557` 显示进程持有 **2,653 个 FD**，其中 **2,486 个为滞留 `CLOSE_WAIT`**（均指向 `101.132.140.150:443`）。根因是 `TSDERPClient.handleClose(_:)` 仅置 `conn = nil` 未调用 `conn?.cancel()`，叠加 `TSMagicTransport` 固定 2.0s 无退避重连，每 2–3 秒泄漏一个 `NWConnection`。
> - 泄漏的 TLS `NWConnection` 与 `DnsProxy.askUDPAsync` 共用系统 `Network.framework` 默认上下文（`Default Network Context`），导致 `Network.framework` 多次出现 **2.21s–5.39s 级卡顿**（实测 `00:45:36` 2.59s、`00:47:19` 2.21s、`00:49:39` 5.39s），超过 `DnsProxy` 的 `2.0s` 查询超时，触发 `SERVFAIL` → `mDNSResponder` ~60s 负缓存及上游 30s 冷却/熔断；而 `.proxyFast` 走 Fake-IP 0ms 直接返回（`DnsProxy.swift:1310-1319`），不经过 `NWConnection`，因此仅直连受影响。
> - **架构原则**：任何协议（含直连与各隧道/代理协议）之间不得存在非必要的隐式耦合或共享故障域（fate-sharing），单一后台协议异常不得影响直连 DNS、直连出站或其他独立协议。

- [x] **D-1 `TSDERPClient` 关闭路径泄漏修复与 `TSMagicTransport` 指数退避（P0 紧急止血）**
  - **位置**：`ne/Proxy/Tailscale/Native/TSRelayTransport.swift:367-378`、`ne/Proxy/Tailscale/Native/TSMagicTransport.swift:604-608`
  - **问题**：`TSDERPClient.handleClose(_:)` 在握手被拒（非 `101`）或对端关闭后仅置 `conn = nil`，漏调 `conn?.cancel()`（`stop()` 在 `L190-197` 有调用）；`TSMagicTransport` 在 `onDisconnect` 中无条件固定 `2.0s` 重连且不记录断开原因，持续制造 `CLOSE_WAIT` 风暴。
  - **修复**：
    1. `handleClose(_:)` 先取出旧引用并显式调用 `oldConn?.cancel()`，再置 `conn = nil`；
    2. `TSMagicTransport` 改为带抖动的指数退避（如 `2s → 4s → 8s → ... → 60s`，握手成功后重置），并在断开时记录具体错误/HTTP 状态码以便定位远端 DERP 拒绝原因。
- [x] **D-2 `DnsProxy` 异步上游查询迁出 `NWConnection`，切断直连 DNS 与其他协议的 `Network.framework` 耦合（P0 基础设施解耦）**
  - **位置**：`ne/Merged/Net/DnsProxy.swift:2050-2120`（`askUDPAsync` 及对应异步 TCP 路径；对照 `L2212-2249` 现有同步 `ask` BSD Socket 实现）
  - **问题**：`DIRECT`（`.pass`）域名解析通过 `NWConnection` 发起上游 UDP/TCP 查询，且每次查询都新建一条 `DispatchQueue`；不仅与所有使用 `NWConnection` 的后台协议共享 `Network.framework` 内部状态机与默认上下文，还引入额外队列与调度开销。
  - **修复**：将 `askUDPAsync`（及异步 TCP 上游查询）重构为基于非阻塞 BSD `socket` + `PhysicalPath.bind(fd)` + `DispatchSourceRead`（共享固定并发/串行 DNS I/O 队列），彻底脱离 `Network.framework`；保留现有 `2.0s` 超时与明确 `close(fd)` 收尾，确保直连 DNS 解析路径与 Tailscale/EasyTier 等协议完全物理隔离。
- [x] **D-3 全量 `NWConnection` 生命周期审计与强制清理护栏（P1 协议层治理）**
  - **位置**：`ne/Merged/`（约 10 处）与 `ne/Proxy/`（约 22 处），共约 32 处 `NWConnection(` 创建点
  - **问题**：各协议直接持有裸 `NWConnection`，极易在异常分支、重连分支或对象释放时遗漏 `cancel()`，再次引发 `CLOSE_WAIT` / FD 泄漏。
  - **修复**：引入轻量 `ManagedNWConnection`（或统一生命周期封装），要求所有状态转移收口至单一 `close()` 且在 `deinit` 中兜底调用 `cancel()`；逐一排查现有约 32 处调用点，确保所有失败、超时、取消分支均显式释放底层连接。
- [x] **D-4 后台协议独立故障域、退避策略与资源配额隔离（P1 架构隔离）**
  - **位置**：Tailscale、WireGuard、ZeroTier、OpenVPN、EasyTier 等后台常驻/按需协议模块
  - **问题**：后台协议缺少统一的连接配额、退避上限与队列隔离约束，单协议异常重试可能耗尽共享队列、线程或进程 FD 配额。
  - **修复**：
    1. 各协议维护独立专用调度队列与重连退避状态，禁止热路径按单次请求动态创建 `DispatchQueue`；
    2. 为各协议设置最大在途拨号/保活连接上限与连续失败熔断退避，确保单协议故障严格收敛在自身模块内，不向直连或其他协议扩散。
- [x] **D-5 `FlameNE` 进程 FD 与分协议连接/重连可观测性（P2 监控兜底）**
  - **位置**：`ne/Merged/Core/Diag.swift` 及周期性状态诊断入口
  - **修复**：定期采样进程打开 FD 数（含 `CLOSE_WAIT` 异常增长预警）及分协议活跃连接数、单位时间重连次数；超阈值时输出结构化告警日志，避免泄漏累积数小时后才通过直连异常暴露。

---

## 六、验证与部署清单

每批修复完成后按 **「先编译 → 再自测 → 最后部署」** 顺序执行：

1. **Release 编译**：
   ```bash
   xcodebuild build -project Flame.xcodeproj -scheme Flame -configuration Release -derivedDataPath build/DerivedData -quiet
   ```
2. **自动化自测（按批次运行对应脚本）**：
   - 网络复位：`Tools/NetworkResetSelfTest.swift`（核实直连与代理中继统一取消断言）
   - H2 / QUIC / Hysteria / MASQUE：`scripts/run-swift-quic-selftest.sh`、`scripts/run-hysteria-native-selftest.sh`、`scripts/run-trusttunnel-pool-selftest.sh`
   - TCP 栈 / SSH / Zstd：运行对应单测/自测并新增覆盖 `FIN_WAIT_2` >30s、`stop→start`/热更新 owner、`ZWP`、`HTTP2` 空 SNI、`SSH` Strict KEX / `aes256-gcm` / SEC1 ECDSA PEM 私钥的回归用例
3. **6 项手工实测（补齐网络复位、协议隔离与 MITM 冒烟缺口）**：
   - 切换 Wi-Fi 至热点，确认出现“网络路径变化”日志与复位计数，且 DHCP 落定后仍能触发；
   - Hysteria2 连接池空闲 >100s 及对端 `H3_NO_ERROR (code=256)` 优雅关闭，确认仅输出 `verbose` 级日志，无同源 `E` 级错误；
   - 保持 SSH 等直连长连接切网，确认连接立即复位由应用重连，无旧出口挂死；
   - 持续运行 `FlameNE` 至少 10 分钟后执行 `lsof -nP -p <PID>`，确认 `CLOSE_WAIT` 为 0（无 DERP/TLS 连接泄漏），总 FD 稳定不增长；
   - 在后台协议触发重连/失败的场景下连续访问 `baike.baidu.com` 等 `DIRECT` 域名，确认 DNS 解析首包毫秒级返回，无 `SERVFAIL` 或超时重试；
   - 启用含 `*.itunes.apple.com` 的 MITM 规则后打开 App Store 与 Apple Music，确认系统钉扎域自动跳过/熔断透传，页面正常加载且无红字 `接管失败` 刷屏。
4. **部署与冒烟**：
   ```bash
   ./scripts/deploy.sh
   codesign --verify --deep --strict /Applications/Flame.app
   scutil --nc status "Flame"
   ```
