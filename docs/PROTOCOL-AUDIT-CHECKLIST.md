# 协议审计待办清单

来源：EasyTier/WireGuard/ZeroTier/OpenVPN/Tailscale 及其余协议与 SwiftQUIC 三轮源码对照审计（2026-12-10，基线 HEAD `689e027`；上游：EasyTier v2.6.4、wireguard-go、tailscale、ZeroTierOne、OpenVPN、Xray-core、XTLS/REALITY、mihomo、sing-box、quic-go 等）。按协议分组，每项保留位置/问题/依据/修复/验证五段；已核对对齐与已关闭条目不在本文件。

## EasyTier

- [x] **1.（高）重复 Syn 不重发 Sack，弱网下握手必然超时**
  - 位置：`Vendor/SpotierCore/EasyTierWire/ETUDPSession.swift:190-193`、`ETUDPSocket.swift:496`
  - 问题：服务端对已存在会话的重复 Syn 直接丢弃、不回 Sack；客户端 250ms 重传只能救「Syn 丢失」，救不了「Sack 丢失」，该情形下握手必然走满 timeout。
  - 依据：官方对每个 Syn 都回 Sack 且新建会话（`tunnel/udp.rs:481-487,433-435`）；官方客户端只发一次 Syn + 3s 总超时、不重传（`tunnel/udp.rs:854-868`），重传是本地新增，并被本去重逻辑废掉一半。
  - 修复：`existing != nil` 时用本次 Syn 的 body 重发 Sack 后返回，保留单会话（不抄官方的覆盖/新建语义：官方 sock_map 按 remote_addr 单键覆盖、重复 Syn 新建会话，抄之会引入多会话混乱）。
  - 验证：`Tools/easytier_stun_sim.py` 增加「丢首个 Sack」用例，握手应在重传后成功；跑 `scripts/run-easytier-udp-selftest.sh`。

- [x] **2.（高）`IP_BOUND_IF` 粘旧网卡且打洞 listener 复用/修剪互锁，切网后打洞永久失效**
  - 位置：`Transport/UDPSocket.swift:51-53`、`ne/Merged/Net/DirectEgress.swift:114-127`、`ETWireEngine.swift:261-301`、`ETUDPHolePunch.swift:208-221,254`
  - 问题：socket 创建时一次性绑定物理接口索引；切网后旧 socket 仍绑旧接口；`resetForNetworkChange` 不重置 punch listener；复用死 listener 时每次 `touch()` 刷新活跃时间，使其永远达不到 40s prune 条件，必须重启引擎才恢复。常规 `udpListeners` 同样经 `etUDPOpenSocket` 在创建时绑 `IP_BOUND_IF`（`ETUDPSocket.swift:136-142,399`），reset 时须一并核查、不能只修打洞 listener。
  - 依据：本地结构性问题，与上游无关（官方在网络变更时重建实例/监听器）。
  - 修复：`resetForNetworkChange` 中增加 `holePunchServer?.stop()`（listener 按需创建，下次 select 时重建绑新接口）；listener 记录创建时 bound-if 索引，`pickReusableLocked` 比对现行索引、不一致视为不可复用；`udpListeners` 同步重建或增加绑定索引与现行 `PhysicalPath.index` 的一致性校验。
  - 验证：手动切换网络（飞行模式开关/Wi-Fi 切换）后观察打洞是否能恢复；跑 `scripts/run-easytier-udp-selftest.sh`。

- [x] **3.（中）`attemptP2P` 竞速的取消语义名不副实**
  - 位置：`ETWireEngine.swift:2102-2123`、`ETDirectConnector.swift:129-171,281-295,315-336,358-376,434-453,239`
  - 问题：同步阻塞拨号（TCP/WG/QUIC/WS 经 GCD+continuation、UDP 的同步 `transport.connect`）不响应 `cancelAll`，task group 退出仍等最慢败者（WG 握手超时 8s、WS 5s）；UDP 打洞子任务的 `runPunch` 以 `try? Task.sleep` 吞掉取消、跑满 8s，直接推迟 TCP 回退与退避记账。晚到败者仍完成握手入链路（引擎 `addLink` 去重关后到者，无双活，但有浪费与潜在复活已断路径）。
  - 依据：官方 direct 是按 scheme 分组 `join_all` 全等待、无早退无并发上限（`connector/direct.rs:588-618`），三个 connector 是独立长循环任务靠每轮查 `has_directly_connected_conn` 退出；代码注释「与官方一致」不准确。
  - 修复：各 `connect*Link` 在 `addDirectLink` 前查 `Task.isCancelled`（是则关 link 返回 false）；竞速上下文给 WG/WS 更短显式 timeout；`runPunch` 循环查取消；注释改准确表述。
  - 验证：构造「LAN 直连秒成 + 一个黑洞 WG 候选」用例，量 attemptP2P 返回延迟应为胜者耗时而非最慢败者耗时。

- [x] **4.（中）`preferPortMapping` 分支几乎永假，映射复用改造未生效**
  - 位置：`ETUDPHolePunch.swift:228-235`、`ETWireEngine.swift:1971-1979`
  - 问题：UPnP 映射 externalPort 属于配置 listener 的内部端口，与 punch listener 的 STUN 映射不在同一端口空间，`findListener(mapped:)` 全等比较几乎必然落空，靠优雅降级到 STUN listener 工作，改造实际是死代码；`activeUDPMappedEndpoint` 多映射时任取第一个。
  - 依据：官方 punch listener 创建时为自身端口申请映射租约（`connector/udp_hole_punch/common.rs:383-389,443`），prefer 时选有租约者（`:558-559,640-649`），无租约则新建（`:668-670`）。
  - 修复：按官方给 punch listener 创建时申请自身端口的 NAT-PMP/UPnP 映射并标记 lease，mapped 优先用映射地址；简单方案是直接返回配置 listener 的映射地址（Syn 会经映射落到 `acceptUDPLoop`，路径可达）。
  - 验证：有 UPnP 路由器环境下发起打洞，确认返回的 listener 地址为映射地址且对端能经该端口回连。

- [x] **5.（中）同步阻塞占用 Swift 协作线程池**
  - 位置：`ETUDPHolePunch.swift:928-937`（`punched.wait`）、`:744-746`、`:641,864`（async 中同步 `transport.connect`）、`ETDirectConnector.swift:239`
  - 问题：多个 peer 并发打洞时多个任务同步阻塞在条件等待上占满协作线程（线程数≈核数），RPC 超时回调等 async 工作可能饥饿；`runPunch` 用 `Task.sleep` 非阻塞，两条路径不一致。
  - 依据：本地 Swift 并发模型问题，上游为全异步实现。
  - 修复：`wait` 改 continuation + 独立超时任务的一次性 resume 版本；或整个 punch 等待循环搬到专用串行队列执行。
  - 验证：多 peer 同时打洞时观察控制面 RPC 响应延迟是否仍有界。

- [x] **6.（中）对称 NAT 打洞的时间预算与保活密度与官方差一个量级**
  - 位置：`ETUDPHolePunch.swift:709-768,310-339,373-398`
  - 问题：11s 固定 deadline 内 easySym 先等 2.5s、轮间 RPC 返回后再睡 2.2s，四轮常发不完；每 attempt 重新随机 `portIndex` 起点（官方跨 attempt 持久化）；保活 84 socket × 1 包/1.5s ≈ 56pps，官方为每 200ms 每 socket 3 包（≈1260pps）直至服务端发送任务结束+1s 宽限。
  - 依据：官方 `check_hole_punch_result` 每 200ms `send_with_all`（`common.rs:303-316`，`sym_to_cone.rs:372-384`），外层循环 round/port_idx 跨 attempt 持久、失败才重置（`mod.rs:295-329`）；服务端计数语义一致（`common.rs:689-714`）。
  - 修复：按官方模型重构——以服务端发送任务完成为退出条件、portIndex 按 peer 持久化、保活恢复 200ms×3 密度、轮次不设硬上限改由退避控制。
  - 验证：弱网模拟（丢包 5–10%）下对称 NAT 双方打通率与官方对比。

- [x] **7.（中）TCP NAT 类型检测缺失，TCP 打洞门控用 UDP 类型顶替**
  - 位置：`ETUDPHolePunch.swift:1274`、`1230-1266`；全仓无 TcpNatTypeDetector（仅 `Runtime/RunningInfoSnapshot.swift:428-457` 解码对端上报字段）
  - 问题：TCP 打洞的对称跳过与服务端拒绝判断都用 UDP NAT 类型；TCP 与 UDP 的 NAT 行为相互独立（TCP 映射常保端口），会误跳过可行的 TCP 打洞，也会在 TCP 对称时做无效尝试。
  - 依据：官方有独立 `TcpNatTypeDetector`（`common/stun.rs:847` 起），服务端在自身 TCP 类型 Unknown 时拒绝 RPC（`connector/tcp_hole_punch.rs:177-184`），发起方跳过的是 TCP Symmetric/Unknown（`:261-266`）。
  - 修复：补 TCP NAT 探测状态（可复用 `discoverTCPMappedEndpoint` 结果做粗分类），门控与拒绝判定改用 TCP 类型。
  - 验证：UDP 对称、TCP 锥形网络下 TCP 打洞不再被误跳过。

- [x] **8.（中）ForeignNetworkPacket（type 10）外层封装缺失**
  - 位置：`ETWireProtocol.swift:332-348`（无 10 号类型）、`ETPeerLink.swift:293-360`（收包 switch 无 type 10 走 default 丢弃）、`ETWireEngine.swift:1332-1338`（发送直发无封装）
  - 问题：握手层 isForeignRelay 识别已有（`ETPeerLink.swift:148-151`），但数据面 type 10 封装/解包没有——经官方公共中继服务器接入 foreign 网络时 Swift↔Rust 数据面不通；Swift↔Swift 自建中继直发路径可能自洽，需实测确认。
  - 依据：官方 foreign 网络流量全走 type 10 + foreign header（网络名 + 目标 peer id）（`peers/peer_manager.rs:804,919,2347-2388`）。
  - 修复：实现 type 10 的封装（发送到 foreign 中继链路时外包 foreign header）与解包（收包入口先判 type 10 解出内层再分发）；或先实测确认产品场景是否需要官方公共中继再排期。
  - 验证：经官方公共中继服务器建链后双向收发数据。

- [x] **9.（中）TCP 打洞握手角色按 peerID 分工，与官方按 RPC 身份分工不一致**
  - 位置：`ETUDPHolePunch.swift:1031-1033,1193-1219`
  - 问题：官方发起方固定 `add_tunnel_as_server`、响应方固定 `add_client_tunnel`，我们用 peerID 大小定 connect/accept。与 Rust 节点互通时一半配对出现两端同角色导致建链失败（UDP 路径不受影响，`finishPunchSession` 恒为 connect 与官方一致）。
  - 依据：`connector/tcp_hole_punch.rs:125-131,195-198`；另注仓库内表述不一致（`NOTICE.md` 称不互通、`ETWireProtocol.swift:4` 称与 2.6.4 互通），需先定性。
  - 修复：若目标含 Rust 互通，按 RPC 身份定角色；若仅 Swift-Swift mesh 则无症状，可降级并清理互通表述。
  - 验证：与一台官方 Rust 节点做 TCP 打洞，两种 peerID 大小关系各测一次。

- [x] **10.（中）TCP 映射发现的主机名解析缺失与服务端不对称**
  - 位置：`ETUDPHolePunch.swift:1108-1111`（`inet_pton` 失败即整单 nil）、`:1140-1179`、`:1230-1266`（服务端不做 TCP STUN 发现，公网 IP 回退可能为局域网地址、端口恒假设等于 localPort）
  - 问题：默认 STUN 服务器多为 hostname，UDP 路径有 DNS 解析（`Transport/UDPSocket.swift:211-236`）但 TCP 发现恒失败、恒走 localPort 假设；服务端不对称使交换的地址在端口不保持的 TCP NAT 下不可达。另：发现成功后立刻关探测连接再重绑同端口，部分 NAT 上映射随连接关闭即失效，窗口内端口可能漂移。
  - 依据：官方两侧都调 `get_tcp_port_mapping(local_port)`（`connector/tcp_hole_punch.rs:186-192,261-266`），hostname 经 DNS 解析（`common/stun.rs:1046-1055`）；不开 listen、纯 simultaneous connect 与我们一致；官方尝试窗口总计 10s、至多 5 次（`tcp_hole_punch.rs:93-140`）。
  - 修复：`connectSimultaneous` 前统一用 `getaddrinfo` 解析；服务端复用同一套 TCP 发现逻辑。
  - 验证：默认 STUN 配置（hostname 列表）下观测 TCP 映射发现成功率与交换地址可达性。

- [x] **11.（中）`bothEasySymTask` 读写锁不一致，可双开**
  - 位置：`ETUDPHolePunch.swift:404,458`（无锁读写）、`:425`（锁内清零）、`:187-188`
  - 问题：检查与赋值不在同一临界区，两个并发的 `SendPunchPacketBothEasySym` RPC 可双双通过 isBusy 检查各开一簇 socket（形式竞态 + 语义竞态）。
  - 依据：官方为 `Mutex<Option<...>>` + `try_lock` 原子检查并置位（`connector/udp_hole_punch/both_easy_sym.rs:36,54-62,165`）。
  - 修复：三处读写全部走同一把锁，检查与赋值在同一临界区完成。
  - 验证：并发双 RPC 用例下只建一簇 socket，第二个返回 isBusy。

- [x] **12.（中）新 UDP 接收队列无界且 `removeFirst` 为 O(n)**
  - 位置：`ETUDPSession.swift:339-367`
  - 问题：对端洪泛 Data 帧时内存无界增长；旧队列有 128 上限（`ETUDPSocket.swift:26,163`）。
  - 依据：官方接收环有界 128（`tunnel/udp.rs:440-441` 的 `RingTunnel::new(128)`），与旧队列一致。
  - 修复：计数上限 + 与旧队列一致的丢弃策略（丢新包并计数），队列改环形或下标窗口。
  - 验证：灌注远超消费速率的 Data 帧，内存与队列长度有界。

- [x] **13.（中）`punchCone` 的 `onHolePunch` 闭包成环，失败路径对象泄漏**
  - 位置：`ETUDPHolePunch.swift:527-530`、`ETUDPSession.swift:56,82-99`
  - 问题：闭包强捕获 transport/socket 并存回 transport 自身，`stop()` 不清 handler；`ETUDPSocketArray.stop` 有清 nil（`:1015,1018`）但 cone 路径没有。每次 cone 打洞失败泄漏一对对象（fd 已由 `closeSocket()` 关掉，是内存泄漏），随重试无界累积。
  - 依据：本地生命周期问题；对照组为同文件 array 路径的正确清法。
  - 修复：`ETUDPTransport.stop()` 里加 `onHolePunch = nil`（一处覆盖全部路径），闭包改 `[weak transport]`。
  - 验证：反复触发 cone 打洞失败，进程内存不阶梯增长。

- [x] **14.（中）STUN 默认集与官方不一致、无 `txt:` 动态列表、TCP 无专用列表**
  - 位置：`ne/Proxy/EasyTier/EasyTierEngine.swift:67-73`、`ETWireEngine.swift:1883-1886`、`NATDetector.swift:98-101`
  - 问题：官方默认含 `txt:stun.easytier.cn` 动态 TXT 列表 + miwifi/bilibili/hitv，TCP 另有专用 7 服务器表，v6 为 `txt:stun-v6.easytier.cn`；Swift 上层默认是 miwifi/bilibili/hitv/nextcloud/cdnbye 固定表，无 TXT 解析刷新，TCP 发现复用 UDP 列表；且引擎层空 `stunServers` 时直接跳过探测，`NATDetector.defaultServers` 在该路径不生效、默认全靠上层注入。
  - 依据：`common/stun.rs:28-45` 为官方三类默认列表定义。
  - 修复：默认表对齐官方（含 txt: 动态解析或至少补齐官方固定项），TCP 发现使用 TCP 列表，引擎层空配置回退内置默认集并记日志。
  - 验证：未配置 STUN 的节点仍能完成 NAT 探测与打洞。

- [x] **15.（中低）direct 候选的 STUN 前置超时预算过松**
  - 位置：`ETDirectConnector.swift:215-234`
  - 问题：每个 UDP candidate 在 connect 前各自做最长 3×2.5s 串行 STUN discover（外加 5s 超时 RPC），6 并发槽位可全被 STUN 等待占满、Syn 迟迟不发，在公网 candidate 多时重现 a0a79d2 想消除的问题。
  - 依据：官方每 candidate 同样做取映射 + `SendUdpHolePunchPacket` RPC，结构对齐（`connector/direct.rs:241-268`）；差别仅在官方映射走 collector 缓存、我们每次全新 discover。
  - 修复：竞速时把 discover 超时压到 ~600ms/服务器，或只对首个公网 candidate 做（失败不阻塞主拨号，现有代码已是失败不阻塞，剩下的只是时间成本）。
  - 验证：多公网候选场景下首包发出延迟。

- [x] **16.（低）`ETUDPPunchedSignal.wait` 单次 wait 不防虚假唤醒**
  - 位置：`ETUDPHolePunch.swift:928-937`（wait）、`:911-918`（signal 只记首个 hit）
  - 问题：`wait` 只等待一次不重查条件，虚假唤醒即返回 nil（调用方 0.5s 步进循环兜底，无功能影响）；signal 只记录第一个 hit，等待期间其余 hit 被丢。
  - 依据：`NSCondition.wait` 语义；无丢失唤醒问题（赋值与 broadcast 在同一把锁内）。
  - 修复：改 deadline 循环重查条件后再取 hit。
  - 验证：构造虚假唤醒/连续 hit 用例，等待结果与首 hit 不变。

- [x] **17.（低）`ETUDPTransport.connect` 吞噬发送错误**
  - 位置：`ETUDPSession.swift:123-141`（重传循环）、`:69-79`（start 对 stopped 早退）
  - 问题：首次发送成功后全部发送错误被静默吞掉、最终以泛化 timeout 报错，掩盖真实故障原因；对已 stop 的 transport 调 connect 仍发包并等满 timeout（handler 已摘、Sack 永不到达）。
  - 依据：本地错误处理问题。
  - 修复：连续失败立即抛 `socketFailure`；`connect` 入口检查 `isStopped` 直接抛 `connectionClosed`。
  - 验证：关闭 socket 后 connect 应立即得到具体错误而非 timeout。

- [x] **18.（低）`established` 双锁读写且 close 不唤醒等待者**
  - 位置：`ETUDPSession.swift:252-295,324-334`
  - 问题：`established` 写走 `stateLock`、等待读走 `establishedCondition`，形式上的数据竞争（TSan 会报）；`close()` 不 broadcast，等待者在 250ms 切片兜底下才感知关闭（不挂死，但白等一个切片且变量本身无同步保护）。
  - 依据：本地同步设计问题。
  - 修复：`established` 只在 `establishedCondition` 锁下读写；`close()` 时 broadcast 该条件。
  - 验证：TSan 下跑握手路径无 race 报告；close 后等待者立即返回。

- [x] **19.（低）`ETTCPSocket.rawDescriptor` 的 fd 竞态**
  - 位置：`ETTCPSocket.swift:12,249-257`（close 置 -1），裸读点 `:200,217,239`
  - 问题：close 与裸 descriptor 并发读存在经典的 fd 复用误读窗口（close 先 `shutdown` 已缓解）；`rawDescriptor` 暴露给上层直接 send/recv 绕过 closed 标志，放大了面。发现路径单线程使用，实际风险低。
  - 依据：存量模式，非本次改造引入，但新增的 rawDescriptor 使其扩散。
  - 修复：上层（TCP STUN 发现）改走 `readSome/write` 封装；或 fd 以原子计数 + dup 管理。
  - 验证：并发 close/read 压测下无读到错 fd 的情形。

- [x] **20.（低）`configuration`/`natInfo` 无锁读**
  - 位置：`ETWireEngine.swift:1931,2044-2046,2098-2099`
  - 问题：start 后基本不变，但属形式竞态；Swift 6 complete 严格并发检查下会爆出。
  - 依据：本地并发债务（全仓另有 405 处 `@unchecked Sendable`、106 处 `nonisolated(unsafe)`，`project.yml:30` 为 minimal 检查）。
  - 修复：start 时把配置快照为只读属性（let），`natInfo` 读写统一走 `stateLock`（`natType(for:)` 已加锁，`myNATType` 未加）。
  - 验证：开启 complete 并发检查后该文件无新增告警。

- [x] **21.（低）`rpcCall` 超时闭包在 engine 释放时丢 completion**
  - 位置：`ETWireEngine.swift:838-846`、`ETDirectConnector.swift:469-486`
  - 问题：超时闭包 `guard let self else { return }` 使 completion 丢失，`ETDirectConnector.rpc` 的 continuation 永不 resume。当前引擎长生命周期下概率低，但 engine 提前释放即挂死调用方任务；stop 时也不 flush `pendingRPC`（靠每个 RPC 自带 timeout 兜底）。
  - 依据：本地生命周期问题。
  - 修复：超时闭包不依赖 self（独立 rpc 状态对象持有），stop 时统一以失败完成全部 pending。
  - 验证：engine 释放后在飞 RPC 在 timeout 内以错误返回而非挂起。

- [x] **22.（低）`selectPunchListener` 可突破 maxListeners**
  - 位置：`ETUDPHolePunch.swift:236-245`
  - 问题：计数检查与 append 之间隔着 await，并发请求可多建 listener 超过上限 4，靠 40s prune 自愈。低危。
  - 依据：本地并发控制问题。
  - 修复：append 前在锁内复查计数，超限则关掉新建的那个并改走复用。
  - 验证：并发 select 用例下 listener 数不超上限。

- [x] **23.（低）服务端 HardSym 两批起点分歧**
  - 位置：`ETUDPHolePunch.swift:327-338`、`310-339`
  - 问题：官方两批都用 `last_port_index` 同一起点重发同段；我们第二批接续第一批，`next_port_index` 比官方大一段（官方客户端接续时会跳过一段）。官方客户端整轮失败时随机重置 port_idx（`sym_to_cone.rs:538-542`），我们保持旧值重叠重发。覆盖概率层面影响小。
  - 依据：官方 `sym_to_cone.rs:180-191`；计数语义其余部分与官方逐行一致（`common.rs:689-714`，按 IP 计 sent、每端口每 IP 3 包、1ms 间隔、`index % len` 返回）。
  - 修复：与官方对齐为同起点两批，或明确记录该分歧为本地改进并完成与官方 client 互通测试后再定。
  - 验证：固定 portIndex 的双批发送端口序列与官方一致。

- [x] **24.（低）peer_id 稳定派生 vs 官方每实例随机**
  - 位置：`ETWireEngine.swift:155-165`
  - 问题：Swift 用 `SHA256(deviceSeed)` 定值生成 peerID，官方每实例 `rand::random()`。同一份配置克隆到多台机器会 peer_id 碰撞；重启场景靠随机 instance_id（Swift 亦随机，`:98-103`）区分，基本无症状。
  - 依据：官方 `peers/peer_manager.rs:238`。
  - 修复：peerID 改为实例启动时随机生成（deviceSeed 仅作其他用途），或在派生中混入实例随机数并持久化告警。
  - 验证：两份同 seed 配置同时在线时 peer 列表不冲突。

- [x] **25.（低）数据面压缩未实现**
  - 位置：`ETWireProtocol.swift:354`（只有 encryptedFlag）、收包路径 `ETPeerLink.handle`
  - 问题：COMPRESSED 标志与 CompressorTail 全无处理，我方永不发送压缩帧；对端开启 zstd 数据压缩时其包会被当明文解码丢弃。默认 None 时无影响。RPC 层 `CompressionAlgoPb`（None=1）已正确对齐（`proto/common.proto:105-108`）。
  - 依据：官方 `tunnel/packet_def.rs:103,164-205,308-319`、`peers/peer_manager.rs` 的 data_compress_algo。
  - 修复：部分落地：收包侧已解析 COMPRESSED/CompressorTail 并校验 algo 与 zstd magic，发送侧仍不压缩；合法 zstd 帧的实际解压未做（本仓未链接 libzstd，需另行 vendoring 后在钩子处接入）。
  - 验证：与 data_compress_algo=zstd 的官方节点互通收发。

- [ ] **26.（低）IPv6 全面缺失（已知声明）**
  - 位置：`ETWireEngine.swift:20,505`（自述未实现）、`:470,474`（MagicDNS ipv6 恒 nil）
  - 问题：`config.virtualIPv6` 字段存在但引擎未使用，v6 路由/对端管理、v6 打洞与 v6 STUN 未实现；官方为全栈 v6。仅 v6 或双栈优先环境受限（仍可经 v4 中继）。现状补充：virtualIPv6 配置校验与分配、RoutePeerInfo IPv6Inet(field15)、MagicDNS AAAA、数据面按版本分发、STUN v6 发现与 GetIpList v6 字段交换、UDP listener v6 localPort 已落地；双族改造与 v6 候选已落地（UDPSocket 双族、直连候选消费 public/interface v6、打洞数组按族、v6 listener 经 STUNv6 映射发现；自测含 v6 环回会话与透传）；DHCPv6 经核上游不存在（DHCP 仅 IPv4），与上游一致。残余仅官方 public-ipv6 租约：依赖 Linux netlink dummy-link 转发机制，macOS NE 客户端无对应移植路径，按平台限制保留未实现。
  - 依据：官方 `common/stun.rs:45`（v6 默认 STUN）、`instance.rs` 的 public-ipv6-provider。
  - 修复：按产品优先级排期补齐（虚拟 v6 分配、v6 listener、v6 候选地址与打洞）；短期在配置校验层对 virtualIPv6 给出明确提示而非静默忽略。
  - 验证：纯 v6 监听/节点建链用例。

- [x] **27.（低）`default_protocol` 未实现**
  - 位置：`ETDirectConnector.swift:391-406`
  - 问题：官方 direct 候选排序中 default_protocol 优先权高于 udp；Swift 硬编码 udp>quic>wg>tcp>ws，配置无此字段，用户设了也不生效。
  - 依据：官方 `connector/direct.rs:571-585`（default=3 > udp=2 > 其余=1；且按 scheme 分组逐组 join_all，与第 3 项一并看待）。
  - 修复：配置模型补 `defaultProtocol` 并参与 `sortListeners` 排序（与第 3 项的竞速改造一并做）。
  - 验证：设 default_protocol=tcp 时 tcp 候选先于 udp 被尝试。

- [x] **28.（低）Ping 模型差异**
  - 位置：`ETPeerLink.swift:41,317-319,383`、`ETWireEngine.swift` tick（1s）
  - 问题：官方 ping 自适应退避 1s→32s、连续 5 次无响应断开、100 样本窗口延迟统计；Swift 固定 1s ping、15s 无响应断开、EMA 延迟。功能等价量级，差异在空闲流量、断链感知时延与 latency-first 路由成本精度。附带 ping 载荷 Swift 为 8 字节 seq，官方为 4 字节（`peer_conn_ping.rs:182` 读 `payload[0..4]`），靠回显兼容。
  - 依据：官方 `peers/peer_conn_ping.rs:55-110,224-228`。
  - 修复：按产品取舍调整为退避式 ping 与连续失败计数断链（或记录现状为有意简化并注明与官方的感知时延差）。
  - 验证：空闲链路 ping 频次与断链感知时延对比。

- [x] **29.（低）PeerCenter 两处小差异**
  - 位置：`ETPeerCenter.swift:260`（prune 后重算 digest）、客户端 job（无 120s 重置）
  - 问题：① 客户端缺官方「120s 无更新则重置 digest 强制全量拉取」（`peer_center/instance.rs:245-252`），center 切换且 pair 集合相同时可能长期用旧延迟快照；② Swift prune 后重算 digest 而官方不重算（`peer_center/server.rs:71-79`，digest 仅 report 时更新 `:81-92`），后者 Swift 实际更正确。其余语义（上报条件 60s/集合变化/center 变化、15s 拉取、180s 清理、cost 方向 +500 兜底、digest 只哈希 peer 对）与官方一致。
  - 依据：官方 `peer_center/instance.rs`、`server.rs` 全文核对。
  - 修复：补 120s 无更新重置 digest 的客户端逻辑；prune 重算 digest 一项保留并注明与官方的差异（无需改齐）。
  - 验证：center 切换后延迟快照在 120s 内刷新到新值。

- [x] **30.（低）MTU 默认值 1380 vs 官方 1400**
  - 位置：`Runtime/MeshEngineConfiguration.swift:75`
  - 问题：配置模型默认值与官方 flags 默认不一致；上层传值时无影响，NE 合并隧道 MTU 另有封顶，实际影响小，仅当上层未传 mtu 且路径按声明 MTU 分片时可能差一档。
  - 依据：官方 `common/config.rs:1987`（assert flags.mtu == 1400）。
  - 修复：默认值改 1400 或在文档注明本地默认 1380 的依据。
  - 验证：未传 mtu 时引擎上报/生效值为 1400。

## WireGuard（`ne/Proxy/WireGuard/Native/`）

- [x] **W1（中低）防重放窗口 2048 位 vs 官方 8192 位**
  - 位置：`WGReplayWindow.swift:8-14`
  - 问题：32 个 64 位块 = 2048 位窗口（注释称对齐 wireguard-go 不确切），官方是 128 块、窗口 8128 位。深度乱序/多路径重排超过 2048 包时会误杀正常到达的包。
  - 依据：官方 `replay/replay.go` 的 `ringBlocks = 1 << 7`、`windowSize = (ringBlocks-1)*blockBits`；边界语义（`last-counter > windowSize`、counter 上限拒绝）两边一致。
  - 修复：改 `ringBlocks = 128` 并同步修正注释。
  - 验证：构造 3000 包乱序到达序列，官方窗口放行而旧实现拒绝的计数器在新实现下放行。

- [x] **W2（低）握手重传不置 retry 标记位**
  - 位置：`WGNoise.swift:391,539`、`NativeWGDevice.swift:233`（收端 mask 用法）
  - 问题：Swift 只在收端 mask 掉最高位以兼容，发送侧从不设置 `handshakeRetryMask`；官方 tailscale fork 在重传时置位，用途仅为对端日志/计数与响应标记。实测约束：vanilla wireguard-go 收端按原始 uint32 全等分发、不 mask bit31，置位只能在 hybrid（KEM）握手上做（ts send.go 同样门控），对标准握手置位会被 vanilla 对端丢弃致建链失败。
  - 依据：官方 `device/noise-protocol.go:113-116`、`device/receive.go:359-369`。
  - 修复（已落地）：重传的 initiation/response 仅在 hybrid 握手时置位，响应沿用请求侧 IsRetry；标准握手不置位（理由见问题）。
  - 验证：抓包确认重传 Initiation 的 type 字段带 retry 位。

- [x] **W3（低）underLoad 判定为固定窗口计数**
  - 位置：`NativeWGDevice.swift:24,252-279`
  - 问题：用 1s 固定窗口计数 >50 判负载；官方为令牌式限流触发后保持 1s（`UnderLoadAfterTime`）。边界行为略有差异（窗口边缘的双倍计数/漏判），无安全影响（mac1/mac2 校验路径相同）。
  - 依据：官方 `device/constants.go`、`device/cookie.go` 的 rateLimiter。
  - 修复：改为与官方相同的触发后保持窗口计时器，或记录为有意等价简化。
  - 验证：突发 Initiation 洪泛下 cookie 响应行为与官方一致。

## ZeroTier（`ne/Proxy/ZeroTier/Native/`，主体为 zerotier-go 移植线）

- [x] **Z1（中）网络规则/能力/COM 校验整体缺失**
  - 位置：`ZTNode.swift:712`（入站 credentials 直接 break）、`ZTPacket.swift:326-413`（配置只解析子集）、`ZTNode.swift:724-732`（FRAME 仅校验 nwid）
  - 问题：`ZTNetworkConfig.parse` 不解析 rules 与 capabilities 条目；入站网络凭据被直接忽略，从不验签；FRAME/EXT_FRAME 仅校验目标网络 ID 即上送 IP 转发层，我方不执行控制器下发的 peer 间策略（tag/capability 门控的流量该拒不拒），出方向同样不按规则过滤。误差 0x05 时重发自有 COM 的处理已对齐（`ZTNode.swift:699-711`）。
  - 依据：官方对 COM 做签名验证（`node/CertificateOfMembership.cpp:114-133`：signedBy 须等于 `controllerFor(nwid)` 且签名验证通过、qualifier 数上限），并对入/出帧执行规则集（`node/Network.cpp:1586` 起的 credential 与规则求值）。
  - 修复：先定产品边界再定实现深度——若只面向自建可信私有网、无策略网络诉求，可在 UI/连接日志明确声明不支持策略网络并对带 rules 的网络配置告警（静默放行是当前最需要避免的点）；若要接入带 Flow Rules 的网络，再补 rules/capabilities 解析、COM 验签与缓存（按 credentialTimeMaxDelta 过期）、入/出帧规则求值（体量不小，不要半吊子地只解析不执行）。第一阶段已落地（commit ee36730）：COM 解析/验签/缓存、私有网络入站门控、凭据索要错误码修正、策略网络检测告警。第二阶段已落地：规则二进制解析、全量 MATCH/ACTION 求值（照 Go 移植并以其测试向量核对）、Capability/Tag/COO 验签安装与凭据包五段收发、入站 COM 门控后求值与出站求值接入；残余：远程 trace 日志、吊销快速传播、桥接 specialist 门控、规则目标未发现时副本丢弃。
  - 验证：带规则的私有网络下，违规 peer 的帧被拒、合规 peer 放行，与官方节点行为一致。

- [x] **Z2（中低）世界（World）更新不处理**
  - 位置：`ZTWorld.swift:28-37`（静态信任锚）、`ZTNode.swift` 的 HELLO 处理（无世界更新应用路径）
  - 问题：内置 planet 为静态快照（与 zerotier-go 默认文件逐字节一致的声称仅覆盖初始文件）；根在 HELLO 中携带的签名世界更新（新 planet 根列表、moon 变更）没有接收/验签/应用路径，根地址变更或 moon 变更时无法自愈，长期运行有信任锚过期风险。
  - 依据：官方 `node/IncomingPacket.cpp:478-600` 处理 HELLO 世界更新，含 `shouldAcceptWorldUpdateFrom` 来源限定与 World 反序列化验签。
  - 修复：实现世界更新接收（来源须为当前世界根）、验签（`updatesMustBeSignedBy`）与时间戳/ID 校验后替换并持久化。
  - 验证：构造更新版 planet（替换根地址）后节点切换到新根。

- [x] **Z3（低-中）路径模型简化**
  - 位置：`ZTNode.swift:16,777`（单 `directEndpoint`，任一 hops=0 的已认证包即覆盖）、`:163-168,280-301`（15s housekeeping 向 lastReceive<120s 的叶节点发 HELLO）
  - 问题：每 peer 仅一条直连路径，无官方的多路径学习/优选（按延迟与确认状态）、243s 路径过期、600s 过期路径试探；NAT 重绑定后的路径切换与优选迟钝，单路径死亡时靠下一次 HELLO 学习恢复。
  - 依据：官方常量 `ZT_PEER_PATH_EXPIRATION=(60000*4)+3000`、`ZT_PEER_PING_PERIOD=60000`、`ZT_PATH_HEARTBEAT_PERIOD=14000`、`ZT_PEER_EXPIRED_PATH_TRIAL_PERIOD=600000`（`node/Constants.hpp`）。
  - 修复：按官方补多路径表与过期/试探逻辑；或至少在 directEndpoint 死亡时主动向候选端点集重探而非等自然流量。
  - 验证：NAT 端口重绑定后路径恢复时间对比。

- [x] **Z4（低）TCP 回退对官方根服务器无效**
  - 位置：`ZTNode.swift:1051` 起（向根已学地址的 443 端口发 VL1）、`:95`（`tcpFallback` 默认 false）
  - 问题：官方根不提供 TCP VL1 服务，该回退仅对自建 Swift 中继有意义；启用时属无效路径并可能掩盖 UDP 故障定位。
  - 依据：官方 VL1 仅 UDP 承载（`node/` 全栈无 TCP 回退机制）。
  - 修复：删除该回退，或改为明确的自建中继语义并改名、文档注明不可用于官方根。
  - 验证：开启 tcpFallback 且 UDP 不通时行为可预期（明确失败而非假连接）。

## OpenVPN（`ne/Proxy/OpenVPN/` + `ne/Merged/OpenVPNTLS.mm`）

- [x] **O1（中低）可靠层重传无退避、固定 1Hz 全量重传**
  - 位置：`OpenVPNEngine.swift:917-918`
  - 问题：每秒重发全部 pending 控制包；官方每包独立指数退避（初始 tls-timeout 起、左移 6 次封顶）。长断连/弱网时我方控制流量与对端处理压力恒定偏高。附带：单包 ACK 上限 Swift 4（`OpenVPNProtocol.swift:39`）vs 官方 8（`reliable.h:43`）；发送窗口 Swift 12 vs 官方 6（`ssl_pkt.h:109`，后者兼容无需改）。
  - 依据：官方 `src/openvpn/reliable.c:687-698`、`reliable.h:59`、`init.c:3252`。
  - 修复：按包维护 next_try 与指数退避（上限 64×initial），ACK 上限改 8 或注明差异。
  - 验证：断网 60s 期间控制包发送频次随退避衰减。

- [x] **O2（低，已文档化）客户端不主动重协商**
  - 位置：`OpenVPNEngine.swift:113-115`（unsupportedDirectives 明示）
  - 问题：仅接受服务端发起的 soft reset，不支持客户端按 `reneg-sec` 主动重协商；服务端默认 3600s 自会发起，实际影响小，文档里已写清取舍。
  - 依据：官方客户端在 key 龄超过 reneg-sec 时主动发起（`src/openvpn/ssl.c` key schedule）。
  - 修复：如需补齐，在数据通道驱动处加 key 龄检查并主动发 soft reset 的等价流程；否则保留文档声明。
  - 验证：长连接（>3600s）无服务端重协商时客户端侧主动重协商成功。

- [x] **O3（低，安全注记）默认接受 comp-lzo**
  - 位置：`OpenVPNEngine.swift:69`（supportedKeys 含 comp-lzo）、`OVPNLZO.swift`
  - 问题：服务端推送 comp-lzo 即协商完整 LZO；现代上游自 2.4 起默认禁用压缩（需 `--allow-compression`，VORACLE 风险）。若服务端不可信，默认接受推送的压缩与上游当前安全姿态不一致。
  - 依据：官方默认禁用压缩的发行策略（2.4+）。
  - 修复：默认拒绝推送的压缩或提供显式开关并默认关。
  - 验证：服务端推送 comp-lzo 时行为符合所选策略（拒绝或在开关开启后协商）。

- [x] **O4（低，已文档化）不支持 `--fragment` 子协议与 explicit-exit-notify**
  - 位置：`OpenVPNEngine.swift:93-94,125`
  - 问题：fragment 场景靠 mtu/mssfix 替代；退出通知不发。属已知取舍，保留清单即可。
  - 依据：官方 `--fragment` 改变数据通道帧格式（`src/openvpn/` fragment 机制）；配置侧已明确拒绝并给出替代写法。
  - 修复：无（保留文档声明）。
  - 验证：配置含 fragment 时注册期明确报错（现状已满足）。

## Tailscale（`ne/Proxy/Tailscale/Native/`）

- [x] **T1（中，建议靠前）NodeKeyExpired 处理与官方相反**
  - 位置：`TSControlClient.swift:489-500`
  - 问题：Swift 置 NeedsLogin 并弹出 AuthURL 要求交互式重新登录；官方在该情形自动轮换 node key 静默重注册（machine key 不变即可续期）。节点密钥到期（默认约 180 天）后 Swift 用户被迫走浏览器 SSO。
  - 依据：官方 `control/controlclient/direct.go:864-871`（NodeKeyExpired 返回 regen，调用方轮换重试）。
  - 修复：state store 提供轮换接口，Expired 时轮换 node key 并直接重发 register（machine key 不变），AuthURL 仅作兜底展示。
  - 验证：模拟 NodeKeyExpired 响应后节点在无交互下恢复 Running。

- [x] **T2（中）无 Tailnet Lock（TKA）支持**
  - 位置：`TSControlTypes.swift:72-77`（RegisterResponse 未解码 NodeKeySignature）
  - 问题：无 NL 同步与节点密钥签名验证逻辑；开启 tailnet lock 的 tailnet 无法完成注册与节点密钥验证。
  - 依据：官方 `control/controlclient` 对 `NodeKeySignature` 的处理（direct.go 中返回签名后由上层走 NL 流程）。
  - 修复：实现 TKA 状态同步与签名校验；或在产品层面明确不支持 lock 网络并在注册时给出可读错误（而非静默失败）。
  - 验证：lock 网络下注册成功且节点密钥被对端接受。

- [x] **T3（中低）Map 会话续传与 PingRequest/PopBrowserURL 缺失**
  - 位置：`TSControlTypes.swift:79-90`（MapRequest 无 MapSessionHandle/MapSessionSeq）、`:92-104`（MapResponse 未解码 PingRequest/PopBrowserURL）
  - 问题：每次重连都全量拉取 Peers（无会话续传）；不响应 PingRequest 的探测 URL，可能被控制面判为僵尸连接回收 map 流；PopBrowserURL 无处理通道。
  - 依据：官方断线续传语义（`tailcfg/tailcfg.go:2034-2046` 的 MapSessionHandle/Seq）、客户端必须响应 PingRequest（`control/controlclient` 处理）。
  - 修复：补 handle/seq 保存与复用、PingRequest 回 GET、PopBrowserURL 事件透出。
  - 验证：断线重连只拉增量；PingRequest 到达后控制面在超时前收到响应。

- [x] **T4（中低）DISCO 新消息未实现**
  - 位置：`TSMagicTransport.swift:8-11`
  - 问题：仅 ping/pong/callMeMaybe；官方另有 BindUDPRelayEndpoint/Challenge/Answer（0x04–0x06）、CallMeMaybeVia（0x07）、AllocateUDPRelayEndpoint 请求/响应（0x08/0x09）。UDP 中继路径不可用时回落 DERP，可达性弱于新版节点（双方对称 NAT 且需经中继节点分配端点时无法走该路径）。
  - 依据：官方 `disco/disco.go:45-51`。
  - 修复：实现 bind/allocate 流程与 CallMeMaybeVia 的端点学习（按产品排期；短期保留 DERP 回落）。
  - 验证：与新版官方节点在对称 NAT 下经 UDP relay 建链成功。

- [x] **T5（低）CapabilityVersion 落后一版（152 vs 官方 main 的 153）**
  - 位置：`TSControlTypes.swift:6`、`tailcfg/tailcfg.go:206`
  - 问题：落后一版一般兼容（noise prologue 以 capver 为协议版本的用法本身正确，`control/ts2021/client.go:272`）；注意 PQ 混合握手的 peer 最低版本门槛（`TSControlTypes.swift:7` 注记）。
  - 依据：官方 `CurrentCapabilityVersion = 153`。
  - 修复：定期跟随官方递增并复核门槛常量。
  - 验证：与控制面协商的 capver 与官方当前版一致。

- [x] **T6（中）初始 Map 流 KeepAlive=false，控制面不再发心跳**
  - 位置：`TSControlClient.swift:553-562`（startMapStream 未置位）、`TSControlTypes.swift:82`（默认 false）；收端处理已存在（`TSControlClient.swift:751` 已处理 `resp.KeepAlive == true`）
  - 问题：流式 MapRequest 未置 KeepAlive=true，控制面据此不下发保活响应，NAT 老化/空闲超时后 map 流静默断连（靠重连兜底，但有周期性 churn 与状态窗口）。`sendMapUpdate` 的 Stream=false + OmitPeers=true 与官方更新模式一致，无需改。
  - 依据：官方字段语义「whether server should send keep-alives back to us」（`tailcfg/tailcfg.go:1472`），官方流式请求恒为 true（`control/controlclient`）。
  - 修复：`startMapStream` 的 MapRequest 置 `KeepAlive: true`（收端处理已就绪，改动一行）。
  - 验证：长连接静置下 map 流存活时长与心跳节奏正常、不再周期性重连。

## REALITY（`ne/Proxy/Reality/`）

- [x] **RH-1（高）默认指纹不带 X25519MLKEM768 key_share，新版服务端直接拒绝**
  - 位置：`RealityTLS.mm:31-38`（故意省略的注释与理由）、`:1683` 起模板分发、`ne/Proxy/Core/ProxyTransport.swift:529,536-549`（randomPool 与默认映射）
  - 问题：默认 `chrome` 模板是 Chrome 124 前形态、故意不带 MLKEM768；random 池为 chrome/firefox-120/safari-16，三者都不带（带混合组的是 chrome-133/firefox-148/safari-26 模板，`RealityTLS.mm:1172,1345,1505`）。当前 XTLS REALITY 服务端逻辑要求 ClientHello 带 X25519MLKEM768 share 且须在普通 X25519 之前，否则整单拒绝走 fallback。
  - 依据：服务端 `tls.go:214-240`（无 MLKEM768 share 即 break 拒绝，注释为拒绝过时 ClientHello）；Xray go.mod 锁定 2026-11 的 reality 库版本。
  - 修复：默认模板改走已实现混合路径的 chrome-133（或给 chrome 模板加上 MLKEM768 share 并复用既有 `hybrid_client_generate`/解封逻辑，`:549,2915`），random 池同步换成带混合组的模板。兼容陷阱：早于 Xray 25.5.16 的老 REALITY 服务端收到 X25519MLKEM768 share 可能握手失败（mihomo #3193 与 sing-box #4520 均有记录），故不要删死非 PQ 模板——保留显式非 PQ 模板可选，默认 PQ 模板首次认证失败（如落入真实证书路径）时可自动回退非 PQ 模板重试一次。
  - 验证：用默认指纹连当前版 Xray REALITY 服务端握手成功（不回落真实证书）。

- [x] **RH-2（低）客户端版本字节硬编码 1.8.24**
  - 位置：`RealityTLS.mm:330`
  - 问题：session_id 版本三字节写死 `{1,8,24}`，当前 Xray 为 26.11.9。服务端仅在配置 `MinClientVer`/`MaxClientVer` 时校验，默认不查；若服务端设了下限要求会被拒并回落真实站点。另外服务端可选 ML-DSA-65 证书扩展校验（`Mldsa65Verify`）客户端未实现——不影响互通，属验证严格性差异（接受官方会拒绝的证书形态）。
  - 依据：官方 `core/core.go:21-23`、`transport/internet/reality/reality.go` 的 VerifyPeerCertificate 与服务端校验段（`tls.go` 中 Min/MaxClientVer、MaxTimeDiff、ShortIds 判定）。
  - 修复：不要盲目硬改成当前 Xray 版本号。现有 1.8.24 是有实测依据的折中（代码注释 `RealityTLS.mm:325-330` 记录：先前写 26.3.27 曾被设了 `maxClientVer` 的现役服务端判定为不认识的客户端而回落；反过来 Xray 26.7.11 起又出现设了下限/内置门槛的服务端对过低版本拒绝，3x-ui #6872）。决策：保持 1.8.24 现状，不做版本字节的可配改造（收益为零的死代码）；仅当出现「设了 minClientVer 的服务端拒绝 1.8.24」的实测个案时再议。ML-DSA 一项如需严格性再补。
  - 验证：对设了 MinClientVer 的服务端握手成功。

## VLESS（`ne/Proxy/VLESS/`）

- [x] **VL-1（中）VLESS Encryption（ML-KEM 后量子加密）未实现**
  - 位置：`VLESSDialer.swift:447-449,776-840`
  - 问题：`encryption` 非空/none 直接拒绝（明确报错不是静默降级）；开启该选项的节点无法使用。
  - 依据：上游为 Xray `proxy/vless/encryption/`（mlkem768x25519plus 系列，含 client/server/xor 流）。
  - 修复：如需支持按 Xray 规范实现握手与 xor 流；否则保留显式拒绝并在 UI 标注。
  - 验证：mlkem768x25519plus 节点握手与收发与 Xray 服务端互通。

## VMess（`ne/Proxy/VMess/`）

- [x] **VM-1（中低）TCP mux（mux.cool over TCP）未实现**
  - 位置：`VMessDialer.swift:66-68`
  - 问题：`mux.enabled` 明确拒绝；同文件头注明 XUDP over CommandMux 已实现，缺的是普通 TCP 多路复用。Xray/mihomo 的 VMess mux 节点不可用。
  - 依据：上游 mux.cool 帧协议（Xray `common/mux`）。
  - 修复：实现 VMess mux.cool 客户端会话；或保留显式拒绝并在 UI 标注。
  - 验证：mux 节点上多条 TCP 流复用同一会话收发正常。

- [x] **VM-2（低）旧数据层与可选混淆未实现**
  - 位置：`VMessDialer.swift:49-51`（文件头自述）
  - 问题：aes-128-cfb 数据加密、chunk masking、global padding、authenticated length 均未接；packet-addr UDP 编码亦明确拒绝（`:45-46`）。authenticated length 在 Xray 侧是纯客户端选项（`proxy/vmess/encoding/client.go:126`），不声明不影响互通，仅功能缺失。
  - 依据：官方 `proxy/vmess/encoding/` 的 option 位语义。
  - 修复：如需对齐高混淆服务端策略再补；否则保留现状与文档声明。
  - 验证：开启 authenticatedLength 的服务端可正常建链（现状预期已可建链，仅无长度隐藏）。

## ShadowsocksR（`ne/Proxy/SSRDialer.swift`）

- [x] **SS-1（中低）auth_chain_b/c/d + tls1.2_ticket_fastauth 组合被拒绝**
  - 位置：`SSRDialer.swift:110-155`
  - 问题：显式拒绝该组合（理由：注册期拒绝）。复核 SSR 3.4.0 与 mihomo 后确认 auth/fastauth 同类同 overhead(5)，Swift 原叠加值 9 本就正确；此前记录的「3.4.0 首帧 checksum 失败」在当前实现用真实 3.4.0 复测未复现（b+fastauth 四档尺寸回显全过；c/d 因 3.4.0 未注册插件未测）。
  - 依据：mihomo `transport/ssr/protocol/auth_chain_b.go` 与 `obfs/tls1.2_ticket_auth.go:20`（fastauth 变体），overhead 由 `protocol.go:50` 的 `Overhead += choice.overhead` 叠加；Swift 侧同为 base(4)+obfsOverhead（`:970,1003`），差异在 fastauth 自身 overhead 取值口径。
  - 修复（已落地）：拆出独立 fastauth 支持位并移除拒绝，注释注明叠加依据；非 3.4.0 服务端实现上的失败根因未覆盖。
  - 验证：auth_chain_b + fastauth 对 SSR 3.4.0 服务端建链并收发（首帧 checksum 通过）。

## ShadowTLS（`ne/Proxy/Core/ShadowTLS.swift`）

- [x] **ST-1（中低）独立出站只接受 version=3**
  - 位置：`ShadowTLS.swift:44-52`
  - 问题：拒绝 v1/v2 且省略 version 亦报错，而 mihomo 省略时按 v2 处理——默认配置的 v2 ShadowTLS 节点会被拒（文件内已有 v1/v2 分支代码 `:167-233`，内嵌路径如 Snell obfs 的 shadow-tls 也允许 1–3，问题只在独立出站的配置门）。
  - 依据：mihomo `transport/shadowtls` 的默认版本语义；sing-shadowtls 的 v2/v3 客户端（`v2_client.go`/`v3_client.go`）。
  - 修复：放开独立出站的版本门，并对缺省 version 按 mihomo 语义补成 2。
  - 验证：v2 与 v3 ShadowTLS 节点（省略与显式 version）均可建链。

## KCPTun（`ne/Proxy/KCPTun/`）

- [x] **KC-1（低）crypt 算法不全**
  - 位置：`KCPTunCrypto.swift:12`
  - 问题：salsa20/xor/sm4 均已实现（salsa20/xor 与 Go 向量逐字节比对，SM4 与国密标准向量+整包向量对拍）；aes/aes-128/192/256/none/null 已接。档位预置（fast/fast2/fast3/normal）与 kcp-go 一致（`KCPTunOptions.swift:13-20`），`--crypt null` 的无包头语义亦已区分。
  - 依据：上游 kcp-go `BlockCrypt` 算法集。
  - 修复（已落地）：salsa20/xor/SM4 已接入（SM4 为纯 Swift 实现，走与 AES 相同的本地 CFB 变体）；其余 kcp-go 冷门算法（tea/blowfish 等）仍明确拒绝。
  - 验证：salsa20 节点建链（现状应明确报错）。

## TrustTunnel（`ne/Proxy/TrustTunnel/`）

- [x] **TT-1（低）健康检查超时与 ICMP 多路复用**
  - 位置：`TrustTunnelDialer.swift:586,623`（超时 5s）、`TrustTunnelProtocol.swift:9`（`_icmp` 仅常量）
  - 问题：健康检查超时已改 7s；`_icmp` 多路复用已按 §7 定长 echo 头实现并经 StreamProxyEngine 层接线（per-policy 懒创建、回包经 outbound 回注）。
  - 依据：`PROTOCOL.md` §8.4 与参数表（健康检查默认 7000ms）、§7 与附录 A 的 `_icmp` 保留字。
  - 修复（已落地）：超时 7s + `_icmp` 按 §7 实现并接线（非裸 IP 载荷，以 PROTOCOL.md 为准）。
  - 验证：健康检查在 5–7s 间隔内不被误判失败；`_icmp` 建流可回 ICMP echo。

## Restls（`ne/Proxy/Core/Restls.swift`）

- [x] **R-1（低）ActResponse 假响应计数在冲刷路径差一**
  - 位置：`Restls.swift:969-980`
  - 问题：收到命令且 writePending 时先冲刷挂起数据（本身即一条响应记录），随后无条件再发 `responseCount` 条假响应；上游在冲刷发生时把该条计入总数、只补发 `count-1` 条。后果是多一条假记录、消耗一个脚本行，流量形态与脚本预期错位一行，数据面仍正确（记录自带 MAC）。其余深审项（密码派生、session_id 材料、首记录 XOR 掩码、认证头构成、默认记录脚本全文及 `?`/`~` 语义）均已逐项核对一致；TLS 1.2 提示模式未实现且明确拒绝（`:122-126`）。
  - 依据：上游 `conn.go:848-859` 的 `handleRestlsCommand(command, n>0)`（sent 时 `command -= 1`）、`handshake_client.go:175-190`、`common.go:1586-1599`。
  - 修复：flush 实际写出至少一条记录时把补发计数减一。
  - 验证：脚本含 `<n` 命令的会话中，记录总数与脚本行推进与上游一致。

## SSH（`ne/Proxy/SSH/`）

- [x] **SSH-1（低）认证与主机密钥姿态**
  - 位置：`SSHClient.mm:570-595`（仅 publickey + password）、`:535`（未配置 host-key 时接受任意密钥）
  - 问题：无 keyboard-interactive 认证（PAM 二次认证场景不可用）；未配置 host-key 时不做主机验证（接受中间人）。与 mihomo 行为一致、与 sing-box 默认严格模式不同——属已知的产品姿态选择，记录备查。
  - 依据：mihomo `adapter/outbound/ssh.go` 同为 password/keypair 双方法；sing-box ssh 默认要求 host key 或显式 skip。
  - 修复（已落地）：已补 keyboard-interactive（pubkey→password→kbdint 兜底链）；host-key 未配置时接受任意密钥保持现状（与 mihomo 一致的产品姿态，已决策保留，收紧须产品确认）。
  - 验证：keyboard-interactive-only 服务端可登录（若已补齐）。

## SwiftQUIC（`ne/Proxy/SwiftQUIC/`，对照 quic-go 与 RFC 9000/9001/9002/9114）

- [x] **Q1（中低）Persistent congestion 未实现**
  - 位置：`QUICConnection.swift` 丢失检测路径；`QUICCongestionControl.swift:88-97`（NewReno onPTO）
  - 问题：无 RFC 9002 §7.6 的持续拥塞检测（跨 ≥2 个 PTO、持续 ≥3×PTO 的丢包应把 cwnd 压到最小窗口）；现状 PTO 丢包只走各 CC 的 `onPTO` 减半。突发深丢包后恢复速度慢于 quic-go。
  - 依据：RFC 9002 §7.6；quic-go `internal/ackhandler` 的持续拥塞实现。
  - 修复：在 loss 标记路径上累计持续拥塞区间，达成条件时 `onPacketsLost` 额外把窗口压到 2×MSS。
  - 验证：模拟持续两轮 PTO 丢包后 cwnd 回落到最小窗口量级。

- [x] **Q2（低）minRTT 无 10 秒过期窗口**
  - 位置：`QUICConnection.swift:2654-2681`
  - 问题：minRTT 只降不升（RFC 9002 要求 10s 窗口最小值）；路径从低 RTT 切到高 RTT 后 adjusted RTT 的钳制基准长期偏低。BBR 自带窗口样本不受影响，主要影响 RTT 估计与以 smoothedRTT 驱动的 CC。
  - 依据：RFC 9002 §5 第 3 点；quic-go 的窗口化 minRTT 实现。
  - 修复：minRTT 改为带过期时间的样本窗（与 BBR 的 window10s 同法）。
  - 验证：切换到高 RTT 路径后 minRTT 在约 10s 内跟随抬升。

- [x] **Q3（低，建议维持现状）ACK 触发阈值与 quic-go 不同、定时器反而更紧**
  - 位置：`QUICConnection.swift:2298`
  - 问题：每 4 个 ack-eliciting 包合并回 ACK、不足 4 个时最迟 10ms；quic-go 为 2 包即 ACK、max_ack_delay 25ms。仅包数触发更慢，定时器上限（10ms<25ms）反而更紧；对大流下载能减少 ACK 开销，不构成问题，维持现状即可。
  - 依据：quic-go `internal/ackhandler` 的 ACK 触发策略与默认 `maxAckDelay=25ms`。
  - 修复：无（记录定性修正：此前「采样频率更低」的表述偏重；如未来要与 quic-go 对齐再把包数阈值改 2）。
  - 验证：维持现状，无需验证动作。

- [x] **Q4（低）发送包号恒为 4 字节**
  - 位置：`QUICPacket.swift:310,356`
  - 问题：长短头都固定 `packetNumberLength = 4`，不做 RFC 9000 建议的最短编码。每包多 2–3 字节，小包场景（HY2/TUIC 数据报）有可测的头开销；接收端兼容无问题。
  - 依据：RFC 9000 §17.1 的包号编码长度选择建议；quic-go 按 largestAcked 选择最短长度。
  - 修复：发送侧按「以对端 largest acked 推算的最小可解码长度」选 1–4 字节（需同步 header protection 样本偏移的既有逻辑，样本偏移始终是 pnOffset+4，与本次改动无关）。
  - 验证：抓包确认小包号阶段包头为 1–2 字节且对端可解。

- [x] **Q5（低）NEW_TOKEN 帧被忽略**
  - 位置：`QUICConnection.swift:2391-2392`
  - 问题：收到即丢弃，地址验证令牌从不保存复用。需要 Retry 的服务端每次新连接多付一个 RTT（quic-go 在 Transport 层按服务器名存储）。
  - 依据：RFC 9000 §8.1.3；quic-go 的 token store 行为。
  - 修复：在会话缓存中按服务器名保存 NEW_TOKEN，下次建连放进 Initial。
  - 验证：对要求地址验证的服务端二次连接不再触发 Retry。

- [x] **Q6（低）Stateless Reset 收发均未接线**
  - 位置：`QUICTransportParameters.swift:88,120-124`（对端 token 仅解析存放）、`:162`（本端广告 token）；`QUICConnection.swift` 无发送/比对路径
  - 问题：对端 token 从不与入包比对，收到真 Stateless Reset 时不会快速失败；本端广告了 token 却无未知 CID 的发送路径，连接已被对端遗忘时只能等 idle timeout（默认 30s）才感知。
  - 依据：RFC 9000 §10.3.2（标识符校验：末尾 16 字节与 token 全等）。
  - 修复：收包路径在 CID 不匹配且长度 ≥38 时比对尾部 token 后静默终止；服务端（plaintext）路径补广播 reset 发送。
  - 验证：伪造 Stateless Reset 可终止本端连接；未知 CID 包触发本端回应。

- [x] **Q7（低）NewReno/Cubic 无 pacing，显式配置路径在 Wi-Fi/蜂窝上行突发更易丢包**
  - 位置：`QUICCongestionControl.swift:40,60` 及 Cubic 对应实现；TUIC 默认路径见 `TUICDialer.swift:75-81`
  - 问题：两者 `pacingRate = 0`、`nextSendTime` 恒 0，quic-go 由连接层 pacer 恒定整形。注：本仓 TUIC 默认拥塞控制是 BBR（有 pacing budget），cubic/newreno 是显式配置路径，故影响面小于「默认 cubic」的设想；但显式配置 cubic/newreno 或通用 QUIC 路径走 NewReno 时，上行大包突发更容易在 Wi-Fi/蜂窝上行触发丢包。附带：NewReno 初始窗口 Swift 为 10×1200B（RFC 9002 值），quic-go 为 32×MSS（`internal/congestion/reno_sender.go:18,83`），慢启动爬坡更快。
  - 依据：quic-go `internal/congestion` 的 pacer 与连接层发送整形；mihomo 的 `SetCongestionController` 无默认分支（空字符串时保持 quic-go 默认 NewReno）。
  - 修复：按 quic-go 模型给 NewReno/Cubic 接入 pacer（最小 pacing 率与 burst 由 cwnd/smoothedRTT 推导），并评估初始窗口是否跟随 32×MSS；或记录为有意简化。
  - 验证：显式 cubic/newreno 下大文件发送的包间隔分布与丢包率对比。

- [x] **Q8（低-中，H3）GOAWAY 被忽略**
  - 位置：`QUICH3.swift` 控制流处理（`.goaway` 分支直接放行）
  - 问题：不阻止再开新请求流、也不在排空后关连接。服务端重启/排空期间仍会往已声明不再接受的流编号开流并被拒，而不是等排空后迁移到新连接。
  - 依据：RFC 9114 §7.3 GOAWAY 语义；quic-go http3 客户端会停止建流并等待排空。
  - 修复：在 client 层记录 goaway 的最大流 ID，禁止开 ≥ 该值的请求流，已有流继续，全部完成后关连接。
  - 验证：服务端发 GOAWAY 后客户端不再开新流、旧流完成后迁移。

- [x] **Q9（低，H3）控制流上 DATA/HEADERS 及 PUSH_PROMISE 不报错**
  - 位置：`QUICH3.swift` 控制流 reader 与请求流 framedispatch
  - 问题：控制流上收到 DATA/HEADERS 直接放行，RFC 9114 §6.1 要求为连接错误 `H3_FRAME_UNEXPECTED`；PUSH_PROMISE 在未协商 MAX_PUSH_ID 时也只是被忽略，同样应为连接错误。仅影响畸形/敌意服务端的严格性，无正常互通影响。
  - 依据：RFC 9114 §4.1/§6.1。
  - 修复：在控制流事件处理中对 DATA/HEADERS 以连接错误终结；未协商 MAX_PUSH_ID 时收到 PUSH_PROMISE 同样终结。
  - 验证：构造畸形服务端（控制流插 DATA）时连接以 H3_FRAME_UNEXPECTED 失败。

- [x] **Q10（低，JLS）ClientHello 为固定自建形态**
  - 位置：`QUICJLSHandshake.swift`（构造段）
  - 问题：手写 TLS 1.3 客户端仅提供 TLS_AES_128_GCM_SHA256 + X25519、无 HelloRetryRequest（明确报错）、无 ECH；上游 jls-tls 基于 utls 可选多指纹与多 cipher。服务端按 fakeRandom 认证、不依赖指纹形态，故互通无碍，仅伪装相似度低于上游（固定形态易被主动探测识别）。
  - 依据：`metacubex/jls-tls` 的 utls parrot 指纹协商；fakeRandom/binder/CertificateVerify/Finished 校验链本身已逐项核对一致（含禁用后缀再生逻辑）。
  - 修复：如需提升伪装度，引入指纹模板参数化（cipher/group 列表可配）；功能上不阻塞。
  - 验证：不同指纹参数下与 jls 服务端握手成功且 fakeRandom 校验路径不变。

- [x] **QUIC-1（低）BBR 为简化实现**
  - 位置：`QUICCongestionControl.swift:358` 起
  - 问题：原为样本窗带宽估计而非 delivery-rate 采样（已改，见修复）；MSS 固定 1200；BBRv1 参数（2.885/0.347/2.0/探测增益序列/ProbeRTT 10s·200ms）一致，线兼容，仅拥塞行为特性不同。附带：`idleTimeout` 广告默认 30s（`QUICConnection.swift:142`）与 HY2 上游一致、与 quic-go 库默认 0 不同，属应用层选择，记录备查。
  - 依据：quic-go `internal/congestion` 的 BBR 实现与默认配置（库默认 MaxIdleTimeout=0，`internal/protocol/params.go:82` 为 30s 库默认连接参数）。
  - 修复（已落地）：发送记录补投递快照、ACK 按 Linux/BBR draft 等价式算 delivery-rate 样本喂 BBR 窗口（样本桶聚合与 minRTT 同形态），增益与 ProbeRTT 参数不变。
  - 验证：标准带宽延迟积场景下吞吐与 quic-go 对端互通时的表现差异在可接受范围。
