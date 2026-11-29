# 项目状态快照

> 2026-11-18：mihomo/Go 回退已移除，TrustTunnel 已原生（H2/TCP/UDP）。
> 本文部分历史段落（“仍走 Go”等）是旧状态，当前架构以 `docs/ARCHITECTURE.md`
> 与 `docs/LICENSE-AUDIT.md` 为准。

> 截至提交 `399b183`（二期改造 **9/9 全部完成**：ET5–ET9 与 P1–P4 均已合入，同源重编 `third_party/hev` + lwIP 头文件，所有工作包自检 0 失败、`FlameNE` 编译链接通过）。

> **范围排除（2026-11-23，用户明确）**：Windows 旧 Go CLI、iOS/tvOS 端口
> 不在本轮审查修复范围内，不再投入（iOS/tvOS 仅保留在计划中）；本文/README
> 里的 Windows 说明仅作历史发行物记录。
> 详细的技术计划、可行性边界与坑见 [NATIVE-PROXY.md](NATIVE-PROXY.md)，本文只做状态汇总。

---

## 一、当前目标

构建合并型 VPN 客户端（SDP + WireGuard + Tailscale + mihomo 流式代理跑在同一个
`NEPacketTunnelProvider` 里）。

当前阶段：**尽量用原生 Swift 实现替代 mihomo，以此摆脱 GPLv3**，同时

- 协议不精简（mihomo 的 28 种类型都要继续可用）
- 用户体验不降级

---

## 二、必须遵守的约束

| 约束 | 说明 |
|---|---|
| NE 是主体，UI 只负责展示 | 唯一能控制隧道的是 VPN 开关按钮 |
| 一切由配置文件驱动 | Clash 兼容 YAML；规则/节点/组都是用户数据，不写死 |
| 没有「引擎路由」概念 | 一切都走规则；FINAL/MATCH 必须存在 |
| 只用系统组件 | `Form(.grouped)`、系统工具栏、系统按钮；不自造颜色与材质 |
| 改动前先提交 | 工作区保持干净 |
| 远程通路不可中断 | 用户经**官方 Tailscale App** 远程；配置里 `IP-CIDR,100.64.0.0/10` 会劫持它 |
| SDP 隧道保持关闭 | **历史约束（当时）**：用户要求「不启动通道，让 Surge 接管」。此定位已废弃——当前 App 是自包含完整客户端，分流由自己完成，不再依赖 Surge |
| 新增文件要同步工程 | `SDP.xcodeproj` 是 gitignore 的生成物，**不入库也无备份**。`project.yml` 是唯一可重建的描述，但它曾与真实工程脱节（模块化重构后漏了一批文件），2026-11 已按 Xcode 的 PIFCache 校正。**改工程后必须立即验证两个 target 都能编译**，见 `ARCHITECTURE.md` |
| NE 内存预算 | 2026-11-30 实测：macOS 空载 **30MB**、带流量 39MB（footprint，启动峰值 39MB）。11 万条 RULE-SET 在下载/刷新时预处理成落盘索引（`<缓存>.txt.idx`），扩展只读索引，规则部分约 2MB；GeoLite2 两份库改文件映射。WG 满载 soak 需重测；iOS packet tunnel 上限约 50MiB，当前体积/峰值不能直接移植（15MiB 是 app proxy / DNS proxy 的限制，不适用） |

---

## 三、当前代码 / 环境的实际状态

| 项 | 状态 |
|---|---|
| 最新提交 | `399b183`（+ 文档更新提交） |
| App 进程 | 运行中 |
| SDP 隧道 | **Disconnected**（有意的） |
| 系统 DNS | 被 Tailscale / Surge 占用（`resolver #1 = 100.100.100.100`，域名解析到 `198.18.x.x`） |
| 远端测试机 | `ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa`（Debian 12 / 12 核 / 公网 `199.21.175.97`）；见 `docs/TEST-ENV.md` |
| 工作区 | 干净 |

---

## 四、已经完成的修改

| 提交 | 内容 |
|---|---|
| `399b183` | P3 零回环 lwIP 原生 raw TCP 桥接（`ne/lwip_bridge.h`/`.c` 单线程串行 raw API + `tcp_bind(pcb, NULL, 0)` 透明监听 + 250ms `tcp_tmr()`、`LwIPTCPStream` + `LwIPDirectBridge` + `ProxyStreamRelay` 直连、5-tuple 精确上下文、默认 `tcpStack="hev"` 灰度且进程级严格互斥、同步登记 `pbxproj` `-fno-modules` 与 `project.yml`）（`run-lwip-direct-selftest.sh` **29/29 PASS, 0 FAIL**，含 IPv4/IPv6 握手、10 MiB 双向 FNV-1a 校验、186 次 `tcp_sndbuf` 背压恢复、双向 FIN/RST、500 并发零泄漏；`FlameNE` 编译链接通过） |
| `f4b0373` | 同源重编 `third_party/hev/lib/*`（`hev-socks5-tunnel d8a32b2` / `lwip 8115cd6`）并补齐 `third_party/hev/include/` 配套 lwIP 头文件与 `lwipopts.h`（解除 P3 阻塞） |
| `5ddbd76` | ET9（完结）官方 v2.6.4 `TcpHolePunchRpc/ExchangeMappedAddr`（method 1、`TcpHolePunchRequest`/`TcpHolePunchResponse`、`SO_REUSEADDR`+`SO_REUSEPORT` TCP 同时打开、`peerID` 角色判定、`disableTCPHolePunching` 开关，接入 `ETWireEngine.attemptP2P`）（`EasyTierCoreUnitTest` 新增 5 项 ET9 TCP 打洞断言全过、`FlameNE` 编译通过；宿主机前序全量自检 `7/7` + `75/75` + `21/21` + `15/15` + `42/42` + `21/21` 与双 Target 签名 `xcodebuild` 均 0 失败通过） |
| `99cc310` | ET9（端口映射）UPnP IGD (SSDP/SOAP) + NAT-PMP (RFC 6886) 自动端口映射与 30 分钟续期，写入 `ETWireEngine.configuredMappedListeners`（`EasyTierCoreUnitTest` 新增 11 项 ET9 断言全过、`FlameNE` 编译通过） |
| `93287c9` | P4 Clash 兼容外部控制 API（`ExternalController.swift` REST + RFC 6455 WebSocket、Bearer/token 鉴权、非回环无 secret 强制回退回环、CORS、`/version`/`/configs`/`/proxies`/`/rules`/`/connections`/`/traffic`/`/logs`，同步登记 `pbxproj` 与 `project.yml`）（`ExternalControllerSelfTest` 21/21 PASS、`FlameNE` 编译通过、`SDP` Swift 编译 0 错） |
| `8a4a9ab` | P2 可选 IPv6 Fake-IP（`fake-ip6`，`fdfe:dcba:9876::/64`，`fakeIPv6` 默认 `false`，合成 AAAA 不入 `DNSResponseCache`，补齐 `DnsMessage.rewriteAAAARecord`、`FakeIPPool` 65,536 O(1) LRU、TUN IPv6 路由与 `PacketDispatcher`/`StreamProxyEngine` 规范化 IPv6 hint）（`DNSCacheSelfTest` 42/42 PASS、`FlameNE` 编译通过） |
| `76ff127` | ET8 EasyTier Secure Mode 补齐：Noise_XX 直连握手接入 `ETSecureSessionStore` Join/Sync/Create、30s 空闲非直连 relay session 清理、`trustedPeerPublicKeys` 公钥 Pin 与无 secret SharedNode/Credential 模式，修复 `SealedBox.ciphertext` 非零 `startIndex` 切片崩溃（`EasyTierCoreUnitTest` 新增 6 项 ET8 断言全过、`FlameNE` 编译通过） |
| `1ba9f45` | P1 `FakeIPPool` O(1) 双向链表 LRU 淘汰（满池最多向前扫描 64 步跳过活跃流 IP、热路径锁内零 `Date()`、`fakeip.json` 向后兼容 `lastUsed`、`DnsProxy.metrics()` 暴露 `fakeIPEvictions`）（`DNSCacheSelfTest` 25/25 PASS、`FlameNE` 编译通过） |
| `90d436b` | ET7 EasyTier P2P `DirectConnector` 补 `quic://` 直连拨号，候选排序 `udp > quic > wg > tcp > wss`（`EasyTierCoreUnitTest` 新增 3 项 ET7 断言全过、`FlameNE` 编译通过） |
| `3e179e8` | ET6 EasyTier KCP 代理源侧 TCP 栈补 RFC 7323 Window Scale（SYN 解析 WScale、SYN-ACK 协商回复且 SYN/SYN-ACK 本身窗口不缩放、客户端支持时 1 MiB 接收窗与 `UInt32 appWindow` 突破 64 KB）（`EasyTierKCPUnitTest` 21/21 + `EasyTierKCPProxySelfTest` 6 项新增 ET6 断言全过、`FlameNE` 编译通过） |
| `1a14551` | ET5 L3 引擎接入 W2 切网/唤醒统一复位：`TunnelEngine` 本体声明 `resetForNetworkChange()`、`MergedProvider.resetNetworkState` 遍历所有 L3 引擎、`ETWireEngine` 清空旧链路/NAT/P2P 退避并立刻重拨（`NetworkResetSelfTest` 7/7 + `EasyTierCoreUnitTest` 5 项新增 ET5 断言全过、`FlameNE` 编译通过） |
| `8343214` | W8 策略组补齐：url-test tolerance/failing、select 切换断开旧连接、lazy/interval 组级去重健康检查与回调式 16 并发探测（`PolicyGroupSelfTest` 9/9 + `SmartGroupSelfTest` 33/33 PASS；macOS VM 实测 `disconnectOnPolicyChange=true` 切换立即断旧流、`false` 保持原流存活） |
| `a1bb1ae` | W2 网络切换与休眠/唤醒统一复位：`sleep`/`wake`/`NWPathMonitor` 2s 去抖复位代理中继、UDP 流、全部拨号器连接池及 DNS 池（`NetworkResetSelfTest` 6/6 PASS；`state.json` 已暴露 `networkReset` 指标） |
| `28b9439` | W4 DNS 响应缓存（4096 O(1) LRU + serve-stale + singleflight）、DoH 长连接（HTTP/2 + HTTP/1.1 keep-alive 降级）、DoQ 复用与全异步上游查询（`DNSCacheSelfTest` 15/15 PASS；macOS VM 实测 `dig` 首查 21ms → 缓存 0ms、`dohReuseCount=25`、`inflightMerged=9`、`cacheHits=19`） |
| `fd03f35` | W6 内部 SOCKS5 握手非阻塞化（`DispatchSourceRead` + `DispatchSourceTimer`，支持流水线与 200 并发，零阻塞 GCD 线程）（`InternalSocksHandshakeSelfTest` 6/6 PASS；macOS VM 600 并发期间 `FlameNE` 仅 19 线程） |
| `61a14ce` | W5 TCP 并发上限 macOS 提至 1024（`SOMAXCONN`）与空闲 ≥10s 代理连接压力驱逐，修复 `releaseStream` 槽位生命周期（`TCPEvictionSelfTest` 13/13 PASS；macOS VM 实测 600/600 建连成功、RSS 71.6 MB，超 1024 触发 `evictedTcp=9`） |
| `7655e58` | W3 UDP Endpoint-Independent NAT（Full Cone）+ 512 LRU `peerMap` + `startReceiving` 推送式回程（覆盖 DIRECT/SS/Trojan/HY2/HY1/TUIC/SOCKS5/VLESS XUDP）（`HY2UDPFlowSelfTest` 34/34 + `TrojanUDPFrameSelfTest` 21/21 PASS；macOS VM 实测 DIRECT STUN 双服务器同映射端口 `9120`，SOCKS5 代理双目标复用 1 个 `UDP ASSOCIATE`） |
| `2d8764f` | W7 UDP 分级空闲超时（DNS/NTP 10s、QUIC/443 120s、默认 60s，10s 扫描）（`UDPTimeoutSelfTest` 10/10 PASS） |
| `0af6a04` | W1 UDP 流异步建立（`PendingUDPFlow` 16 包 / 64 KiB 缓冲 + `udpSetupQueue`，消除 TUN `pump` 阻塞）（`UDPPendingSelfTest` 7/7 PASS） |
| `a04a2ad` | lite/full Release 最新重建（含 EasyTier UDP/Snell v6） |
| `b91be87` | lite Developer ID 签名并安装；公证受 ASC 团队协议阻塞 |
| `8c3f637` | TUIC v5 UDP native datagram（代码 + 自检；QUIC 待 Surge off 验证） |
| `b71c928` | EasyTier 真实 UDP 修复（isComplete）双向会话/包 8/8 |
| `70df9b1` | Snell v6 unshaped（v4 记录层，padding=0）；HTTP 200 PASS |
| `c338f38` | RouteTable/IPPrefix 自检 23 项（最长前缀/IHL 端口/stream policy） |
| `52ddc19` | GPL-free lite Release App（NE 53MB / 0 mihomo）+ 发行/真机验证清单 |
| `cbb9154` | HY2 端口跳跃（udphop）；VPS range 服务端 + baidu 200 PASS |
| `05b4d67` | 许可证审计；lite 0 个 mihomo 包，full 119；NOTICE/许可补齐 |
| `f2b3142` | Snell 帧/版本单测；obfs 配置明确拒绝并回退 |
| `5f14ab3` | Snell v1–v3（shadowaead）+ v4；四种版本 Go 都拿到 HTTP 200 |
| `d30c9a1` | Snell v4 自写 Go 实现 + 引擎/菜单；Go/Swift 都拿到 HTTP 200 |
| `28430e5` | Shadowsocks 2022 UDP（SIP022，AES 单 PSK）；sing-box 端到端 PASS |
| `f8b1111` | Hysteria2 Gecko 混淆（本机 204 PASS） |
| `756a0ae` | Shadowsocks 经典 AEAD UDP（SIP004）；sing-box 端到端 PASS |
| `0d25113` | VLESS REALITY UDP（Xray Network_UDP）+ 引擎接入；DNS E2E PASS |
| `47cc858` | 修正 UDP flow/native probe/bench 编译路径 |
| `de204c0` | Trojan UDP associate + 通用 UDP flow；sing-box 端到端 PASS |
| `1990988` | nomihomo lite 构建（GPL-free，framework 220MB / SDPNE 55MB） |
| `417e9cc` | Xray 最小组件集；订阅所有节点类型均走原生（TCP） |
| `b122b33` | VLESS REALITY + Vision 原生 Go（Xray-core MPL）；本地 E2E |
| `cddb84e` | HY2 up/down 带宽（Brutal）+ 单测；REALITY 列为下一优先级 |
| `8cc16ee` | HY2 UDP Swift 端到端自检（Go 桥 + flow + UDP echo） |
| `85282eb` | HY2 engine UDP：5-tuple → HyUDPConn、响应回注、60s 清扫 |
| `cb71f40` | HY2 UDP 桥（QUIC datagram）+ 本机 echo 验证 |
| `cb79569` | 原生延迟探测运行时自检（本地 SOCKS5，实测 9.7ms） |
| `6d3be95` | 原生类型不再创建 mihomo 实例；延迟探测走原生 |
| `a3865f6` | Hysteria2 原生 TCP（官方 MIT Go 库）+ Salamander；引擎/菜单接入 |
| `12e450c` | 传输库打包 SDPTransport.xcframework；Swift import 探针 + NE 链接通过 |
| `a67f756` | BoringSSL+ngtcp2+nghttp3+nghttp2 静态库构建 spike（探针跑通） |
| `d70b959` | EasyTier 保留占位 peer 修复；in-memory 连续 3 次 8/8 |
| `19e4f0d` | ZeroTierEngine mock transport 自检（23 项） |
| `f94e405` | EasyTier：保留 UDPTransport 修复，回滚不稳定的 PeerManager 握手改动 |
| `e1e3ba2` | EasyTier 真实 UDP 探测 + 传输修复（WIP：peer 可见，session 未建立） |
| `413a7f3` | EasyTier Swift 内核自检（两个本地 MeshEngine 互发 IPv4/IPv6，8/8） |
| `01d1fe8` | EasyTier 改用 Spotier 的 MIT 纯 Swift 内核 + EasyTierEngine（不再链接 LGPL） |
| `92e5a51` | ZeroTier 并入 Tsbridge framework + ZeroTierEngine（动态 managed routes） |
| `bb7dcf3` | ZeroTier Go 桥（MPL-2.0 zerotier-go + iplink）+ Swift runtime |
| `8db841e` | 原生 ShadowsocksR（origin/plain + aes-128/192/256-cfb） |
| `8c139c3` | 原生 TUIC v5（QUIC TCP、连接复用、datagram 心跳） |
| `d86e3bf` | AnyTLS 会话池改为 init 时创建（lazy 不是线程安全的） |
| `7649847` | AnyTLS 会话复用（一条 TLS 多流、空闲 60s 回收） |
| `e8664f2` | gRPC 传输层（HTTP/2 + protobuf Hunk）；三个协议支持 `network: grpc` |
| `5ff307e` | SS2022 多用户（SIP023 EIH）+ 共享 AES-ECB |
| `a5c04a8` | WebSocket 传输层；trojan/vless/vmess 支持 `network: ws` |
| `8944d1a` | 原生 VMess（AEAD 头；auto/aes-128-gcm/chacha20-poly1305/none） |
| `d9b697d` | 原生 VLESS（TCP / TLS）；能力检查支持嵌套选项（reality/ws/grpc 走 Go） |
| `94b440f` | 原生 Shadowsocks 2022（单用户）+ BLAKE3（官方向量校验） |
| `9be0473` | 原生 Shadowsocks 经典 AEAD（3 种 cipher）；`ENODATA` 按对端关闭处理 |
| `b4a58bf` | 原生 HTTP/HTTPS、Trojan、AnyTLS + 真实节点探针；节点级能力检查（trojan ws 仍走 Go） |
| `6c7c587` | 修复原生转发吞吐与半关闭；`Tools/RelayBench` + `scripts/run-relay-bench.sh` |
| `c742339` | 项目状态快照 `docs/STATUS.md` |
| `b51983f` | 迁移计划文档 `docs/NATIVE-PROXY.md` |
| `38a42a1` | 原生 SOCKS5 拨号器 + 事件驱动转发（`Dialer` 抽象、`SOCKS5Dialer`、`NativeRelay`、接入 `StreamProxyEngine`） |
| `edbcae6` | 代理页「+」菜单 + 参数表单 |
| `4d843df` | 表单按 Surge 分段（名称 / 服务器信息 / 选项），布尔项用开关 |
| `e6aaeea` | 只排除 mihomo 里重复的 tailscale 出站（`no_tailscale`） |
| `95a7c3c` | 删除未被链接的 `wgbridge` 死模块 |
| `a3851ef` | AmneziaWG + WARP reserved 做进**真正生效**的 tsbridge |
| `5ae2bdc` | WireGuard 多 peer + PresharedKey |
| `6f34082` | 清理写死的 SDP/WG/TS（默认配置清空、概览卡片按配置生成、日志标签取节点名、扩展不再强制 `features`） |
| `c0ff503` | 配置列表一行拆成两个点击区域（圆点切换 / 其余进编辑） |

UI 侧另有：sheet 改为 macOS 默认形态（内容铺满 + 底部系统按钮）、配置列表与编辑器
改为二级页面（系统标题栏 + 返回按钮）、YAML 编辑器（行号 + 键值分色）、订阅支持
追加本地节点（`append`）。

---

## 五、已验证的结果与测试命令

| 验证项 | 结果 |
|---|---|
| 原生转发（本机回环） | 下行 ~1.1GB/s、上行 ~1.7GB/s；半关闭用例通过 |
| 原生协议（真实 WAN，200MB） | socks5 25.0 / http 25.0 / https 20.8 / trojan 27.2 / anytls 24.0 / ss 23.3 / ss2022 24.8 / vless 21.7 / vmess 25.8 MB/s |
| socks5 认证 | 正确密码通过；错误密码明确报「认证失败」 |
| ss2022（3 种 method） | 2022-aes-128/256-gcm、2022-chacha20 均打通；错误 PSK 明确失败 |
| BLAKE3 | `Tools/Blake3Check` 对官方 12 个长度 + SS2022 16/32 字节子密钥向量全过 |
| vless | 明文 / TLS 均打通；network=ws、flow=xtls-rprx-vision 被拒绝 |
| vmess | auto/chacha20/none 三种 security 都打通（明文 + TLS）；aes-128-cfb、alterId>0 被拒绝 |
| ws 传输 | vmess / vless / trojan 的 ws 与 wss 全部打通；错误 path 明确报 404；200MB：vless wss 27.2、trojan wss 20.4、vmess wss 19.4 MB/s |
| ss2022 多用户 | `iPSK:uPSK1` / `iPSK:uPSK2` 均通过；只给 uPSK 或反序被拒绝；单用户回归通过 |
| gRPC 传输 | vmess / vless / trojan 的 gRPC（明文 + TLS、自定义 service）全部通过；200MB：vless 18.9、vmess 18.6、trojan 18.2 MB/s |
| AnyTLS 复用 | 同一会话连续 4 次连接：首条 73ms、后续 0.1–2ms；服务端 1 TLS + 4 流；6 条并发全部成功 |
| TUIC v5 | 200MB 8.5 MB/s（同路径 sing-box 客户端 7.9）；同一 QUIC 连接连续 4 条 TCP 流、4 条并发共用一条；supports 六种组合全对 |
| TUIC 关键坑 | 不开 `maxDatagramFrameSize` 时服务端心跳失败，长下载在 ~80MB 报 `NWError 57`；开启后稳定 |
| SSR | 自写测试服务器先由 mihomo 的 ssr 出站拉通（200 OK），再由原生客户端拉通；50MB 回环 554 MB/s；aes-128/192/256-cfb 各测一次 |
| SSR supports | tls obfs / auth_aes128_md5 / chacha / aes-128 / 默认值六种组合全部符合预期 |
| ZeroTier 桥 | `go test` 在 ad-hoc 网络 `ff00160050000000` 拿到 `fcaf:...` 地址；Stop 解除 ReadOutboundPacket 阻塞 |
| ZeroTier 引擎 | 并入 Tsbridge（两个 Go 静态库会重复 _crosscall2 等符号）；SDPNE / SDP 构建通过；managed routes 变化时 dispatcher.refreshRoutes 重建路由表 |
| ZeroTier 端到端 | 本地 controller 网络 `2ae5666725a1b2c3`（10.147.17.0/24）：两个 tsbridge 节点拿到 .121/.152，授权后双向 UDP ping/echo 通过 Go 桥 |
| ZeroTier 引擎自检 | mock transport：managed IPv4/路由去重/MTU/DNS/动态路由/start 透传/deliver/stop，23 项全过 |
| VLESS REALITY | `tsbridge/xray.go`（Xray-core MPL）；懒启动；最小组件集；本地 Xray 26.11.9 REALITY+Vision 服务端，Swift E2E 拿到 `HTTP/1.1 301`；SDPNE/SDP 构建通过 |
| 订阅覆盖 | vless 60（REALITY→Xray）、trojan 58、hysteria2 35、anytls 7、ss 2 全部走原生（TCP）；mihomo 仅为未迁移长尾保留 |
| GPL-free lite | `nomihomo` 构建：mihomo 不进入二进制；framework 220MB / SDPNE 55MB（full 347MB / 86.6MB）；REALITY E2E 通过；SDPNE/SDP 构建通过 |
| Trojan UDP | 通用 `UDPFlow` + `udpTransport`；Trojan UDP associate；帧自检 16/16；本机 sing-box + UDP echo 端到端 PASS |
| VLESS REALITY UDP | `XrayUDPDial`（core.Dial Network_UDP）+ `GoXrayUDPTransport`；本机 Xray REALITY+Vision 服务端，DNS 查询 61 字节响应 PASS；订阅 vless 60 节点 TCP+UDP |
| SS UDP | 经典 AEAD SIP004；本机 sing-box SS（aes-128-gcm）+ UDP echo，Swift `pong:hello-ss-udp` PASS；订阅 ss 2 节点 TCP+UDP（2022 UDP 未接） |
| HY2 Gecko | 原生 SwiftQUIC：`obfs=gecko` + 可选 min/max（包连接层 codec）；本机 hysteria2 2.14.0 gecko 服务端，TCP 1MB + UDP 回显 PASS |
| HY2 端口跳跃 | 原生：`ports` + `hop-interval`（≥5，默认 30），定时换本地 UDP 端口 + ngtcp2 连接迁移；本机 UDP NAT 端口段，跨两次跳跃后同一 QUIC 连接再拨 PASS |
| SS2022 UDP | SIP022：AES-ECB 头 + BLAKE3 会话子密钥 + AEAD；本机 sing-box SS2022 + UDP echo，`pong:hello-ss2022-udp` PASS（AES 单 PSK） |
| Snell v1–v5 | **原生 Swift**（`SnellCrypto.swift` + `SnellDialer.swift`）：v1 ChaCha20 / v2–v5 AES-128-GCM、Argon2id 与 Go 向量一致；本机 open-snell（v1/v2/v3）+ opensnell（v4/v5）各跑 64B + 1MB 回显 |
| Snell 边界 | v1–v3 http/tls obfs、v6 default/unsafe-raw、UDP-over-TCP 明确报错/不声称支持；v6 psk 长度 12–255 |
| Snell v6 | `version=6, mode=unshaped` 复用 v4 记录层（padding=0， 载荷上限 0xffff，PSK 12–255）；本机 mihomo v1.19.34 v6 unshaped + 1MB 回显 PASS；官方 Surge v6 未验证（闭源） |
| 许可证审计 | `docs/LICENSE-AUDIT.md` + `scripts/audit-licenses.sh`；full mihomo 119 包 / lite 0 包；strings full 44,024 / lite 0；许可证/NOTICE 齐全 |
| lite Release App | `scripts/build-app-lite.sh`：SDP 2.9MB / SDPNE 53MB / mihomo strings 0；full Release SDPNE 84MB / 8707；`docs/SHIPPING.md` 验证清单 |
| lite 重新构建 | 2026-11-15 用最新代码重建：含 EasyTier UDP `isComplete` 修复、Snell v6 unshaped；framework 构建后恢复 full 348MB |
| lite 签名/安装 | Developer ID Application（KLU8GF65GP）+ hardened runtime 签名；已安装 `/Applications/SDP.app`（53MB NE / 0 mihomo），旧版备份；公证被 App Store Connect 团队协议阻塞，待 Account Holder 接受 |
| 路由表自检 | `scripts/run-route-table-selftest.sh`：mask/前缀、最长前缀、/0、/32、stream policy、TCP/UDP/带选项端口 23 项全过 |
| NE 能力/签名 | **发现**：Developer ID profile 的 NE entitlement 是 `packet-tunnel-provider-systemextension`，appex 需要 `packet-tunnel-provider`；`neagent` Provider validation failed。Development 构建的 profile 正确，old app 起隧道 OK。修复需 ASC 协议生效后改 App ID 能力/profile |
| directRoutes | `MergedProvider` 之前只消费 skipProxy，界面 directRoutes 被忽略；已修（初始+热更新都并入 excludedRoutes） |
| lite Tailscale | lite 从 `no_tailscale,nomihomo` 改为 `nomihomo`：App features 里有 ts，lite 不能砍 Tailscale；仍无 mihomo |
| 传输库 spike | macOS arm64 静态库：BoringSSL 0.20261105.0、ngtcp2 1.26.0、nghttp3 1.19.0、nghttp2 1.71.0；C/Swift 探针均跑通 |
| 传输库打包 | `Vendor/SDPTransport.xcframework`（static framework）+ Swift `import SDPTransport`；SDPNE 链接 `-framework SDPTransport` 构建通过 |
| Hysteria2 | **原生 SwiftQUIC**（`Hysteria2SwiftClient.swift`；obfs 复用 `HysteriaQUICC.mm` 的 HQObfsCodec）；本机 hysteria 2.14.0：plain/salamander/gecko/gecko+端口跳跃，TCP 小包 + 1MB + UDP，跨跳跃点后同一 QUIC 连接再拨仍通；上行 Brutal（SwiftQUIC），下行经 Hysteria-CC-RX 由服务端 Brutal 发送 |
| Hysteria v1 | **原生 SwiftQUIC**（`Hysteria1SwiftClient.swift`）；本机 app/v1.3.5 服务端验证 plain/XPlus/wechat（无/+obfs）、TCP 1MB + UDP、端口跳跃（8s 一跳，跳后同连接再拨 1MB，服务端可见源端口变化且只有一次 Client connected）；faketcp 官方 macOS 构建不存在，配置明确报错；`HysteriaQUICC.mm` 只剩 obfs codec，`ne/Proxy` 的 ngtcp2 引用清零 |
| SSH | `ne/Proxy/SSHClient.mm`（libssh2 1.11.1，BSD-3-Clause，静态编译）；本机 OpenSSH sshd 非 root 实例验证私钥认证（含 passphrase）、direct-tcpip 1MB 回显 + 半关闭、host-key pin 正/负向；密码认证代码已接但本机未验证 |
| MASQUE h2 | Swift HTTP/2 客户端（`HTTP2Client.swift`）的 CONNECT-IP；hyper-h2 自检服务端验证 ALPN h2 / cf-connect-ip / 地址路由 / IP capsule 回显 / MASQUEEngine L3 |
| 原生类型去 mihomo | `StreamProxyEngine.register` 优先原生，支持的类型不再创建 mihomo 实例；延迟探测走 `DialerRegistry.probe`（5s 超时）；SDPNE/SDP 构建通过 |
| 原生延迟运行时 | `./scripts/run-native-probe-selftest.sh`：本地 SOCKS5 服务端 + mock 目标，注册 SOCKS5 后 probe 实测约 9.7ms（PASS） |
| HY2 UDP | 原生 `Hysteria2SwiftUDPSession`（QUIC DATAGRAM + udpMessage 分片/重组）；本机 HY2 + UDP echo 实测 `hello-udp` 回显 |
| HY2 engine UDP | `StreamProxyEngine.deliver` 按 5-tuple 建 `UDPFlow`（每 flow 一个原生 `Hysteria2SwiftUDPSession`），响应回注 IPv4/UDP + 校验和，60s 清扫；纯 flow 自检 9/9 |
| HY2 UDP Swift E2E | `Tools/HysteriaNativeSelfTest.swift`：本机 hysteria2 + UDP echo，原生 transport 回显 PASS |
| HY2 带宽 | `up`/`down`（Mbps / 官方单位）→ 原生客户端；下行写 `Hysteria-CC-RX`，服务端按 Brutal 发送（本机 100 Mbps 服务端 1MB PASS）；上行 SwiftQUIC Brutal |
| EasyTier 引擎 | 纯 Swift 内核（MIT）编入 SDPNE，EasyTierEngine 接入单 utun；SDPNE / SDP 构建通过 |
| EasyTier 内核自检 | 两个本地 MeshEngine（in-memory transport）：握手/双向会话/IPv4/IPv6 加密包/running_info 共 8 项全过 |
| EasyTier 真实 UDP | 双向会话/peer/路由/IPv4 包 8/8（UDPTransport 改为 POSIX socket） |
| EasyTier 客户端能力 | NAT 类型探测（7 类，本机 STUN/NAT 模拟器验证）/ 打洞（退避重试、直连提升、停中继仍通）/ 多跳中继 / advertised-routes 与子网代理 / 出口节点 / MagicDNS（A/AAAA/PTR/SOA/多 zone，dig 验证）/ UDP+TCP+WS 多传输 → `run-easytier-client-suite.sh` 21/21、`run-easytier-core-unit.sh` 27/27 |
| EasyTier 未覆盖 | 官方 v2.6.4 wire（TCP/UDP/WS/QUIC/WG 传输、握手、OSPF、中继、secure mode、P2P 打洞、KCP 代理）已互通并本机实测（`docs/EASYTIER-WIRE.md`）；子网代理 NAT、出口节点、faketcp、IPv6 打洞待实现；真实 WAN/双设备待验证 |
| 最终矩阵 | 19 条链路（socks5 / ss / ss2022 单+多 / trojan tls+wss+grpc / vless plain+tls+ws+wss+grpc / vmess plain+tls+ws+wss+grpc+自定义 service）全过 |
| 菜单与实现一致性 | `catalogMismatch()` 通过（11 个菜单类型、允许 `socks`/`shadowsocks`/`shadowsocksr` 别名） |
| SDPNE / SDP 构建 | `BUILD SUCCEEDED`（Debug，`CODE_SIGNING_ALLOWED=NO`） |
| 订阅拉取 | 成功，33092 字节完整配置 |
| WG 多 peer 解析 | `WG2[wireguard]{peersx2}`；序列化往返 `2→2` |
| WG（metacubex + amnezia）真实握手 | `握手有效`，`ping 10.0.0.2` 2/2，48ms |
| WARP reserved | 日志 `reserved bind 已启用: 12,34,56`，对标准服务端握手失败（预期，证明字节被改写） |
| 配置驱动卡片 | 删掉配置里的 TS 节点后，Tailscale 卡片消失 |
| 崩溃修复 | `EnvironmentObject` 闪退后无新增崩溃报告 |
| 内存 | 扩展 RSS 47.2MB（1 节点）/ 51.0MB（101 节点） |

```bash
# 只更新 UI，不碰隧道
SKIP_BUILD=1 ./scripts/deploy-ui.sh

# 原生转发基准（不经 NE）
./scripts/run-relay-bench.sh --size 128

# 真实节点协议验证（不经 NE）
./scripts/run-proxy-probe.sh --type trojan --server 1.2.3.4 --port 443 \
  --password xxx --sni a.example.com --skip-cert-verify true \
  --url http://www.gstatic.com/generate_204

# 真实隧道测试（先写临时配置，不含 100.64/10）
scutil --nc stop "SDP 2"
scutil --nc start "SDP 2"
netstat -rn | grep "^100.64"        # 必须仍是 Tailscale 的 utun

# 需要外部服务端 / 多个可达地址 / 真实 WAN 时，用远端 Linux 测试机
# 细节见 docs/TEST-ENV.md
ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa
```

---

## 六、失败过的方案及原因

| 方案 | 为什么不行 |
|---|---|
| 手绘 sheet 标题栏 / 玻璃圆按钮 | macOS 的 sheet **没有标题栏**；`.glass` 固定圆角矩形，`.buttonBorderShape(.circle)` 不生效 |
| `.ultraThinMaterial` / `NSVisualEffectView` / 渐变「模拟」滚动遮罩 | 在白色 sheet 里模糊出来还是白；且用户明确拒绝模拟实现 |
| 改 `wgbridge/` 模块 | 它**根本没被链接**——真正生效的是 tsbridge，白跑一轮 |
| 改用独立窗口做编辑器 | 能拿到真标题栏，但改变了交互形态，用户选择留在主窗口二级页面 |
| WireGuardKit | 扫 fd 找真 utun（`WireGuardAdapter.swift:62`），与内存 tun 架构冲突；无 Amnezia；wireguard-go 是 2023 版 |
| 选择性调用 mihomo 构造函数减体积 | 与「协议不精简」冲突；且最终 App 只有 61MB，体积不是问题 |
| 引入 Anywhere 源码 | GPLv3，会让整个项目开源 |
| 用裸 socket 重写转发 | 转发层已 ~1GB/s，远高于线路；TLS 又必须用系统实现 |
| 拿旧数字（128KB/s）定优先级 | 旧数字测于「重新泵 fd」补丁之前；修好后从未复测，导致误判为转发层天花板 |

---

## 七、尚未解决的问题

| # | 问题 | 严重度 |
|---|---|---|
| 1 | mihomo 仍是 GPLv3 且被静态链接 | 🟠 分发前必须解决 |
| 2 | vless 的 `flow: xtls-rprx-vision` 与 REALITY 没有原生实现（走 Go） | 🟡 已决策留 Go |
| 3 | vmess 的 `alterId > 0`（旧头）与 `aes-128-cfb`（旧加密）未实现（走 Go） | 🟡 |
| 4 | Hysteria2 已原生（QUIC + HTTP/3 认证 + TCP/UDP + gecko + 端口跳跃）；Brutal 发送端未实现，上行 BBR v2 | 🟢 本地完成 |
| 5 | TUIC 的 UDP（Packet/datagram）与 `sni != server` 节点走 Go（TCP 已原生） | 🟡 部分原生 |
| 6 | `ne-config.json` 的运行时配置仍覆盖配置文件字段（两套来源） | 🟡 未动 |
| 7 | ZeroTier Go 桥已用真实 controller 网络验证端到端；SDPNE 的 ZeroTierEngine 路由/状态 UI 仍需在 App 内验证 | 🟡 部分验证 |
| 8 | SSR 的 auth_* / obfs_* 组合（auth_aes128_md5、tls1.2_ticket_auth 等）走 Go | 🟡 部分原生 |
| 9 | EasyTier 改用 MIT Swift 内核（Spotier）；NAT 探测/打洞/中继/宣告路由/MagicDNS/多传输本机验证 21/21；WAN/双设备/状态 UI 待补 | 🟢 客户端能力完成（本机） |
| 10 | 长尾协议：snell / mieru / sudoku / shadowquic / openvpn / ssh / hysteria v1 已原生；masque 的 L4 CONNECT + CONNECT-UDP + CONNECT-IP L3（HTTP/3 与 HTTP/2）已原生（真实 WARP 端点未实测） | 🟢 本地完成 |
| 11 | 审计中 509 个模块无 LICENSE 文件 | 🟡 随 mihomo 消失，需复检 |

---

## 八、下一步

1. **VLESS REALITY + xtls-rprx-vision**（订阅里绝大多数 vless 节点，目前仍走 mihomo；最高优先级）
2. App 内真实隧道的 HY2 UDP 端到端验证；gecko/端口跳跃
2. 传输库 C 栈接 REALITY / MASQUE（TUIC UDP 其次）
2. EasyTier 真实 WAN/双设备端到端 + 状态 UI（本机多进程与 NAT 模拟器已通过）
2. 用真实 ZeroTier 网络验证端到端（controller/network ID），补状态 UI/DNS
3. SSR 的 auth_* / obfs_* 组合（auth_aes128_md5、tls1.2_ticket_auth 等）
4. 长尾协议：真实 WARP 端点验证（snell / mieru / sudoku / shadowquic / openvpn / ssh / hysteria v1 / masque 均已原生）
5. **删除 mihomo 是最后一步**：必须等上面全部原生实现或明确留 Go，否则会砍掉
   HY2 / REALITY / TUIC UDP / SSR auth 组合 / 长尾协议，违反「协议不精简」。
   届时重跑许可审计。

---

## 九、需要重新读取的文件

| 文件 | 为什么 |
|---|---|
| `docs/NATIVE-PROXY.md` | 迁移计划、可行性边界、坑、已否决方案 |
| `ne/Proxy/Dialer.swift` | `ProxyDialer` / `ProxyStream` 协议、注册表、`catalogMismatch()`、`supports(config:)` |
| `ne/Proxy/ProxyTransport.swift` | TLS 参数、建链、读辅助、`NWConnectionStream` |
| `ne/Proxy/SOCKS5Dialer.swift` | 第一个实现，后续协议照此形状 |
| `ne/Proxy/HTTPProxyDialer.swift`、`TrojanDialer.swift`、`AnyTLSDialer.swift`、`ShadowsocksDialer.swift`、`Shadowsocks2022.swift`、`VLESSDialer.swift` | 已迁移的协议 |
| `ne/Proxy/Blake3.swift`、`Tools/Blake3Check` | ss2022 的密钥派生与官方向量自检 |
| `ne/Proxy/VMessCrypto.swift` | VMess 的 KDF / AuthID / 头与数据 AEAD |
| `ne/Proxy/WebSocket.swift` | ws 握手、掩码帧、ping/pong/close |
| `ne/Proxy/GRPCTransport.swift`、`TransportLayer.swift` | gRPC（HTTP/2 + protobuf Hunk）与传输层选择 |
| `ne/Proxy/TUICDialer.swift` | TUIC v5（NetworkConnection<QUIC>、TLS exporter、连接复用） |
| `ne/Proxy/SSRDialer.swift` | SSR（EVP_BytesToKey、CFB128、origin/plain） |
| `tsbridge/zerotier.go`、`ne/ZeroTierRuntime.swift`、`ne/Merged/ZeroTierEngine.swift` | ZeroTier（MPL zerotier-go + iplink、并入 Tsbridge、动态 managed routes） |
| `Vendor/SpotierCore`、`ne/Merged/EasyTierEngine.swift` | EasyTier（MIT 纯 Swift mesh 内核，vendored 自 Spotier） |
| `ne/Proxy/NativeRelay.swift` | 转发核心（事件驱动、半关闭、背压） |
| `ne/Merged/StreamProxyEngine.swift` | 原生/Go 分流点（注册、`handleSocks`） |
| `Tools/RelayBench`、`Tools/ProxyProbe` | 两个验证工具 |
| `macapp/ProxyEditSheet.swift` | 参数表单（分段、开关、placeholder） |
| `macapp/Core/NativeProxyTypes.swift` | 「+」菜单清单，需与实现保持一致 |
| `macapp/Core/Profile.swift` | `schema(for:)` / `requiredKeys` / `booleanKeys` / `serverInfoKeys` |
| `ne/Merged/MergedProvider.swift` | `resolveNodes`、`engineConfig`（多 peer / amnezia / reserved） |
| `tsbridge/wgbridge.go`、`tsbridge/wgdevice.go` | 真正生效的 WG 引擎（amnezia device + reserved bind） |
| `scripts/deploy-ui.sh` | 只装 UI、不动隧道的部署方式 |
