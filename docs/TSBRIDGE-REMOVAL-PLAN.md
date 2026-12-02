# 原生 Swift + C/Obj-C 替换 WG / TS / ZT 与移除 `Tsbridge` 实施计划

> **目标**：将当前依赖 Go (`Vendor/Tsbridge.xcframework`) 的 **WireGuard (WG)**、**Tailscale (TS)**、**ZeroTier (ZT)** 三个三层隧道协议，全部迁回本项目统一的 **Swift + C/Obj-C** 原生技术栈，最终彻底移除 `tsbridge/` 与 `Tsbridge.xcframework`，实现 **100% 零 Go 运行时依赖**。
>
> **状态**：规划中（可按 Phase 1 → Phase 2 → Phase 3 → Phase 4 独立落地与验证）

---

## 1. 现状盘点与移除收益

### 1.1 当前 `Tsbridge.xcframework` 承载内容

当前通过 `scripts/build-tsbridge.sh`（`gomobile bind`）将三套 Go 引擎打包为单一静态 xcframework（因 Go runtime 符号冲突无法拆分）：

| 协议 | 当前 Go 依赖 | 当前 Swift 接入点 | 主要痛点 |
| :--- | :--- | :--- | :--- |
| **WireGuard** | `metacubex/amneziawg-go` v3 + `wireguard-go` + `gvisor` netstack | `ne/Proxy/WireGuard/WGEngine.swift`、`WGStreamDialer.swift`、`WGStream.swift` | 每包 cgo 跨界开销（不得不做 32 包批量拼接拷贝）、不支持 per-peer `reserved`、引入 gVisor |
| **Tailscale** | `tailscale.com/tsnet` v1.104.5 + `gvisor` | `ne/Proxy/Tailscale/TSEngine.swift`、`Tools/TSBridgeRuntime.swift` | 体积与常驻内存占比最大（Go runtime + tsnet + gVisor），NE 内存预算紧张 |
| **ZeroTier** | `metacubex/zerotier-go`（MPL-2.0）+ `iplink` | `ne/Proxy/ZeroTier/ZeroTierEngine.swift`、`ZeroTierRuntime.swift` | 绑定在同一个 Go 产物中，无法独立裁剪 |

### 1.2 项目已有可复用原生底座

本项目其余协议（Hysteria2、MASQUE、VLESS REALITY、OpenVPN、SSH、TrustTunnel、EasyTier 等）已全部原生化，可直接复用以下现成基础设施：

1. **Swift WireGuard 协议原型**：`Vendor/SpotierCore/EasyTierWire/ETWireGuard.swift` 已实现 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` 握手、BLAKE2s、TAI64N、ChaChaPoly 加解密、重放窗口与基础计时器。
2. **BoringSSL + TLS / HTTP/2**：`ne/bridge.h` 已接入 `BoringTLS`、`HTTP2TLS`、`QUICTLSBridge` 及 `nghttp2`，可直接服务 Tailscale `ts2021`（Noise-over-HTTP/2）与 DERP HTTPS Upgrade。
3. **用户态 TCP/IP 栈（lwIP）**：`project.yml` 已静态链接 `-llwip`，并有 `ne/lwip_bridge.c` / `ne/lwip_bridge.h`。扩展出多 `netif` + 主动拨号/转发接口后，可彻底替代 `gVisor` netstack。
4. **统一三层调度与分流**：`MergedProvider` + `PacketDispatcher` + `SourceRewriter` 已接管 utun、路由表、源地址改写、规则分流，原生引擎只需聚焦“裸 IP 包进/出”与协议状态机。

---

## 2. 总体架构设计（共享底座）

为避免重复造轮子，先抽离两个共享底座，再分别接入三个协议：

```text
                    ┌────────────────────────────────────────┐
                    │   MergedProvider / PacketDispatcher    │
                    └───────┬───────────────┬────────────┬───┘
                            │               │            │
                     ┌──────▼──────┐ ┌──────▼──────┐ ┌───▼──────────┐
                     │  WGEngine   │ │  TSEngine   │ │ZeroTierEngine│
                     │(含AWG/WARP) │ │(官方控制面)  │ │ (VL1/VL2+L2) │
                     └──────┬──────┘ └──────┬──────┘ └───┬──────────┘
                            │               │            │
                            │    ┌──────────▼──────────┐ │
                            │    │   TSControlClient   │ │
                            │    │ (ts2021/reg/map/DNS)│ │
                            │    └──────────┬──────────┘ │
                            │               │            │
                     ┌──────▼───────────────▼──────┐     │
                     │   NativeWGCore (Swift+C)    │     │
                     │  Noise IK / Multi-Peer /    │     │
                     │  AllowedIPs Trie / Timers   │     │
                     └──────┬───────────────┬──────┘     │
                            │               │            │
                     ┌──────▼──────┐ ┌──────▼──────┐     │
                     │UDPTransport │ │TSMagicTransp│     │
                     │(含AWG/WARP) │ │(DERP+DISCO) │     │
                     └─────────────┘ └─────────────┘     │
                                                         │
        ┌────────────────────────────────────────────────▼─────┐
        │ 共享 C/Crypto 底座：CryptoKit / BoringSSL / nghttp2   │
        │ + 轻量 C 补齐：Salsa20/12、XSalsa20-Poly1305、lwIP扩展 │
        └──────────────────────────────────────────────────────┘
```

### 关键架构约束（务必遵守）

- **单进程 lwIP 约束**：当前 `ne/lwip_bridge.h` 明确要求所有 `lwip_bridge_*` 在同一条串行队列上调用且不能与 `hev-socks5-tunnel` 冲突。后续为 `WGStreamDialer` 和 TS Exit Node/子网路由转发新增能力时，**不要重复初始化 lwIP**，而是在现有 `lwip` 实例上按需挂载独立 `struct netif`（或封装 `lwip_netstack_*` 虚拟接口），全部在同一串行队列驱动。
- **许可证红线**：全过程保持 MIT / BSD / Apache-2.0 / MPL-2.0 干净合规。**严禁引入官方 C++ `ZeroTierOne` / `libzt`（BSL 1.1）或任何 GPL 代码**。
- **接口向后兼容**：`WGEngine`、`TSEngine`、`ZeroTierEngine` 继续实现 `TunnelEngine` 协议；`TSEngine` 输出的 `status` JSON 保持与 `macapp/TSManager.swift` 的 `TSRuntimeStatus` / `TSPeer` 完全一致。

---

## 3. Phase 1：原生 WireGuard（含 AmneziaWG v3 / WARP / 流式拨号）

> **优先级最高**：既是最高频的数据面引擎，又是 Phase 2 Tailscale 的数据面底座。

### 3.1 目标文件结构

在 `ne/Proxy/WireGuard/Native/` 下新增：

| 文件 | 职责 |
| :--- | :--- |
| `WGCrypto.swift` | 复用/提炼自 `ETWireGuard.swift`：Curve25519、ChaCha20-Poly1305、BLAKE2s（含 keyed MAC16）、TAI64N、Cookie 密钥派生与验证 |
| `WGNoise.swift` | 完整 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`（支持非零 PSK）、Initiation(1) / Response(2) / CookieReply(3) / TransportData(4) 编解码 |
| `WGReplayWindow.swift` | 1024 位（或 2048 位）滑动防重放窗口（替代 `ETWireGuard` 的 64 位版本） |
| `WGRoutingTable.swift` | IPv4 / IPv6 `AllowedIPs` 基数树（Radix Trie），支持最长前缀匹配与反向路径校验（RPF） |
| `WGPeer.swift` | 单 Peer 状态机：握手队列、多会话轮换（current/previous/next）、`REKEY_AFTER_TIME`（120s）、`REJECT_AFTER_TIME`（180s）、`REKEY_TIMEOUT`（5s）、`PersistentKeepalive`、Endpoint 漫游、收发字节与 `lastHandshakeTime` 统计 |
| `WGTransport.swift` | 传输层协议抽象（`send(datagram:to:)`, `onReceive`），默认实现 `WGUDPTransport`（BSD UDP socket，支持 IPv4/IPv6 双栈、Endpoint 域名解析与重解析） |
| `WGAmneziaObfuscator.swift` | AmneziaWG v3 混淆中间件（`jc/jmin/jmax` 垃圾包、`s1..s4` 填充、`h1..h4` 报文类型区间、`i1..i5` 魔术包、`header_protection_key`、`random_trailers`、`disable_cookies`） |
| `WGReservedCodec.swift` | Cloudflare WARP `reserved` 3 字节改写（支持**按 Peer 独立配置**，解除旧 Go 桥只能全局改写的限制） |
| `NativeWGDevice.swift` | 多 Peer 设备容器：接管裸 IP 包输入/输出、按 `WGRoutingTable` 路由到对应 Peer、驱动 250ms 统一计时器 |
| `ne/lwip_dial_bridge.h/.c` | 基于现有 `-llwip` 新增客户端虚拟 `netif` + `tcp_connect` / `udp_new` 拨号接口，供 `WGStreamDialer` 替代 `tsbridge/wgdial.go`（gVisor） |

### 3.2 关键实现细节

1. **零拷贝热路径**：在 `NativeWGDevice` 中尽量使用预分配 `[UInt8]` / `UnsafeMutableRawBufferPointer` 缓冲区，避免每包多次 `Data.subdata` 分配；去掉 `WGEngine.swift` 中为摊薄 cgo 开销而引入的 32 包帧拼装/拆包逻辑（`deliverBatchPackets` / `splitFrames`），直接逐批或逐包送入 `NativeWGDevice`。
2. **WARP `reserved` 升级**：在 `WGEngine.buildPlan` 中放开 `peers[i].reserved` 校验，让多 Peer 配置可各自绑定不同的 3 字节 `reserved`。
3. **AmneziaWG v3 对齐**：复用 `WGEngine.swift` 已写好的参数校验规则，发包前依次注入 `i1..i5` 与 `jc` 个随机长度 `[jmin, jmax]` 垃圾包；按 `s1..s4` 和 `h1..h4` 改写 4 类报文头；收包时按 `h1..h4` 区间还原标准报文类型 `1..4` 并剥离 `s1..s4` 填充。
4. **`WGStreamDialer` 迁移**：在 `NativeWGDevice` 上支持附加一个本地 lwIP `netif`（分配该 WG 节点的 `localAddress` 和 `mtu`）；`WGStreamDialer.connect` 直接调用 `lwip_dial_tcp` / `lwip_dial_udp`，隧道内 DNS 解析走该 `netif` 发出的 UDP 53 查询。

### 3.3 验收标准

- [ ] 现有配置校验脚本 `scripts/run-wireguard-options-selftest.sh` 100% 通过。
- [ ] 单 Peer / 多 Peer + PSK + IPv4/IPv6 + `keepalive` 与标准 Linux `wireguard` / `wireguard-go` 互通，能正常完成 120s 密钥轮换且不断流。
- [ ] Cloudflare WARP（带 `reserved`）握手与数据转发正常。
- [ ] AmneziaWG v3 服务端握手与数据转发正常。
- [ ] `WGStreamDialer`（LocalProxyServer / MITM / `dialer-proxy` 链）通过 lwIP 正常拨通 TCP/UDP。
- [ ] 吞吐与 CPU 基准测试不低于原 `Tsbridge` 版本，无内存泄漏。

---

## 4. Phase 2：原生官方 Tailscale（核心互通 + 高级面板全量能力）

> **设计原则**：只对接官方 `controlplane.tailscale.com`（兼顾兼容可选 `controlURL` 字段），复用 Phase 1 的 `NativeWGDevice` 作为数据面；先打通 **DERP 保底 100% 互通**，再叠加 **STUN + DISCO 直连打洞**。

### 4.1 功能覆盖清单（覆盖现有面板 + 截图全部 11 项高级能力）

| 模块 | 配置项 / 能力 | 原生实现方案 |
| :--- | :--- | :--- |
| **身份与登录** | `authKey` / 交互式 SSO `authURL` / `logout` | 持久化 `MachineKey` + `NodeKey` 到 App Group `tsnet/native-state.json`；`/machine/register` 支持无 Key 拿 `AuthURL` 及带 `AuthKey` 直接激活 |
| **控制面地址** | `controlURL`（默认 `https://controlplane.tailscale.com`） | 在 `Profile.swift` 开放可选字段，默认官服 |
| **设备名** | `hostname`（支持运行期热更新） | 写入 `Hostinfo.Hostname`，修改时直接重发带新 `Hostinfo` 的 `MapRequest` 即时生效 |
| **空闲保活** | `idle-keepalive`（`<=0` 常驻，正数秒空闲拆除） | 记录最近收发有效 IP 包时间戳；超期断开控制面与 DERP，分流器再次 `deliver` 时按需重连 |
| **MagicDNS** | `accept-dns` + 自动添加 MagicDNS 规则 + 自定义 `dns` + 双栈优先 IPv6 | 内置拦截 `100.100.100.100:53` 的 UDP DNS 应答器，直查本地 `MapResponse` 节点表；拿到 `MagicDNSSuffix` 后向分流规则自动挂载后缀规则；开启双栈 IPv6 优先时优先返回/排序 AAAA；填自定义 DNS 时覆盖控制面下发 |
| **DERP Only** | `derp-only` 开关 | 开启时跳过 STUN 探测与 DISCO 打洞，所有 Peer 流量固定走 Home DERP |
| **MTU** | `mtu`（默认 1280） | 透传给 `NativeWGDevice` 与 `NEPacketTunnelNetworkSettings` |
| **允许对端访问** | `allow-peer-access`（等价 `ShieldsUp` 取反） | 关闭时在入站方向启用轻量五元组状态过滤，拒绝陌生对端主动发起的 TCP SYN / UDP 首包；开启时全放行 |
| **接受子网路由** | `accept-routes` | 读取 `MapResponse` 中各 Peer 的 `PrimaryRoutes`，写入 `WGRoutingTable` 并通知 `MergedProvider` 更新 `includedRoutes` |
| **使用出口节点** | `exit-node` + `exit-node-allow-lan-access` | 解析目标 Peer（IP 或 MagicDNS 名），将其 `0.0.0.0/0` 与 `::/0` 写入 `WGRoutingTable`，按 `TSTunnelRoutePolicy` 挂载 `/1` 默认路由 |
| **通告 Exit Node / 子网路由** | `advertise-exit-node` + `advertise-routes`（CIDR 逗号分隔） | 1) 控制面：将 `0.0.0.0/0`、`::/0` 及指定 CIDR 写入 `Hostinfo.RoutableIPs` 上报（开启时自动打开「允许对端访问」）；<br>2) 数据面：入站目的非本机 `100.x` 的包送入本机 lwIP 转发栈，经物理网卡直连（或规则出站）发出并回写隧道 |

### 4.2 目标文件结构

在 `ne/Proxy/Tailscale/Native/` 下新增：

| 文件 | 职责 |
| :--- | :--- |
| `TSStateStore.swift` | 持久化 `MachineKey`、`NodeKey`、`DiscoKey`、`NodeID`、`SelfIPs`、已登录标记；同时保持 `TSManager.loggedIn` 判定兼容 |
| `TSNoiseHTTP2.swift` | `ts2021` 控制面传输层：`GET /key?v=<capver>` → `Noise_IK_25519_ChaChaPoly_BLAKE2s`（含 `Tailscale Control Protocol v2` 帧头）→ 绑定 `nghttp2` 进行多路复用 HTTP/2 请求 |
| `TSControlTypes.swift` | `tailcfg` 最小必需 `Codable` 模型：`RegisterRequest/Response`、`MapRequest/Response`、`Node`、`DERPMap/Region/Node`、`DNSConfig`、`Hostinfo` |
| `TSControlClient.swift` | 状态机：`register()`（SSO / AuthKey）→ `startMapStream()` 长连接增量合并 `Peers` / `SelfIPs` / `DERPMap` / `DNSConfig` → 断线指数退避重连 → `logout()` |
| `TSDERPClient.swift` | DERP 客户端：按 `DERPMap` 就近测速选 Home Region，TLS + `HTTP/1.1 101 Upgrade: derp`，实现二进制帧（`ServerKey 0x01`、`ClientInfo 0x02`、`ServerInfo 0x03`、`SendPacket 0x04`、`RecvPacket 0x05`、`KeepAlive 0x06`、`NotePreferred 0x07`、`PeerGone 0x08`） |
| `TSNaClBox.h/.c` | ~120 行纯 C 实现 `XSalsa20-Poly1305`（NaCl `crypto_box`），专供 DISCO 报文加解密 |
| `TSSTUNClient.swift` | 轻量 RFC 5389 STUN Binding Request/Response（仅需 20 字节头 + `XOR-MAPPED-ADDRESS`），向 DERP 节点探测本机公网 IP:Port 并上报 `MapRequest.Endpoints` |
| `TSMagicTransport.swift` | 实现 Phase 1 的 `WGTransport`：整合 `TSDERPClient` + 本地 UDP socket + `DISCO`（`Ping`/`Pong`/`CallMeMaybe`），自动完成 DERP → UDP 直连升级、失活回退与 `derp-only` 控制 |
| `TSMagicDNS.swift` | 本地 `100.100.100.100:53` UDP DNS 应答器（查 `Peers` 与 `Self` 返回 A/AAAA，支持双栈 IPv6 优先与未命中转发上游） |
| `TSInboundForwarder.swift` | 「允许对端访问」五元组状态过滤 + 「通告 Exit Node / 子网路由」的 lwIP 入站流终结与出站转发 |
| `NativeTSRuntime.swift` | 实现 `TailscaleRuntime` 协议，组装上述全部模块并输出与 `TSRuntimeStatus` / `TSPeer` 完全一致的状态 JSON |

### 4.3 分步实施顺序（降低联调风险）

1. **Milestone 2A（控制面 + DERP 互通）**：先实现 `TSStateStore` → `TSNoiseHTTP2` → `TSControlClient` → `TSDERPClient` → 接入 `NativeWGDevice`。此时开启 `derp-only` 即可在官方 Tailscale 管理后台看到设备上线、完成 SSO/AuthKey 登录、与手机/NAS 互相 ping 通。
2. **Milestone 2B（直连打洞 + MagicDNS）**：补齐 `TSNaClBox`、`TSSTUNClient`、`TSMagicTransport`（DISCO 打洞）和 `TSMagicDNS`，验证 `peers[].direct == true` 与域名解析。
3. **Milestone 2C（高级选项补全）**：补齐空闲保活、自动 MagicDNS 规则、`allow-peer-access` 过滤、以及 `TSInboundForwarder`（通告 Exit Node 与通告子网路由），并在 `Shared/Profile.swift` 中补充对应 UI 字段。

### 4.4 验收标准

- [ ] 官方 Tailscale 交互式 SSO 登录（生成 `authURL`、浏览器授权后自动上线）与 `AuthKey` 登录均正常；重启 NE 后免重登。
- [ ] `logout` 清除登录态后回到 `NeedsLogin`，可换号重登。
- [ ] DERP 模式下与官方客户端（macOS / iOS / Linux）双向互 ping、SSH/HTTP 互访正常；关闭 `derp-only` 后能经 DISCO 自动升级为 UDP 直连（`direct: true`）。
- [ ] MagicDNS（`accept-dns` + 自动后缀规则 + 双栈 IPv6 优先 + 自定义 DNS）解析正确。
- [ ] `accept-routes`、`exit-node`、`advertise-exit-node`、`advertise-routes`、`allow-peer-access`、`idle-keepalive` 逐项验证通过。
- [ ] 现有脚本 `scripts/run-tailscale-options-selftest.sh` 更新并全部通过。

---

## 5. Phase 3：原生 ZeroTier（VL1 / VL2 + Planet / Moon + `iplink`）

> **许可证注意**：参考 ZeroTier 协议规范与 `metacubex/zerotier-go`（MPL-2.0）设计，用 Swift + C 从零编写，**绝不链接 BSL 1.1 的官方 `ZeroTierOne` / `libzt`**。

### 5.1 目标文件结构

在 `ne/Proxy/ZeroTier/Native/` 下新增：

| 文件 | 职责 |
| :--- | :--- |
| `ZTSalsa20.h/.c` | ~120 行纯 C 实现 `Salsa20/12` + `Poly1305`（CryptoKit 与 BoringSSL 均未提供 Salsa20/12） |
| `ZTIdentity.swift` | Ed25519 / Curve25519 密钥对、40-bit Address 派生与 Memory-Hard PoW 校验/生成、`identity.secret` 读写兼容 |
| `ZTWorld.swift` | Planet 与 Moon 二进制格式解析与 Ed25519 签名验证、内置官方 Planet 根表、`orbit(world:seed:)` 校验与登记 |
| `ZTPacket.swift` | VL1 数据包头编解码、密钥协商（ECDH + SHA-512）、Salsa20/12 加密与 Poly1305 校验、分片重组（Fragment） |
| `ZTTransport.swift` | 共享 UDP 端口（`primaryPort`）收发、多路径探活与优选、TCP Fallback Relay 封包与自动回退 |
| `ZTNode.swift` | VL1/VL2 核心状态机：`HELLO` / `OK` / `ERROR` / `WHOIS` / `RENDEZVOUS`（NAT 打洞）/ `NETWORK_CONFIG_REQUEST` / `NETWORK_CONFIG` 证书验签 / `FRAME` / `EXT_FRAME` / `MULTICAST_FRAME` |
| `ZTIPLink.swift` | 二层虚拟以太网 ↔ 三层裸 IP 桥接（替代 `zerotier-go/iplink`）：16 位网络 ID 推导虚拟 MAC、ARP Request/Reply 与 IPv6 NDP 应答、MAC↔IP 缓存表、Managed Routes/MTU/DNS 提取 |
| `NativeZeroTierTransport.swift` | 实现 `ZeroTierTransport` 协议，直接替换 `ne/Proxy/ZeroTier/ZeroTierRuntime.swift` 对 `Tsbridge` 的调用 |

### 5.2 验收标准

- [ ] 现有 `scripts/run-zerotier-orbit-selftest.sh` 与 `Tools/ZeroTierSelfTest.swift` 全部通过。
- [ ] 使用官方 Planet 加入 ZeroTier Central 私有网络（授权前报需授权、授权后获取 Managed IP / Routes / DNS）。
- [ ] 自定义 `planetPath` 与 `orbit`（自建 Moon）正常上线并直连打洞。
- [ ] 屏蔽 UDP 后开启 `tcp-fallback` 能通过 TCP Relay 正常互通。
- [ ] 与官方 ZeroTier 客户端双向 ping 与 TCP/UDP 传输正常。

---

## 6. Phase 4：彻底移除 `Tsbridge` 与收尾清理

当 Phase 1、2、3 全部在真机环境通过验收后，执行以下清理步骤：

1. **移除代码与构建脚本**
   - 删除 `tsbridge/` 整个目录
   - 删除 `Vendor/Tsbridge.xcframework`
   - 删除 `scripts/build-tsbridge.sh`
   - 删除 `Tools/TSBridgeRuntime.swift`
   - 清理 `Vendor/Tailscale-LICENSE`、`Vendor/Tailscale-NOTICE.txt`、`Vendor/Zerotier-NOTICE.txt`、`Vendor/zerotier-go-LICENSE`（按原生代码实际参考的开源声明更新 `docs/LICENSE-AUDIT.md`）
2. **更新 Xcode 工程配置**
   - 修改 `project.yml`：移除 `Tools/TSBridgeRuntime.swift` 源文件项、移除 `Vendor/Tsbridge.xcframework/macos-arm64_x86_64` 的 `FRAMEWORK_SEARCH_PATHS` 与 `Tsbridge` 链接项；加入 Phase 1–3 新增的 Swift/C 源码路径。
   - 在 `ne/bridge.h` 中引入新增的 C 头文件（`lwip_dial_bridge.h`、`TSNaClBox.h`、`ZTSalsa20.h`）。
   - 重新生成 `SDP.xcodeproj`，执行完整签名构建与 Release 打包。
3. **最终回归与指标对比**
   - 全量确认 `otool -L` / 符号表中不再包含任何 `Tsbridge`、`runtime.gopanic` 或 Go runtime 符号。
   - 对比移除前后的 `.app` / `.appex` 二进制体积、NE 启动常驻内存（RSS）以及 WG/TS/ZT 吞吐与延迟数据，记录到 `docs/THROUGHPUT-TEST-REPORT.md` 与 `docs/STATUS.md`。

---

## 7. 推荐实施节奏与风险控制

| 阶段 | 预计代码规模 | 可独立交付的里程碑 | 主要风险与缓解措施 |
| :--- | :--- | :--- | :--- |
| **Phase 1: WireGuard** | ~2,500–3,500 行 | WG 全特性原生化 + lwIP 流式拨号，WG 彻底脱离 cgo | **风险**：AmneziaWG v3 边界细节与 lwIP 多 `netif` 并发。<br>**缓解**：复用 `WGEngine.buildPlan` 单测；所有 lwIP 调用严格收敛到单一串行队列。 |
| **Phase 2: Tailscale** | ~3,500–4,500 行 | 官方 TS 互联互通 + 截图 11 项高级能力全覆盖 | **风险**：官服 `CapabilityVersion` 协议字段差异、复杂 NAT 下 DISCO 打洞成功率。<br>**缓解**：先以 DERP 保底跑通闭环，严格对照开源 `tailscale/tailscale` 固定一个稳定 `CapabilityVersion`，再增量补 DISCO 与入站转发。 |
| **Phase 3: ZeroTier** | ~3,000–4,000 行 | ZT 原生上线、Moon/Planet 与 ARP/NDP 互通 | **风险**：VL1 证书验签与二进制序列化字节序易出错。<br>**缓解**：逐包编写单元测试（Golden Vector 对齐 `zerotier-go` 抓包/单测数据）。 |
| **Phase 4: 清理移除** | 配置/构建清理 | 删除 `tsbridge/` 与 `Tsbridge.xcframework`，实现 100% 零 Go | **风险**：App Group 旧状态迁移导致用户需重新登录 TS/ZT。<br>**缓解**：保留 `identity.secret` 格式兼容；TS 切换时自动检测旧 `tailscaled.state` 或引导一次重新授权。 |

> **并行切换开关建议**：在 Phase 1–3 开发期间，保留编译条件开关（如 `#if NATIVE_WG` / `#if NATIVE_TS` / `#if NATIVE_ZT`），逐个协议灰度替换与对比实测，全部稳定后再进入 Phase 4 一键摘除 `Tsbridge`。
