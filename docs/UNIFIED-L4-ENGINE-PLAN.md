# 组网与隧道协议统一四层引擎架构方案

> 创建日期：2026-12-12  
> 关联文档：`docs/L3-DIALSTREAM.md`、`docs/ARCHITECTURE.md`、`docs/NATIVE-PROXY.md`  
> 状态：设计定稿，待分阶段实施

## 1. 背景与目标

### 1.1 现状问题

当前隧道核心在 `PacketDispatcher` 下并行维护了两套转发路径：

- **流式终结引擎（`terminatesFlows = true`）**：共享的 `StreamProxyEngine`，承载 SS、VMess、VLESS、Trojan、Hysteria2、TUIC、Snell、HTTP/SOCKS5、DIRECT 及 MASQUE `h3-l4proxy`。
- **独立 L3 透传引擎（`terminatesFlows = false`）**：`WGEngine`、`TSEngine`、`ZeroTierEngine`、`EasyTierEngine`、`OpenVPNEngine`、`MASQUEEngine`（CONNECT-IP）。

从面向大众分发的角度，双轨架构长期暴露出 5 类结构性问题：

1. **单 `utun` 地址与 NAT 边界脆弱**：`WGEngine` / `OpenVPNEngine` / `MASQUEEngine` 向 `utun` 暴露 IPv4 地址，曾导致 WG 虚拟地址抢占 `utun` 第 0 位主地址（全机默认连接绑定到 WG IP，WG 重载时打断普通连接）；而不挂地址的 `TSEngine` / `ZeroTierEngine` / `EasyTierEngine` 在冷启动对端先入站时，会在 `PacketDispatcher.swift:1063`（`kernelSrc == nil`）落入原目的地址写回内核的回环风险。
2. **与代理生态割裂**：L3 引擎无法直接参与 `StreamProxyEngine` 的策略组故障转移（Failover）、`dialer-proxy` 链式代理、连接级测速与重试；为支持链式代理不得不额外维护四层实现（如 `WGStreamDialer`），同一协议分裂为两套代码。
3. **本机代理端口与 TUN 行为不一致**：终端环境变量（`http_proxy` / `all_proxy`）和局域网代理共享进入的是四层流，无法直接喂给吃裸 IP 包的 L3 引擎。
4. **抓包与可观测性缺失**：`PacketDispatcher+Pump.swift:676-679` 限制 L3 出口无法进行 MITM 解密、HTTP 重写与脚本；请求面板只能靠观察 TCP SYN/FIN/RST 近似拼装 `tunnelRequests`，缺少真实建连耗时、TTFB、SNI 与失败原因。
5. **Fake-IP 边界丢包**：Fake-IP 尚未解析出真实 IP 时，L3 引擎只能直接丢包（`PacketDispatcher+Pump.swift:570-574`），而四层代理可直接把域名交给隧道内 DNS 或对端解析。

### 1.2 目标架构决策

对齐 Surge 6、mihomo、Loon、Stash 的单 VIF 统一代理模型，同时保留 Flame 在 macOS 上的多组网差异化优势：

- **WG / Tailscale / OpenVPN / MASQUE（含 CONNECT-IP）**：**全面切入统一四层引擎**（`StreamProxyEngine` + 共享纯 Swift 用户态协议栈 `TunnelNetstack`），不再作为独立 L3 透传引擎接入 `PacketDispatcher`，也不再向 `utun` 挂载隧道 IPv4 地址。
- **ZeroTier / EasyTier**：**默认切入统一四层引擎**；**仅在 macOS 端提供「L3 直通模式」开关（默认关闭）**，满足少数需要 ZeroTier 二层广播/组播发现或本机服务识别对端组网源 IP 的高级场景。
- **iOS 平台强制不走 L3 直通**：iOS 端所有 6 类协议**一律走统一四层引擎**，不提供也不启用 L3 直通路径。

### 1.3 为什么 iOS 不走 L3 直通

1. **无本机常驻服务入站需求**：iOS App 进后台即被系统挂起，不存在需要靠 L3 透传保留对端组网源 IP 或显式 `bind(虚拟IP)` 的 `sshd` / Nginx / 数据库服务；iOS 上对 WG / Tailscale / ZeroTier / EasyTier 的核心诉求是单向访问内网设备、NAS 与 Exit Node。
2. **严守 NE 50 MB 内存红线**：砍掉 iOS 上的独立 L3 引擎分发与多层 NAT/FakeIP 状态表，可明显降低内存常驻与蜂窝/Wi-Fi 频繁切换下的 Jetsam 强杀概率。
3. **单 `utun` 单地址稳定性最高**：iOS `NEPacketTunnelProvider` 对 `utun` 地址表变更和网络切换极其敏感，固定单一 VIF 地址能彻底规避切换重载断流。
4. **编译期隔离**：通过 `#if os(iOS)` 在核心与配置层强制忽略 `l3-passthrough`，iOS UI 不暴露 L3 直通开关，避免误配置。

---

## 2. 协议迁移矩阵

| 协议 | 当前形态 | macOS 目标形态 | iOS 目标形态 | 控制面保留项 | 数据面接线 |
|---|---|---|---|---|---|
| **WireGuard** | L3 `WGEngine` + 部分 `WGStreamDialer` | **统一四层引擎** | **统一四层引擎** | `NativeWGDevice` 握手/密钥轮换/Keepalive/Endpoint | 复用 `TunnelNetstack` → `WGStreamDialer`（TCP+UDP+ICMP+可选入站） |
| **Tailscale** | L3 `TSEngine` | **统一四层引擎** | **统一四层引擎** | `NativeTSRuntime` 登录态/AuthURL/MagicDNS/EditPrefs/状态查询 | 挂载 `TunnelNetstack` → `TSStreamDialer`（TCP+UDP+ICMP+可选入站） |
| **OpenVPN** | L3 `OpenVPNEngine` | **统一四层引擎** | **统一四层引擎** | TLS 控制通道 + P_DATA_V2 加解密 + Push 路由/DNS | 挂载 `TunnelNetstack` → `OpenVPNStreamDialer` |
| **MASQUE** | L4 `h3-l4proxy` + L3 `MASQUEEngine`（CONNECT-IP） | **统一四层引擎** | **统一四层引擎** | H3/H2 连接管理、CONNECT-IP 地址/路由协商 | `h3-l4proxy` 沿用 `MASQUEDialer`；CONNECT-IP 挂载 `TunnelNetstack` → `MASQUEIPDialer` |
| **ZeroTier** | L3 `ZeroTierEngine` | **默认四层** + 可选 **L3 直通开关** | **统一四层引擎** | `ZTNode` 身份/网络授权/Managed IP/Routes | 默认挂 `TunnelNetstack` → `ZTStreamDialer`；开启 L3 直通时走 `ZeroTierEngine` |
| **EasyTier** | L3 `EasyTierEngine` | **默认四层** + 可选 **L3 直通开关** | **统一四层引擎** | 节点发现/Peer 路由/MagicDNS/虚拟 IP | 默认挂 `TunnelNetstack` → `ETStreamDialer`；开启 L3 直通时走 `EasyTierEngine` |

---

## 3. 核心底座：`TunnelNetstack` 设计

### 3.1 技术选型

延续项目已落地的纯 Swift 路线（从 `ne/Proxy/WireGuard/Native/WGNetstack.swift` 抽离并泛化为 `ne/Proxy/Core/TunnelNetstack.swift`），**不引入 Go gVisor netstack，也不复用全局 C 版 `liblwip.a`**：

- `liblwip.a` 存在进程级全局状态（与 `hev-socks5-tunnel` 冲突，无法按节点多实例运行）；
- Go gVisor 会带来 10 MB+ 二进制体积与 iOS 内存负担；
- 现有 `WGNetstack.swift`（905 行）已完成纯 Swift IPv4 TCP 状态机（SYN/窗口缩放/RTO/乱序重组/半关闭）与隧道内 DNS 查询，且 6 类协议目前均为纯 Swift 裸 IP 包收发接口，天然适配同一份 `TunnelNetstack`。

### 3.2 需要补齐的 4 项能力

在现有 `WGNetstack` 基础上补齐以下通用能力：

1. **完整双向 UDP 会话转发**
   - 现有 `udpWaiters` 仅支持单次 DNS 请求应答。
   - 升级为支持 `UDPSession` 表（按本地临时端口映射，带空闲超时回收），向 `ProxyDialer` 暴露标准 UDP 转发接口（`connectUDP` / `UDPPacketStream`），覆盖内网 DNS、QUIC、游戏与通用 UDP 业务。
2. **ICMP Echo（`ping`）支持**
   - **入站**：收到发往 `localIPv4` 的 ICMP Echo Request（type=8）时，在 `TunnelNetstack` 内直接构造 Echo Reply（type=0）回发对端。
   - **出站**：提供轻量 `ping(host:timeout:)` 接口，供节点连通性探测或用户态 ICMP 工具使用。
3. **可选 `allow-inbound` 本地入站转发（参考 Loon）**
   - 当节点开启 `allow-inbound = true` 时，`TunnelNetstack` 对发往 `localIPv4` 且未命中已有出站连接的 TCP SYN / UDP 首包：
     - 校验可选端口白名单（默认允许或按配置过滤）；
     - 在用户态协议栈内完成被动建连（`SYN-ACK` → `ESTABLISHED`）；
     - 由隧道核心向本机 `127.0.0.1:<dstPort>` 发起本地连接并双向转发。
   - 默认 `allow-inbound = false`，收到未授权入站 SYN 时回 RST 或静默丢弃，提升默认安全性。
4. **子网路由 / Exit Node 转发钩子（按需）**
   - 针对 Tailscale / EasyTier 的子网路由广播和出口节点能力，当收到目的地址非 `localIPv4` 的对端转发包时，通过回调交由用户态协议栈终结后再经 `StreamProxyEngine` 或 `DirectEgress` 转发。

> 注：一期优先覆盖 IPv4 完整路径；IPv6 协议栈封装（IPv6 头 + 伪首部校验和）作为后续增量在 `TunnelNetstack` 内统一补齐，所有协议一次受益。

---

## 4. 单 `utun` 契约与路由协调

### 4.1 `utun` 地址契约

- `PacketDispatcher.swift:598-600` 保持 `terminatesFlows == true`（`198.19.0.1/24`）始终排在 `NEIPv4Settings.addresses` 第 0 位，后接 `198.18.0.2/32`。
- **统一四层模式下**：WG / Tailscale / OpenVPN / MASQUE，以及默认模式的 ZeroTier / EasyTier，**全部不向 `utun` 挂任何 IPv4 地址**，`utun` 地址表在任何协议启停、重连、网络切换时保持恒定，彻底杜绝主地址抢占与网卡重载断连。
- **macOS 开启 ZT / ET 的 L3 直通模式时**：
  - `ZeroTierEngine.addresses` 与 `EasyTierEngine.addresses` 继续返回 `[]`（不挂 `utun`）；
  - 在 `PacketDispatcher.swift:1058` 补齐冷启动入站兜底：
    ```swift
    if let kernelSrc = flowSrc ?? self.kernelSource(for: name) ?? self.primaryVIFv4 {
        restored = SourceRewriter.rewrite(packet, destinationAddress: kernelSrc) ?? packet
    }
    ```
    确保本机尚未主动发包、对端先主动连入虚拟 IP 时，不会因 `kernelSrc == nil` 将原始虚拟 IP 打回 `utun` 形成死循环。

### 4.2 路由与规则接线

- 切入统一四层引擎后，原本由各 L3 引擎声明的 `routes`（如 WG `allowedIPs`、Tailscale `100.64.0.0/10` 与 `peerRoutes`、OpenVPN push routes、ZT/ET 虚拟网段）不再直接指向 `.tunnel(engine)`，而是：
  1. 仍纳入 `NEIPv4Settings.includedRoutes`，确保目标流量进入 `utun`；
  2. 在 `RuleEngine` / `MergedProvider` 中，命中对应策略名或引擎隐式网段路由时，统一解析为 `.stream(streamEngine, policy: nodeName)`；
  3. 同步注册到 `DialerRegistry`（按节点名注册自定义 `ProxyDialer`），使 **TUN 流量、本机 HTTP/SOCKS5 代理端口、`dialer-proxy` 链式代理、策略组 Failover、MITM** 五条入口全部走同一套拨号器。

---

## 5. 配置模型与 UI 变更

### 5.1 节点配置字段（`Packages/FlameShared`）

- **`l3-passthrough`**（Bool，默认 `false`）：
  - 仅对 `zerotier` / `zt`、`easytier` / `et` 生效；
  - `false`（默认）：走统一四层引擎（`StreamProxyEngine` + `TunnelNetstack`）；
  - `true`（仅 macOS）：走独立 L3 透传引擎（`ZeroTierEngine` / `EasyTierEngine`）；
  - **iOS 端编译期强制忽略该字段，恒为 `false`**。
- **`allow-inbound`**（Bool，默认 `false`）：
  - 适用于统一四层模式下的 WG / Tailscale / ZeroTier / EasyTier 节点；
  - 开启后允许组网对端访问本机服务（经用户态协议栈转发至 `127.0.0.1:<port>`）。

### 5.2 UI 展示约定

- **macOS**：
  - ZeroTier 与 EasyTier 节点编辑页在「高级」区域提供「L3 直通模式」开关，附简短说明：「开启后保留原生 L3/L2 透传（如局域网广播与对端源 IP），但不支持策略组故障转移、本地代理端口直通与抓包」。
  - WG / Tailscale / ZeroTier / EasyTier 节点编辑页提供「允许组网设备入站（`allow-inbound`）」开关。
- **iOS**：
  - 不展示「L3 直通模式」开关；仅展示常规节点参数（与可选的出站/DNS 设置）。

---

## 6. 分阶段实施计划与验收标准

为控制风险，按 4 个独立可编译、可验证的阶段推进：

### 阶段 1：通用 `TunnelNetstack` 底座与 L3 入站兜底
- 将 `WGNetstack.swift` 抽离泛化为 `ne/Proxy/Core/TunnelNetstack.swift`（保留 `WGNetstack` typealias 兼容过渡）。
- 补齐双向 UDP 会话转发、ICMP Echo Reply 与 `allow-inbound` 本地 TCP/UDP 转发。
- 在 `PacketDispatcher.swift:1058` 补齐 `primaryVIFv4` 兜底，消除 L3 冷启动入站回环。
- **验收**：FlameNE 编译 0 error；补齐 `TunnelNetstack` TCP/UDP/ICMP/入站自检用例并全绿。

### 阶段 2：WireGuard + MASQUE 切入统一四层引擎
- **WG**：`WGEngine` 转为后台隧道设备保活角色（不暴露 `addresses`，不注册为 L3 分发出口），数据面全走 `StreamProxyEngine` → `WGStreamDialer`（TCP + UDP + `allow-inbound`）；支持策略组、链式代理和本机代理端口。
- **MASQUE**：`h3-l4proxy` 保持现有 `MASQUEDialer`；CONNECT-IP 模式挂载 `TunnelNetstack` 暴露为 `MASQUEIPDialer` 统一进入 `StreamProxyEngine`，移除 `MASQUEEngine` 的 L3 分发入口。
- **验收**：WG TCP/UDP 互通、`curl --proxy` 走本机代理端口访问 WG 内网成功、WG 启停不改变 `utun` 主地址 `198.19.0.1`、MASQUE CONNECT-IP 连通性通过。

### 阶段 3：Tailscale + OpenVPN 切入统一四层引擎
- **Tailscale**：保留 `NativeTSRuntime` 的登录态、状态查询、MagicDNS 与 `EditPrefs` 热更新，数据面挂载 `TunnelNetstack` → `TSStreamDialer` 接入 `StreamProxyEngine`，支持 `allow-inbound` 与子网路由访问。
- **OpenVPN**：保留 TLS 控制面与 P_DATA_V2 数据通道，数据面挂载 `TunnelNetstack` → `OpenVPNStreamDialer` 接入 `StreamProxyEngine`。
- **验收**：Tailscale 登录/MagicDNS/互访/Exit Node/状态页正常；OpenVPN TCP/UDP 互通；两者的策略组与本地代理端口均可用。

### 阶段 4：ZeroTier + EasyTier 默认四层 + macOS L3 直通开关
- ZeroTier 与 EasyTier 接入 `TunnelNetstack` → `ZTStreamDialer` / `ETStreamDialer`，默认走 `StreamProxyEngine`。
- 在 `FlameShared`、`MergedProvider+Nodes.swift` 及 macOS 节点设置页增加 `l3-passthrough` 开关（默认关闭）；`#if os(iOS)` 强制禁用 L3 直通路径。
- **验收**：ZT/ET 默认四层模式可通内网且支持策略组与本机代理端口；macOS 开启 L3 直通后恢复原生 L3/L2 透传且不抢占 `utun` 主地址；iOS 目标编译通过且不包含 L3 直通分支。

---

## 7. 明确边界与取舍记录

| 项目 | 统一四层模式（默认，iOS 唯一模式） | macOS L3 直通模式（仅 ZT / ET 可选） |
|---|---|---|
| 系统 `utun` 地址 | 严格单一主地址 `198.19.0.1/24` | 仍保持主地址 `198.19.0.1/24`，回包带 `primaryVIFv4` 兜底 |
| 策略组 Failover / 链式代理 / 本地代理端口 | 完整支持 | 不支持 |
| MITM / HTTP 抓包 / 精细连接统计 | 完整支持 | 不支持 |
| 对端主动入站 | 开启 `allow-inbound` 支持，本机服务看到源 IP 为 `127.0.0.1` | 原生支持，本机服务看到对端组网 IP |
| `ping`（ICMP Echo） | 用户态协议栈模拟支持 | 原生内核 ICMP 透传 |
| L2 广播/组播（ZT 局域网发现）、非 TCP/UDP 协议 | 不支持 | 原生支持 |
