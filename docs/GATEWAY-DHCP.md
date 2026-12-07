# Flame 局域网网关（旁路由）与 DHCP 实施指南

> **适用分支与基线**：`fix/proxy-lifecycle-crash`（`Flame.app` 与 `FlameNE.appex` 均开启 App Sandbox；独立外挂 `FlameHelper.app` 负责安装非沙箱 root `LaunchDaemon` `com.alick.flame.helper`）。

---

## 一、目标与架构原则

1. **主 App 与 NE 保持 100% App Sandbox 不变**
   - `macapp/SDP.entitlements` 与 `ne/FlameNE.entitlements` 继续保留 `com.apple.security.app-sandbox = true`。
   - 所有需要 `root` 权限的二/三层操作（`sysctl`、`/dev/bpf*`、`UDP 67`、`LAN_IP:53`、`pf` Anchor）全部收敛到独立外挂守护进程 `FlameHelper`。
2. **主界面按需显隐（零打扰原则）**
   - 与请求页「应用程序」列（`AppAttributionStore`）一致：**只有当 `Flame.app` 探测到 `FlameHelper` 正在运行且通告支持 `gateway` / `dhcp` 能力时**，才在侧边栏（`macapp/MainWindow.swift` `MainSection`）显示「网关」入口及相关功能。
   - 未安装或已停止 `FlameHelper.app` 的用户，主界面完全不出现网关/DHCP 菜单与报错提示。
3. **安全隔离与防断网优先**
   - 控制面严格读写分离，任何写操作必须经过 Mach XPC + 调用方代码签名校验。
   - `FlameNE` 断开、崩溃、Mac 休眠或 Helper 退出时，必须自动降级/回滚系统网络状态，绝不把局域网设备拖入断网黑洞。

---

## 二、`FlameHelper` 迁移至 Swift 的架构选型

### 2.1 为什么建议从纯 C 迁移到 Swift（+ 极小 C Shim）

目前 `helper/main.c` 约 560 行，仅负责端口进程归属扫描。引入网关、DNS 代理、BPF DHCP 与 Mach XPC 后，**强烈建议迁移到 Swift（仅保留极小 C Shim 处理个别宏/私有符号）**：

| 维度 | 继续用纯 C | 迁移到 Swift + 极小 C Shim（推荐） |
| :--- | :--- | :--- |
| **Root 报文解析安全性** | 解析局域网不可信 DHCP TLV / DNS 压缩指针极易出现越界写、整数溢出、UAF | `Data` / `UnsafeRawBufferPointer` 边界检查天然防缓冲区溢出，显著收敛 root 进程攻击面 |
| **Mach XPC 与签名校验** | 需手写 `xpc_connection_t` + `audit_token_t` C 回调与 JSON 编解码 | 原生 `NSXPCListener` + `SecCodeCopyGuestWithAttributes` + `Codable`，类型安全 |
| **并发状态机与定时器** | 单线程 `select` 循环硬塞 DNS 转发、DHCP 状态机、看门狗极易互相阻塞 | `DispatchSource` / `NWListener` / `async` 并发模型清晰，互不阻塞 |
| **代码与测试复用** | 无法复用仓库现有 Swift 协议代码与测试框架 | 可直接复用 `FlameShared` 或共享测试工具，无缝接入 `./scripts/run-bug-property-tests.sh` |
| **资源占用** | ~2 MB RSS | ~8–12 MB RSS（桌面端可忽略不计） |

### 2.2 目标目录与构建配置变更

```text
helper/
  daemon/
    main.swift                  # LaunchDaemon 入口、信号处理、服务编排
    ProcessAttribution.swift    # 端口 → App 归属（netstat -anv + 19518 批量排空 + 900s TTL）
    LocalHTTPServer.swift       # 127.0.0.1:19517 只读接口（/mapping /status /gateway/status /dhcp/leases）
    XPCServer.swift             # KLU8GF65GP.com.alick.flame.helper XPC 服务端与签名校验
    GatewayController.swift     # sysctl 快照/回滚 + pf Anchor 管理 + SCDynamicStore 接口监听
    LANDnsForwarder.swift       # <LAN_IP>:53 UDP/TCP → 198.18.0.2:53 转发与降级切换
    BPFDevice.swift             # /dev/bpf* 打开、BPF 过滤器（仅 UDP dst 67）、原始帧收发
    DHCPServer.swift            # RFC 2131 状态机、MAC 策略、冲突探测、租约持久化
    Watchdog.swift              # FlameNE / utun / 198.18.0.2 存活心跳与休眠监听
  shim/
    HelperShims.h               # Swift bridging header（exposed C helpers）
    HelperShims.c               # responsibility_get_pid_responsible_for_pid / BIOC* ioctl 常量封装 / netstat 辅助
  app/
    FlameHelperApp.swift        # 更新 LaunchDaemon plist（新增 MachServices）
```

**构建与测试同步项：**

| 文件 | 变更内容 |
| :--- | :--- |
| `project.yml` | `FlameHelper` target 的 `sources` 从 `helper/main.c` 改为 `helper/daemon` + `helper/shim`，配置 `SWIFT_OBJC_BRIDGING_HEADER: helper/shim/HelperShims.h`，链接 `SystemConfiguration.framework`、`Security.framework`、`Network.framework` |
| `helper/app/FlameHelperApp.swift` | 生成的 `/Library/LaunchDaemons/com.alick.flame.helper.plist` 新增 `MachServices` 字典，注册 `KLU8GF65GP.com.alick.flame.helper = true`；安装前检测若旧版 plist 缺少 `MachServices` 则先 `bootout` 再写入 `bootstrap` |
| `scripts/run-bug-property-tests.sh` | 新增 Helper Swift 属性测试（DHCP 编解码往返、BPF 字节序/校验和、`pf` 规则纯函数生成、XPC 配置边界校验），保留原有 `helper_c_upsert_and_900s_expiry_json_valid` 等回归覆盖 |

---

## 三、整体拓扑与全链路数据流

```text
局域网设备 (例如 iPhone 192.168.1.50)
  │
  ├─[1. DHCP: UDP 67 / /dev/bpf*]──────▶ FlameHelper (root)
  │   下发 IP + Subnet + Router=Mac_LAN_IP + DNS=Mac_LAN_IP
  │
  ├─[2. DNS: Mac_LAN_IP:53]─────────────▶ FlameHelper (LANDnsForwarder)
  │                                          │ 转发至 198.18.0.2:53（经 utun）
  │                                          ▼
  │                                       FlameNE (DnsProxy)
  │                                          └─ 分配 Fake-IP 198.18.x.x / 规则分流
  │
  └─[3. IP 流量 (默认网关=Mac_LAN_IP)]───▶ macOS 内核 (forwarding=1, redirect=0)
                                             │
                                             ├─ 命中 utun 路由（198.18.0.0/16 及代理流量）
                                             │     ▼
                                             │  FlameNE (PacketDispatcher + StreamProxyEngine)
                                             │  · MatchContext.source = 192.168.1.50（原生支持 SRC-IP 规则）
                                             │  · RequestLog 记录来源设备 IP，UI 映射为设备名
                                             │  · 回包写回 utun → 内核查 en0 直连路由发回 iPhone
                                             │
                                             └─ 未进 utun 的直连 / 豁免网段流量
                                                   ▼
                                                pf 独立 Anchor (com.alick.flame.gateway)
                                                └─ SNAT 为 Mac_LAN_IP 出物理网卡，防非对称丢包
```

---

## 四、控制面通信协议与 Root 安全隔离基线

### 4.1 读写分离

1. **只读 HTTP（`127.0.0.1:19517`）**
   - 保留现有 `GET /mapping`（向后兼容请求页归属查询）。
   - 新增只读端点：
     - `GET /status`：返回 `{ "version": 2, "pid": ..., "features": ["attribution", "gateway", "dhcp"], "gatewayRunning": bool, "dhcpRunning": bool }`
     - `GET /gateway/status`：返回当前绑定的物理接口（如 `en0`）、`lanIP`、`subnetCIDR`、`gatewayActive`、`dnsActive`、`neHealthy`、`degradedToDirect`、`lastError`。
     - `GET /dhcp/leases`：返回当前租约列表 `[{ mac, ip, hostname, expiresAt, staticBound, allowed, lastSeen }]` 及未授权/探测到的设备列表。
   - **安全校验**：严格校验 HTTP `Host` 头必须为 `127.0.0.1:19517`（或无 `Host` 的本地调用），且**拒绝任何携带 `Origin` 或 `Referer` 头的请求**，防止浏览器 DNS Rebinding / CSRF 探测本地端口。

2. **写控制面（Mach XPC）**
   - **服务名称**：**必须**以 App Group 前缀开头：`KLU8GF65GP.com.alick.flame.helper`。
     - *原因*：App Sandbox 下的 `Flame.app` 默认禁止连接任意 Mach 服务，唯独对与自身 `com.apple.security.application-groups` 同前缀的 Mach 服务放行。
   - **对端代码签名校验（每次 `listener(_:shouldAcceptNewConnection:)` 强制执行）**：
     1. 通过私有/SPI 或公开 C 封装获取连接 `audit_token_t`；
     2. 调用 `SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: auditTokenData], [], &code)`；
     3. 用 `SecCodeCheckValidityWithErrors` 校验签名完整，并验证 Requirement：
        `anchor apple generic and certificate leaf[subject.OU] = "KLU8GF65GP" and (identifier "com.alick.flame" or identifier "com.alick.flame.helper.app")`；
     4. 校验已开启 Hardened Runtime（防止被注入 dylib 借壳调 XPC）。
   - **XPC 接口方法**：
     - `applyGatewayConfig(_ configData: Data, reply: @escaping (Bool, String?) -> Void)`
     - `stopGateway(reply: @escaping (Bool, String?) -> Void)`
     - `applyDHCPConfig(_ configData: Data, reply: @escaping (Bool, String?) -> Void)`
     - `stopDHCP(reply: @escaping (Bool, String?) -> Void)`
     - `setDevicePolicy(mac: String, allowed: Bool, staticIP: String?, reply: @escaping (Bool, String?) -> Void)`

### 4.2 零 Shell 拼接规范

- `sysctl` 操作一律调用 Darwin C API `sysctlbyname()`，禁止调用 `/usr/sbin/sysctl` shell。
- 接口名传入后必须经过 `if_nametoindex(iface)` 验证，且通过 `SCNetworkInterface` / `ioctl(SIOCGIFFLAGS)` 确认其为 `UP`、`RUNNING`、非 `LOOPBACK` 的物理以太网/Wi-Fi 接口（拒绝 `utun*`、`lo0`、`awdl0` 等）。
- `pf` 规则由 Swift/C 严格校验 `in_addr` 与掩码长度（`1...32`）后格式化为纯静态规则文本，通过管道喂给 `posix_spawn("/sbin/pfctl", ...)`，绝不拼接未经校验的用户字符串。

---

## 五、六大模块详细实施规格

### M1. 进程归属模块迁移（零回归）

- 将 `helper/main.c` 中已验证的逻辑完整迁至 `ProcessAttribution.swift` + `HelperShims.c`：
  - `posix_spawn` 执行 `/usr/sbin/netstat -anv -p tcp|udp`（每次 ~4ms 覆盖 Skywalk + BSD）。
  - UDP `127.0.0.1:19518` 设 `O_NONBLOCK`，单次唤醒最多排空 256 个端口包，5ms 节流 + 10ms 补扫。
  - `responsibility_get_pid_responsible_for_pid` 映射 `.xpc` / `WebKit` 到宿主 `.app`。
  - 保留 8192 槽位、900 秒过期与最旧 `lastSeen` 淘汰策略，确保 `/mapping` JSON 格式 100% 兼容。

### M2. 网关转发引擎（`GatewayController.swift`）

1. **Sysctl 快照与回滚**
   - 启动网关前读取并保存原始值：
     - `net.inet.ip.forwarding`（通常原为 `0`）
     - `net.inet.ip.redirect`（通常原为 `1`）
   - 写入：`net.inet.ip.forwarding = 1`、`net.inet.ip.redirect = 0`。
   - *关键说明*：必须关闭 `ip.redirect`，否则 macOS 内核在发现“网关与设备在同一二层网段”时，会向手机发送 ICMP Redirect，把流量直接踢回主路由，导致旁路由失效。
   - 停止网关或进程收到 `SIGTERM` / `SIGINT` 时，恢复快照原始值。

2. **独立 `pf` Anchor（绝不改 `/etc/pf.conf`）**
   - 锚点名：`com.alick.flame.gateway`。
   - 启用 `pf` 时使用 `pfctl -E` 并保存返回的 reference token（`-X <token>` 退出时精确释放，避免泄漏或错误关闭系统自带 pf）。
   - 生成规则（示例：物理口 `en0`，局域网网段 `192.168.1.0/24`，Mac 地址 `192.168.1.10`，排除目的 `198.18.0.0/16` 与 `192.168.1.0/24`）：
     ```pf
     # 对未进入 utun、经物理口出站的局域网转发流量做 SNAT
     nat on en0 inet from 192.168.1.0/24 to ! 198.18.0.0/16 -> (en0)
     # 放行物理口与 utun 之间的三层转发包
     pass in quick on en0 inet from 192.168.1.0/24 to any keep state
     pass out quick on en0 inet from 192.168.1.0/24 to any keep state
     ```
   - 关闭时执行 `pfctl -a com.alick.flame.gateway -F all`，并 `pfctl -X <token>`。

3. **物理网络变更监听**
   - 通过 `SCDynamicStore` 监听 `State:/Network/Global/IPv4` 与 `State:/Network/Interface/<iface>/IPv4`：当 Mac 切换 Wi-Fi 或插拔网线导致 IP/网段变化时，自动刷新 `pf` Anchor、DNS 监听地址与 DHCP `Server ID / Router`。

### M3. 局域网 DNS 代理（`LANDnsForwarder.swift`）

- **绑定策略**：仅绑定 `<Mac_LAN_IP>:53`（UDP + TCP），**禁止绑定 `0.0.0.0:53` 或 `127.0.0.1:53`**，避免抢占本机 `mDNSResponder` 或与 `198.18.0.2:53` 冲突。
- **正常模式转发**：将局域网设备发往 `<Mac_LAN_IP>:53` 的 UDP/TCP DNS 请求直接转发给 `FlameNE` 监听在 `utun` 上的 `198.18.0.2:53`（复用 `FakeIPPool`、`DNSPolicy`、`HostsResolver`、`MagicDNS` 与 ECH 剥离）。
- **降级模式转发**：当看门狗检测到 `198.18.0.2:53` 不可达或 `FlameNE` 断开时，立即切换到物理网卡获取到的真实上游 DNS（如主路由 `192.168.1.1:53` 或 `223.5.5.5:53`），避免返回不可路由的 `198.18.x.x` 假 IP 造成局域网设备断网。
- **Apple / iOS 设备防逃逸**：支持可选开关，在代理域查询 `AAAA` 或 `HTTPS(65)` 时透传 `FlameNE` 的剥离策略，防止 iOS 设备走直连 IPv6 绕过 IPv4 旁路由。

### M4. BPF DHCP 服务器（`BPFDevice.swift` + `DHCPServer.swift`）

1. **为什么必须用 `/dev/bpf*`**
   - 尚未取得 IP 的局域网设备在发送 `DHCPDISCOVER` 时源 IP 为 `0.0.0.0`、目的 IP 为 `255.255.255.255`；macOS 普通 BSD UDP socket 无法在未分配 IP 的情况下直接以二层单播/广播帧将 `DHCPOFFER` / `DHCPACK` 发回客户端 MAC。
2. **BPF 性能优化（严防 CPU 飙高）**
   - 顺序探测 `/dev/bpf0 ... /dev/bpf63`，绑定目标物理接口 `BIOCSETIF`。
   - 必须设置 `BIOCIMMEDIATE = 1`（收到即唤醒，不等待缓冲区攒满）、`BIOCSSEESENT = 0`（不看自己发出的包）、`BIOCSHDRCMPLT = 1`（由代码构造完整以太网头）。
   - **必须安装内核级 BPF Filter（`BIOCSETF`）**：仅放行 `EtherType == 0x0800 (IPv4) && IP.proto == 17 (UDP) && UDP.dstPort == 67`，绝不把网卡全部流量拷贝到用户态。
3. **RFC 2131 状态机与工作模式**
   - 完整实现 `DISCOVER → OFFER`、`REQUEST → ACK / NAK`、`RELEASE`、`DECLINE`、`INFORM`。
   - 下发 DHCP Options：`Subnet Mask (1)`、`Router (3) = Mac_LAN_IP`、`DNS Server (6) = Mac_LAN_IP`、`Lease Time (51) = 900~1800s`、`Renewal T1 (58)`、`Rebinding T2 (59)`、`Server Identifier (54) = Mac_LAN_IP`。
   - **三种设备控制模式**：
     - **白名单模式（推荐默认）**：仅响应用户在界面勾选授权的 MAC；其余设备的 `DISCOVER`/`REQUEST` 静默忽略，让主路由继续服务它们，**无需关闭主路由 DHCP**。
     - **排除名单模式**：响应除黑名单外的所有设备。
     - **全局接管模式**：响应所有设备（启用前先通过 BPF 主动发一次探测性 `DHCPDISCOVER`，若收到其他 DHCP 服务器响应，向 UI 返回警告提示关闭主路由 DHCP）。
4. **冲突探测与租约持久化**
   - 分配新 IP 前通过 ARP（或短 ICMP）探测地址是否已被局域网其他主机占用，被占则跳过并标记冲突。
   - 租约实时持久化到 `/Library/Application Support/Flame/dhcp-leases.json`（仅 root 可写），Helper 重启后不丢失设备列表与静态 IP 绑定。

### M5. `FlameNE` 最小配合改造

1. **L3 隧道多源 IP 回程 NAT（必须补齐）**
   - *现状问题*：`ne/Merged/Net/SourceRewriter.swift` 目前假设进入 WireGuard / L3 隧道的包全来自本机 `198.19.0.1`，回程统一改回 `198.19.0.1`。
   - *改造方案*：在 `PacketDispatcher+Pump.swift`（或 `SourceRewriter` 旁）维护一个 L3 多源 IP 映射表（Key：`proto | dstIP | srcPort | dstPort` → Value：`originalSrcIP`，带最近活跃时间戳与容量上限）。
     - 若入站包源 IP 属于本机隧道地址（`198.19.0.1`），保持现有零分配快路径；
     - 若入站包源 IP 为其他内网 IP（如 `192.168.1.50`），在改写源地址为 WG 协议地址（`10.0.0.3`）前登记原始 `originalSrcIP`，回程查表改回 `192.168.1.50` 后写回 `utun`，内核即会按物理网卡直连路由发回给对应设备。
2. **流式代理（`hev` / `lwip-direct` / `UDPFlow`）**
   - 在用户态终结连接，`lwIP` / `UDPFlow` 按真实包源 IP 建连和回包，天然支持 `192.168.1.50` 等非本机源 IP，无需改写源地址。
3. **路由防环路检查**
   - 确认 `MergedProvider.swift` / `EngineProtocol.swift` 在生成 `NEPacketTunnelNetworkSettings.ipv4Settings.excludedRoutes` 时，**始终包含当前活跃物理局域网网段**（例如 `192.168.1.0/24`），防止 `FlameNE` 写回 `utun` 的回程包（`dst = 192.168.1.50`）被再次吸回 `utun`。

### M6. `Flame.app` 主界面集成

1. **能力探测与入口显隐**
   - 新增 `HelperCapabilityStore`（可复用或联动 `AppAttributionStore` 每轮查询 `http://127.0.0.1:19517/status`）：
     - 仅当 `features` 包含 `"gateway"` 时暴露 `MainSection.gateway`（侧边栏「网关」项）与对应视图；
     - 若 `FlameHelper` 未安装或停止，侧边栏自动隐藏「网关」项。
2. **网关与 DHCP 设置页**
   - **网关卡片**：总开关、物理网卡选择器（自动推荐主出口网卡 `en0`）、本机局域网 IP / 子网展示、运行状态灯（正常代理 / 已降级直连 / 错误详情）、手动配置指引（告知在其他设备填网关和 DNS 即可）。
   - **DHCP 卡片**：总开关、工作模式切换（白名单 / 排除名单 / 全局接管）、地址池起止 IP（默认避开 `.1`~`.19` 与 Mac IP）、租期滑块（默认 30 分钟）。
   - **局域网设备列表**：展示 MAC、当前 IP、主机名、授权开关、静态 IP 绑定、在线状态，支持在请求页直接关联展示。
3. **请求页来源设备关联**
   - 当 `RequestRow.localAddress` 的 IP 不是本机地址且匹配 DHCP 租约/网关网段时，在「应用程序」列优先展示对应**设备名 + 设备图标**（如 `iPhone`、`iPad`），并支持右键「为该设备创建 `SRC-IP` 策略规则」。

---

## 六、关键注意事项、防断网机制与 macOS 踩坑清单

1. **心跳看门狗（防断网核心）**
   - `FlameHelper` 每 2 秒检查 `utun` 接口是否存在、`198.18.0.2:53` 是否可响应，以及监听 `NSWorkspace` / IOKit 睡眠通知。
   - **一旦检测到 `FlameNE` 断开或 Mac 进入睡眠**：
     - 立刻将 `LANDnsForwarder` 切到上游真实 DNS；
     - 暂停对新设备的 DHCP `OFFER/ACK`；
     - 保留已分配设备通过 `pf` NAT 直连外网的能力，避免家里所有设备瞬间断网。
2. **信号与卸载清理**
   - `FlameHelper` 捕获 `SIGTERM` / `SIGINT` 后按严格顺序清理：`停 DHCP` → `停 :53 DNS` → `清空 pf Anchor + 释放 pfctl token` → `恢复 sysctl 原始值`。
   - `FlameHelperApp.swift` 卸载时先通过 `launchctl bootout` 让守护进程走正常 `SIGTERM` 清理退出，再移除 plist 与二进制。
3. **局域网 IPv6 逃逸问题（重要）**
   - 如果局域网主路由器同时下发了 IPv6 RA（SLAAC/DHCPv6），iPhone/Mac 等设备会优先通过主路由走 IPv6 直连外网，从而绕过本机 IPv4 旁路由。
   - 需在界面显著位置给出提示：若希望局域网设备流量 100% 经过 Flame 旁路由，建议在主路由器关闭 IPv6 或仅开启本机 IPv4 网关接管（切勿擅自让 Helper 伪造低优先级 RA 毒化局域网）。
4. **旧版 C `FlameHelper` 平滑升级**
   - 当前已安装的 `/Library/LaunchDaemons/com.alick.flame.helper.plist` 没有 `MachServices` 字段。升级安装新版 Swift `FlameHelper` 时，`FlameHelperApp.swift` 必须完整覆写 plist 并重新 `bootout` + `bootstrap`，否则沙箱主 App 连不上 XPC。
5. **沙箱 XPC 连接前缀校验**
   - 主 App 侧使用 `NSXPCConnection(machServiceName: "KLU8GF65GP.com.alick.flame.helper", options: .privileged)`（注意 `.privileged` 标志用于连接 `LaunchDaemon` 系统级 Mach 服务）。

---

## 七、分阶段实施计划与验收清单

| 阶段 | 核心内容 | 属性测试与验证标准 |
| :--- | :--- | :--- |
| **Phase 0：Helper 迁 Swift + XPC 骨架** | 搭建 `helper/daemon` + `helper/shim`；完整迁移进程归属扫描与 `19517/19518`；上线 Mach XPC + `audit_token` 签名校验 | `./scripts/run-bug-property-tests.sh` 全绿；请求页 App 归属 100% 零回归；未签名进程调 XPC 被拒 |
| **Phase 1：手动网关 MVP** | `GatewayController`（`sysctl` + `pf` Anchor + `SCDynamicStore`）+ `LANDnsForwarder`（`:53`）+ 看门狗降级 + `SourceRewriter` 多源 IP + 主界面「网关」开关 | `pf` 规则纯函数/IP 校验属性测试通过；真机测试：iPhone 手动填 Mac 为网关和 DNS，可正常刷网页、触发 Flame 规则、`SRC-IP` 与 MITM，且关闭 Flame/断开 VPN 时 iPhone 不断网 |
| **Phase 2：BPF DHCP 服务器** | `BPFDevice` + `DHCPServer`（四步握手、白名单/排除/全局模式、冲突检测、短租约持久化）+ 主界面设备管理列表 | DHCP 报文编解码 & 校验和属性测试（200 trials）通过；真机测试：白名单模式下仅已勾选手机从 Mac 拿 IP 并自动走 Flame，其余设备不受主路由影响 |
| **Phase 3：设备级可观测与策略** | 请求页根据局域网源 IP 关联设备名与设备图标；支持按设备一键生成 `SRC-IP` 策略规则 | 真机测试：请求页清晰区分本机 App 与局域网各设备流量，可按设备定向分流 |
