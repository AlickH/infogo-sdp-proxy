# 通用设置（General）缺口与逐项实施清单

对照官方 [Surge Manual — General Section Options](https://manual.nssurge.com/profile/general.html) 与 [mihomo General 配置](https://wiki.metacubex.one/en/example/conf/)，梳理 Flame 当前「通用」页及 `[General]` 段的所有缺失项、空壳项、实现方案与实施障碍。

- 开发阶段**不在 UI 中隐藏未实现项**，按本清单逐项实施，完成并验证一项即勾选一项。
- 状态图例：
  - `- [x]` 已全链路生效（UI → `ProfileStore` → `MergedTunnel` (`ne-config.json`) → `FlameNE`）
  - `- [ ]` 待实施（无硬性架构障碍，可直接推进）
  - `- [ ] ⚠️ 存在障碍` 存在平台或架构限制，下方已注明具体障碍与取舍方案

---

## 一、已有功能但细粒度/同步存在缺失（P0，优先补齐）

- [ ] **HTTP / SOCKS5 独立监听 IP 绑定**（`http-listen` / `socks5-listen`）
  - **现状**：`LocalProxySettings`（`ne/Merged/Net/LocalProxyServer.swift`）只有 `httpPort`、`socksPort` 和一个共享的 `allowLAN` 布尔开关，只能在 `127.0.0.1` 和 `0.0.0.0` 二选一，无法指定绑定到某个具体网卡 IP（如 `192.168.x.x`、Tailscale IP），也无法让 HTTP 和 SOCKS5 各自独立控制监听地址。
  - **怎么补**：
    1. `ne/Merged/Net/LocalProxyServer.swift`：`LocalProxySettings` 增加 `httpBindHost: String`、`socksBindHost: String`（默认 `127.0.0.1`，开启局域网时为 `0.0.0.0` 或自定义 IP）；`NWListener` 创建时按各自 `bindHost` 绑定 `requiredLocalEndpoint`。
    2. `macapp/MergedTunnel.swift`：持久化并向 `ne-config.json` 的 `localProxy` 写入 `httpBindHost` / `socksBindHost`。
    3. `macapp/Core/ProfileStore.swift`：`syncSurgeSettingsIfPresent` 解析 `http-listen` / `socks5-listen` 的完整 `host` + `port` 并下发。
    4. `macapp/GeneralSettingsSheet.swift`：`GeneralListenDetailPage` 增加「监听地址」输入框（支持选择或填写 `127.0.0.1` / `0.0.0.0` / 本机局域网 IP），并与「允许局域网连接」联动。

- [ ] **修复切换/导入配置时本地代理认证凭据漏同步**（`localProxyUser` / `localProxyPassword`）
  - **现状**：`ProfileStore.swift:158-194` 同步 `http-listen` / `socks5-listen` 时未把 `g.localProxyUser` 和 `g.localProxyPassword` 写入 `localOverride`，导致从配置文件导入或切换档案后认证信息不生效（仅在监听页手动点保存时才生效）。
  - **怎么补**：在 `ProfileStore.swift` 的 `syncSurgeSettingsIfPresent` 中同步 `g.localProxyUser` 与 `g.localProxyPassword` 到 `localOverride`。

- [ ] **局域网代理/网关访问限制在当前子网**（`proxy-restricted-to-lan` / `gateway-restricted-to-lan`）
  - **现状**：开启 `0.0.0.0` 监听后无源 IP 子网校验（若用户误开路由器 DMZ 存在暴露公网风险）。
  - **怎么补**：在 `LocalProxyServer.swift` 接受新连接时校验远端 IP 是否属于回环或 RFC1918 / 本机子网（可配置开关，默认开启），非局域网来源直接拒绝并记日志。

- [ ] **同时设置系统 SOCKS 代理**（`set-system-socks-proxy`）
  - **现状**：系统代理模式目前只向 macOS 下发 HTTP/HTTPS 系统代理，未同步下发 SOCKS 代理。
  - **怎么补**：在 `MergedProvider.buildSettings` 构建 `NEProxySettings` 时，根据配置决定是否同时设置 `socksServer`（需验证 macOS `NETunnelProvider` 对 `NEProxySettings` SOCKS 字段支持度，若 NE API 不支持则改由 `FlameHelper` / `networksetup -setsocksfirewallproxy` 下发）。

- [ ] **`block-quic` 补齐 `always-allow` 档位**
  - **现状**：当前只支持 `per-policy`、`all-proxy`、`all` 三档，缺少 Surge 官方的 `always-allow`（忽略单节点 `block-quic`，全局放行 QUIC）。
  - **怎么补**：在 `GeneralSettingsSheet.swift`、`MainWindow.swift` 及 `ne/` 的 QUIC 拦截判断处补齐 `always-allow` 分支。

---

## 二、通用页已有 UI 但尚未接通 NE（空壳项逐项打通）

### 2.1 高优先级（核心路由、DNS 与协议行为）

- [ ] **总是返回真实 IP**（`always-real-ip` / mihomo `dns.fake-ip-filter`）
  - **现状**：`Profile.GeneralSettings.alwaysRealIP` 已解析、UI 可增删，但未写入 `ne-config.json`，`DnsProxy` 未读取。
  - **怎么补**：
    1. `MergedTunnel.SurgeRuntimeOptions` 增加 `alwaysRealIP: [String]`，`ProfileStore.swift` 透传 `g.alwaysRealIP`。
    2. `ne/Merged/Net/DnsProxy.swift` 接收域名通配符/后缀列表，在决定是否分配 Fake-IP 前先匹配该名单，命中则直接向上游查询并返回真实 IP。

- [ ] **DNS 回退系统**（`dns-fallback-system`）
  - **现状**：通用页开关为空壳；而 `SettingsPane.swift` 的 DNS 二级页已有独立生效的 `dnsFallbackPhysical`（加密上游全部失败时回落物理 DNS），两者语义重叠且未联动。
  - **怎么补**：在 `ProfileStore.swift` 与 `GeneralSettingsSheet.swift` 中将 `dns-fallback-system` 与 `MergedTunnel.shared.dnsFallbackPhysical` 双向绑定，确保修改任意一处都同步生效。

- [ ] **TUN 包含路由**（`tun-included-routes`）
  - **现状**：`tun-excluded-routes` 已接通，但 `tun-included-routes` 未下发至 NE。
  - **怎么补**：
    1. `MergedTunnel.SurgeRuntimeOptions` 增加 `tunIncludedRoutes: [String]`（过滤合法 IPv4/IPv6 CIDR），`ProfileStore.swift` 透传。
    2. `ne/Merged/Core/MergedProvider.swift` 在 `buildSettings` 中将 `tunIncludedRoutes` 追加到 `ipv4Settings.includedRoutes`（使细分路由优先级高于物理网卡直连路由）。

- [ ] **启用 IPv6 与 IPv6 虚拟网卡模式**（`ipv6` / `ipv6-vif`）
  - **现状**：两项均未从 `ProfileStore` 下发至 `ne-config.json`；NE 侧 `DnsProxy` 与 `MergedProvider.buildSettings` 未按这两个开关动态控制 AAAA 查询与 `NEIPv6Settings`。
  - **怎么补**：
    1. `MergedTunnel.SurgeRuntimeOptions` 增加 `ipv6: Bool` 和 `ipv6VIF: String`（`disabled` / `auto` / `always`）。
    2. `DnsProxy.swift`：当 `ipv6 == false` 时对 AAAA 请求直接返回空应答（NODATA），避免无 IPv6 网络下的额外 DNS 延迟。
    3. `MergedProvider.swift`：`buildSettings` 按 `ipv6VIF`（`auto` 时检测物理网卡是否有公网 IPv6）装配 `NEIPv6Settings` 与 IPv6 路由。

- [ ] **强制 HTTP 引擎域名 & 强制原始 TCP 域名**（`force-http-engine-hosts` / `always-raw-tcp-hosts`）
  - **现状**：UI 已可配置列表，但未下发至 NE，也未接入 `ProtocolSniffer.swift` 与 `StreamProxyEngine`。
  - **怎么补**：
    1. `MergedTunnel.SurgeRuntimeOptions` 增加 `forceHTTPEngineHosts: [String]` 与 `rawTCPHosts: [String]`。
    2. `ne/Merged/Rule/ProtocolSniffer.swift` & `StreamProxyEngine.swift`：连接建立时优先查 `rawTCPHosts`（命中则跳过 HTTP/TLS 嗅探直接原始 TCP 透传），再查 `forceHTTPEngineHosts`（命中非 80 端口也交由 `HTTP1Engine` 处理以支持改写与抓包）。

- [ ] **拒绝连接时返回错误页**（`show-error-page-for-reject`）
  - **现状**：`ne/Merged/Net/RejectResponder.swift` 已有基础拒绝应答，但未接入 `show-error-page-for-reject` 开关。
  - **怎么补**：将 `showErrorPageForReject: Bool` 写入 `SurgeRuntimeOptions`，在 `LocalProxyServer.swift` / `HTTP1Engine.swift` 命中 `REJECT` 策略且为明文 HTTP 请求时，按开关返回可读 HTML 拦截提示页而非裸 403/RST。

- [ ] **代理使用本地 Host 映射**（`use-local-host-item-for-proxy`）
  - **现状**：`SurgeRuntimeOptions` 已下发 `hosts` 列表，但走代理出站时仍直接发送原始域名给远端代理，未受此开关控制。
  - **怎么补**：下发 `useLocalHostItemForProxy: Bool`；在 `StreamProxyEngine.swift` 与 `LocalProxyServer.swift` 拨号前，若开启该开关且目标域名命中本地 `[Host]` 或 `/etc/hosts` 映射，则改用映射后的 IP 发起代理连接。

### 2.2 中优先级（mihomo 性能与协议增强）

- [ ] **统一延迟测速**（`unified-delay`）
  - **现状**：仅保存字段，未接入测速逻辑。
  - **怎么补**：下发 `unifiedDelay: Bool` 至 `SurgeRuntimeOptions`；在 `ne/Merged/Core/LatencyStore.swift`（或代理测速器）启用时，在复用已建立连接上发送第二次 HEAD/GET 请求测量纯 RTT，去除 TCP/TLS 握手耗时。

- [ ] **多 IP 并发连接**（`tcp-concurrent`）
  - **现状**：仅保存字段，未接入拨号器。
  - **怎么补**：下发 `tcpConcurrent: Bool`；在 `ne/Merged/Net/DirectEgress.swift` 与 `ProxyTransport.swift` 解析到多个目标 IP 时，启用错峰并发建连（Happy Eyeballs），取最先握手成功的连接并取消其余连接。

- [ ] **TCP 保活间隔**（`keep-alive-interval`）
  - **现状**：仅保存字段，未下发至 NE。
  - **怎么补**：下发 `keepAliveInterval: Int`；在 `DirectEgress.swift` / `ProxyTransport.swift` 的 `NWProtocolTCP.Options` 中设置 `enableKeepalive = true`、`keepaliveIdle` 与 `keepaliveInterval`。

- [ ] **全局 TLS 指纹**（`global-client-fingerprint`）
  - **现状**：单节点已支持 `client-fingerprint`，但全局默认指纹未下发。
  - **怎么补**：下发 `globalClientFingerprint: String`；在 `MergedProvider+Nodes.swift` 装配各出站节点配置时，若节点未显式指定 `client-fingerprint`，则回退使用全局指纹（`none` 时不覆写）。

- [ ] **进程匹配模式**（`find-process-mode`）
  - **现状**：目前应用识别始终由 `FlameHelper` 被动提供，未按 `strict` / `always` / `off` 控制查询开销。
  - **怎么补**：下发 `findProcessMode: String`；`off` 时跳过进程归属查询与规则匹配，`strict` 时仅在规则含 `PROCESS-NAME`/`PROCESS-PATH` 或 UI 打开请求页时查询，`always` 时每条连接均查询。

---

## 三、Surge Mac / mihomo 官方有、但 Flame 模型与 UI 均缺失的新增项

- [ ] **加密 DNS 跟随出站模式**（`encrypted-dns-follow-outbound-mode`）
  - **怎么补**：在 `Profile.GeneralSettings`、`DnsSettingsPage`、`DnsProxy.swift` 增加开关，开启后 DoH/DoT/DoQ 查询按分流规则走代理而非强制物理网卡直连（需注意防回环：代理服务器自身域名必须直连解析）。
- [ ] **加密 DNS 跳过证书验证**（`encrypted-dns-skip-cert-verification`）
  - **怎么补**：在 `DnsProxy.swift` / `DnsDoTConnection.swift` 的 TLS 参数中按开关允许自签名 DoT/DoH 证书（适用于企业内网自建加密 DNS）。
- [ ] **允许 DNS SVCB 查询**（`allow-dns-svcb`）
  - **怎么补**：在 `DnsProxy.swift` 中默认屏蔽 TYPE 64/65（SVCB/HTTPS）记录以防绕过 Fake-IP，开启该选项后放行。
- [ ] **增强模式 ICMP 转发开关**（`icmp-forwarding`）
  - **怎么补**：在 `PacketDispatcher.swift` 的 ICMP 处理路径增加开关，关闭时丢弃 ICMP 包以满足高隐私场景（防 ping 泄露真实出口）。
- [ ] **UDP 连通性测试参数**（`proxy-test-udp`）
  - **怎么补**：支持 `hostname@ipv4` 格式，在测速模块增加 UDP DNS 探测校验节点 UDP 转发可用性。
- [ ] **按关键词跳过协议嗅探**（`always-raw-tcp-keywords`）
  - **怎么补**：与 `always-raw-tcp-hosts` 同路径接入 `ProtocolSniffer.swift`，按子串匹配跳过嗅探。
- [ ] **HTTP API 启用 HTTPS**（`http-api-tls`）
  - **怎么补**：`ExternalController.swift` 的 `NWListener` 复用 MITM CA 签发本机服务端证书提供 TLS 监听。
- [ ] **全局默认出站网卡**（mihomo `interface-name`）
  - **怎么补**：在 `DirectEgress.swift` 与代理拨号器默认绑定指定物理网卡（节点自身 `interface-name` 优先级更高）。

---

## 四、存在实施障碍的项（标明障碍与建议）

- [ ] ⚠️ 存在障碍：**允许热点访问**（`allow-hotspot-access`）
  - **障碍**：这是 **Surge iOS 专属参数**（iOS 个人热点使用独立桥接接口，需要单独授权）。macOS 上没有独立的个人热点网络共享接口控制，开启「互联网共享」时本质仍走局域网接口（由 `allow-wifi-access` / `0.0.0.0` 覆盖）。
  - **建议**：保留配置解析与序列化以兼容导入 iOS Surge 配置；macOS 侧无需额外实现，或在说明中标注「iOS 配置兼容项，macOS 请使用监听地址 / 允许局域网连接」。

- [ ] ⚠️ 存在障碍：**Wi-Fi 助理**（`wifi-assist`）与 **混合网络**（`all-hybrid`）
  - **障碍**：两者均为 **Surge iOS 专属参数**，依赖 iOS 的 Wi-Fi + 蜂窝数据双链路。macOS 设备通常无蜂窝网卡，且在 `NEPacketTunnelProvider` 沙箱内强行跨多物理接口双发 TCP/DNS（Multipath）缺乏系统级蜂窝回退语义，收益极低且容易引发非预期流量计费/路由抖动。
  - **建议**：保留配置字段兼容导入导出；macOS 侧标记为「仅兼容配置，macOS 暂不适用」。

- [ ] ⚠️ 存在障碍：**UDP 优先**（`udp-priority`）
  - **障碍**：当前数据面基于 `PacketDispatcher` + `hev-socks5-tunnel` 单泵循环处理 IP 包，并未拆分高/低优先级发送队列；要在高负载下真正做到 UDP 抢占 TCP，需要改造 `PacketDispatcher+Pump.swift` 引入双优先级调度队列与背压控制，改动面大、回归风险高，且在 macOS 桌面端高算力环境下实际收益有限。
  - **建议**：排在所有核心功能之后，若未来出现高带宽 TCP 打满导致游戏 UDP 抖动时再立项改造。

- [ ] ⚠️ 存在障碍：**GeoData 模式**（`geodata-mode`）
  - **障碍**：mihomo 的 `geodata-mode: true` 需要加载 V2Ray protobuf 格式的 `geoip.dat` 与 `geosite.dat`（通常 5–15 MB）。macOS `NEPacketTunnelProvider` 虽比 iOS 内存宽裕，但全量反序列化 `geosite.dat` 仍会显著拉高扩展常驻内存与冷启动耗时，且项目当前已围绕 MaxMind MMDB 建立 `GeoIPUpdater` 与 `GEOIP` / `IP-ASN` 链路。
  - **建议**：若需支持 `GEOSITE` 规则，优先采用流式/按需索引的轻量 `.dat` 读取器（避免引入重型 protobuf 运行时），单独立项实现。

- [ ] ⚠️ 存在障碍：**增强模式崩溃防漏流量**（Surge Mac 6.13+ `vif-lockdown`）
  - **障碍**：需要在 `FlameHelper`（root 守护进程）中维护持久化 `pf` 防火墙阻断规则，当 `FlameNE` 异常崩溃或升级重启时拦截所有直连出站；一旦看门狗异常或卸载不干净，极易导致用户整机彻底断网，必须配套独立的紧急恢复机制与严格的状态机测试。
  - **建议**：单独作为高风险安全特性立项，不与常规通用设置混在一起做。

---

## 五、已全链路生效基准（对照参考）

- [x] `http-listen`（端口与全局 LAN 开关）
- [x] `socks5-listen`（端口与全局 LAN 开关）
- [x] `allow-wifi-access`（映射为 `allowLAN`）
- [x] `skip-proxy`（系统代理绕过名单）
- [x] `tun-excluded-routes`（TUN 排除路由）
- [x] `http-api`（外部控制 REST / WebSocket API，已接通）
- [x] `http-api-web-dashboard`（内置零依赖 Web 控制台，已接通）
- [x] `dns-server`（上游 DNS 服务器）
- [x] `encrypted-dns-server`（DoH / DoT / DoQ 加密 DNS）
- [x] `hijack-dns`（DNS 劫持）
- [x] `exclude-simple-hostnames`（直连局域网短主机名）
- [x] `read-etc-hosts`（读取 `/etc/hosts`）
- [x] `proxy-test-url`（代理测速地址）
- [x] `internet-test-url`（互联网连通性测试地址）
- [x] `test-timeout`（测速超时）
- [x] `udp-policy-not-supported-behaviour`（UDP 回退行为）
- [x] `block-quic`（`per-policy` / `all-proxy` / `all`）
- [x] `geoip-maxmind-url`（GeoIP 数据库来源）
- [x] `loglevel`（日志级别）
