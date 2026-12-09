# 通用设置（General）缺口与逐项实施清单

对照官方 [Surge Manual — General Section Options](https://manual.nssurge.com/profile/general.html) 与 [mihomo General 配置](https://wiki.metacubex.one/en/example/conf/)，梳理 Flame 当前「通用」页及 `[General]` 段的所有缺失项、空壳项、实现方案与实施障碍。

- 开发阶段**不在 UI 中隐藏未实现项**，按本清单逐项实施，完成并验证一项即勾选一项。
- 状态图例：
  - `- [x]` 已全链路生效（UI → `ProfileStore` → `MergedTunnel` (`ne-config.json`) → `FlameNE`）
  - `- [ ]` 待实施（无硬性架构障碍，可直接推进）
  - `- [ ] ⚠️ 存在障碍` 存在平台或架构限制，下方已注明具体障碍与取舍方案

---

## 一、已有功能但细粒度/同步存在缺失（P0，优先补齐）

- [x] **HTTP / SOCKS5 独立监听 IP 绑定**（`http-listen` / `socks5-listen`）
  - **已实现**：`LocalProxySettings` 新增 `httpBindHost` / `socksBindHost`，支持各自绑定 `127.0.0.1`、`0.0.0.0` 或指定局域网 IP（HTTP 指定网卡 IP 时自动保留 `127.0.0.1` 以确保 macOS 系统代理不断）；`GeneralListenDetailPage` 已新增「监听地址」输入框并与「允许局域网连接」联动。

- [x] **修复切换/导入配置时本地代理认证凭据漏同步**（`localProxyUser` / `localProxyPassword`）
  - **已实现**：`ProfileStore.swift` 的 `syncSurgeSettingsIfPresent` 现已同步 `g.localProxyUser` 与 `g.localProxyPassword` 到 `localOverride`。

- [x] **局域网代理/网关访问限制在当前子网**（`proxy-restricted-to-lan` / `gateway-restricted-to-lan`）
  - **已实现**：`LocalProxySettings.restrictedToLAN`（默认开启）已在 HTTP 与 SOCKS5 监听入口校验客户端源 IP 是否为回环或私网/本机子网（RFC1918 / Link-Local / CGNAT / ULA），非局域网来源直接拒绝；监听设置页新增「仅限局域网访问」开关。

- [x] **同时设置系统 SOCKS 代理**（`set-system-socks-proxy`）
  - **已实现**：绕过 Apple `NEProxySettings` 无 SOCKS 字段的限制，通过 `FlameHelper`（root 守护进程，build v10）新增 Mach XPC 接口 `setSystemSocksProxy(enabled:host:port:)` 与 `SystemSocksProxyController`（调用 `/usr/sbin/networksetup`），在系统代理模式下同步写入系统 SOCKS 代理；已接入 `GatewayWatchdog` 与守护进程退出清理，隧道断连、休眠或退出时自动关闭，避免残留无效代理。通用页新增「同时设置系统 SOCKS 代理」开关（需在增强助手更新后台服务至 v10 后生效）。

- [x] **`block-quic` 补齐 `always-allow` 档位**
  - **已实现**：`QUICBlockMode`（`HostsResolver.swift`）、`StreamProxyEngine.shouldBlockQUIC`、`LocalProxyServer+SOCKS5` 以及 `GeneralSettingsSheet` / `MainWindow` 均已补齐 `always-allow`（「始终放行」）。

---

## 二、通用页已有 UI 但尚未接通 NE（空壳项逐项打通）

### 2.1 高优先级（核心路由、DNS 与协议行为）

- [x] **总是返回真实 IP**（`always-real-ip` / mihomo `dns.fake-ip-filter`）
  - **已实现**：全链路下发至 `DnsProxy.setAlwaysRealIP(_:)`，命中精确/通配符/后缀名单的域名跳过 Fake-IP 分配，直接返回真实 IP。

- [x] **DNS 回退系统**（`dns-fallback-system`）
  - **已实现**：通用页开关与 `MergedTunnel.shared.dnsFallbackPhysical` 双向联动，`ProfileStore` 同步时自动写入运行态。

- [x] **TUN 包含路由**（`tun-included-routes`）
  - **已实现**：合法 IPv4 CIDR 下发至 `PacketDispatcher.setExtraIncludes(_:)` 并并入 `ipv4.includedRoutes` 与 `settingsSignature`。

- [x] **启用 IPv6 与 IPv6 虚拟网卡模式**（`ipv6` / `ipv6-vif`）
  - **已实现**：`ipv6 = false` 时 `DnsProxy` 直接对 AAAA 返回 NODATA；`ipv6-vif` 按 `disabled` / `auto` / `always` 控制 `PacketDispatcher.buildSettings` 中的 `NEIPv6Settings` 与 Fake-IPv6。

- [x] **强制 HTTP 引擎域名 & 强制原始 TCP 域名**（`force-http-engine-hosts` / `always-raw-tcp-hosts`）
  - **已实现**：下发至 `ProtocolSniffer.shared.configureHostLists(forceHTTP:rawTCP:)`，`StreamProxyEngine+HevBridge` 命中 `rawTCPHosts` 时跳过协议嗅探直接按原始 TCP 透传。

- [x] **拒绝连接时返回错误页**（`show-error-page-for-reject`）
  - **已实现**：下发至 `RejectResponder.setShowErrorPageForReject(_:)`，开启后在 `LocalProxyServer` 与 `HTTP1Engine` 命中 `REJECT` 的明文 HTTP 请求返回可读 403 HTML 拦截页。

- [x] **代理使用本地 Host 映射**（`use-local-host-item-for-proxy`）
  - **已实现**：下发至 `HostsResolver.configureProxyHostOverride(entries:readEtcHosts:enabled:)`，在 `StreamProxyEngine+HevBridge.swift` 与 `LocalProxyServer+Routing.swift` 拨号前自动将命中本地 `[Host]` 或 `/etc/hosts` 静态 IPv4 的域名替换为映射 IP。

### 2.2 中优先级（mihomo 性能与协议增强）

- [x] **统一延迟测速**（`unified-delay`）
  - **已实现**：下发至 `DialerRegistry.shared.setUnifiedDelay(_:)`；开启时（默认）扣除代理握手耗时，仅测量建连后的 HTTP 往返纯 RTT；关闭时计入完整建连与握手总耗时。

- [x] **多 IP 并发连接**（`tcp-concurrent`）
  - **已实现**：下发至 `DirectEgress.setTCPConcurrent(_:)` 与 `ProxyTransport.setTCPConcurrent(_:)`；开启后域名解析出多个 IP 时并发发起最多 4 路建连竞速，取最先就绪的连接并取消其余连接。

- [x] **TCP 保活间隔**（`keep-alive-interval`）
  - **已实现**：下发至 `DirectEgress.setKeepAliveInterval(_:)`（POSIX `SO_KEEPALIVE` / `TCP_KEEPALIVE` / `TCP_KEEPINTVL`）与 `ProxyTransport.setKeepAliveInterval(_:)`（`NWProtocolTCP.Options.enableKeepalive` / `keepaliveIdle` / `keepaliveInterval`）。

- [x] **全局 TLS 指纹**（`global-client-fingerprint`）
  - **已实现**：下发至 `SurgeRuntimeConfig.globalClientFingerprint`，在 `MergedProvider+Nodes.swift` 注册流式节点时对未显式指定 `client-fingerprint` 的节点自动回退生效（`none` 时不覆写）。

- [x] **进程匹配模式**（`find-process-mode`）
  - **已实现**：下发至 `RequestLog.setFindProcessMode(_:)`；设为 `off` 时停止向 `FlameHelper` 推送连接源端口以节省进程归属扫描开销，`strict` / `always` 按策略推送。

---

## 三、Surge Mac / mihomo 官方有、但 Flame 模型与 UI 均缺失的新增项

- [x] **加密 DNS 跟随出站模式**（`encrypted-dns-follow-outbound-mode`）
  - **已实现**：新增配置字段、通用页开关及全链路下发至 `DnsProxy.setEncryptedDNSFollowOutboundMode(_:)` 与 `DnsProxy.setProxiedEncryptedDNSHandler(_:)`；开启后 DoH/DoT 查询按当前出站模式（规则/全局）经 `ProxyDialer` + `BoringTLSStream` 转发，同时对代理服务器自身域名与加密 DNS 服务器域名强制直连防回环。
- [x] **加密 DNS 跳过证书验证**（`encrypted-dns-skip-cert-verification`）
  - **已实现**：新增配置字段、通用页开关及全链路下发至 `DnsProxy.setEncryptedDNSSkipCertVerification(_:)`，覆盖 DoH（单次与连接池）、DoT（`DnsDoTConnection`）与 DoQ 的 TLS 校验回调。
- [x] **允许 DNS SVCB 查询**（`allow-dns-svcb`）
  - **已实现**：新增配置字段、通用页开关及全链路下发至 `DnsProxy.setAllowDNSSVCB(_:)`，默认对代理域屏蔽 TYPE 64/65（SVCB/HTTPS）记录，开启后放行（MITM 解密域的 ECH 剥离仍保持优先）。
- [x] **增强模式 ICMP 转发开关**（`icmp-forwarding`）
  - **已实现**：新增配置字段、通用页开关及全链路下发至 `PacketDispatcher.setICMPForwarding(_:)`，关闭时在 `PacketDispatcher+Pump.swift` 入口直接丢弃 IPv4 ICMP（proto 1）与 IPv6 ICMPv6（proto 58）。
- [x] **UDP 连通性测试参数**（`proxy-test-udp`）
  - **已实现**：支持 `hostname@ipv4` 格式校验、通用页二级设置页及全链路下发至 `StreamProxyEngine.setDefaultProbeConfig(url:timeout:udpTarget:)`；`DialerRegistry.probeUDP(policy:hostname:serverIP:timeout:completion:)` 通过节点 `UDPFlowTransport` 发送 RFC 1035 DNS A 查询并校验回包与延迟，外部控制面 `/proxies/:name/delay?udp=true` 亦已接通。
- [x] **按关键词跳过协议嗅探**（`always-raw-tcp-keywords`）
  - **已实现**：新增配置字段、通用页列表二级页及全链路下发至 `ProtocolSniffer.shared.configureHostLists(forceHTTP:rawTCP:rawTCPKeywords:)`，按子串匹配跳过嗅探。
- [x] **HTTP API 启用 HTTPS**（`http-api-tls`）
  - **已实现**：新增配置字段、通用页开关及 Web 控制台 `https://` 地址联动；在 `MITMTLSServer.mm` 新增 `MITMTLSExportLeafPKCS12` 复用 MITM CA 为 `127.0.0.1` / `localhost` / `::1` 及自定义监听地址签发多 SAN 叶子证书，经 `MITMRuntime.makeServerTLSIdentity(hosts:)` 注入 `ExternalController` 的 `NWProtocolTLS.Options`（未生成 MITM CA 时优雅回退明文 HTTP 并记日志，重签 CA 时自动热重载 TLS 监听）。
- [x] **全局默认出站网卡**（mihomo `interface-name`）
  - **已实现**：新增配置字段、通用页二级页及全链路下发至 `DirectEgress.setDefaultInterfaceName(_:)` 与 `ProxyTransport.setDefaultInterfaceName(_:)`，节点未单独指定网卡时自动绑定该物理网卡。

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
