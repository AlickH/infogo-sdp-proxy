# 原生代理迁移：计划与现状

目标：**尽量用原生实现替代 mihomo**，前提是

1. 摆脱 GPLv3（mihomo 是 GPLv3，静态链接后整个 App 受其约束）
2. **协议不精简**——mihomo 支持的 28 种类型都要能继续用
3. 用户体验不降级——不能为了「原生」牺牲功能

---

## 一、已完成

| 项 | 位置 | 验证 |
|---|---|---|
| `Dialer` 抽象 + `ProxyStream` + 策略名注册表 | `ne/Proxy/Dialer.swift` | 构建通过 |
| SOCKS5 原生实现（RFC1928/1929，含 TLS 变体） | `ne/Proxy/SOCKS5Dialer.swift` | 真实节点带认证 25.0 MB/s |
| HTTP / HTTPS 代理（CONNECT + Basic） | `ne/Proxy/HTTPProxyDialer.swift` | 真实节点 25.0 / 20.8 MB/s |
| Trojan（TLS + SHA224） | `ne/Proxy/TrojanDialer.swift` | 与 sing-box 互通，27.2 MB/s |
| AnyTLS（多路复用 + 空闲会话复用 + 默认填充规则） | `ne/Proxy/AnyTLSDialer.swift`、`AnyTLSPadding.swift` | 与 sing-box 互通，24.0 MB/s；复用后拨号 0.1ms |
| Shadowsocks（经典 AEAD：aes-128/192/256-gcm、chacha20-ietf-poly1305） | `ne/Proxy/ShadowsocksDialer.swift` | 与 sing-box 互通，23.3 MB/s |
| Shadowsocks 2022（aes-128/256-gcm、chacha20-poly1305；单用户 + EIH 多用户） | `Shadowsocks2022.swift` + `Blake3.swift` | 与 sing-box 互通，24.8 MB/s |
| VLESS（TCP / TLS / ws / grpc / **REALITY** / **vision**） | `ne/Proxy/VLESSDialer.swift`、`VLESSProtocol.swift`、`RealityTLS.mm`、`RealityVision.swift` | 与 xray-core / sing-box 互通；REALITY+vision 1MB 回显 70–104 MB/s；REALITY 的 ws / grpc 64KB 回显 |
| WebSocket 传输层（trojan / vless / vmess 的 `network: ws`） | `ne/Proxy/WebSocket.swift` | 与 sing-box 互通，vless wss 27.2 MB/s；叠在 REALITY 自写 TLS 上通过 |
| gRPC 传输层（`network: grpc`，HTTP/2 + protobuf Hunk） | `ne/Proxy/GRPCTransport.swift`、`TransportLayer.swift` | 与 sing-box 互通，vless gRPC 18.9 MB/s；叠在 REALITY 自写 TLS 上通过 |
| TUIC v5（QUIC TCP，连接复用） | `ne/Proxy/TUICDialer.swift` | 与 sing-box 互通，200MB 8.5 MB/s（sing-box 客户端同路径 7.9） |
| ZeroTier（MPL Go 引擎 + iplink） | `tsbridge/zerotier.go`、`ne/ZeroTierRuntime.swift`、`ne/Merged/ZeroTierEngine.swift` | Go 桥 ad-hoc 网络拿到地址、Stop 解除读阻塞；NE/App 构建通过；真实网络端到端待验证 |
| Sudoku（TCP；ascii/entropy/方向表/自定义表；pure + packed 下行） | `ne/Proxy/SDPDialer.swift` | 与 mihomo v1.19.34 服务端 8 组配置互操作，1MB 回显；App 构建通过 |
| Mieru（TCP；XChaCha20 / PBKDF2 / 分段 / padding） | `ne/Proxy/SDPDialer.swift` | 与 mita v3.39 本机联调，1MB 回显 104 MB/s；ProxyProbe 159 MB/s |
| ShadowsocksR（origin / auth_sha1_v4 / auth_aes128_md5 / auth_aes128_sha1；aes-128/192/256-cfb；plain） | `ne/Proxy/SSRDialer.swift` | 上游 Python SSR 3.4.0 服务端 + 入库参考服务端双端互通，64/1200/8192/65536B 回显 |
| VMess（AEAD 头；auto / aes-128-gcm / chacha20-poly1305 / none） | `VMessDialer.swift` + `VMessCrypto.swift` | 与 sing-box 互通，25.8 MB/s |
| 事件驱动转发（fd ↔ ProxyStream，含半关闭） | `ne/Proxy/NativeRelay.swift` | 本机下行 ~1.1GB/s、上行 ~1.7GB/s |
| 可重复基准 | `Tools/RelayBench`、`scripts/run-relay-bench.sh` | 三个用例（下/上/半关闭）全过 |
| 真实节点探针 | `Tools/ProxyProbe`、`scripts/run-proxy-probe.sh` | 全部原生协议实过 200MB |
| 代理页「+」菜单 + 参数表单 | `MainWindow` / `ProxyEditSheet` / `NativeProxyTypes` | 截图确认 |
| 许可审计（13 个 GPL 模块全来自 mihomo） | 一次性脚本 | 已确认 |

---

## 一.一、许可证约束（为什么是「独立实现」而不是「逆向」）

这些协议全部是开源的，mihomo 里的 adapter 也全部是开源的（GPLv3）。
不能直接拷贝代码的原因只有一条：**GPLv3 传染**——静态链接后整个 App 受 GPLv3 约束。
所以每个协议都要按公开规范独立实现（可以读参考实现理解行为，但代码必须自己写）：

| 协议 | 公开来源 | 许可证 |
|---|---|---|
| mieru | `enfein/mieru`（含协议规范） | GPLv3 |
| sudoku | `sudoku` 上游仓库 | GPLv3 |
| shadowquic | `shadowquic` 上游仓库 | GPLv3 |
| openvpn | OpenVPN 协议文档/实现 | GPLv2 |
| masque | RFC 9298（CONNECT-UDP）、RFC 9484（CONNECT-IP） | RFC + 开源实现可参考 |
| mihomo（兜底） | metacubex/mihomo | GPLv3 |

---

## 二、转发吞吐（已解决）

上一版把 ~128KB/s 当成转发层的天花板，据此定的「先修吞吐」。本轮用可重复
的基准重测，结论是：**当前代码的转发层不是瓶颈**，旧数字来自修复前的代码。

### 2.1 当前实测

`./scripts/run-relay-bench.sh --size 128`（本机回环，链路与线上同形）：

| 方向 | 吞吐 |
|---|---|
| fd → 上游（上传） | ~1.7–1.8 GB/s |
| 上游 → fd（下载） | ~0.9–1.1 GB/s |
| 半关闭（发完 FIN 再读响应） | 通过（128MB + 回显校验） |

真实 WAN（阿里云上海 VPS 做对端，200MB 文件，线路约 200Mbps）：

| 协议 | 吞吐 |
|---|---|
| socks5（带认证） | 25.0 MB/s |
| http | 25.0 MB/s |
| https（TLS 到代理） | 20.8 MB/s |
| trojan | 27.2 MB/s |
| anytls | 24.0 MB/s |
| ss (aes-128-gcm) | 23.3 MB/s |
| ss2022 (aes-256-gcm) | 24.8 MB/s |
| vless (TLS) | 21.7 MB/s |
| vmess (TLS, aes-128-gcm) | 25.8 MB/s |
| vless (wss) | 27.2 MB/s |
| trojan (wss) | 20.4 MB/s |
| vmess (wss) | 19.4 MB/s |
| vmess (gRPC) | 18.6 MB/s |
| vless (gRPC) | 18.9 MB/s |
| trojan (gRPC + TLS) | 18.2 MB/s |
| tuic（TCP，QUIC） | 8.5 MB/s |
| ssr（origin/plain，aes-256-cfb，**回环**） | 554 MB/s（非 WAN，仅验证协议） |

都在同一条线路的上限附近，协议本身的开销可以忽略。

### 2.2 修掉的四个真问题

1. **send 一次只有一个在途**。原来每发 32KB 就等完成回调再发下一块，
   吞吐上限退化为「块大小 / 完成回调耗时」。改成按字节预算（384KB）
   允许多个 send 在途，块大小 64KB。
2. **send 完成后没有重新泵 fd**。`DispatchSourceRead` 只在有新数据到达时
   回调；读到高水位停下后如果只 flush 不读，已经缓冲在 socket 里的数据
   和 EOF 就永远没人处理（半关闭的 FIN 发不出去、传输周期性卡顿）。
   **EOF 之后也必须继续 flush 积压**，否则最后一段数据永远发不完。
3. **半关闭写法错误**。`send(nil, .defaultMessage, isComplete: true)` 的
   完成回调正常返回，但对端永远读不到 EOF；必须用 `.finalMessage`。
4. **fd 所有权错误**。`handleSocks` 的 `defer` 会在异步拨号完成前关掉
   客户端 fd，回调里再 `dup` 拿到的是已回收的 fd 号（SOCKS 成功应答也
   发不出去）。改成拨号前先 `dup`，成功/失败都用副本。

### 2.3 关于旧的 128KB/s

那个数字是「重新泵 fd」补丁之前测的：同上补丁的提交信息里写着
「实测 5MB 只跑到 127KB/s」，修复就在同一提交里，但之后没有复测，
文档把旧数字当成了现状。

---

## 三、协议迁移顺序

按**工程依赖**排，不按使用量（这是通用客户端，用户手里什么协议都可能有）。

| 阶段 | 协议 | 路径 | 状态 |
|---|---|---|---|
| 0 | socks5 / socks5-tls | 原生 Swift | ✅ |
| 1 | http / https、trojan、anytls | 原生 Swift + `Network.framework` TLS | ✅（trojan 的 tcp / ws / grpc） |
| 2 | ss / ss2022 | 原生 Swift + CryptoKit / BLAKE3 | ✅（经典 AEAD + 2022 单用户 / EIH 多用户；ChaCha 多用户走 Go） |
| 3 | vless / vmess（TCP / TLS / WS / gRPC） | 原生 Swift + `Network.framework` TLS | ✅（vmess alterId>0 走 Go） |
| 4 | tuic | 原生 Swift + `NetworkConnection<QUIC>` | ✅ TCP 原生（UDP / 独立 SNI 走 Go） |
| 5 | hysteria2 / hysteria v1 | **原生 SwiftQUIC**（`Hysteria2SwiftClient.swift` / `Hysteria1SwiftClient.swift`；`HysteriaQUICC.mm` 只剩包连接层 obfs） | ✅ hysteria2：HTTP/3 认证 + TCP + UDP + Salamander/Gecko + 端口跳跃 + Brutal；✅ v1：认证 + TCP + UDP + XPlus/wechat 混淆 + 端口跳跃（faketcp 在官方 macOS 构建不存在，配置明确报错） |
| 5b | ssh | **BSD 的 libssh2 1.11.1**（`ne/Proxy/SSHClient.mm`，静态编译进 Vendor） | ✅ 私钥认证（含 passphrase）、direct-tcpip、host-key pin；密码认证代码已接，本机非 root sshd 无法验证 |
| 6 | vless + REALITY / REALITY + `xtls-rprx-vision` / REALITY + ws、grpc | **原生**：自写 TLS 1.3（`ne/Proxy/RealityTLS.mm`，BoringSSL 只做密码学原语）+ vision 封帧（`RealityVision.swift`）+ 复用 ws/grpc 传输层 | ✅ 本机 xray REALITY 服务端 E2E（含逐字节 AuthKey 向量、vision Direct 双向切换）；REALITY+grpc 过 xray、REALITY+ws 过 sing-box；UDP 不支持（明确报错） |
| 7 | snell、mieru、masque | 按公开规范独立实现（上游 GPLv3，代码不可拷贝） | mieru ✅ TCP；masque ✅ L4 CONNECT / CONNECT-UDP / CONNECT-IP L3（HTTP/3 与 HTTP/2 两种传输；真实 WARP 端点待验证） |
| 8 | wireguard、tailscale | Go（现状，无替代） | 保持 |
| 9 | ssr / sudoku / shadowquic / openvpn | 按公开规范独立实现（上游 GPLv3/GPLv2，代码不可拷贝） | SSR 部分原生；sudoku ✅ TCP；shadowquic 需 QUIC+JLS；openvpn 是 L3 隧道不是代理 |
| 10 | zerotier | **MPL-2.0 的 Go 引擎**（zerotier-go + iplink） | 桥 + MergedProvider 引擎已接；真实网络/状态 UI 待验证 |
| 11 | easytier | **MIT 的纯 Swift 内核**（Spotier） | ✅ 引擎已接；真实网络/双机验证待做 |
| 9 | ssr、sudoku、shadowquic、zerotier、easytier、openvpn | 冷门，最后处理 | 未开始 |
| 10 | **删除 mihomo** | 全部替换完成后 | 未开始 |

### 各协议的原生可行性（已核实 Apple API）

| 能力 | 系统 API | 结论 |
|---|---|---|
| 标准 TLS 1.3 | `Network.framework` / `Security` | ✅ 够用 |
| 自定义 ClientHello（REALITY） | ❌ 系统 TLS 只能设版本/套件/ALPN/SNI | 已用自写 TLS 1.3（BoringSSL 原语），见 4.26 |
| QUIC 流 + DATAGRAM | `NWProtocolQUIC` | ✅ 够用 |
| 自定义拥塞控制（Brutal） | ❌ 16 个 setter 全是流控/超时 | 做不到 |
| QUIC 0-RTT | ❌ 无 API | 拿不到 |
| 包级混淆（Salamander） | ❌ 无原始 UDP 钩子 | 做不到 |

### HY2 / TUIC / REALITY 的决策

- **Hysteria2 / Hysteria v1：已原生**（`Hysteria2SwiftClient.swift` /
  `Hysteria1SwiftClient.swift`，SwiftQUIC + BoringSSL TLS1.3），不经过
  mihomo，也不链接 `apernet/hysteria`。HY2 的 HTTP/3 认证、TCP/UDP、
  Salamander/Gecko、端口跳跃都实现；v1 按 `cs/protocol.go` 实现控制流/
  TCP/UDP、XPlus/wechat 与端口跳跃。发送侧 Brutal 由 SwiftQUIC 提供；
  `HysteriaQUICC.mm` 只剩包连接层混淆（QUIC 无感知）。详见 4.25。
- **REALITY：已原生实现**，见 4.26。VLESS + REALITY（可带
  `xtls-rprx-vision`）由 `ne/Proxy/VLESSDialer.swift` 直接走
  `RealityTLS.mm`（自写 TLS 1.3 + REALITY 认证）+ `RealityVision.swift`
  （vision 封帧/解帧）；不再经过 Xray-core，也不再经过 mihomo。
- **TUIC：TCP 已原生。** macOS 26 的 `NetworkConnection<QUIC>` 能开双向/单向流
  和 datagram，认证（TLS exporter）、Connect、流复用都已实现并用 sing-box 验证。
  两个边界：原生转发层本来就没有 UDP，TUIC 的 Packet / datagram 仍走 Go；
  新 API 的 SNI 固定取 endpoint host，`sni != server` 的节点（多为 CDN 靠 SNI
  选证书）由 `supports()` 拒绝、继续走 Go。

---

## 四、注意事项（都是踩过的）

### 4.1 转发必须事件驱动

`NativeRelay` 用 `DispatchSourceRead/Write` + `ProxyStream` 回调，**每条连接零常驻线程**。

之前用阻塞队列拷贝时，每条连接占 2~3 个线程，一个页面开十几条连接就耗尽全局队列，实测表现为「大站超时、小站正常」。**不要退回阻塞模型。**

### 4.2 读到高水位后必须主动续读

`DispatchSourceRead` 只在**新数据到达**时回调；已经缓冲在 socket 里的数据不会自己唤醒它。所以：

- send 完成回调里要重新 `pumpFDToConn`（既读 socket，也 flush 积压）；
- fd 读到 EOF 后，仍要 flush `toConn` 里剩下的数据，才能发 FIN；
- `receive` 侧因为总是重新挂 `receive`，没有这个问题；暂停后恢复见 `pumpConnToFD`。

### 4.3 菜单清单与实现必须一致

`NativeProxyTypes.all`（App target，给菜单用）与 `DialerRegistry.implementations`（扩展，真实实现）分开维护。不一致会导致「菜单能选但拨号仍走 Go」。启动时有 `catalogMismatch()` 校验并写日志。

规则：**每个实现至少有一个类型出现在菜单里**，多出来的别名（`socks`）允许。节点级变体由 `ProxyDialer.supports(config:)` 判断：返回 false 时该节点继续走 Go（例如 trojan 的 `network: ws`），注册时写日志，避免「以为走了原生」的误判。

### 4.4 布尔字段不要写 false

表单里关掉的开关保存时**留空**，不往 YAML 写 `false`——配置文件要保持最小。

### 4.5 测试环境的 DNS 冲突

- 同时开着 Tailscale App 时，它会把系统 DNS 抢走（`resolver #1 = 100.100.100.100`），我们的假 IP 解析收不到查询，**流式代理的端到端测试跑不通**。
- 开着 Surge 时，域名会解析到 `198.18.x.x` 假 IP。此时**不要用域名探测真实节点**——连接会打到 Surge 的假地址；用公共 DNS 解析出真实 IP，再配合 `--sni` 探测。

不要为了测试去停 Tailscale——那是远程通路。改用独立 harness（直接调拨号器，不经 NE）。

### 4.6 真实隧道测试会断远程

配置里若有 `IP-CIDR,100.64.0.0/10,...`，启动隧道会劫持 Tailscale 网段，测试者自己的远程连接会断。

测试用临时配置：只保留被测节点 + `MATCH,DIRECT`，不给 100.64/10 任何规则。测完恢复。

### 4.7 NE 内存预算

实测扩展空载 **30MB footprint**、带流量 39MB、启动峰值 39MB（2026-11-30，
110,250 条 direct.txt + 85 个节点；规则集优化前同配置为 81MB / 峰值 151MB）。
WireGuard 满载 soak 的旧数据 75–111MB 需重测（见 `WG-PERF-CHECKLIST.md`）。
框架 234MB 但只有被触及的代码页计入。

内存构成：Go 运行时（tsbridge）约 20MB（`Untagged`）；规则集约 2MB（落盘索引，
见下）；GeoLite2 ASN/Country 走文件映射，只驻留被查询的页。规则集在下载/刷新
时由 `RuleSetLoader` 预处理成 `<缓存文件>.txt.idx`（排序域名 + 偏移 + 非域名行），
扩展启动时只读索引，不再解析原文、也不保留域名 String。

iOS 的 packet tunnel provider 上限约 50MiB（15MiB 是 app proxy / DNS proxy 的限制，
不适用于 packet tunnel）。当前空载已贴近 50MiB、满载更高，直接移植会被 jetsam
杀掉——**当前只做 macOS**。

### 4.8 GPL 现状

`metacubex/mihomo` 是 **GPLv3**，目前仍静态链接进 `SDPNE.appex`（`tsbridge/proxies.go`）。

- Hysteria2 / Hysteria v1 / Snell 已原生化（SwiftQUIC 的
  `Hysteria2SwiftClient` / `Hysteria1SwiftClient` + `SnellDialer`；
  `HysteriaQUICC.mm` 只剩 obfs codec），不再创建 mihomo 实例，也不链接
  `apernet/hysteria`；
- VLESS REALITY 已原生实现（`ne/Proxy/RealityTLS.mm` + `RealityVision.swift`），
  不再创建 mihomo/Xray 实例；订阅里绝大多数 vless 节点是 REALITY + Vision；
- 11 种原生类型的 `register` 现在**优先原生**：支持就不建 mihomo 实例，
  延迟探测也走原生（`DialerRegistry.probe`），只有未迁移的变体才回退；
  原生延迟已用本地 SOCKS5 服务端运行时验证（`./scripts/run-native-probe-selftest.sh`，
  实测约 9.7ms）；
- shadowquic / openvpn / masque 也已原生（shadowquic 含 JLS 0-RTT 与
  Brutal，见 `docs/SWIFT-QUIC.md`）；目前仍回退 mihomo 的是 SSR 的
  auth/obfs 组合、TUIC UDP、VMess alterId>0 等未迁移变体。GPL 问题仍在，
  迁移完成前公开分发必须先解决。
- 仅自用/内部使用：不触发；公开分发二进制：整个 App 需按 GPLv3 开源。
- **已有 GPL-free lite 构建**：`TSBRIDGE_TAGS="no_tailscale,nomihomo"` 时
  `tsbridge/proxies.go` 被 `//go:build !nomihomo` 排除，`proxies_stub.go`
  让未迁移协议显式报错；mihomo 不进入二进制。移除 Xray-core 后实测 lite
  framework 124MB、SDPNE Release 36MB（full 未重新测量）。订阅里的原生节点（vless REALITY、
  trojan、HY2、anytls、ss）在 lite 下全部可用；长尾协议不可用。
  要发 App Store 可先用 lite，长尾迁移完再把 full 做成默认。

### 4.9 部分模块没有 LICENSE 文件

首次审计时 509 个模块无 LICENSE（法律上等同于不可用），绝大多数是 mihomo 的间接依赖。**每删除一批依赖，重跑一次审计**，确保剩下的每个模块都有明确许可。

### 4.10 半关闭只能写 `.finalMessage`

`NWConnection.send(content: nil, contentContext: .defaultMessage, isComplete: true)` 的完成回调会正常返回 `nil`，但对端**永远收不到 FIN**（实测对端 `read` 一直阻塞）。只有 `contentContext: .finalMessage` + `isComplete: true` 才会发 FIN。

TCP 语义：客户端读侧 EOF → 发 FIN，但**不要拆整条连接**，上游还要把响应发回来；上游 EOF → 把积压写完再 `shutdown(fd, SHUT_WR)`。两个方向都结束才 close。

### 4.11 异步拨号不要「dup 后立刻 close」

`handleSocks` 是异步拨号，函数返回时回调还没执行。原 fd 必须用 `dup` 提前复制出来交给回调；回调里再 `dup` 只能拿到已经回收的 fd 号，后果是关掉别的连接的 socket。

另外：accept 出来的 socket 要设 `SO_NOSIGPIPE`，否则 hev 先关连接时 `send` 触发 SIGPIPE 会直接杀掉扩展进程。

### 4.12 TLS 的边界与 trojan 变体

- 系统 TLS 只能设 SNI / ALPN / 证书校验，不能定制 ClientHello（fingerprint、REALITY）。
- trojan 的 `network: ws / grpc` 是另一套传输封装，目前没有原生实现：`TrojanDialer.supports` 返回 false，节点继续走 Go。**不要用「直接连 TCP」糊弄**，那只会失败得更晚。
- anytls 的密码/填充与传输无关，只有 TLS 一层，系统 TLS 够用。

### 4.13 AnyTLS 的会话复用

一条 TLS 会话现在承载多条流（sid 从 1 递增），每个节点维护一个会话池：

- 新连接优先复用仍可接受流的存活会话（每会话上限 8 条并发流），
  没有才新建 TLS。实测同一会话内连续 4 次连接：首条 73ms（握手），
  后续 0.1–2ms；服务端日志是 1 条 TLS 连接 + 4 条流。
- 流结束时只发 FIN、从 sid 表摘除，会话继续留着复用。
- 空闲会话 60 秒后由 30 秒一次的清扫关闭，避免并发高峰后永久挂着一批 TLS。
- 同时发起的多条连接会各自新建会话（与 anytls-go 一致），之后的新连接会复用。

填充规则实现了官方默认 scheme（`stop=8`，前 8 个记录按规则补 waste 帧），服务器下发新规则时会更新；`padding-md5` 声明的是默认规则（与 anytls-go 的 md5 一致）。

### 4.14 Shadowsocks 经典 AEAD 的两个易错点

1. **首帧载荷必须是目标地址**。salt 之后的第一段明文不是用户数据，而是
   SOCKS5 格式的 `ATYP + ADDR + PORT`；漏了它服务器会报
   `unknown address family`（把 `GET` 的 `G` 当成了 ATYP）。
2. **`ENODATA`（96）要当 EOF**。明文 TCP 被对端正常关闭时，
   Network.framework 常常给 `NWError.posix(ENODATA)`（"No message available
   on STREAM"）而不是 `isComplete = true`。在帧边界上（没读到半帧）应视为
   干净 EOF；帧中途出现才算截断。`isPeerClosed()` 统一处理。

plugin / obfs 是另一套封装，由 `ShadowsocksDialer.supports(config:)` 拒绝，
继续走 Go。

### 4.15 Shadowsocks 2022 的四个易错点

1. **BLAKE3 的 derive_key 不是「普通 hash 当 key 的 keyed hash」**。两者 flag
   不同（DERIVE_KEY_CONTEXT / DERIVE_KEY_MATERIAL），结果也不同。必须按
   reference_impl 的两个阶段实现，并用官方 test_vectors.json 校验。
2. **AES-128 的会话密钥要截到 16 字节**。BLAKE3 输出是 32 字节 XOF；
   直接拿 32 字节去初始化 AES.GCM 会变成 AES-256，对端必然 `message
   authentication failed`。
3. **请求流 salt + 固定头 + 变长头必须一次 write**（SIP022 的检测防护），
   且固定头里要写清变长头的明文长度；变长头必须带非零填充或首个载荷。
4. **响应流的固定头同时是第一个长度块**（type=1 | 时间戳 | 请求 salt |
   2B 长度），不是「头 + 再一个长度块」。客户端要校验时间戳 ±30s 和回显
   的请求 salt。

多用户（SIP023 EIH）已支持：`password` 是冒号分隔的 PSK 列表，**最后一个是
用户 PSK**，前面的是身份 PSK。salt 之后依次写 16 字节身份头：

```
identity_subkey = BLAKE3 derive_key("shadowsocks 2022 identity subkey", identityPSK + salt)
header = AES-ECB(identity_subkey, first16(BLAKE3(下一层 PSK)))
```

EIH 只对 AES 方式成立；`2022-blake3-chacha20-poly1305` 的多用户配置由
`supports()` 拒绝、走 Go。BLAKE3 的实现与官方向量校验在
`ne/Proxy/Blake3.swift` / `Tools/Blake3Check`。

### 4.16 VLESS 的地址格式与变体边界

- **先端口后地址**：VLESS 请求是 `ver | uuid | addons 长度 | addons | cmd |
  port(2B) | atyp | addr`，与 SOCKS5 的「地址 + 端口」顺序相反。
- **地址族编号不同**：VLESS 是 1=IPv4、2=域名、3=IPv6（SOCKS5 是 1/3/4）。
- 响应以 `ver(0) | addons 长度 | addons` 开头，剥掉之后才是裸 TCP；
  头可能和首批数据一起到达，所以延迟到第一次 receive 再读。
- `flow: xtls-rprx-vision` 需要 XTLS（定制 TLS 记录层），`network: ws/grpc`
  是另一套传输封装，`reality-opts` 需要可控 ClientHello——这三类都
  `supports()` 拒绝、继续走 Go，不要用「去掉 flow 直接连」糊弄。

### 4.17 VMess 的实现边界

- **请求头（AEAD）**：`authID(16) | AEAD(头长度) | connectionNonce(8) | AEAD(头)`；
  authID = AES-ECB(timestamp | random | crc32)，头里的长度/内容都用
  AES-GCM 加密且 **AAD = authID**。
- **KDF 是嵌套 HMAC**：`HMAC("VMess AEAD KDF", salt, path…)` 逐层以「上一层的
  HMAC 当哈希函数」，最后用 cmdKey 当消息。不能写成普通 HKDF/HMAC。
- **数据帧**：`u16(明文长度+16) | AEAD(明文)`；记录 nonce 是把 nonce 的前
  2 字节替换成 u16 计数器。`security: none` 时没有任何分块，头之后就是裸字节。
- **option 只发 ChunkStream（0x01）**，不发可选的 ChunkMasking / GlobalPadding /
  AuthenticatedLength——它们是混淆项，不发服务器也会按客户端声明的 option 处理。
  代价是 2 字节分块长度是明文（分块大小仍受 15000 限制）。
- `auto` 在 arm64 上等同 `aes-128-gcm`（与 Xray/sing 的 AutoSecurityType 一致）。
- 一个 Swift 坑：`VMessSecurity?` 里的 `.none` 会被编译器当成 `Optional.none`，
  `return .none` 实际返回 nil，节点被误判为不支持。必须写 `VMessSecurity.none`。

未实现：`alterId > 0` 的旧头、`aes-128-cfb` 旧加密、`network: ws/grpc`，
这些节点继续走 Go。

### 4.18 WebSocket 传输层

- 握手必须校验 `101` 与 `Sec-WebSocket-Accept`（`base64(SHA1(key + GUID))`），
  否则错端口/中间盒也可能返回看似成功的响应。
- 客户端帧必须加掩码，服务器帧不加；控制帧处理 ping（回 pong）/pong/close。
  sing-box 的服务端会**丢弃非 binary 帧**，所以数据帧固定用 opcode 2。
- 一个 Swift 生命周期坑：`StreamRead.exactly(stream:)` 的累加器原来用
  `[weak self]` 捕获，`exactly()` 返回后累加器立刻被释放，回调拿到 nil，
  表现为「WS 帧已经到了，但协议层永远收不到数据」。异步辅助对象必须强持有。
- path / Host 的取值顺序：`maps["ws-opts"]["path"]` → 配置 `ws-path` → `/`；
  Host = `ws-host` → SNI → 服务器地址。
- `network: ws` 已支持；`grpc` 仍是另一套 HTTP/2 封装，节点继续走 Go。
  ws 的 early-data（把首个载荷塞进 URL）没做，不影响互通。

### 4.19 gRPC 传输层

- 手写 HTTP/2：preface + SETTINGS + WINDOW_UPDATE + HEADERS(stream 1) + DATA。
  HPACK 只写**literal without indexing**（不 Huffman 编码）；响应头整块跳过，
  所以不需要 HPACK 解码表。
- gRPC 消息体不是裸字节，而是 protobuf `Hunk{ data }`：
  `0x0A + varint(len) + bytes`，外面再套 5 字节 gRPC 头（压缩位 + u32 长度）。
  第一次实现漏了这层，服务端报 `unknown version: 100`（把 protobuf 标签当成了
  VLESS 版本号）。
- 流控：连接窗口先 WINDOW_UPDATE 到 ~8MB；每收一帧 DATA 就按长度回
  WINDOW_UPDATE；服务端 SETTINGS 的 INITIAL_WINDOW_SIZE 按**增量**调整发送窗口。
- 帧解析必须用「原始字节缓冲 + 循环取完整帧」，不要用精确读取的链式回调拼帧：
  后者在 SETTINGS/HEADERS 混合到达时会错位（本次实测把下一帧头读成了
  `type=16`）。
- service 名取自 `grpc-opts.grpc-service-name` / `grpc-service-name`，
  默认 `GunService`；path 固定 `/<service>/Tun`。TLS 时强制 ALPN `h2`。

### 4.20 TUIC v5

- 用 macOS 26 的新并发 API：`NetworkConnection<QUIC>` + `openStream` +
  `conn.datagrams`，不是老的 `NWConnection`（老 API 没有 QUIC 多流/datagram）。
- 认证 token：`sec_protocol_metadata_create_secret_with_context`，
  label = uuid 的 16 字节原始值（不是 36 字符字符串），context = 原始口令，32 字节。
- **必须开 `maxDatagramFrameSize`**：TUIC 服务端的心跳走 QUIC datagram，客户端
  不宣告 datagram 支持时服务端会报 `send heartbeat: datagram support disabled`
  并关掉整条连接。200MB 下载表现为跑到 ~80MB 时 `NWError 57`。
- 默认 QUIC 窗口偏小，显式调大 `initialMaxData`（64MB）、
  `initialMaxStreamDataBidirectionalLocal`（16MB）；仍只有 ~8.5 MB/s，
  同路径 sing-box 客户端 7.9 MB/s，说明瓶颈在服务端/线路的 QUIC，不在本实现。
- 一个节点一条 QUIC 连接：认证一次，后续所有 TCP 连接复用；并发 connect 用
  Task 缓存串行化建连，否则同时发起时会各建一条。
- 客户端每 10 秒发一次 Heartbeat datagram（`[0x05][0x04]`）。
- SNI 限制见上文决策；`supports()` 对 `sni != server` 返回 false。

### 4.21 ShadowsocksR

- 范围：`cipher` = aes-128/192/256-cfb、`protocol` = origin / auth_sha1_v4 /
  auth_aes128_md5 / auth_aes128_sha1、`obfs` = plain。其余 auth_* / obfs_*
  组合由 `supports()` 拒绝，继续走 Go。
- 分层（与上游一致）：明文 → protocol → 流加密 → obfs → TCP；
  收方向反过来。protocol 在加密前，obfs 在加密后。
- auth_sha1_v4：数据帧为
  `2B BE 帧长 | 2B LE crc32(帧长)&0xffff | 随机长度字段 | 数据 | 4B LE adler32`；
  客户端第一帧插入 12B `timestamp(LE)+clientID+connectionID(LE)`，CRC 换成
  `crc32(帧长 + "auth_sha1_v4" + key)`，末尾 10B 是
  `HMAC-SHA1(写IV+key, 帧[:-10])`。clientID 在同一拨号器内复用，
  connectionID 单调递增（服务端按它做重放保护）。
- auth_aes128_md5/sha1：首帧 7B check_head（rand+HMAC(macKey)）+ 4B uid +
  16B AES-128-CBC 头（timestamp/clientID/connectionID/帧长/随机长度，
  key=EVP_BytesToKey(base64(userKey)+salt,16)，零 IV）+ 4B HMAC + 随机填充 +
  首段明文 + 4B HMAC(userKey)。数据帧用 **LE16** 帧长 +
  HMAC(userKey+LE32(packID))；填充长度按「接近 TCP MSS」的梯形分布
  （与上游 rnd_data_len 同构）。`protocol-param = uid:password` 时
  userKey = hash(password)，否则 userKey = 流密钥（单用户服务端）。
- 密钥派生：OpenSSL `EVP_BytesToKey`（MD5 迭代，无 salt）；CFB 是 CFB128。
  两者都用 `openssl enc -aes-256-cfb` 做过逐字节校验。
- 线上：客户端 16 字节 IV + CFB(protocol 帧)；服务端 16 字节 IV + CFB(protocol 帧)；
  首帧明文里是 SOCKS5 的 ATYP+ADDR+PORT。
- 测试基础设施：`Tools/SSRServer/ssr_server.py` 是按公开格式独立实现的
  **服务端方向**参考服务端（不是上游代码），`scripts/run-ssr-auth-selftest.sh`
  用它跑 origin/auth_sha1_v4 × aes-128/192/256-cfb 的 64/1200/8192/65536B
  回显。参考服务端本身还与**上游 Python SSR 3.4.0 客户端**做过互操作；
  原生客户端也直接对上游 Python SSR 3.4.0 **服务端**跑通
  auth_sha1_v4 / auth_aes128_md5 / auth_aes128_sha1 的
  64/1200/8192/65536B（2026-11-15）。auth_aes128 的 uid:password 多用户
  形态由参考服务端 + 原生客户端自检覆盖。
- `SSRStream.start` 的发送回调里必须**强持有 self**，否则 stream 在
  `start` 返回时就释放，completion 永远不回调（这个 bug 第一次跑就是超时）。

### 4.22 ZeroTier / EasyTier（mesh VPN，不是代理协议）

- **ZeroTier**：上游是 C++（`node/` MPL-2.0，libzt 是 BSL-1.1 不能用于闭源商业
  App）；mihomo 用的是 `github.com/metacubex/zerotier-go`——**纯 Go 翻译、
  MPL-2.0**。它的 `iplink` 把 ZeroTier 的 L2 虚拟以太网适配成三层 IP 包
  （ARP/NDP/邻居缓存都在里面），正好对应 tsbridge 的 `tun.Device`。
  - Go 桥在 `tsbridge/zerotier.go`，导出 `TsbridgeZerotierStart / Stop /
    Status / DeliverInboundPacket / ReadOutboundPacket`。**不能另建一个
    `Zerotier.xcframework`**：两个 gomobile Go 静态库会重复定义
    `_crosscall2`、`_IncGoRef`、`__cgo_topofstack` 等 Go runtime 符号，链接直接
    失败。所以 ZeroTier 和 Tailscale 合进同一个 `Tsbridge.framework`。
  - 数据面：NE 的 `packetFlow.readPackets` → `TsbridgeZerotierDeliverInboundPacket`；
    `TsbridgeZerotierReadOutboundPacket` → `packetFlow.writePackets`。
  - 引擎 `ne/Merged/ZeroTierEngine.swift`：透传型三层引擎（和 WG 一样做双向源
    地址改写），managed routes 启动后才到，`refreshFromStatus()` 会重新
    `prepare` 并触发 `networkChange`；`MergedProvider.reapplySettings` 里新增
    `dispatcher.refreshRoutes()`，否则 includedRoutes 已把网段吸进隧道、分类器
    却还没有对应路由。
  - **端到端已验证**（本地 controller，测试后已移除）：VPS 上跑 ZeroTier 官方
    controller，建网络 `2ae5666725a1b2c3`（10.147.17.0/24），Mac 上两个
    `tsbridge` 节点分别拿到 10.147.17.121 / .152；控制器授权后双方
    `online`、有 peer path，双向 UDP ping/echo 通过 `iplink` 包 API 正常收发。
    这验证了 Go 桥的加入/授权/managed IP/路由与数据面。
  - 引擎自检：`./scripts/run-zt-engine-selftest.sh` 用 mock transport 验证
    managed IPv4/路由去重/MTU 钳位/DNS/动态路由/start 透传/deliver/stop，
    23 项全过。剩下是 SDPNE 里按 routes 分流/状态 UI 的 App 内验证。
  - **还没做**：真实 ZeroTier 网络（需要 controller/network ID）的端到端验证、
    状态 UI、DNS 下发。配置里 `type: zerotier` 的节点现在会走原生引擎，不再走
    mihomo 的 zerotier 出站。
- **EasyTier**：上游 Rust 核和 `easytier-go` 都是 **LGPL-3.0**（注：不是 MIT），
  闭源 App Store 没有干净用法。现在改走 **Spotier 的纯 Swift 内核**
  （`AlickH/Swiftier` 的 `network-extension` 分支，MIT）：vendored 到
  `Vendor/SpotierCore`，由 `ne/Merged/EasyTierEngine.swift` 接进单 utun，
  不再链接 LGPL 的 Rust/Go EasyTier。这样静态链接进闭源 App 也没有
  copyleft 问题。**代价是它走自己的线协议，不能与官方 Rust 节点互通**——
  「对齐官方行为」指的是连通性语义（NAT 分类 / 打洞退避 / 路由成本 /
  zone 规则），不是线格式；要接真实 EasyTier 网络只能链接 LGPL 核。
  - 本地改动：`RouteTable` 改名 `MeshRouteTable` 避免与 dispatcher 冲突；
    为 Swift 6 语言模式给可变类加 `@unchecked Sendable`（上游是 Swift 5.9）。
  - 数据面：dispatcher 把源地址改写成内核的虚拟 IPv4；内核 `outboundPackets`
    回到 dispatcher 再还原。路由来自配置 + `running_info`
    （对端虚拟地址 /32 + proxy CIDR）；MagicDNS 用 100.100.100.101 + zone。
  - **NAT 类型探测**（对齐官方 `NatType` 枚举与分类规则）：从 listener 端口
    用 STUN 的三种 CHANGE-REQUEST 组合探测，区分 open-internet / no-pat /
    full-cone / restricted / port-restricted / symmetric / symmetric-easy-inc /
    symmetric-easy-dec；对称 NAT 用「额外目的地址的新映射端口」判定端口步长
    （官方是同一本地端口再绑一个 socket，对 NAT 而言等价）。
  - **打洞**：会话建立后经控制面交换候选（AEAD 加密，中继无法伪造），按
    官方退避表 `[1,1,2,4,4,8,8,16,64]s` 连发探测；确认直连后把路由提升为
    直连，失败则立即走中继、后台继续重试；直连长时间无流量自动降级重打。
  - **多跳路由/中继使用路径**：OSPF 式全量通告（水平分割、成本择优、过期
    清理、邻居失效级联删除），数据帧按最终接收者寻址、由下一跳转发；
    对端会话可经中继建立（握手消息会转发，打洞探测包不转发）。
  - **子网代理 / 出口节点使用路径**：`advertised-routes` 随路由通告传播，
    命中后发给提供者；未命中且不在本网段的流量按 `exit-nodes` 走出口节点
    （数据帧带 exit 标记，对端必须 `enable-exit-node` 才接收）。
  - **传输**：TCP / UDP / WebSocket（ws、wss）/ QUIC / WireGuard（`wg://`）
    五类链路已实现并可混用，发送按「该地址从哪条链路收到过」回包，未知地址按
    scheme 建链。QUIC 官方是 `quinn-plaintext`（非 TLS QUIC），本项目用
    SwiftQUIC 的 plaintext 模式对齐。WireGuard 实现的是官方
    `tunnel/wireguard.rs` 的内部模式（Noise IK + 假 IPv4 头 + ZCPacket），
    已用官方 2.6.4 双向验证；官方的 WireGuard VPN portal（`--vpn-portal`，
    外部 WireGuard 客户端模式）未实现。
    **faketcp**：官方 transport，按平台用 BPF（Linux/macOS）/ WinDivert，本项目未实现。
    **KCP**：不是 peer transport，官方用 `--enable-kcp-proxy` 把虚拟网内 TCP 流
    代理成 KCP（对端不支持时回退 TCP）；`--disable-kcp-input` 是禁止其他节点经
    KCP proxy 向本节点发 TCP 流。本项目已按官方 v2.6.4 语义实现（`ETKCP*.swift`，
    配置项 `enable-kcp-proxy` / `disable-kcp-input` / `disable-relay-kcp`），
    验证与边界见 `docs/EASYTIER-WIRE.md` 的「KCP 代理」一节。
  - **MagicDNS**：A/AAAA/PTR/SOA，TTL=1，多 zone（一网络一 zone，各引擎只答
    自己的 zone），zone 内未知名字返回 NXDOMAIN、zone 外不答复；接入 DNS
    接管——DnsProxy 先按 zone 问引擎（命中回真实虚拟地址、不分配假 IP），
    未全局接管时按 zone 下发系统 DNS（matchDomains 限定，不影响其它解析）。
  - 自检（全部本机、无需签名/不启动 VPN）：
    - `./scripts/run-easytier-core-unit.sh`：路由语义 / MagicDNS / 打洞与
      STUN 编解码，27 项；
    - `./scripts/run-easytier-selftest.sh`：in-memory 双引擎握手/会话/IPv4/IPv6，8 项；
    - `./scripts/run-easytier-udp-selftest.sh`：真实 UDP 双向会话/路由，8 项；
    - `./scripts/run-easytier-client-suite.sh`：本机多进程组网 + 本机 STUN/NAT
      模拟器 + `dig`，21 项——NAT 七种分类、中继+子网代理、出口节点正反例、
      打洞成功后杀掉中继仍通、UDP/TCP/WS 混合互通、MagicDNS 全记录类型与多 zone。
  - 仍待验证：真实 WAN 下的 NAT 穿透成功率（本机模拟器只验证分类与策略）、
    双设备/真机、状态 UI。
  - **2026-11-15 更新：线级互通已实现。** 新增
    `Vendor/SpotierCore/EasyTierWire/`，按官方 v2.6.4 wire 重写帧/握手/
    网络级 AES-GCM/RPC/OSPF，TCP 直连与经官方节点中继都已本机实测；
    详见 `docs/EASYTIER-WIRE.md` 和 `scripts/run-easytier-wire-interop.sh`。
    secure mode（Noise_XX）、UDP/WS/QUIC、NAT 打洞、子网代理 NAT、
    出口节点仍未实现。
### 4.23 传输轮子：用宽松许可的 C 库，而不是全部手写或默认回 Go

对 Surge 5.23 的 NE 二进制做过一次只读核对（`strings`/符号，不涉及反编译）：

- TLS / 密码学：**BoringSSL**（静态）；QUIC：**ngtcp2**；HTTP/3+QPACK：
  **nghttp3**；HTTP/2+HPACK：**nghttp2**；部分工具：**libsodium**。
- 协议语义、连接复用、分流、指纹、诊断是 Surge 自己的 ObjC 状态机；
  Tailscale/WireGuard 的 Noise/disco/DERP 也是自研，**没有 Go runtime**。
- 这些 C 库的许可证都允许闭源静态链接：BoringSSL（OpenSSL/SSLeay）、
  ngtcp2 / nghttp3 / nghttp2（MIT）、libsodium（ISC）；另外 libargon2
  （CC0/Apache）、libssh2（BSD）也属于同一类。Attribution/notice 即可，
  不会像 mihomo（GPLv3）或 EasyTier（LGPL）那样影响 App Store。

对我们的直接启发（**不是**“把 Swift 重写成 C”）：

- 之前把 HY2 / REALITY 判为“只能留 Go”，主要理由是系统 TLS/QUIC 不暴露
  自定义 ClientHello、0-RTT、拥塞控制和 QUIC datagram。用 BoringSSL +
  ngtcp2 这些限制就不存在了：
  - **Hysteria2**：ngtcp2 提供 QUIC/0-RTT/datagram，Brutal 拥塞控制与
    Salamander 混淆仍要自己写；
  - **REALITY / 指纹伪装**：BoringSSL 可直接控制 ClientHello；
  - **MASQUE**：nghttp3/ngtcp2 可做 CONNECT-UDP + capsule（RFC 9298）；
  - **TUIC UDP**：ngtcp2 datagram/0-RTT 可以补上当前 Network.framework
    版本只能做 TCP 的短板；
  - **Snell**：Argon2 用 libargon2，不必在 Swift 里手写；
  - **SSH**：已迁移到 libssh2（BSD-3-Clause，静态链接，BoringSSL 后端）。
- **spike 已完成**：`./scripts/build-transport-libs.sh` 用固定版本
  （BoringSSL 0.20261105.0、ngtcp2 v1.26.0、nghttp3 v1.19.0、nghttp2 v1.71.0）
  在 macOS arm64 上编出 6 个静态库并链接探针跑通（全量模式仍用
  `Tools/TransportLibsProbe.c` 打印三者版本号）。产物在
  `build/transportlibs`（不提交）。
- **现状（SwiftQUIC 迁移后）**：QUIC / HTTP/3 / HTTP/2 都已由 Swift 实现，
  App 只剩 **BoringSSL** 一个 C 依赖，`Vendor/SDPTransport.xcframework`
  也只打包 libssl.a + libcrypto.a，`Headers/` 只有 `openssl/`。重建只需：

  ```bash
  TRANSPORT_LIBS=boringssl ./scripts/build-transport-libs.sh
  TRANSPORT_LIBS=boringssl ./scripts/package-transport-libs.sh
  ```

  `TRANSPORT_LIBS` 默认仍是全量；`boringssl` 模式不 clone/build
  ngtcp2/nghttp3/nghttp2，探针也只链接 libssl/libcrypto。
- 代价：BoringSSL 没有稳定 ABI、体积大、构建复杂（现在脚本化）；
  协议语义、状态机、连接复用仍然是自己的。安全更新要自己跟。
- 性能上不要把“Swift vs C”当主要变量：本仓库的转发层已经 ~0.8–1.7GB/s，
  真实 WAN 只有 ~25MB/s；瓶颈在系统调用/内存分配/cache，不在派发。
  Swift 继续写状态机，热路径用 struct/unsafe buffer/final，密码学用
  CryptoKit/CommonCrypto 或 BoringSSL；Go 桥只保留 Tailscale/ZeroTier
  这两个已有成熟实现的（同一个 Go runtime）。
- 注意前提：HY2/TUIC UDP/MASQUE 都需要 NE 有一条**可用的 UDP 数据面**；
  当前原生转发层主要做 TCP，这块要一起补，C 库只解决传输线格式。

### 4.24 抓协议 bug 的方法

先用 `run-proxy-probe.sh` 对**最严格的对端**跑一遍：Python 的 `http.server`
会按 RFC 拒绝空请求行，gstatic/example.com 会宽容地忽略它——同一段错误代码
在前者必然失败、在后者看起来正常。测试对端越"死板"，协议错误越早暴露。

---

### 4.25 Hysteria2 / Hysteria v1（原生 SwiftQUIC，不依赖 apernet/hysteria）

- 传输在 SwiftQUIC（`SwiftQUICConnection` + BoringSSL TLS1.3）；HY2 认证用
  Swift 写的最小 HTTP/3，发 `POST https://hysteria/auth`
  （Hysteria-Auth / Hysteria-CC-RX / Hysteria-Padding）。`HysteriaQUICC.mm`
  只剩包连接层 obfs codec，不再包含 QUIC 连接状态机。
- 证书校验：`skip-cert-verify: false` 时把 macOS 系统根证书
  （`SecTrustCopyAnchorCertificates`）装进 BoringSSL 的 X509_STORE，并用
  `SSL_set1_host` / `X509_VERIFY_PARAM_set1_ip_asc` 做主机名校验；BoringSSL
  默认只读 `/etc/ssl/cert.pem`，不装系统锚点会让正常公共 CA 节点全部失败。
- **Hysteria2**：TCP 流是 QUIC 双向流（varint 0x401 TCPRequest、
  TCPResponse），UDP 走 QUIC DATAGRAM 的 udpMessage（客户端分配 sessionID、
  1200 字节分片/重组）；Salamander（BLAKE2b-256(PSK||salt) XOR）与 Gecko
  （长头包随机分片 + padding）都已实现；端口跳跃按定时器换本地 UDP 端口并
  用 `SwiftQUICConnection.migrateToNewPath` 做连接迁移。
  `ne/Proxy/Hysteria2Dialer.swift` 负责配置解析与 ProxyStream / UDPFlow
  适配。
- **Hysteria v1**：控制流 version=3 + 速率/auth 协商，TCP 用
  clientRequest/serverResponse，UDP 先开关联流拿 sessionID、载荷走
  DATAGRAM 的 udpMessage。混淆按 app/v1.3.5 的 core/pktconns：
  `obfs` 是 XPlus 的密码（out = salt(16) || payload XOR
  SHA256(PSK||salt)）；`protocol: wechat` 在载荷前加 13 字节视频通话头
  （a1 08 | u32 sn | 00 10 11 18 30 22 30），配 `obfs` 时头之后再做
  XPlus。端口跳跃按 v1 语义：`ports` 逗号/连字符语法、hop-interval
  默认 10 秒最小 8 秒；与 HY2 的迁移不同，官方 v1 服务端的 apernet/quic-go
  0.34 fork 声明 disable_active_migration，客户端只换 UDP 包连接
  （`SwiftQUICConnection.switchUDPPath`，旧 socket 保留一个跳跃周期收迟到
  包），由服务端的 SetRemoteAddr 完成迁移。faketcp 在官方 macOS 构建里
  不存在（tcp_stub.go 对 !linux 返回 not supported），`Hysteria1Dialer`
  明确报错。
- **Brutal**：SwiftQUIC 自带 Brutal（固定速率 pacing + ackRate 补偿）。
  Hysteria2 的 `up` 映射成 `brutalTXRate`、`down` 写 `Hysteria-CC-RX`；
  Hysteria v1 把 up/down 写进控制流，服务端回的上限记日志。没配 `up` 时
  回退 NewReno（日志可见），不是静默降级。
- `tsbridge/hy2.go`、`hy1.go`、`snell.go` 已删除；`tsbridge/go.mod` 不再有
  `apernet/hysteria` 与 `apernet/quic-go`。`StreamProxyEngine` 里的
  TsbridgeHy2/Hy1/Snell 分支也删了，全部走 `DialerRegistry`。
- 验证脚本 `scripts/run-hysteria-native-selftest.sh`（不启动 VPN）：本机
  hysteria2 2.14.0 的 plain / salamander / gecko / gecko+端口跳跃，TCP
  小包 + 1MB + UDP；本机 hysteria v1.3.5 的 plain / XPlus /
  wechat（无 obfs / +obfs）/ 端口跳跃（8s 一跳，跳后同连接再拨 1MB，
  服务端日志可见源端口变化）、faketcp 明确报错。

### 4.26 VLESS REALITY + xtls-rprx-vision（原生，不引入外部代理核心）

- **为什么自己写外层 TLS**：REALITY 认证要求客户端知道 ClientHello 里
  key_share 的**私钥**（`AuthKey = HKDF-SHA256(salt=random[:20],
  ikm=X25519(临时私钥, 服务端静态公钥), info="REALITY")`）。BoringSSL 的 SSL
  对象内部生成并持有该私钥、不对外暴露，也没有注入 key_share 的 API（只有
  `SSL_set1_client_key_shares`，只能选组）。所以外层 TLS 1.3 客户端按 uTLS 的
  思路自己实现，BoringSSL 只提供 X25519 / HKDF / AES-GCM / SHA / HMAC /
  X509 / Ed25519 验签这些原语——和「xray-core 是外部代理核心、不允许」的约束
  一致：不链接任何代理核心。
- `ne/Proxy/RealityTLS.{h,mm}`：
  - ClientHello：Chrome 形态（GREASE、Chrome 的 cipher suite 列表、扩展集合与
    顺序、supported_groups、signature_algorithms、ALPN h2+http/1.1、X25519
    key_share）。**故意不带 X25519MLKEM768**：带上就得实现 ML-KEM 混合密钥
    交换，否则新服务端会走 HelloRetryRequest（见 §9 未验证项）。
  - REALITY auth：`session_id[0..3]=26,3,27,0`、`[4..8]=BE 时间`、
    `[8..16]=shortId`；AAD=整个 ClientHello（session_id 清零），nonce=
    `random[20:32]`，AES-256-GCM 加密 `session_id[:16]` 写回偏移 39。
  - 服务端临时证书：叶证书必须是 Ed25519，且 `certificate.signature ==
    HMAC-SHA512(AuthKey, 公钥)`；不匹配说明拿到真证书（中间人/重放/shortId
    不对），直接断开并明确报错。CertificateVerify / Finished 也按 RFC 8446
    逐条校验。
  - TLS 1.3 记录层 + 密钥调度自己实现；**按需解密**（只在有在途 receive 时解
    一条记录），这是 vision Direct 正确切换的前提。
- `ne/Proxy/RealityVision.swift`：vision 的块格式
  `cmd(1)|contentLen(2)|paddingLen(2)|content|padding`（可带 16 字节 UUID
  前缀），`XtlsFilterTls` 用 8 个包识别内层 TLS，TLS 1.3 时允许 Direct。
  **Direct（0x02）之后双方绕过外层 TLS**（xtls 的 splice 思路）：发 Direct 后
  写裸 TCP，收 Direct 后切读裸 TCP，并把外层 TLS 里「已解密未读走」+「已读入
  未解密」的字节无损接回。
- `ne/Proxy/VLESSProtocol.swift`：请求头/响应头（addons protobuf 里的 flow）
  抽出来共用；`VLESSDialer` 只做配置解析与分流。
- 引擎：`StreamProxyEngine` 不再有 `TsbridgeXray*`/`xrayHandles`；`vless`
  节点全部走 `DialerRegistry` 原生实现（REALITY 或无 REALITY）。
- 验证：`scripts/run-reality-selftest.sh`（本机 Xray-core **仅作服务端**，
  `Tools/XrayServer` 单独编译，不链接进 App）：
  1. REALITY + vision 1MB 回显（完整封帧）PASS；
  2. 客户端 AuthKey 与服务端日志里的 AuthKey **逐字节一致**（向量校验）；
  3. vision **Direct 双向切换**（伪造内层 TLS 1.3 ServerHello 触发）1MB 回显
     PASS，且日志确认上行发出 / 下行收到 `cmd=2`；
  4. REALITY + VLESS（无 flow）1MB 回显 PASS。
  5. REALITY + **grpc** 64KB 回显 PASS（`scripts/run-vless-mux-selftest.sh`，
     服务端是本机 xray 的 `network: grpc` + `security: reality` inbound）。
  6. REALITY + **ws** 64KB 回显 PASS（`scripts/run-reality-ws-selftest.sh`，
     服务端 sing-box 1.14.4；xray 26.3.27 的 REALITY 只支持 RAW/XHTTP/gRPC，
     `network: ws` + reality 的 inbound 会拒绝启动，所以 ws 只能换服务端验证）。
- REALITY 的 ws / grpc：ws / grpc 本身只是叠在字节流上的封装
  （`WebSocket.swift` / `GRPCTransport.swift` 现在按 `ProxyStream` 工作），
  区别只在字节流是 `NWConnectionStream`（系统 TLS）还是
  `RealityTLSProxyStream`（REALITY 自写 TLS），所以 REALITY 与非 REALITY
  复用同一份传输代码。ALPN 按 network 选：ws 请求 `http/1.1`、grpc 请求 `h2`，
  裸 tcp 沿用配置或 `h2,http/1.1`。**服务端不回 ALPN 也照常继续**——xray 的
  REALITY `NextProtos` 是 nil、sing-box 也不选（两边实测 `EncryptedExtensions`
  的 alpn 都为空），服务端按自己的 network 处理字节流；只有服务端回了与
  network 不符的协议时才明确报错。配置里 `alpn` 与 network 冲突（ws + 只有
  h2）在握手前就报配置错误。
- 边界：REALITY + vision **没有 UDP**（vision 不支持 UDP）；`flow:
  xtls-rprx-vision` 且没开 `xudp` 时 `udpTransport` 返回 nil，引擎会明确
  打日志丢弃。**vision 只对裸 tcp 有意义**（xray 的 XTLS 只认直接接在
  TLS/REALITY 后面的连接），`ws/grpc + flow=xtls-rprx-vision` 在 `connect`
  里明确报配置错误，不会被当成 vision 静默连。
- 修过的坑：ClientHello 里两个 GREASE **扩展**必须是不同值——xray/xtls-reality
  会拒绝重复扩展（`decode_error`），同一个值时有 1/16 的连接握手失败（实测
  稳定复现后才定位到）。

### 4.26.1 VLESS mux.cool 与 XUDP

- `ne/Proxy/VLESSMux.swift`：帧格式以 xtls/xray-core 的
  `common/mux/frame.go` 为准（**不是** v2ray 1.x 的 Version/Command 旧帧头）：

      metaLen(u16) | sessionID(u16) | status(1) | option(1)
                   | [network(1) | port(u16) | atyp(1) | addr]  // New / UDP Keep
                   | [globalID(8)]                               // XUDP New
      [payloadLen(u16) | payload]                                // option & 1

  status 1/2/3/4 = New/Keep/End/KeepAlive。请求头是 VLESS cmd=3，并且
  **不带地址**——Xray 服务端对 mux 命令固定按 `v1.mux.cool` 分发，多写的
  地址字节会被当成第一个 mux 帧的长度（实测服务端报 `invalid metalen`）。
- 会话池（`VLESSMuxPool`）：池的键就是拨号器配置（服务器 / 用户 / flow /
  传输），多个 `ProxyStream` 共享一条 cmd=mux 连接。`mux-concurrency`
  （默认 8）是每条连接上的逻辑流上限，满了再拨一条；所有流退出后 60 秒
  关闭空闲连接；底层断开时该连接上的流全部收到错误，下一次拨号自动建
  新连接。`mux` 也接受订阅里 Xray JSON 风格的嵌套写法
  `mux: {enabled: true, concurrency: 8}`。
- 半关闭：mux.cool 的 End 是**整个逻辑流结束**（与 xray 一致），没有真正的
  半关闭。客户端写侧 EOF 会发 End，服务端随即关掉目标连接；依赖
  「先关写侧、对端再回响应」的协议不要开 mux。
- XUDP：`xudp: true` 时 UDP 走 mux 上的 UDP 关联。首包是
  `New + UDP 目标 + 8 字节 GlobalID + payload`，之后每包一个 `Keep +
  payload`（目标固定，不重复）；服务端按 GlobalID 归并 NAT 映射，回程是
  服务端的 Keep 帧（带每包源地址，解码时忽略）。mux 也开着时挂在同一条
  复用连接上；只开 `xudp` 时每个关联独占一条 mux 连接（与 mihomo/xray 的
  xudp 用法一致）。`UDPFlowTransport` 接口不变，引擎的 UDP 5-tuple 路径
  （`UDPFlow`）无改动。
- **与 vision 互斥**：vision 的 Direct 要识别内层 TLS 后停掉外层 TLS，
  而 mux 的载荷是帧、不是 TLS。`mux: true` + `flow: xtls-rprx-vision` 时
  `supports()` 返回 false（节点继续走 Go，现有 vision 行为不变）；直接
  构造 dialer 时 `connect` 报明确的配置错误。mux 与 REALITY（无 vision）、
  系统 TLS 可以组合。
- 验证：`scripts/run-vless-mux-selftest.sh`（不启动 VPN）：
  1. `mux-concurrency=8` 时 8 条并发逻辑流各 64KB 回显一致，客户端计数
     与中间计数转发器都确认只建了 1 条上游 TCP 连接；逻辑流全部退出后
     再拨一条仍复用原连接。`=4` 时 8 条流占 2 条连接。
  2. XUDP 32/1200/8192B 回显一致；mux 共享模式下与一条 TCP 流共用
     1 条上游连接；xudp 单独模式下两个关联各占 1 条连接；同一批还走
     一遍 `UDPFlow`，回程 IPv4/UDP 包的地址与载荷正确。Xray 日志里能看到
     `XUDP new`（本轮 4 个关联）。
  3. mux 跑在 REALITY（无 vision）与系统 TLS 上各 8 条并发流 64KB 回显。
  4. 回归：非 mux 的 vless tcp / ws / grpc / tcp+tls 64KB 回显；REALITY +
     vision 由 `scripts/run-reality-selftest.sh` 全量回归（AuthKey 向量 +
     vision Direct 双向切换 + 1MB 回显）。
- 未单独验证：mux 过 ws/grpc 传输（本轮只测了 tcp / tls / REALITY）、
  XUDP 过 ws/grpc/REALITY、空闲超时到点拆除（60 秒，未做计时 E2E）、
  大于 8192 字节的 UDP 包（mux 单帧上限，发送时会明确报错）。

### 4.27 Trojan UDP 与通用 UDP flow

- `ne/Merged/UDPFlow.swift`：原 HY2 专用 flow 泛化为通用 5-tuple flow
  （transport 协议 + 响应 IPv4/UDP 构造 + 校验和 + 60s 清扫）。
- `ProxyDialer.udpTransport(host:port:queue:)`：原生协议按需提供 UDP
  transport；Trojan 已实现。
- `TrojanDialer` 新增 UDP associate（CMD 0x03），`TrojanUDPTransport`
  按 `[ATYP+ADDR+PORT][len][CRLF][payload]` 收发；帧逻辑抽到
  `TrojanUDPFrame.swift`（纯函数）。
- `StreamProxyEngine.deliver`：有 HY2 / Xray / 原生 dialer 的 UDP 包走
  `deliverUDP`（HY2 → `Hysteria2UDPSession`；Xray → `core.Dial(Network_UDP)`；
  Trojan → UDP associate；其它原生协议暂没有 transport，会打日志丢弃，
  不再进 hev）。
- **VLESS REALITY UDP**：`tsbridge/xray.go` 的 `XrayUDPDial` 用
  `core.Dial(Network_UDP)` 得到已绑定目标的 `net.Conn`；Swift
  `GoXrayUDPTransport` 把阻塞 Read/Write 接进 UDPFlow。本机 Xray
  26.11.9 REALITY + Vision 服务端，Swift 发 DNS 查询到 1.1.1.1:53，
  收到 61 字节、ID 匹配的响应（PASS）。
- 验证：Trojan 帧 16/16；本机 sing-box 1.14.4 trojan（TLS + UDP）+
  UDP echo，Swift `pong:hello-trojan-udp`（PASS）。
- **SS UDP（经典 AEAD）**：`ShadowsocksUDPTransport` 按 SIP004
  `[salt][AEAD(ATYP+ADDR+PORT+payload)]`、nonce 固定 12 字节 0；
  `ShadowsocksDialer.udpTransport` 对经典 AEAD 与 2022 AES 返回。本机
  sing-box 1.14.4 SS（aes-128-gcm）+ UDP echo，Swift
  `pong:hello-ss-udp`（PASS）。
- **SS2022 UDP**：`Shadowsocks2022UDPTransport` 按 SIP022
  `[AES-ECB(sessionID|packetID)][AEAD(主头+载荷)]`；会话子密钥 =
  BLAKE3(PSK + sessionID)，nonce = 明文 separate header[4..16]；主头含
  type/timestamp/padding/SOCKS 地址。只接 AES 单 PSK（ChaCha 的 XChaCha
  构造与多用户 EIH 未接）。本机 sing-box SS2022（2022-blake3-aes-128-gcm）
  + UDP echo，Swift `pong:hello-ss2022-udp`（PASS）。

### 4.28 Snell（原生 Swift）

- `ne/Proxy/SnellCrypto.swift`：BLAKE2b + Argon2id（t=3, m=8 KiB, p=1,
  32 字节输出），与 Go `x/crypto/argon2` 逐字节一致（9 组本机向量）。
- `ne/Proxy/SnellDialer.swift`：v1 用 ChaCha20-Poly1305、v2-v5 用
  AES-128-GCM 的 shadowaead 流；v2 用 CommandConnectV2(5)，v3+ 用
  CommandConnect(1)；v4/v5 是 7 字节 AEAD 头 + 初始 padding + padding/
  payload 交织；v6 `mode=unshaped` 复用 v4 记录层、padding 恒为 0、载荷
  上限放宽到 0xffff。响应码/错误消息按 mihomo 与 opensnell 的线上格式。
- 明确不实现、配置里出现会报错：v1-v3 的 http/tls obfs、v6 default 的
  PSK 派生 profile、v6 unsafe-raw、Snell 的 UDP-over-TCP（CommandUDP）。
- 验证脚本 `scripts/run-snell-native-selftest.sh`：本机 open-snell
  （v1/v2/v3）、opensnell（v4/v5）、mihomo v1.19.34（v6 unshaped），每种
  都跑 64B + 1MB 回显。**v6 只与 mihomo 的实现互通验证**；官方 Surge
  v6 是闭源的，未在官方服务端上验证。

### 4.28.1 Sudoku（原生 Swift，独立实现）

- 范围：TCP + legacy HTTP 伪装头；`table-type` = prefer_ascii / prefer_entropy /
  up_*_down_*，`custom-table`（xpxvvpvv），`aead-method` =
  chacha20-poly1305 / aes-128-gcm / none，`padding-min/max`，
  `enable-pure-downlink` true（纯 Sudoku 下行）与 false（packed 位打包下行）。
- 关键点：288 个 4x4 数独网格的洗牌必须与 **Go math/rand** 完全一致——
  Swift 侧实现了 rngSource（607 个 `rngCooked`）、Seed、Uint64、int31n 与
  Fisher-Yates Shuffle；表、hintSets、EncodeTable 与 mihomo 逐字节一致
  （对照 Go 生成向量校验 e0/e1/e255/padding/hint）。
- 线上：KIP 明文 → RecordConn（u16 长度 + epoch/seq 头 + AEAD）→ Sudoku
  混淆 → TCP。首次方向有随机 epoch/seq，KIP ClientHello/ServerHello 用
  X25519 + HKDF 派生会话密钥后 rekey。客户端连上后发 `openTCP + SOCKS5 地址`，
  之后就是目标字节流。
- 验证：本机 mihomo v1.19.34 的 `ServerHandshake`/`ReadServerSession` 作服务端，
  8 组配置（entropy/ascii/双向表/自定义表/packed/aes/none/http-mask）各
 1MB 回显通过；`ProxyProbe` 走完整 DialerRegistry 拿到 HTTP 200。
- 不支持而继续走 Go：HTTP 隧道模式（stream/poll/ws/auto）、`multiplex: on`、
  64 字节拆分私钥（需要 edwards25519 标量乘；客户端通常用 32 字节公钥）。

### 4.28.2 Mieru（原生 Swift，独立实现）

- 范围：`transport: TCP`、`port` / `port-range`、username/password；
  `multiplexing` 用「每条目标连接一条 session」等价实现，`handshake-mode`
  对服务端无影响。
- 线上：XChaCha20-Poly1305（HChaCha20 自写；24 字节 nonce，首次收发带在
  线上，之后大端 +1），32 字节 metadata + 可选 payload + prefix/suffix
  padding。密钥 = PBKDF2-SHA256(SHA256(password||0||username),
  SHA256(BE64(2 分钟时间盐)), 64 次, 32 字节)。
- TCP 流本身可靠：mihomo 的 ACK/重传只用于 UDP（`inputAck` 对
  StreamTransport 直接返回），所以客户端只处理 openSessionRequest/Response、
  dataServerToClient 与 close。SOCKS5 CONNECT 请求作为 open 的 payload
  搭车（≤1024 字节），服务端用 `PostDialHandshake` 读它。
- 验证：mita v3.39（本机）用户 u1/p1，1MB 回显 104 MB/s；`ProxyProbe`
  通过完整 DialerRegistry 拿到 HTTP 200（159 MB/s）。XChaCha/PBKDF2
  与 Go 向量逐字节一致。
- 不支持而继续走 Go：`transport: UDP`、low-entropy 混淆。

### 4.28.3 剩余长尾为什么不是「再写一个 dialer」

- **OpenVPN**：mihomo 的 adapter 不是代理拨号器，而是「建立 L3 隧道 + 在
  隧道里跑一个用户态 IP 栈（gVisor）+ 从隧道里 Dial 目标」。要原生实现，
  需要 OpenVPN 控制通道（TLS + reliability + tls-auth/tls-crypt + 数据通道
  密钥协商）以及一个 IP/TCP/UDP 栈，并把路由接进 MergedProvider 的单一
  utun；这不是 `ProxyDialer` 能承载的形态。当前仍走 mihomo。
- **ShadowQuic**：应用层协议很简单（QUIC 双向流首字节 command + SOCKS5
  地址，`0x05` 认证），难点在 JLS（定制 TLS ClientHello 扩展）与指定的
  QUIC 版本。已用 SwiftQUIC + 自写 TLS 1.3 握手（`QUICJLSHandshakeProvider`）
  原生实现，不再需要 ngtcp2；`up`/`down` 映射到 SwiftQUIC 的 Brutal
  发送速率（见 `docs/SWIFT-QUIC.md`），验证见
  `scripts/run-shadowquic-selftest.sh`。
- **MASQUE**：CONNECT-UDP（RFC 9298）/ CONNECT-IP（RFC 9484）需要
  HTTP/3 + QPACK + capsule。现已用 SwiftQUIC + 自写 HTTP/3 客户端
  （`QUICH3.swift`）原生实现：L4 CONNECT、CONNECT-UDP、CONNECT-IP L3 引擎；
  详见 4.30。`Vendor/SDPTransport` 不再提供 ngtcp2/nghttp3。

### 4.29 订阅覆盖快照

对 App 的 provider 配置做了一次类型统计（脱敏）：

| 类型 | 数量 | 原生路径 |
|---|---|---|
| vless | 60 | REALITY + Vision → 原生（`RealityTLS.mm` + `RealityVision.swift`，TCP）；非 REALITY → Swift VLESS |
| trojan | 58 | 纯 TCP + TLS → Swift Trojan（TCP + UDP associate） |
| hysteria2 | 35 | Go 官方库（TCP + UDP + 带宽） |
| anytls | 7 | Swift AnyTLS |
| ss | 2 | Swift Shadowsocks（TCP + 经典/2022 AES UDP） |

也就是说用户当前订阅里的**所有代理节点类型**都已走原生实现（TCP；
trojan/ss/anytls 的 UDP 仍未接）。mihomo 仍链接在产物里，但只为尚未迁移的
变体（HY2 UDP、TUIC UDP、SSR auth 组合等）保留。

### 4.30 MASQUE（L4 CONNECT + CONNECT-UDP + CONNECT-IP L3，全部原生）

mihomo 的 masque 有两种形态，本仓库按配置里的 `network` 分流：

| 配置 | 形态 | 原生实现 |
|---|---|---|
| `network: h3-l4proxy` | HTTP/3 普通 CONNECT（`:method=CONNECT` + `:authority=目标`），2xx 后是裸 TCP 字节流 | `MASQUEDialer`（`ProxyDialer`） |
| `network` 为空 | CONNECT-IP（RFC 9484）L3：一条 HTTP/3 请求流承载 IP 包，地址/路由用 capsule 下发 | `MASQUEEngine`（`TunnelEngine`） |
| `network: h2` | HTTP/2 版的 CONNECT-IP（Cloudflare `cf-connect-ip` 形态） | `MASQUEEngine`（`TunnelEngine`） |
| `udp: true` | CONNECT-UDP（RFC 9298）：H3 优先用 H3 datagram，超过 1200B 走 DATAGRAM capsule；h2 用 RFC 8441 扩展 CONNECT，一律走 DATAGRAM capsule | `MASQUEUDPTransport` |

**RFC 9298 的 CONNECT-UDP 只能承载 UDP**，没有把 TCP 放进去；TCP 目标走
L4 CONNECT，或者走 CONNECT-IP L3 让系统内核的 TCP 栈直接产生 IP 包。
`MASQUEDialer.supports()` 仍只接受 `h3-l4proxy`：`network: h2`（以及空
值）是 CONNECT-IP L3，由 `MASQUEEngine` 接管，不能被 L4 拨号器抢走。
`MASQUEDialer` 自身在 `network: h2` 时只提供 CONNECT-UDP
（`udpTransport`），TCP 会明确报错；这条路径与 Swift HTTP/2 客户端的
CONNECT-UDP 能力一起由自检覆盖。

**CONNECT-IP 的线格式**（RFC 9484）：
- IP 包本身**不是 capsule**：§6 规定用 HTTP Datagram，
  载荷 = `Context ID(varint, IP 包为 0) + 完整 IP 包`；
- capsule 只用于配置：`0x01 ADDRESS_ASSIGN`（分配地址）、
  `0x02 ADDRESS_REQUEST`、`0x03 ROUTE_ADVERTISEMENT`（start/end 区间）；
- 客户端在 2xx 后发一条 `ROUTE_ADVERTISEMENT`（IPv4/IPv6 全部、协议 0），
  与 mihomo `AdvertiseRoute(0.0.0.0/0, ::/0)` 一致；
- 收到 `ADDRESS_ASSIGN` → `addresses`，收到 `ROUTE_ADVERTISEMENT` →
  `routes`（区间在 C 层展开成 CIDR）；两者都是全量替换语义。拿到后
  `MASQUEEngine` 通过 `setNetworkChangeHandler` 让 MergedProvider 重算
  并重下发 utun 设置（与 OpenVPN 的 PUSH_REPLY 相同）。
- **IPv6**：`ADDRESS_ASSIGN` 的 IPv6 地址进 `NEIPv6Settings`
  （address + networkPrefixLength），`ROUTE_ADVERTISEMENT` 的 IPv6 区间
  展开成前缀后进 `includedRoutes`；`PacketDispatcher` 用独立的 IPv6
  radix trie 按目的地址分流，回程按族用 `SourceRewriter.rewriteIPv6`
  还原目的地址（TCP/UDP/ICMPv6 校验和按 IPv6 伪首部重算）。
- IP 包大小按 SwiftQUIC 的 DATAGRAM 载荷上限算（QUIC 包上限 1200 字节，
  扣掉 QSID / Context ID / 帧头后约 1098B）。合并隧道的 utun MTU 取所有
  引擎的最大值（常见 1500），而 CONNECT-IP 内层只能装下约 1098B；
  `MASQUEEngine` 在发送前做 IPv4 分片，避免大包被 QUIC DATAGRAM 丢弃。

- 文件：
  - `ne/Proxy/SwiftQUIC/QUICH3.swift`：HTTP/3 客户端（控制流/SETTINGS/
    GOAWAY、请求流 HEADERS+DATA、H3 datagram），构建在 SwiftQUIC 之上；
  - `ne/Proxy/SwiftQUIC/QUICH3QPACK.swift` + `QUICHuffman.swift`：QPACK
    静态表 + literal 编解码，Huffman 只解不压；
  - `ne/Proxy/HTTP2Client.swift` + `HTTP2TLS.h/.mm`：`network: h2` 的最小
    HTTP/2 客户端（HPACK、扩展 CONNECT）与 BoringSSL TCP+TLS；
  - `ne/Proxy/MASQUECore.swift`、`MASQUETransport.swift`：
    CONNECT / CONNECT-UDP / CONNECT-IP 状态机、capsule 编解码、
    h3/h2 传输适配；
  - `ne/Proxy/MASQUEC.h/.mm`：与 C 层自检兼容的 ObjC 包装（只转发到
    Swift 核心）；MASQUE 相关文件里不再有 ngtcp2 / nghttp3 / nghttp2 调用；
  - `ne/Proxy/MASQUEDialer.swift`：L4 `ProxyDialer` + `MASQUEUDPTransport`；
  - `ne/Merged/MASQUEEngine.swift`：CONNECT-IP L3 引擎（`deliver` 封 IP 包、
    `onOutbound` 解包、动态地址/路由、health / freshness / probeLatency）；
  - `Tools/MASQUEServer/masque_server.py`：aioquic 自检服务端（CONNECT /
    CONNECT-UDP / CONNECT-IP + TCP/UDP/IP 回显 + 客户端证书校验）；
  - `Tools/MASQUESelfTest`、`Tools/MASQUEIPSelfTest`、
    `Tools/MASQUESwiftSelfTest`、`Tools/MASQUEEngineSelfTest`：C / Swift 自检；
  - `Tools/MASQUEH2Server/masque_h2_server.py`：hyper-h2 参考服务端
    （CONNECT-IP + CONNECT-UDP 真实 UDP 中继，初始 SETTINGS 声明扩展
    CONNECT）；`Tools/MASQUEH2SelfTest`、`Tools/MASQUEH2UDPSelfTest`、
    `scripts/run-masque-h2-selftest.sh` 覆盖 HTTP/2 两种形态。
  - `scripts/run-masque-selftest.sh` 一键跑全部 HTTP/3 形态。
- 认证：`private-key` 是 base64 SEC1 EC 私钥，Swift 核心用 BoringSSL
  现场生成自签客户端证书；
  `public-key` 是 base64 PKIX 公钥，握手完成后与对端叶子证书公钥比较
  （与 mihomo 的 WARP pin 行为一致）。`skip-cert-verify` 仅用于自测。
- 已支持配置：`server` / `port` / `private-key` / `public-key` / `sni` /
  `skip-cert-verify` / `uri` / `ip` / `ipv6` / `mtu` / `routes` /
  `network: h3-l4proxy` / `udp: true`。
- L4 变体仍走 Go：`remote-dns-resolve`、`dns`、`congestion-controller`、
  `cwnd`、`bbr-profile`（`supports()` 返回 false，不静默忽略）。
  L3 引擎不使用这些选项：CONNECT-IP 只按服务端下发的地址/路由转发。
- 验证（本机 aioquic 服务端）：
  `MASQUE_PYTHON=build/masque-venv/bin/python ./scripts/run-masque-selftest.sh`
  - L4 CONNECT：1MB TCP 回显 + FIN/EOF；
  - CONNECT-UDP：H3 datagram 与 capsule 两种承载（100B / 2000B / 32B /
    20000B，其中 20000B 覆盖 4 字节 varint）；
  - CONNECT-IP：ADDRESS_ASSIGN=172.16.0.2/32 + 2606:4700:4700::2/128、
    ROUTE_ADVERTISEMENT 得到 0.0.0.0/0、::/0 与 2001:db8:100::/112，
    客户端 ROUTE_ADVERTISEMENT 被服务端收到，IPv4 与 IPv6 包
    （Context ID 0）双向回显；`MASQUEEngine` 的 deliver → onOutbound、
    tunnelSourceAddress6、networkChange 后重新 prepare 不丢服务端配置、
    probeLatency 均通过；`makeIPv6Settings` 把这些值汇编成
    NEIPv6Settings 的地址/前缀/路由（`scripts/run-route-table-selftest.sh`
    覆盖，含 ::1 排除与「无 v6 地址不建设置」）；
  - 合并 MTU 场景：向引擎投递 3000B IPv4 包，按路径上限分成 3 片
    （1092/1092/856），逐片回显后重组校验通过；
  - h2 CONNECT-UDP：同一 h2 连接上两条并发流，32/1200/8192B 真实 UDP
    中继回显；服务端不开 `SETTINGS_ENABLE_CONNECT_PROTOCOL` 时客户端
    明确拒绝；h2 CONNECT-IP 与 HTTP/3 全形态回归同脚本通过；
  - 客户端证书公钥被服务端确认，服务端公钥 pin 正/负向都验证；
  - `python3 Tools/MASQUEServer/vectors.py` 校验 varint/H3 帧/capsule 的
    离线线格式。
- 未验证 / 已知边界：H3 只实现静态 QPACK 表（不做动态表/PUSH/优先级/
  WebTransport）；`network: h2` 只承载 CONNECT-UDP/CONNECT-IP（没有 L4
  TCP）；MASQUE 未接 0-RTT（每次完整 QUIC 握手）；真实 Cloudflare WARP 账号
  （`consumer-masque.cloudflareclient.com` /
  `consumer-masque-proxy.cloudflareclient.com`）未实测；IPv6 只做了
  「设置汇编 + 引擎双向回显 + 前缀匹配」层面的验证，没有启动 VPN 在
  真实 utun 上跑 `ping6`/`nc -6`（`ifconfig utun` 的地址/路由应由
  NEIPv6Settings 生效）；合并隧道 utun MTU 取各引擎最大值，而
  CONNECT-IP 内层只有约 1135～1387B——IPv4 由引擎分片，IPv6 不能在
  隧道内分片，超过内层 MTU 的 IPv6 包会被丢弃（TCP MSS 需要系统按
  utun MTU 收敛；mtu 配置偏大时会退化）；CONNECT-IP 是透传 L3，没有
  用户态 TCP 栈，TCP 由系统内核产生 IP 包。

### 4.31 SSH / Hysteria v1 / MASQUE h2（补充迁移）

三者的落地方式不同：SSH 新增了 libssh2 C 客户端 + Swift dialer，Hysteria v1 后来整体迁到 SwiftQUIC（`Hysteria1SwiftClient.swift`），MASQUE h2 复用既有 C 传输实现：

- **SSH**（`ne/Proxy/SSHClient.mm` + `SSHDialer.swift`）：libssh2 1.11.1
  （BSD-3-Clause）的 C 客户端，Swift 侧是普通 `ProxyDialer`，不再经过 Go。
  macOS **不提供** libssh2（SDK 无头文件，`/usr/lib` 与 dyld 共享缓存里
  也没有），所以由 `scripts/build-libssh2.sh` 从源码静态编译进
  `Vendor/libssh2`；加密后端复用 `SDPTransport` 里的 BoringSSL。
  每条 `ProxyStream` 一条独立 SSH 会话：握手 + 密码/私钥认证
  （`libssh2_userauth_publickey_frommemory`，私钥支持 OpenSSH 新格式和
  passphrase）→ `libssh2_channel_direct_tcpip_ex` → 一条 `direct-tcpip`
  通道。`SSHClient` 用专用 I/O 线程 + 非阻塞 libssh2 + poll，把通道适配成
  「可读/可写/半关闭（send_eof）/取消」；host-key pin 同时接受
  authorized_keys 行（`ssh-ed25519 AAAA... comment`）和裸 base64，
  `host-key-algorithms` 通过 `libssh2_session_method_pref` 透传。
  不共享会话是有意的：共享要在单个事件循环里多路复用多条通道，读写窗口
  会互相牵连；独立会话让每条流的失败互不影响，并发几十条连接仍然可控。
- **Hysteria v1**（`ne/Proxy/Hysteria1SwiftClient.swift`）：按 v1 的
  `cs/protocol.go` 实现控制流（version 3 + 速率 + auth）、TCP 流
  （clientRequest/serverResponse）与 UDP（QUIC DATAGRAM 的 udpMessage 帧 +
  分片重组），XPlus/wechat 混淆复用包连接层 codec，端口跳跃换底层 UDP
  socket 而不迁移 QUIC。faketcp 在官方 macOS 构建不存在，`Hysteria1Dialer`
  明确报错。
- **MASQUE `network: h2`**（`ne/Proxy/MASQUEC.mm`）：mihomo 的 h2 不是 L4，
  而是 **HTTP/2 上的 CONNECT-IP**（Cloudflare `cf-connect-proto:
  cf-connect-ip`）。实现放在同一个 C++ 文件里，和 HTTP/3 共用
  `MQStreamImpl` 的 capsule 状态机与 `MASQUEIPFlow` 包装：TLS 1.2+（ALPN
  h2）→ `CONNECT` 请求（只带 `:authority`）→ 2xx 后请求流里是
  `type 0 + length + 完整 IP 包` 的 capsule。地址/路由仍按
  ADDRESS_ASSIGN/ROUTE_ADVERTISEMENT 解析（服务端不发就用配置里的
  `ip`/`routes`）。`MASQUEEngine` 只多了一个 `network` 参数；只有
  `h3-l4proxy` 进流式代理引擎，`h2` 与空值都走 L3。
  h2 不支持 openTCP/openUDP，调用会明确报错。

验证脚本（都只跑本机服务端，不启动 VPN）：

| 类型 | 脚本 | 覆盖 |
|---|---|---|
| ssh | `scripts/run-ssh-selftest.sh` | 系统 `/usr/sbin/sshd` 非 root 实例；Ed25519/RSA/ECDSA 私钥（含 passphrase）、direct-tcpip 1MB 回显 + 半关闭、host-key pin 正/负向、host-key-algorithms 正/负向、cancel 收尾；C 层与 Swift `SSHDialer` 两层都跑 |
| hysteria2 / v1 | `scripts/run-hysteria-native-selftest.sh` | 本机 hysteria2 2.14.0（plain/salamander/gecko/gecko+端口跳跃）与 hysteria v1.3.5（plain、XPlus、wechat 无/+obfs、端口跳跃、faketcp 报错），两者都走 SwiftQUIC；TCP 小包 + 1MB + UDP；跳跃后同一 QUIC 连接再拨 |
| snell | `scripts/run-snell-native-selftest.sh` | 本机 open-snell（v1-v3）、opensnell（v4/v5）、mihomo（v6 unshaped）；64B + 1MB |
| masque h2 | `scripts/run-masque-h2-selftest.sh` | hyper-h2 自检服务端：ALPN h2、CONNECT-IP 头、地址/路由、IP capsule 回显、RTT、引擎 L3 |
| REALITY / vision | `scripts/run-reality-selftest.sh` | 本机 Xray-core（仅服务端）：REALITY 握手 + AuthKey 逐字节向量 + vision 1MB 回显 + Direct 双向切换 |

## 五、参考实现

| 协议 | 参考 | 许可 | 说明 |
|---|---|---|---|
| Shadowsocks | `shadowsocks/go-shadowsocks2` | Apache-2.0 | 可直接用；SIP004 帧格式 |
| Shadowsocks 2022 | [SIP022](https://github.com/shadowsocks/shadowsocks-org/blob/main/docs/doc/sip022.md) | 规范文档 | 本实现按规范写，未抄实现代码 |
| BLAKE3 | [BLAKE3 reference](https://github.com/BLAKE3-team/BLAKE3) | CC0 / Apache-2.0 | 只读规范与测试向量 |
| VLESS / VMess | [Xray-core 协议文档](https://github.com/XTLS/Xray-core) | MPL-2.0 | 只读线上格式 |
| VMess（sing 实现） | `SagerNet/sing-vmess` | 只读 | 只读行为，代码自写 |
| VLESS / VMess | `v2fly/v2ray-core` | MIT | |
| REALITY | [XTLS/REALITY](https://github.com/XTLS/REALITY) + xray-core `transport/internet/reality/reality.go` | BSD-3-Clause / MPL-2.0 | 只读线上格式（session_id 的 X25519+HKDF+AES-GCM、临时证书 HMAC 校验）；客户端代码自写 |
| Hysteria2 | `apernet/hysteria` | MIT（文件为 LICENSE.md） | 只读线上格式（core/internal/protocol、extras/obfs、udphop）；客户端自写 Swift（QUIC 层）+ ObjC++（obfs） |
| Hysteria v1 协议 | `apernet/hysteria` app/v1.3.5 | MIT | 只读 `core/cs/protocol.go` 与 `core/pktconns/{obfs,wechat,udp}` 线上格式；客户端自写 Swift（QUIC 层）+ ObjC++（包连接层 obfs） |
| SSH | [libssh2](https://www.libssh2.org/) 1.11.1 | BSD-3-Clause | 已用于 `ne/Proxy/SSHClient.mm`（`scripts/build-libssh2.sh` 静态编译，BoringSSL 后端） |
| HTTP/2 | `nghttp2` | MIT | 仅作参考；`network: h2` 已改用自写 `HTTP2Client.swift`，不再链接 |
| VLESS REALITY | `XTLS/Xray-core` | MPL-2.0 | **只剩测试服务端**（`Tools/XrayServer`，`scripts/run-reality-selftest.sh`）；客户端已原生 |
| QUIC | `quic-go/quic-go` | MIT | TUIC 可基于它自写 |
| WireGuard | `golang.zx2c4.com/wireguard` | MIT | 现状 |
| WireGuard（含 Amnezia） | `metacubex/amneziawg-go` | MIT | 现状 |
| Tailscale | `tailscale.com`（tsnet） | BSD-3-Clause | 现状，无替代 |
| TUIC | `EAimTY/tuic` | **GPLv3** | ❌ 不可用，需自写 |
| Trojan | `p4gefau1t/trojan-go` | **GPLv3** | ❌ 不可用，自写（协议简单） |
| AnyTLS | `anytls/anytls-go` | **无 LICENSE** | ❌ 不可用；只读了**线上格式**，实现是自写的 |
| mieru | `enfein/mieru` | **GPLv3** | ✅ 已原生（4.28.2） |
| 全部协议 | `NodePassProject/Anywhere` | **GPLv3** | ⚠️ 可读实现思路，**不可抄代码/表达**（闭源分发有衍生作品风险）；已读结论见 `docs/ANYWHERE-REFERENCE.md` |
| 测试对端 | `SagerNet/sing-box` | **GPLv3** | 只在测试服务器上跑，**不链接进产物** |

---

## 六、已否决的方案（避免重复讨论）

| 方案 | 否决原因 |
|---|---|
| 用 WireGuardKit（`Vendor/wireguard-apple`） | 它扫 fd 找系统 utun（`WireGuardAdapter.swift:62`），要吃真实 tun；我们的架构是单一 packet flow + 内存 tun。且无 Amnezia，wireguard-go 版本更旧（2023-02）。对 GPL 无帮助（wireguard-go 本就是 MIT） |
| 选择性调用 mihomo 构造函数以减体积 | 与「协议不精简」冲突；且实测最终 App 只有 61MB（234MB 是 fat + 未 strip 的构建产物），体积不是问题 |
| 把 wg/ts 交给 mihomo | mihomo 的是「按连接出站」，我们要的是「整条隧道参与系统路由」 |
| 引入 Anywhere 代码 | GPLv3，会使整个项目开源 |
| 全 Swift 自研 TLS/QUIC | 可行（Anywhere 证明了），但是数年工程量且要自己扛安全维护 |
| 用裸 socket 替换 NWConnection | 实测转发层 ~1GB/s 已远高于线路；TLS 又必须用系统实现，换掉只会多一套代码 |

---

## 七、验证方式

### 7.1 转发基准（本机，不经 NE）

```bash
./scripts/run-relay-bench.sh --size 128          # 下 / 上 / 半关闭
./scripts/run-relay-bench.sh --size 512 --direction down

# BLAKE3（ss2022 的密钥派生）对官方测试向量
swiftc -O ne/Proxy/Blake3.swift Tools/Blake3Check/main.swift -o build/blake3check && ./build/blake3check
```

链路与线上同形：回环 TCP ⇄ `NativeRelay` ⇄ `NWConnection` ⇄ 本地 SOCKS5 ⇄ 目标。
只测转发机制；真实速度取决于线路与代理服务器。

### 7.2 协议探针（真实节点，不经 NE）

```bash
./scripts/run-proxy-probe.sh \
  --type trojan --server 1.2.3.4 --port 443 \
  --password xxx --sni a.example.com --skip-cert-verify true \
  --url http://www.gstatic.com/generate_204
```

- 参数名与 Clash 节点字段一致（`--password / --sni / --skip-cert-verify / --username` …）。
- `--url` 用 http 目标：探针本身不做 TLS 到目标（那需要另一层客户端 TLS）。
- `--max-bytes 0` 一直读到 EOF，用于大文件测速。
- 退出码：0 收到 HTTP 响应；1 拨号/读取失败。

测试对端可以用 sing-box（只装在测试服务器上）：

```jsonc
// trojan / anytls / socks 三个 inbound，自签证书
"inbounds": [
  { "type": "trojan", "listen_port": 14443, "users": [{ "password": "testpass123" }],
    "tls": { "enabled": true, "certificate_path": "/tmp/cert.pem", "key_path": "/tmp/key.pem" } },
  { "type": "anytls", "listen_port": 14444, "users": [{ "password": "testpass123" }],
    "tls": { "enabled": true, "certificate_path": "/tmp/cert.pem", "key_path": "/tmp/key.pem" } },
  { "type": "socks",  "listen_port": 14446, "users": [{ "username": "u1", "password": "p1" }] },
  { "type": "shadowsocks", "listen_port": 14447, "method": "aes-128-gcm", "password": "sspass123" },
  { "type": "shadowsocks", "listen_port": 14450, "method": "2022-blake3-aes-256-gcm", "password": "<base64 32 字节 PSK>" },
  { "type": "vless", "listen_port": 14460, "users": [{ "uuid": "<uuid>" }] },
  { "type": "vless", "listen_port": 14461, "users": [{ "uuid": "<uuid>" }], "tls": { /* 同上 */ } },
  { "type": "vmess", "listen_port": 14470, "users": [{ "uuid": "<uuid>", "alterId": 0 }] },
  { "type": "vmess", "listen_port": 14471, "users": [{ "uuid": "<uuid>", "alterId": 0 }], "tls": { /* 同上 */ } },
  // ws：transport 加 path，TLS 可选
  { "type": "vmess", "listen_port": 14480, "users": [{ "uuid": "<uuid>", "alterId": 0 }],
    "transport": { "type": "ws", "path": "/ws" } },
  { "type": "vmess", "listen_port": 14490, "users": [{ "uuid": "<uuid>", "alterId": 0 }],
    "transport": { "type": "grpc", "service_name": "GunService" } }
]
```

HTTP / HTTPS 代理对端用一个几十行的 Python CONNECT 代理即可（测速时用线程版
`http.server` 供 200MB 文件）。

### 7.3 真实隧道

临时配置 + 不含 100.64/10，见 4.6。

### 7.4 许可审计

遍历 `go list -m all`，按 LICENSE 首段分类，确认零 GPL。

### 7.5 构建后必查

`scutil --nc list` 与 `netstat -rn | grep 100.64`，确认没劫持远程通路。

---

## 八、下一步

1. 用真实 ZeroTier / EasyTier 网络做双机端到端验证（ZeroTier 需要
   controller/network ID）；补 EasyTier 状态 UI
2. EasyTier 内核收尾（Spotier 验收清单里未打勾的项）
3. SSR 的 auth_* / obfs_* 组合（auth_aes128_md5、tls1.2_ticket_auth 等）
4. 长尾协议：snell / mieru / sudoku / shadowquic / openvpn / ssh / hysteria v1 / masque（含 h2）/ HY2 的 gecko/端口跳跃均已原生；剩余回退 mihomo 的是 SSR 的 auth/obfs 组合、TUIC UDP、VMess alterId>0 等变体
5. HY2 的 UDP 边界复核（REALITY 已原生，见 4.26）
6. **删除 mihomo 是最后一步**：必须等上面每一项都原生实现或明确留 Go（此时
   App 才能不依赖 mihomo 提供协议），然后从 `go.mod` 删除并重跑许可审计。
   现在删会直接砍掉 HY2 / REALITY / TUIC UDP / SSR auth 组合 / 长尾协议，
   违反「协议不精简」。
