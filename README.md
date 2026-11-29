# Infogo SDP 独立代理

不依赖官方客户端、无需 Docker，自己完成**中建通二维码登录**，并自带完整代理能力：
macOS 版是一条 **NetworkExtension 合并隧道**，内建分流、DNS 与 20+ 种代理协议。

> **当前 macOS App 是自包含的完整代理客户端**：TUN 接管、规则分流、策略组、DNS
> 都由 App 自己完成，**不需要 Surge / Clash 等外部代理软件**。
> 它保留一个仅本机的 SOCKS5/HTTP 入口（`127.0.0.1:11095` / `11096`），
> 用途是让**只认显式代理**的程序接入（这类程序不认系统代理，TUN 也盖不住），
> 不是把分流交给外部软件。
>
> 旧 Go CLI 版才是"纯 SOCKS5 交给 Surge"的形态，见
> [Go CLI 旧版](#go-cli-旧版历史windows不是当前-macos-app)。

> **改动前先读 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**：常驻逻辑必须放在 Network Extension 里，主 App 只是可随时退出的配置界面。放错位置会造成「主 App 退出后代理消失」和「代理出站与 TUN 回环」两类真实故障。

## 交付物

| 平台 | 形式 | 位置 |
|---|---|---|
| macOS | `SDP.app`（原生主界面 + 菜单栏图标） | `dist/SDP.app` → 安装到 `~/Applications/` |
| Windows | `SDP-Windows.zip`（exe + 脚本，网页管理界面） | `dist/SDP-Windows.zip` |
| 通用 | 单文件 CLI | `dist/sdp-proxy-darwin-*`、`dist/sdp-proxy-windows-amd64.exe` |

## 主界面（状态机）

界面按连接状态自动切换，和官方客户端流程一致：

| 状态 | 界面 | 说明 |
|---|---|---|
| `connected` | ✓ 已连接 + 账号 / 会话 / 资源列表 | 正常在线，不显示扫码 |
| `login_required` | 需要登录 → 「扫码登录」按钮 | 首次使用或 token 丢失 |
| `scanning` | 二维码 + 步骤条（① 扫码） | 等待中建通扫码，二维码自动刷新 |
| `checking` | 验证中（② 认证 → ③ 安检） | 扫码后自动认证、下单、激活会话 |
| `offline` | ⚠ 连接已断开 → 「重新扫码登录」 | 会话过期时自动跳转 |

**日志**收在底部「日志」按钮里（macOS 打开独立日志窗口，Windows 为抽屉面板），不占主界面。

- **macOS**：`SDP.app` 原生窗口 + 菜单栏图标（打开主界面 / 查看日志 / 退出）
- **Windows**：`SDP代理.bat` 启动后浏览器打开同一界面（http://127.0.0.1:28181）

## 快速开始（macOS App）

1. 双击 `Flame.app`
2. 主界面点「扫码登录」→ 用中建通扫码
3. 打开「VPN 连接」总开关，隧道接管全局流量（默认「TUN 模式」）
4. 在「规则」「代理」「策略」页配置分流；「设置 → 出站模式」默认「直连」，
   改成「规则」或「全局」后流量才走代理节点

App 自己完成分流，**不需要外部代理软件**。分流、DNS、策略组都在 NE 内完成，
出口可以是 SDP / WireGuard / Tailscale / 订阅里的任意协议节点。

> 旧版本是「开 SOCKS5 端口让 Surge 接管」的纯代理形态，那个定位已经废弃。
> 现在保留的 11095/11096 只是本机接入点，分流仍由本 App 决定（见
> [本地 SOCKS5 / HTTP 入口的用途](#本地-socks5--http-入口的用途)）。

> 可选：设置页的「系统代理优先」会额外配一个系统代理入口。它只为让
> USER-AGENT 规则可用（未解密的 HTTPS 里没有 UA，只有客户端发给代理的
> CONNECT 请求带明文 UA）。关掉它不影响任何分流。

## 快速开始（命令行 / Go 版）

> **这一节只适用于旧 Go CLI，不代表 macOS App。** Go 版没有 TUN、没有分流，
> 只是一条本地 SOCKS5，必须配外部软件（Surge/Clash/mihomo）才有意义。
> 两者默认都用 11095，**不能同时运行**：先关掉一个。

Go 版是纯代理，不接管网络，通过 SOCKS5 交给外部软件分流：

```bash
# 1. 登录（弹出二维码链接，用中建通扫码）
./sdp-proxy-darwin-arm64 -config config.json -login

# 2. 登录成功后程序自动启动 SOCKS5 代理
#    监听 127.0.0.1:11095
```

Surge 配置：

```ini
[Proxy]
CSCEC = socks5, 127.0.0.1, 11095, ip-version=v4-only

[Rule]
RULE-SET,https://raw.githubusercontent.com/AlickH/RuleSet/master/myCSCEC.list,CSCEC,no-resolve
```

## 配置

```json
{
  "gateway": "122.191.10.77:27442,122.191.10.77:37442,122.191.10.77:47442",
  "server_name": "sdp.cscec5b.com.cn",
  "server_base": "https://sdp.cscec5b.com.cn:17441",
  "device_id": "888499",
  "listen": "127.0.0.1:11095",
  "resources": [
    {"domain": "cscec5b.com.cn", "resid": "241"},
    {"domain": "cscec.com", "resid": "241"},
    {"domain": "erp.hnzjdc.com", "resid": "191"},
    {"domain": "portal.cscec5b.com.cn", "resid": "244"}
  ]
}
```

| 字段 | 说明 |
|---|---|
| `gateway` | 网关地址（逗号分隔，按顺序尝试） |
| `server_name` | TLS SNI |
| `server_base` | 服务端 API 地址（登录用） |
| `device_id` | 设备 ID（默认 888499） |
| `listen` | 本地 SOCKS5 监听 |
| `resources` | 域名 → 资源 ID 映射（子域名自动匹配） |

## 登录流程（已完全逆向）

```
1. GET  /server/info?basIP=&firsturl=&version=6039.3746   → pubKey / ZJTConfig / ControlUrl
2. 生成二维码：<ZJT url>/wwopen/sso/qrConnect?appid=<corpId>&agentid=<agentid>
              &redirect_uri=<ControlUrl>/access/1.0/linux/json/wework/user?deviceid&time&zjt=1
              &state=&login_type=jssdk
3. POST /wework/user  (body: action=check&deviceid&time)  → 中建通 token + username
4. RSA-PKCS1v15(token, pubKey) → POST /auth/index        → 客户端 Token
5. POST /check/success, POST /ZtpGateway/getGateway      → 激活会话、获取网关
```

关键细节（踩过的坑）：

- `Session-Num` 头 = md5(路径+参数)，参数用 **原始值**（未 URL 编码），并过滤掉白名单外字符
- POST 参数放 **body**，URL 只带 `local_lguage_set` 和 `cache`
- 必须用公共 DNS 解析真实 IP 直连（本机代理的 fake-IP DNS 会把请求劫持到别处）

## 网关数据协议（已完全逆向）

```
TLS 连接网关 → SOCKS5 (0x80 no-auth)
  → 认证: 0x80 | len(token) | token | len(resid) | resid
  → CONNECT: 05 01 00 | 03 len(domain) domain | port | 00 | len | base64(JSON)
  → 之后是原始字节流（内层 TLS/HTTP 直接透传）
```

JSON：`{"version":1,"data":{"client_ip":"<本机IP>","process_name":"isaproxy","os":"linux"}}`

## 签名与公证

macOS 发行包使用 **Developer ID Application: Ning Huang (KLU8GF65GP)** 签名，
已通过 Apple 公证（Notarization）并 staple 票据，Gatekeeper 验证结果：

```
SDP.app: accepted
source=Notarized Developer ID
origin=Developer ID Application: Ning Huang (KLU8GF65GP)
```

### 重新构建 / 公证（两步）

合并后只有 **一个** 系统扩展（`com.alick.flame.tunnel`，`FlameNE.appex`），App（`com.alick.flame`）与扩展都由 `xcodebuild`
用同一张 Developer ID 证书签好，不再需要手工组装目录、也不再需要二次签名：

```bash
# 1. 编译 + 签名 → dist/Flame.app（未公证）
./scripts/build-xcode.sh

# 2. 打包 ZIP → asc 公证（--wait）→ staple → Gatekeeper 校验
./scripts/notarize.sh
```

前置：钥匙串里有 Developer ID Application 证书、`asc` 已登录（`asc auth doctor`）、
两个 profile（`build/profiles/` 已被 `.gitignore` 忽略）：

```bash
mkdir -p build/profiles
asc profiles download --id <app-profile-id> --output build/profiles/app.provisionprofile
asc profiles download --id <ne-profile-id>  --output build/profiles/ne.provisionprofile
```

`notarize.sh` 先 `codesign --verify --deep --strict` 确认 hardened runtime 与安全时间戳，
再提交公证；偶发 `S3 upload failed` 属瞬时错误，脚本会自动重试一次。

> 2026-11-12 实测：提交返回 `"status":"Accepted"`，`stapler validate` 报
> **The validate action worked!**，票据已附到 `dist/SDP.app`。

## 构建

```bash
GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/sdp-proxy-darwin-arm64 .
GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sdp-proxy-darwin-amd64 .
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/sdp-proxy-windows-amd64.exe .
```

## 自动能力

- **Token 续期**：每 60 秒调 `device/netStatus`，服务端下发新 token 时自动更新并保存
- **资源自动发现**：登录后从 `ztpResource/list` 拉取资源（域名/IP/CIDR → ResID），每 10 分钟刷新；`config.resources` 作为补充
- **会话检测**：`SessionStatus` 非 0/8 时日志提示需要重新扫码登录

## macOS 当前版本：一条合并 NE 隧道

当前 macOS App 与旧 Go CLI 的接管方式不同。数据面拓扑（多引擎、流式代理的 socketpair / SOCKS 交接）见 [ARCHITECTURE.md 的「数据面拓扑」](docs/ARCHITECTURE.md#数据面拓扑)。

- 使用 **NetworkExtension Packet Tunnel**（`FlameNE`）创建一条合并 utun（纯代理模式默认 `mtu 4064`，含 L3 隧道时按 L3 MTU 封顶），WG / Tailscale / 各类流式代理（含 SDP）都在这条隧道里。
- 随隧道启动**仅回环**的本地入口（用途见下节）：
  - HTTP：`127.0.0.1:11096`、`[::1]:11096`
  - SOCKS5：`127.0.0.1:11095`（无认证，仅本机）
- “代理接管”开启时，由 provider 在运行时通过 `NEProxySettings` 下发 HTTP/HTTPS 代理；不写 PAC，也不调用 `networksetup`。
- 关闭代理接管或停止隧道后，系统当前生效的代理会撤销；`scutil --proxy` 是判断“现在是否生效”的依据，`networksetup` 看到的可能是历史 per-service 值。

### 独立使用

本 App 不需要任何外部代理软件，开箱即用：

1. 打开 App，点“连接 VPN”，创建/启动合并隧道。
2. 需要让认系统代理的 App 也走隧道时，把接管模式改成“系统代理优先”。
3. 不认系统代理的 App 由 TUN 兜底，**不需要额外配置任何端口**。

### 本地 SOCKS5 / HTTP 入口的用途

App 自己完成分流，**这两个端口不是用来把分流交给外部软件的**。它们服务于两类场景：

1. **只认显式代理的程序**。有些 CLI 工具只读 `http_proxy` / `all_proxy`，不认系统代理；
   也有程序在 TUN 下会因为自身逻辑异常，需要显式走代理。这类程序连
   `127.0.0.1:11095`（SOCKS5，无认证）或 `11096`（HTTP）。
2. **调试与自检**。`curl --socks5 127.0.0.1:11095` 可绕开 TUN 单独验证分流结果。

这两个端口**走的是与 TUN 完全相同的规则引擎**（`LocalProxyServer.openUpstream` →
`RuleEngine.matchedRule`），所以出口选择和 TUN 路径一致，不会出现"同一个域名两条路径
判定不同"。UA 规则是例外——它只在这条入口生效，因为未解密的 HTTPS 读不到 UA。

> 端口仅绑定回环、无认证、最大并发 256。**不要暴露到 LAN**：它等同于你的隧道出口。

### 与 Surge / Clash 共存

**不再需要它们，也不需要这样配置。** 只有在用户自己另装了 Surge/Clash 并同时开启时，
才需要注意冲突：

- **系统代理只能有一个生效**；不要让两边同时抢系统代理。
- 如果 Surge 也开了增强模式，两条 TUN 会互抢路由，注意给 SDP 网关加直连规则，避免回环。
- 反过来，若想让 Surge 借用本 App 的出口（少见），可把它指向 `127.0.0.1:11095`；
  此时**分流由本 App 决定，Surge 只当管道**，它的规则不再生效。

### 退出行为

- 关闭主窗口或退出菜单栏界面**不会断开 VPN**：`FlameNE` 是独立扩展进程，隧道继续运行。
- 只有菜单/界面里的“断开 VPN”才会停止隧道。
- 退出“系统代理优先”后，为撤销已生效的系统代理，App 会重启一次隧道；这是 macOS 运行时不会热撤销代理的限制。

## Go CLI 旧版（历史/Windows，不是当前 macOS App）

旧 Go 版是纯本地代理，不创建 TUN，通过 SOCKS5 `127.0.0.1:11095` 交给 Surge/Clash；Windows 版通过 PAC/AutoConfigURL 接管。相关说明只适用于旧 CLI，不代表当前 macOS App。

## 说明

- **macOS 当前版本会创建 utun/TUN 并接管路由**；不再只是“提供一个本地 SOCKS5”。
- 网关证书不校验（与官方 isaproxy 一致）。
- Token 约 25 分钟~12 小时由服务端决定，失效后重新扫码登录。

## macOS 重装后图标显示为通用占位图

LaunchServices 会缓存旧图标，重装到同一路径后可能仍显示占位图，执行：

```bash
./scripts/refresh-icon-cache.sh ~/Applications/SDP.app
```

内部会执行 `lsregister -f` + `touch`，然后重启 Finder。


## macOS 版：纯 Swift 实现

macOS 端已不再依赖 Go 子进程，全部逻辑在 Swift 内完成：

```
macapp/Core/
├── Config.swift      # 配置读写
├── DNS.swift         # 公共 DNS 解析（223.5.5.5，避开 fake-IP）
├── SessionNum.swift  # Session-Num 签名（MD5）
├── TLSHTTP.swift     # 裸 TLS HTTP/1.1（指定连接 IP + SNI）
├── ApiClient.swift   # SDP API 客户端
├── RSA.swift         # RSA PKCS#1 加密（登录认证）
├── Gateway.swift     # 网关隧道协议（auth/CONNECT 帧）
├── Streams.swift     # 字节流抽象与双向转发
├── ProxyServer.swift # 本地 SOCKS5 / HTTP 代理 / 规则服务
├── RuleStore.swift   # 资源规则匹配（域名/IP/CIDR/端口）
├── RuleText.swift    # PAC / Surge / Clash 规则生成
└── Engine.swift      # 登录、会话、策略、状态机
```

构建（无需 Go）：

```bash
swiftc -parse-as-library -O -target arm64-apple-macosx13.0 \
  -framework SwiftUI -framework Cocoa -framework WebKit \
  -framework Network -framework Security -framework CryptoKit \
  -framework NetworkExtension -framework SystemExtensions \
  macapp/SDPApp.swift macapp/Views.swift macapp/QRWebView.swift \
  macapp/NEManager.swift macapp/WGManager.swift macapp/TSManager.swift \
  macapp/Core/*.swift \
  -o SDP.app/Contents/MacOS/SDP
```

Windows 版仍为 Go 单文件（`go build -ldflags "-H=windowsgui"`）。

### macOS 核心自检

```bash
# 策略表 / 隧道 / RSA
swiftc -parse-as-library -O -target arm64-apple-macosx13.0 \
  -framework Network -framework Security -framework CryptoKit \
  macapp/Core/*.swift Tools/main.swift -o /tmp/sdptest && /tmp/sdptest

# 扫码重定向拦截（无需真实扫码）
swiftc -parse-as-library -O -target arm64-apple-macosx13.0 \
  -framework AppKit -framework WebKit -framework SwiftUI \
  macapp/QRWebView.swift Tools/QRRedirectTest.swift -o /tmp/qrtest && /tmp/qrtest
```

## macOS：Tailscale 标签页

菜单栏面板新增第三个 tab **Tailscale**，与 SDP / WireGuard 并列。仅 macOS 原生 SwiftUI App 提供；Windows / Go CLI 的 Web UI 不含该 tab。

### 界面

| 区域 | 内容 |
|---|---|
| 状态 | BackendState（Running / NeedsLogin / Starting…）、本机 `100.x.y.z`、tailnet、RX/TX |
| 登录 | 交互式登录时显示「打开登录链接」，浏览器完成 SSO 后节点自动上线 |
| 节点 | 对端节点列表（在线 / 直连 / DERP 中继 / 离线） |
| 配置 | 多配置列表，支持新建、编辑、删除、切换；右上角 `+` 打开编辑 Sheet |
| 底部 | 连接开关 + 退出登录；日志按钮切换为「Tailscale 日志」 |

登录授权由 **App 进程内的临时 userspace tsnet** 完成，不接 TUN、不启 VPN：点「登录授权」立即打开浏览器，SSO 完成后节点密钥与 prefs 写进 App Group 的 `tsnet/`；临时 server 随即关闭，之后启动 VPN 时扩展用同一个 stateDir 启动，直接 Running，不需要二次授权。只有隧道已经连着（扩展的 TS 引擎正占用该状态目录）时才退回扩展的 provider 命令通道。

### 配置字段

| 字段 | 说明 |
|---|---|
| Control URL | 默认 `https://controlplane.tailscale.com`，可指向自建 Headscale |
| Auth Key | `tskey-...` 预授权；留空则走交互式 SSO 登录 |
| 设备名 / MTU | 自定义 hostname；MTU 默认 1280 |
| 捕获路由 | 默认 `100.64.0.0/10`（CGNAT 段） |
| 广播子网 | 逗号分隔 CIDR，作为 subnet router 广播 |
| Exit Node | 节点名或 IP，可留空 |
| MagicDNS / 接受子网路由 / Shield incoming / On-Demand | 开关 |

配置持久化在 `~/.sdp-proxy/tailscale.json`，日志 `~/.sdp-proxy/tailscale.log`（2MB 滚动）。环境变量 `SDP_TS_AUTO=1` 可在启动时自动连接。

### 网段隔离

| 隧道 | 网段 |
|---|---|
| SDP NE | `172.30.0.0/16`、`10.240.0.0/12`、`122.191.10.0/24` |
| WireGuard | 配置里的 `AllowedIPs`（常见 `10.0.0.0/24`） |
| Tailscale | `100.64.0.0/10` |

三段互不重叠，三个隧道可以同时开启而不会互相劫持。

### 系统扩展（合并为单个 FlameNE）

| 文件 | 作用 |
|---|---|
| `Shared/` | 主 App 与 `FlameNE` 共用的 15 个核心文件（`Profile`、`ProfileYAML`、`RuleSet`、`SharedStore`、`TakeoverMode`、`Streams` 等），`project.yml` 整目录引用 |
| `ne/Merged/Core/MergedProvider{,+Policy,+Nodes}.swift` | 唯一的 `NEPacketTunnelProvider`：一条 packet flow + 配置热应用 + 策略组解析 + 节点/引擎同步 |
| `ne/Merged/Core/PacketDispatcher{,+Pump}.swift`、`FlowWriteback.swift` | 按目的 IP 最长前缀分流数据包、假 IP 回程 NAT、`onOutbound` / `onOutboundBatch` 批量写回 flow |
| `ne/Merged/Core/StreamProxyEngine{,+HevBridge,+UDP}.swift` | 共享流式代理引擎：hev/lwIP 桥接（零拷贝 `sendmsg` + 复用 64 KiB 缓冲 + 批量写回）、UDP 5-tuple 会话、并发限流与延迟探测 |
| `ne/Merged/Net/LocalProxyServer{,+SOCKS5,+Routing}.swift` | NE 内本地 HTTP/SOCKS5 代理（11095/11096），共用 `RuleEngine`，握手后直走 `ProxyStreamRelay` |
| `ne/Proxy/Core/ProxyStreamRelay.swift`、`NativeRelay.swift` | 回调驱动双流转发内核（`ProxyStreamRelay` 服务 LocalProxyServer，`NativeRelay` 服务 hev fd ↔ 上游流） |
| `macapp/Core/NEStateStore.swift` | 主 App 统一的 `state.json` 后台观察器（`stat()` 指纹 + 目录事件监听 + 按可见性引用计数启停） |
| `ne/Proxy/SDP/SDPDialer.swift` | SDP 拨号器：TLS + SOCKS5 + auth + CONNECT；由共享流式引擎调度 |
| `ne/Proxy/TrustTunnel/TrustTunnelDialer.swift` | TrustTunnel 原生客户端：HTTP/2 或 HTTP/3 CONNECT + Basic auth + TCP；`udp: true` 才启用 UDP `_udp2`；`quic: true` 走 ALPN h3 |
| `ne/Merged/WGEngine.swift` | WireGuard 引擎：内存隧道（`TsbridgeWg*`，实现在 tsbridge） |
| `ne/Merged/TSEngine.swift` | Tailscale 引擎：`TSBridgeRuntime(ownsFlow: false)` + `Tsbridge` framework |
| `ne/Merged/EngineProtocol.swift` | `TunnelEngine` 协议与 `IPPrefix` 分类器 |
| `ne/Proxy/Dialer.swift` | `ProxyDialer` / `ProxyStream` 抽象与原生策略注册表（没有 mihomo/Go 回退） |
| `ne/Proxy/NativeRelay.swift` | 原生转发：hev 客户端 fd ↔ 上游字节流（事件驱动、半关闭、背压） |
| `ne/Proxy/{SOCKS5,HTTP,Trojan,AnyTLS,TUIC,SSR,Shadowsocks,VLESS,VMess}Dialer.swift` | 已迁移到原生的流式代理协议（TUIC 走 `NetworkConnection<QUIC>`；SSR 目前是 origin/plain + aes-cfb；VMess 加密在 `VMessCrypto.swift`，传输层在 `TransportLayer.swift` / `WebSocket.swift` / `GRPCTransport.swift`） |
| `ne/Proxy/RealityTLS.{h,mm}` | VLESS REALITY 的外层传输：**自写 TLS 1.3 客户端**（Chrome 形态 ClientHello + REALITY session_id 认证 + 临时证书 pin + CertificateVerify/Finished 校验）；BoringSSL 只做 X25519/HKDF/AES-GCM/X509/Ed25519 原语 |
| `ne/Proxy/RealityVision.swift` | `xtls-rprx-vision` 的封帧/解帧、内层 TLS 识别、Direct 双向切换（绕过外层 TLS 走裸 TCP） |
| `ne/Proxy/VLESSProtocol.swift` | VLESS 请求头/响应头、addons（flow）编码、`VLESSStream` |
| `ne/Proxy/VLESSMux.swift` | VLESS 的 mux.cool：帧编解码、逻辑流会话池（并发上限 / 空闲超时 / 失败重连）、XUDP UDP 关联 |
| `ne/Proxy/SnellCrypto.swift`、`ne/Proxy/SnellDialer.swift` | Snell 原生 Swift：v1-v5 plain / v6 unshaped；BLAKE2b + Argon2id、ChaCha20-Poly1305 / AES-128-GCM、v4/v5 帧与 padding |
| `ne/Proxy/Hysteria2SwiftClient.swift`、`Hysteria1SwiftClient.swift`、`HysteriaQUICC.{h,mm}` | Hysteria2 / Hysteria v1 原生客户端：SwiftQUIC + BoringSSL TLS1.3；HY2 用 Swift 最小 HTTP/3 认证；TCP/UDP（DATAGRAM）、Brutal、Salamander/Gecko、端口跳跃；v1 控制流/TCP/UDP、XPlus/wechat、换 socket 式端口跳跃。`HysteriaQUICC.{h,mm}` 只剩包连接层 obfs codec；不链接 `apernet/hysteria` |
| `ne/Merged/UDPFlow.swift`、`ne/Proxy/Hysteria2Dialer.swift` | UDP 5-tuple 会话：发送/响应回注、IPv4/UDP 校验和、60s 空闲清理；transport 直接包原生 `Hysteria2UDPSession` |
| `Tools/UDPFlowSelfTest.swift`、`scripts/run-hy2-udp-flow-selftest.sh` | HY2 UDP flow 纯 Swift 自检（mock transport，9 项） |
| `Tools/HysteriaNativeSelfTest.swift`、`Tools/SnellNativeSelfTest.swift` | 原生拨号器端到端探针：真实 hysteria2/v1、snell 服务端；TCP/UDP + 1MB 回显（脚本见 `scripts/run-*-native-selftest.sh`） |
| `scripts/run-reality-selftest.sh`、`Tools/RealitySelfTest/`、`Tools/RealityServer/`、`Tools/XrayServer/` | 原生 REALITY/vision 自检：本机 Xray-core **仅作服务端**（单独编译、不链接进 App），覆盖 REALITY 握手 + AuthKey 逐字节向量 + 1MB 回显 + vision Direct 双向切换 |
| `Tools/VLESSMuxSelfTest/`、`scripts/run-vless-mux-selftest.sh` | mux.cool / XUDP 自检：本机 Xray 的 tcp/ws/grpc/tls/reality inbound + 本机 TCP/UDP echo；客户端与 xray 之间加计数转发器，验证并发流确实共享一条上游连接 |
| `tsbridge/zerotier.go`、`ne/ZeroTierRuntime.swift`、`ne/Merged/ZeroTierEngine.swift` | ZeroTier 引擎：MPL-2.0 的 `metacubex/zerotier-go` + `iplink`（虚拟以太网 ↔ 三层 IP 包）；ZeroTier 的 managed routes 在启动后到达，引擎会重新 prepare 并让 dispatcher 重建路由表 |
| `Vendor/SpotierCore`、`ne/Merged/EasyTierEngine.swift` | EasyTier 客户端引擎：从 `AlickH/Swiftier` 的 `network-extension` 分支 vendored 的纯 Swift mesh 内核（MIT），接进单 utun；NAT 类型探测/打洞/多跳中继/宣告路由/MagicDNS 均为原生实现，不链接 LGPL 的 Rust/Go EasyTier |
| `ne/TailscaleRuntime.swift` | `TailscaleRuntime` 桥接协议、`TSTunnelSettings`、`TSMessageRouter` |
| `ne/Info.plist` | 唯一扩展的 plist：`NEProviderClasses = FlameNE.MergedProvider` |
| `ne/FlameNE.entitlements` | packet-tunnel-provider-systemextension + App Group（`KLU8GF65GP.com.alick.flame`） |
| `macapp/MergedTunnel.swift` | 合并隧道门面：运行时节点配置、规则、`providerConfiguration` 下发 |
| `macapp/{NEManager,WGManager,TSManager}.swift` | SDP / WG / TS 节点的配置 / 状态 / 日志 |
| `scripts/build-xcode.sh` | xcodegen → Release 构建 → `dist/Flame.app`（App + FlameNE 一起签名） |
| `scripts/notarize.sh` | ZIP → `asc` 公证 → staple → Gatekeeper 校验 |
| `scripts/build-tsbridge.sh` | 用 gomobile 编译 `Tsbridge.xcframework`（只允许 `nomihomo`） |
| `scripts/build-libssh2.sh` | 从源码静态编译 libssh2 1.11.1 到 `Vendor/libssh2`（BoringSSL 后端复用 `SDPTransport`），供 SSH 出站使用 |
| `Tools/SSHClientProbe.m`、`Tools/SSHStreamProbe.swift`、`scripts/run-ssh-selftest.sh` | SSH 自检：本机 OpenSSH sshd 非 root 实例，C 层与 Swift `SSHDialer`/`ProxyStream` 两层分别验证认证、direct-tcpip 回显、半关闭、host-key pin |
| `scripts/audit-licenses.sh`、`docs/LICENSE-AUDIT.md` | 许可证审计：唯一 lite/nomihomo 构建，mihomo 已移除；许可证/NOTICE 齐全性检查 |
| `scripts/build-app-lite.sh`、`docs/SHIPPING.md` | GPL-free lite 的 Release App 构建（临时替换 framework）+ 发行/真机验证清单 |
| `assets/SDP-Info.plist` | App 的 Info.plist |
| `tsbridge/bridge.go` | Go 桥接包：`tailscale.com/tsnet` → gobind 兼容的极简 API |
| `tsbridge/packetdevice.go` | `tun.Device` 实现，注入 `tsnet.Server.Tun`，双向搬运裸 IP 包 |
| `tsbridge/packetdevice_test.go` | 数据面契约单测（含 `-race`） |
| `Tools/TSBridgeRuntime.swift` | 调用 `Tsbridge` framework 的 `TailscaleRuntime` 实现 |
| `Tools/TSTunnelSelfTest.swift` | 宿主层端到端自检（40 项，无需签名/引擎/扩展上下文） |
| `Tools/EasyTierSelfTest.swift`、`scripts/run-easytier-selftest.sh` | EasyTier Swift 内核自检（两个本地 MeshEngine 互发 IPv4/IPv6） |
| `Tools/EasyTierUDPSelfTest.swift`、`scripts/run-easytier-udp-selftest.sh` | EasyTier 真实 UDP 自检（UDP listener/bootstrap/双向会话/路由/IPv4 包，8 项） |
| `Tools/EasyTierCoreUnitTest.swift`、`scripts/run-easytier-core-unit.sh` | EasyTier 内核单元自检（路由语义/水平分割/过期/MagicDNS/打洞与 STUN 编解码，27 项） |
| `Tools/EasyTierNetTest.swift`、`Tools/easytier_stun_sim.py`、`scripts/run-easytier-client-suite.sh` | EasyTier 客户端联网自检（本机多进程组网 + 本机 STUN/NAT 模拟器 + `dig`）：NAT 七种分类、中继+子网代理、出口节点、打洞后杀中继、UDP/TCP/WS 混合、MagicDNS，21 项 |
| `Tools/TUICUDPSelfTest.swift`、`scripts/run-tuic-udp-selftest.sh` | TUIC v5 UDP（Packet/datagram）自检；需要 sing-box，且 Network.framework QUIC 在 Surge 下会失败 |
| `Tools/ZeroTierSelfTest.swift`、`scripts/run-zt-engine-selftest.sh` | ZeroTier 引擎自检（mock transport：路由/managed IP/MTU/DNS/动态路由） |
| `Tools/NativeProbeSelfTest.swift`、`Tools/SOCKS5TestServer.py`、`scripts/run-native-probe-selftest.sh` | 原生延迟探测的运行时自检（本地 SOCKS5 服务端 + `DialerRegistry.probe`） |
| `Tools/RouteTableSelfTest.swift`、`scripts/run-route-table-selftest.sh` | 路由表/IPPrefix 自检：最长前缀、/0、/32、stream policy、IHL 端口解析（23 项） |
| `Tools/TransportLibsProbe.c`、`scripts/build-transport-libs.sh` | macOS arm64 传输库构建/链接探针；`TRANSPORT_LIBS=boringssl` 只编 BoringSSL，默认全量（BoringSSL + ngtcp2 + nghttp3 + nghttp2） |
| `scripts/package-transport-libs.sh`、`Tools/TransportLibsSwiftProbe.swift` | 把静态库打包成 `Vendor/SDPTransport.xcframework`（static framework）+ Swift `import SDPTransport` 探针；`TRANSPORT_LIBS=boringssl` 只打包 libssl/libcrypto 与 `openssl/` 头 |
| `Tools/RelayBench`、`scripts/run-relay-bench.sh` | 原生转发基准（不经 NE） |
| `Tools/ProxyProbe`、`scripts/run-proxy-probe.sh` | 真实节点协议验证（不经 NE） |
| `Tools/Blake3Check` | BLAKE3 对官方向量的自检（ss2022 用） |
| `scripts/run-profile-yaml-selftest.sh`、`Tools/ProfileYAMLSelfTest/` | 订阅解析自检：行内 map 的嵌套（reality-opts 的 short-id、ws-opts）、行内列表、引号内的逗号（14 项） |
| `scripts/selftest-env.sh` | 自检脚本共用的头文件搜索路径与源文件清单（目录重构后只需改这一处） |

#### 需要远端环境时

协议连通性测试，以及需要外部服务端、多个可达地址、真实 WAN 或长时间压测的
验证，用一台 Linux 测试机：

```bash
ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa
```

该机已装 `mihomo` 与 `easytier-core`，可直接当作服务端。系统、已占用端口、
注意事项见 **`docs/TEST-ENV.md`**。

App 侧只通过 `sendProviderMessage` 与扩展通信，不走 HTTP；所有节点共用一条隧道，
消息用 `<engine>:` 前缀寻址：

```
Views.swift (SDP / WireGuard / Tailscale 三个 tab)
  → AppModel → NEManager / WGManager / TSManager
  → MergedTunnel.shared.setNodeConfig(节点名, config)  ← 单条 NETunnelProviderManager
  → FlameNE.MergedProvider（按 profile.proxies 建引擎）
  → PacketDispatcher → StreamProxyEngine（SDP 等流式代理）/ WGEngine / TSEngine / …
       "ts:status"   → TSRuntimeStatus JSON（backendState / selfIPs / authURL / tailnet / peers / rxBytes / txBytes）
       "ts:logout"   → 清除登录态
       "wg:..." / "sdp:..." → 对应引擎
```

### 构建依赖（gomobile / Tailscale 引擎）

Tailscale 官方开源的有两块：`github.com/tailscale/tailscale`（daemon：`ipn` / `wgengine` / `cmd/tailscaled`）和 `github.com/tailscale/libtailscale`（BSD-3-Clause）。后者用 `go build -buildmode=c-archive` 产出 C 静态库 `libtailscale.a` + `tailscale.h`，其 `swift/` 目录还提供官方 **`TailscaleKit.framework`**（Xcode `make macos` 编译，含 `TailscaleNode` / `URLSession+Tailscale` / LocalAPI）。注意它**不是 gomobile**。

`tailscale/ipn-go-bridge` 这个仓库不存在（404），Apple NetworkExtension 的宿主层与数据面桥接仍是闭源的。`TailscaleKit` 是进程内 userspace 嵌入式网络接口（listen / dial / URLSession 代理），仓库里没有 `NEPacketTunnelFlow` / `tun.Device` 数据面桥接，C API 也不暴露 tun 注入点。因此本项目用 `gomobile` 编译自己的 `Tsbridge.xcframework`，并利用开源 daemon 的 `tsnet.Server.Tun` 注入点（`tsnet/tsnet.go:332`）实现真正的 packet tunnel 数据面。

1. 安装工具链（一次性）：

   ```bash
   go install golang.org/x/mobile/cmd/gomobile@latest
   export PATH="$(go env GOPATH)/bin:$PATH"
   gomobile init
   ```

2. 编译引擎 framework：

   ```bash
   ./scripts/build-tsbridge.sh
   # 唯一构建：nomihomo（mihomo 已移除，不再提供 full/GPL 构建）。
   # 产物 /tmp/Tsbridge.xcframework（约 124MB，arm64 + x86_64 静态库）
   # 同一个 Go runtime 里同时包含 Tailscale、ZeroTier、HY2、Snell
   # （两个独立 Go 静态库会产生 _crosscall2 / _IncGoRef 等重复符号，
   # 所以必须合成一个 framework）
   # 脚本会拒绝不含 nomihomo 的 TSBRIDGE_TAGS。
   # 注意产物 basename 必须是 Tsbridge.xcframework，Swift module 才叫 Tsbridge。
   ```

   编译 SSH 出站用的 libssh2（需要先有 `Vendor/SDPTransport.xcframework`；
   macOS 本身不提供 libssh2）。QUIC / HTTP3 / HTTP2 迁到 SwiftQUIC 后
   App 只需要 BoringSSL，用 `TRANSPORT_LIBS=boringssl` 只 clone/build
   BoringSSL、只打包 libssl.a + libcrypto.a 与 `openssl/` 头：

   ```bash
   TRANSPORT_LIBS=boringssl ./scripts/build-transport-libs.sh
   TRANSPORT_LIBS=boringssl ./scripts/package-transport-libs.sh
   ./scripts/build-libssh2.sh
   ```

   省略 `TRANSPORT_LIBS` 时两个脚本保持全量行为（同时构建/打包
   ngtcp2、nghttp3、nghttp2），用于需要旧 QUIC 栈时的对照验证。

   `tsbridge/` 是独立 Go module，把 `tailscale.com/tsnet` 封装成 gobind 兼容的极简 API：`TsbridgeStart / Stop / Status / Logout / LoginInteractive / Version`（状态 JSON）与 `TsbridgeDeliverInboundPacket / ReadOutboundPacket`（裸 IP 包搬运）。直接 `gomobile bind tailscale.com/tsnet` 会因多返回值方法等复杂类型报错甚至 panic，所以必须走这层封装。`packetdevice.go` 实现 `tun.Device` 并注入 `tsnet.Server.Tun`。生成的头文件在 `Tsbridge.framework/Headers/Tsbridge.objc.h`。

3. 编译整个扩展（App + SDPNE 一起）：

   ```bash
   ./scripts/build-xcode.sh      # xcodegen 生成工程 → Release 构建 → dist/SDP.app
   ./scripts/notarize.sh         # 公证 + staple（发行时必须）
   ```

   `Tools/TSBridgeRuntime.swift` 已经作为 SDPNE 的编译源挂在 `project.yml` 里，
   `-framework Tsbridge` 与 framework 搜索路径也在同一处配置，不再需要单独编译
   某个「TSNE 二进制」。扩展按配置档案里的节点建引擎，没有独立的功能开关。

4. profile 只需要两个：`build/profiles/{app,ne}.provisionprofile`
   （旧的三扩展方案要四个，`wg` / `ts` 已随合并删除）。

> **数据面已接通**：Go 侧 `tsbridge/packetdevice.go` 实现 `tun.Device` 的 8 个方法并注入 `tsnet.Server.Tun`，Swift 侧 `Tools/TSBridgeRuntime.swift` 用 `packetFlow.readPackets` → `TsbridgeDeliverInboundPacket`、`TsbridgeReadOutboundPacket` → `packetFlow.writePackets` 双向搬运**裸 IP 包**（无 utun 的 4 字节 AF 头，协议族由首字节高 4 位判定），并配置 `100.64.0.0/10` includedRoutes 与 MagicDNS。契约由 `tsbridge/packetdevice_test.go`（含 `-race`）验证。
>
> ⚠️ 签名 / 公证链路已打通（单扩展包实测 Accepted 且 staple 成功），但**合并后的三引擎
> 运行时仍未上真机验证**：WG / TS 的内存隧道与 SDP 的 socketpair 管道共用同一条
> `NEPacketTunnelNetworkSettings` 后是否冲突、开关单独启停是否互不影响，都需要装到
> `/Applications` 后实测。任一路由未命中时包会落到 SDP 兜底（未启用则丢弃），不会静默串流。

### 路由表自检（无需网络/签名）

```bash
./scripts/run-route-table-selftest.sh
# 23 项：mask/前缀、最长前缀、/0、/32、stream policy、TCP/UDP/带选项端口
```

### Trojan UDP 自检

```bash
./scripts/run-trojan-udp-frame-selftest.sh   # 帧逻辑 16 项
# 端到端需要本地 sing-box trojan（UDP）+ UDP echo，见 Tools/TrojanUDPEndToEndTest.swift
```

### HY2 UDP Flow 自检（无需网络/签名）

```bash
./scripts/run-hy2-udp-flow-selftest.sh
# mock transport：发送/接收循环、响应包构造、校验和、close 幂等
```

### 原生延迟探测自检（无需网络/签名）

```bash
./scripts/run-native-probe-selftest.sh
# 本地 SOCKS5 服务端 + DialerRegistry.probe；PASS 原生探测 <ms>
```

### ZeroTier 引擎自检（无需网络/签名）

```bash
./scripts/run-zt-engine-selftest.sh
# mock transport：managed IP/路由/MTU/DNS/动态路由/start 透传/deliver/stop
```

### EasyTier 真实 UDP 自检（无需签名）

```bash
./scripts/run-easytier-udp-selftest.sh
# 两个 MeshEngine 各开 UDP listener；双向会话/路由/IPv4 包 8 项
```

### EasyTier 客户端联网自检（无需签名/不启动 VPN）

```bash
./scripts/run-easytier-core-unit.sh      # 纯逻辑 27 项
./scripts/run-easytier-client-suite.sh   # 多进程组网 + NAT 模拟器 + dig，21 项
# NAT 七种分类 / 中继 + 子网代理 / 出口节点正反例 /
# 打洞成功后杀掉中继仍通 / UDP+TCP+WS 混合 / MagicDNS A/AAAA/PTR/SOA/多 zone
```

### EasyTier Swift 内核自检（无需网络/签名）

```bash
./scripts/run-easytier-selftest.sh
# 用 in-memory transport 起两个 MeshEngine：握手、会话、IPv4/IPv6 加密包转发
```

### 宿主层自检（无需签名 / 无需引擎）

```bash
swiftc -parse-as-library -target arm64-apple-macosx13.0 \
  -framework NetworkExtension -framework Network \
  -framework AppKit -framework SystemExtensions \
  ne/TailscaleRuntime.swift macapp/MergedTunnel.swift \
  macapp/TSManager.swift Tools/TSTunnelSelfTest.swift \
  -o /tmp/ts-selftest && /tmp/ts-selftest
```

覆盖 40 项：CIDR→掩码、`TSTunnelSettings.build` 路由/掩码/网关/DNS/MTU、`TSConfig` / `TSStore` Codable 往返、App↔扩展 `status` JSON 契约、`TSMessageRouter` 的 `ping` / `status` / `logout` / 未知命令、缺引擎行为，以及 Mock 引擎 `start → applySettings → status → logout → stop` 全生命周期。全部 PASS 时进程返回 0。

> `NEPacketTunnelProvider` 不能在非扩展环境实例化（访问其 Swift 存储属性会崩），所以消息通道逻辑抽到了独立的 `TSMessageRouter`，自检测的是它而不是直接构造 Provider。

### 当前状态

| 能力 | 状态 |
|---|---|
| 三隧道合并为单扩展（`MergedProvider` + 分类器 + 三引擎） | 已完成，`BUILD SUCCEEDED` |
| tailnet 配置 / 状态轮询 / 日志 | 已完成 |
| Tailscale 宿主层（生命周期、配置下发、消息通道） | 已完成，自检 40/40 |
| Tailscale Go 引擎 framework | 已完成：`build-tsbridge.sh` 产出 104MB xcframework，Swift 可链接并调用 |
| IP 包转发（tun.Device ↔ packetFlow，经 dispatcher） | 已实现，编译 + 单测通过；**待真机 NE 环境验证** |
| Developer ID 签名 / 公证 / staple | 已完成：单扩展发行包 Accepted，`stapler validate` 通过 |
| 合并后运行时正确性 | **待验证**：多引擎路由/DNS 合并未经完整真机验证 |
| `dist/SDP.app` 与源码的一致性 | **已过期**：现存公证件早于 4 处 Manager 逻辑修复，发行前需重建 + 重新公证 |
