# 原生代理迁移：计划与现状

目标：**尽量用原生实现替代 mihomo**，前提是

1. 摆脱 GPLv3（mihomo 是 GPLv3，静态链接后整个 App 受其约束）
2. **协议不精简**——mihomo 支持的 28 种类型都要能继续用
3. 用户体验不降级——不能为了「原生」牺牲功能

---

## 一、已完成

| 项 | 位置 | 验证 |
|---|---|---|
| `Dialer` 抽象 + 策略名注册表 | `ne/Proxy/Dialer.swift` | 构建通过 |
| SOCKS5 原生实现（RFC1928/1929） | `ne/Proxy/SOCKS5Dialer.swift` | 独立 harness 握手通过 |
| 事件驱动转发（fd ↔ NWConnection） | `ne/Proxy/NativeRelay.swift` | HTTP 200、5MB 传输成功 |
| 与 Go 路径并存（拨号优先原生） | `StreamProxyEngine` | 日志可见「有原生实现，拨号走 Swift」 |
| 代理页「+」菜单 + 参数表单 | `MainWindow` / `ProxyEditSheet` | 截图确认 |
| 许可审计（13 个 GPL 模块全来自 mihomo） | 一次性脚本 | 已确认 |

---

## 二、必须先解决的阻塞项

### 2.1 转发吞吐不达标（**最高优先级**）

| 路径 | 实测 |
|---|---|
| `curl --socks5` 直连同一代理 | 230 MB/s |
| 原生转发 | **~128 KB/s** |

差约 1800 倍。功能正确（HTTP 200、5MB 可传完），但**这个状态不能替换 Go 转发**。

已排除：socketpair 缓冲区太小（调大无效）。

下一步排查方向：

- 用「绕开代理、NWConnection 直连本地 HTTP」的对照，判断是转发本身还是测试环境
- 检查 `pumpConnToFD` 的 EAGAIN → `DispatchSourceWrite` 路径是否在丢事件
- 检查 `receive` 的暂停/恢复（背压）是否存在「暂停后没人唤醒」的死角

参考：Go 侧 `TsbridgeProxyRelay` 一次接过 fd，之后全在 goroutine 里搬运，无跨界开销——原生实现必须达到同一量级才有意义。

---

## 三、协议迁移顺序

按**工程依赖**排，不按使用量（这是通用客户端，用户手里什么协议都可能有）。

| 阶段 | 协议 | 路径 | 状态 |
|---|---|---|---|
| 0 | socks5 | 原生 Swift | ✅ 已实现（吞吐待修） |
| 1 | http / http(s)、trojan、anytls | 原生 Swift + `Network.framework` TLS | 未开始 |
| 2 | ss、ss2022 | 原生 Swift + CryptoKit | 未开始 |
| 3 | vmess、vless（无 reality） | 原生 Swift（或 v2ray-core MIT 辅助） | 未开始 |
| 4 | tuic | 原生 Swift + `NWProtocolQUIC` | 未开始 |
| 5 | hysteria2 | 原生基础版（**有损**）或保留 Go | 待决策 |
| 6 | vless + REALITY | Go（uTLS BSD-3） | 待决策 |
| 7 | snell、mieru、masque | 需逆向或啃 RFC | 未开始 |
| 8 | wireguard、tailscale | Go（现状，无替代） | 保持 |
| 9 | ssr、sudoku、shadowquic、zerotier、easytier、openvpn | 冷门，最后处理 | 未开始 |
| 10 | **删除 mihomo** | 全部替换完成后 | 未开始 |

### 各协议的原生可行性（已核实 Apple API）

| 能力 | 系统 API | 结论 |
|---|---|---|
| 标准 TLS 1.3 | `Network.framework` / `Security` | ✅ 够用 |
| 自定义 ClientHello（REALITY） | ❌ 只能设版本/套件/ALPN/SNI | 需自写 TLS 或引入 BoringSSL |
| QUIC 流 + DATAGRAM | `NWProtocolQUIC` | ✅ 够用 |
| 自定义拥塞控制（Brutal） | ❌ 16 个 setter 全是流控/超时 | 做不到 |
| QUIC 0-RTT | ❌ 无 API | 拿不到 |
| 包级混淆（Salamander） | ❌ 无原始 UDP 钩子 | 做不到 |

---

## 四、注意事项（都是踩过的）

### 4.1 转发必须事件驱动

`NativeRelay` 用 `DispatchSourceRead/Write` + `receive` 回调，**每条连接零常驻线程**。

之前用阻塞队列拷贝时，每条连接占 2~3 个线程，一个页面开十几条连接就耗尽全局队列，实测表现为「大站超时、小站正常」。**不要退回阻塞模型。**

### 4.2 读到高水位后必须主动续读

`DispatchSourceRead` 只在**新数据到达**时回调；已经缓冲在 socket 里的数据不会自己唤醒它。曾经因此周期性卡顿——发完一批后要主动再泵一次。

### 4.3 菜单清单与实现必须一致

`NativeProxyTypes.all`（App target，给菜单用）与 `DialerRegistry.implementations`（扩展，真实实现）分开维护。不一致会导致「菜单能选但拨号仍走 Go」。启动时有 `catalogMismatch()` 校验并写日志。

### 4.4 布尔字段不要写 false

表单里关掉的开关保存时**留空**，不往 YAML 写 `false`——配置文件要保持最小。

### 4.5 测试环境的 DNS 冲突

如果同时开着 Tailscale App 它会把系统 DNS 抢走（`resolver #1 = 100.100.100.100`），我们的假 IP 解析收不到查询，**流式代理的端到端测试跑不通**。

不要为了测试去停 Tailscale——那是远程通路。改用独立 harness（直接调 `SOCKS5Dialer`，不经 NE）。

### 4.6 真实隧道测试会断远程

配置里若有 `IP-CIDR,100.64.0.0/10,...`，启动隧道会劫持 Tailscale 网段，测试者自己的远程连接会断。

测试用临时配置：只保留被测节点 + `MATCH,DIRECT`，不给 100.64/10 任何规则。测完恢复。

### 4.7 NE 内存预算

实测扩展 RSS 47–51MB（101 个节点）。框架 234MB 但只有被触及的代码页计入。

iOS 的 `NEPacketTunnelProvider` 预算约 15MB，47MB 会被 jetsam 杀掉——**只做 macOS 才是安全的**。

### 4.8 GPL 现状

`metacubex/mihomo` 是 **GPLv3**，目前静态链接进 `SDPNE.appex`。

- 仅自用/内部使用：不触发
- 公开分发二进制：整个 App 需按 GPLv3 开源

迁移完成前，分发前必须先解决。

### 4.9 部分模块没有 LICENSE 文件

首次审计时 509 个模块无 LICENSE（法律上等同于不可用），绝大多数是 mihomo 的间接依赖。**每删除一批依赖，重跑一次审计**，确保剩下的每个模块都有明确许可。

---

## 五、参考实现

| 协议 | 参考 | 许可 | 说明 |
|---|---|---|---|
| Shadowsocks | `shadowsocks/go-shadowsocks2` | Apache-2.0 | 可直接用 |
| VLESS / VMess | `v2fly/v2ray-core` | MIT | |
| REALITY | `refraction-networking/utls` | BSD-3-Clause | 提供浏览器指纹；REALITY 客户端逻辑需自己写 |
| Hysteria2 | `apernet/hysteria` | MIT（文件为 LICENSE.md） | 完整客户端，好接 |
| QUIC | `quic-go/quic-go` | MIT | TUIC 可基于它自写 |
| WireGuard | `golang.zx2c4.com/wireguard` | MIT | 现状 |
| WireGuard（含 Amnezia） | `metacubex/amneziawg-go` | MIT | 现状 |
| Tailscale | `tailscale.com`（tsnet） | BSD-3-Clause | 现状，无替代 |
| TUIC | `EAimTY/tuic` | **GPLv3** | ❌ 不可用，需自写 |
| Trojan | `p4gefau1t/trojan-go` | **GPLv3** | ❌ 不可用，自写（协议简单） |
| AnyTLS | `anytls/anytls-go` | **无 LICENSE** | ❌ 不可用，自写 |
| mieru | `enfein/mieru` | **GPLv3** | ❌ 需照规范另写 |
| 全部协议 | `NodePassProject/Anywhere` | **GPLv3** | ⚠️ 只可读架构思想，**不可抄代码**（会传染） |

---

## 六、已否决的方案（避免重复讨论）

| 方案 | 否决原因 |
|---|---|
| 用 WireGuardKit（`Vendor/wireguard-apple`） | 它扫 fd 找系统 utun（`WireGuardAdapter.swift:62`），要吃真实 tun；我们的架构是单一 packet flow + 内存 tun。且无 Amnezia，wireguard-go 版本更旧（2023-02）。对 GPL 无帮助（wireguard-go 本就是 MIT） |
| 选择性调用 mihomo 构造函数以减体积 | 与「协议不精简」冲突；且实测最终 App 只有 61MB（234MB 是 fat + 未 strip 的构建产物），体积不是问题 |
| 把 wg/ts 交给 mihomo | mihomo 的是「按连接出站」，我们要的是「整条隧道参与系统路由」 |
| 引入 Anywhere 代码 | GPLv3，会使整个项目开源 |
| 全 Swift 自研 TLS/QUIC | 可行（Anywhere 证明了），但是数年工程量且要自己扛安全维护 |

---

## 七、验证方式

1. **独立 harness**（不依赖 NE）
   ```bash
   # 本地起 SOCKS5 + HTTP，直接调 SOCKS5Dialer + NativeRelay
   ```
   已有临时版本，建议整理成仓库内的测试目标。

2. **真实隧道**：临时配置 + 不含 100.64/10，见 4.6

3. **许可审计**：遍历 `go list -m all`，按 LICENSE 首段分类，确认零 GPL

4. **构建后必查**：`scutil --nc list` 与 `netstat -rn | grep 100.64`，确认没劫持远程通路

---

## 八、下一步

1. 修转发吞吐（阻塞一切）
2. 抽 `NativeRelay` 的公共测试，做成可重复的基准（记录 MB/s）
3. 按第三节阶段 1 推进：trojan → anytls → http
4. 每完成一个协议：加进 `NativeProxyTypes` + 跑真实节点验证 + 更新本文档状态表
