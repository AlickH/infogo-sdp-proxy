# 项目状态快照

> 截至提交 `b51983f`（`docs: 原生代理迁移的计划与现状`）。
> 详细的技术计划、可行性边界与坑见 [NATIVE-PROXY.md](NATIVE-PROXY.md)，本文只做状态汇总。

**注意**：工作区里 `Tools/RelayBench/`、`scripts/run-relay-bench.sh` 以及
`ne/Proxy/NativeRelay.swift`、`ne/Merged/StreamProxyEngine.swift` 的改动
来自另一个 agent 的并行工作，**不在本文的完成范围内**。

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
| SDP 隧道保持关闭 | 用户要求「不启动通道，让 Surge 接管」 |
| 新增文件要 `xcodegen generate` | `SDP.xcodeproj` 是 gitignore 的生成物 |
| NE 内存预算 | macOS 实测 47–51MB 无压力；iOS 约 15MB，移植会被 jetsam 杀 |

---

## 三、当前代码 / 环境的实际状态

| 项 | 状态 |
|---|---|
| 最新提交 | `b51983f` |
| App 进程 | 运行中 |
| SDP 隧道 | **Disconnected**（有意的） |
| 系统外观 | Dark |
| 系统 DNS | 被 Tailscale App 占用（`resolver #1 = 100.100.100.100`），影响流式代理端到端测试 |
| 工作区 | 有另一个 agent 的未提交改动，与本快照无关 |

---

## 四、已经完成的修改

| 提交 | 内容 |
|---|---|
| `38a42a1` | 原生 SOCKS5 拨号器 + 事件驱动转发（`Dialer` 抽象、`SOCKS5Dialer`、`NativeRelay`、接入 `StreamProxyEngine`） |
| `edbcae6` | 代理页「+」菜单 + 参数表单 |
| `4d843df` | 表单按 Surge 分段（名称 / 服务器信息 / 选项），布尔项用开关 |
| `b51983f` | 迁移计划文档 `docs/NATIVE-PROXY.md` |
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
| 订阅拉取 | 成功，33092 字节完整配置 |
| WG 多 peer 解析 | `WG2[wireguard]{peersx2}`；序列化往返 `2→2` |
| WG（metacubex + amnezia）真实握手 | `握手有效`，`ping 10.0.0.2` 2/2，48ms |
| WARP reserved | 日志 `reserved bind 已启用: 12,34,56`，对标准服务端握手失败（预期，证明字节被改写） |
| 配置驱动卡片 | 删掉配置里的 TS 节点后，Tailscale 卡片消失 |
| 原生 SOCKS5 | 独立 harness：握手全通、HTTP 200、5MB 可传完 |
| 崩溃修复 | `EnvironmentObject` 闪退后无新增崩溃报告 |
| 内存 | 扩展 RSS 47.2MB（1 节点）/ 51.0MB（101 节点） |

```bash
# 只更新 UI，不碰隧道
SKIP_BUILD=1 ./scripts/deploy-ui.sh

# 真实隧道测试（先写临时配置，不含 100.64/10）
scutil --nc stop "SDP 2"
scutil --nc start "SDP 2"
netstat -rn | grep "^100.64"        # 必须仍是 Tailscale 的 utun

# 原生拨号器独立验证（不经 NE）
swiftc -o /tmp/t \
  ne/Proxy/Dialer.swift \
  ne/Proxy/SOCKS5Dialer.swift \
  ne/Proxy/NativeRelay.swift \
  main.swift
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
| `EnvironmentObject` 传导航栈 | `navigationDestination` 里拿不到，点击即崩 |

---

## 七、尚未解决的问题

| # | 问题 | 严重度 |
|---|---|---|
| 1 | **原生转发吞吐 ~128KB/s，基线 230MB/s** | 🔴 阻塞一切 |
| 2 | mihomo 仍是 GPLv3 且被静态链接 | 🟠 分发前必须解决 |
| 3 | REALITY 需要可控 ClientHello，系统 TLS 给不了 | 🟡 计划留 Go（uTLS BSD-3） |
| 4 | Hysteria2 的 Brutal / Salamander / QUIC 0-RTT 系统 API 做不到 | 🟡 降级或留 Go |
| 5 | `ne-config.json` 的运行时配置仍覆盖配置文件字段（两套来源） | 🟡 未动 |
| 6 | snell / mieru / sudoku / masque 无 permissive 实现 | 🟡 需逆向或自写 |
| 7 | 审计中 509 个模块无 LICENSE 文件 | 🟡 随 mihomo 消失，需复检 |

---

## 八、下一步

1. **修转发吞吐**（唯一硬阻塞）——用「绕开代理直连」的对照，判断问题在转发还是测试环境
2. 吞吐达标后按顺序推进原生协议：**trojan → anytls → http(s) → ss/ss2022**
3. 每完成一个：加进 `NativeProxyTypes.all`、跑真实节点、更新 `docs/NATIVE-PROXY.md` 状态表
4. 再决定 HY2 / TUIC / REALITY 是原生（降级）还是留 Go
5. 全部替换完成后从 `go.mod` 删除 mihomo，并重跑许可审计

---

## 九、需要重新读取的文件

| 文件 | 为什么 |
|---|---|
| `docs/NATIVE-PROXY.md` | 迁移计划、可行性边界、坑、已否决方案 |
| `ne/Proxy/Dialer.swift` | 协议与注册表；`catalogMismatch()` 一致性校验 |
| `ne/Proxy/SOCKS5Dialer.swift` | 第一个实现，后续协议照此形状 |
| `ne/Proxy/NativeRelay.swift` | 转发核心（**有另一 agent 的未提交改动，需重读**） |
| `ne/Merged/StreamProxyEngine.swift` | 原生/Go 分流点（注册、`handleSocks`）（**有未提交改动**） |
| `macapp/ProxyEditSheet.swift` | 参数表单（分段、开关、placeholder） |
| `macapp/Core/NativeProxyTypes.swift` | 「+」菜单清单，需与实现保持一致 |
| `macapp/Core/Profile.swift` | `schema(for:)` / `requiredKeys` / `booleanKeys` / `serverInfoKeys` |
| `ne/Merged/MergedProvider.swift` | `resolveNodes`、`engineConfig`（多 peer / amnezia / reserved） |
| `tsbridge/wgbridge.go`、`tsbridge/wgdevice.go` | 真正生效的 WG 引擎（amnezia device + reserved bind） |
| `scripts/deploy-ui.sh` | 只装 UI、不动隧道的部署方式 |
