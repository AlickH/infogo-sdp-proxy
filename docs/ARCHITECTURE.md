# 架构：数据面与主 App 的职责边界

本文是**约束性**的：新增功能前先对照这里的边界，放错位置会造成具体故障，不只是"不够优雅"。

## 一句话原则

> **一切持续运行的东西属于 NE；主 App 只是可随时退出的配置界面。**

NE（`SDPNE.appex`）是唯一常驻进程。主 App 可以被用户随时关闭、崩溃、被系统回收——**它退出后，隧道必须仍然完整工作**。

## 边界

| 职责 | 归属 | 理由 |
|---|---|---|
| TUN 接管、路由规划 | **NE** | 需要常驻 |
| 分流规则匹配 | **NE** | 每个包都要用 |
| 各协议引擎（WG / TS / SDP / 流式代理） | **NE** | 维持连接 |
| **本地 SOCKS5 / HTTP 代理监听** | **NE** | 见下方「为什么」 |
| **上游拨号（直连 / 经隧道）** | **NE** | 同上 |
| 配置文件的读写与校验 | 主 App | NE 只读 |
| 订阅拉取与缓存 | 主 App | NE 启动时网络未就绪 |
| 登录流程、二维码、UI | 主 App | 需要用户交互 |
| 日志展示 | 主 App | 只读 NE 落盘的文件 |

配置文件与缓存是**唯一**的跨进程契约：主 App 写，NE 读。

## 为什么本地代理必须在 NE

这不只是"职责清晰"的问题，放错位置会造成两个真实故障。

### 故障一：主 App 退出后代理消失

`ProxyServer` 原先放在主 App，`applicationWillTerminate` 里调 `server.stop()`。
用户关掉主界面后：

- 隧道还在跑（NE 独立）
- 但 11095 / 11096 两个本地代理端口**全部停止监听**
- 如果系统代理指向它们，**整个系统断网**

### 故障二：代理自身出站与 TUN 回环

主 App 进程的 socket 走在 TUN 的接管范围内。代理要访问目标时：

```
主 App dialDirect 建立到目标的连接
  → 目的地址落在 includedRoutes 的 0.0.0.0/0 内
  → 被自己的 TUN 再次接管
  → NE 无法区分「代理的上游连接」与「普通流量」
  → 超时
```

实测症状：开启系统代理后全系统断网，直连返回 200，走代理超时。

**两条常规出路都不成立**：

- `excludedRoutes` 按**目的地址**排除，而目标恰恰是要被代理的那个地址
- `NEPacketTunnelProvider` 拿不到源进程（那是 `NEFilterDataProvider` 的能力）

NE 进程**在隧道之外**——它自己发出的连接天然绕过自己的 TUN。所以代理放进 NE，回环问题从根上消失。

## 现状与迁移缺口

以下仍在主 App，属于待迁移项（按影响排序）：

| 组件 | 位置 | 现状 |
|---|---|---|
| `ProxyServer`（SOCKS5 / HTTP 监听） | `macapp/Core/ProxyServer.swift` | 待迁入 NE |
| `Gateway`（SDP 网关拨号） | `macapp/Core/Gateway.swift` | 待迁入或改为复用 NE 引擎 |
| 会话保活检查 | `macapp/SDPApp.swift` | 主 App 退出后停止 |
| 订阅自动刷新 | `ProxyServer` / `ProfileStore` | 主 App 退出后停止 |

已确认可行：`SDPEngine.startSocks()` 就在 NE 里监听 `127.0.0.1:11097`，沙箱允许；`NWConnection` 在 NE 里已被各处引擎广泛使用。

## 新增功能时的自检

写代码前问三个问题：

1. **主 App 退出后，这个功能还需要工作吗？** 需要 → 放 NE
2. **它需要建立网络连接吗？** 需要 → 放 NE（主 App 的连接会落进隧道）
3. **它只在用户点按钮时跑一次吗？** 是 → 可以放主 App

## 反例记录

这些是已经踩过的坑，写在这里避免重复：

- **代理接管优先**（`NEProxySettings` + 主 App 监听端口）：配置本身可用，`NEProxySettings` 是沙箱内改系统代理的正确方式（不需要 `networksetup`），但因为代理在主 App，必然回环。功能已停用。
- **UA 规则**：判定逻辑放在主 App 的 HTTP 代理里，同样受上述限制。迁入 NE 后才谈得上完整可用。

## 协议模块的组织

**每个协议是一个自成一体的目录**，对外只暴露 dialer / engine 接口，调用方不碰内部细节。

### 正确形态

```
ne/Proxy/SDP/              ← 已整理
├─ README.md               协议说明与 API 边界
├─ Gateway.swift           协议核心
├─ RuleStore.swift         resid 解析
├─ SDPDialer.swift         → ProxyDialer
└─ SDPEngine.swift         → TunnelEngine
```

### 审计结果（2026-11）

整理前 `ne/Proxy/` 有 67 个文件平铺，目录已失去组织意义。各协议实际规模：

| 协议 | 文件数 | 状态 |
|---|---|---|
| SwiftQUIC | 19 | ✅ 已是子目录（QUIC 底层，被 TUIC/Hysteria/ShadowQUIC 共用） |
| MASQUE | 9 | ⬜ 待整理 |
| Hysteria (v1+v2) | 7 | ⬜ 待整理（两版本混放） |
| Shadowsocks | 4 | ⬜ 待整理（含 2022 变体） |
| Trojan / VLESS / Sudoku / Mieru / ShadowQUIC / Reality | 3 | ⬜ 待整理 |
| Snell / VMess / AnyTLS | 2 | ⬜ 待整理 |
| SSR / SSH / TUIC | 1 | — 单文件无需分包 |
| **SDP** | 4 | ✅ **已整理** |

### 一个反面教材

`SDPDialer.swift` 原本 **2772 行**，里面同时塞着 SDP、Sudoku、Mieru 三套互不相关的协议。已拆为：

```
ne/Proxy/SDP/SDPDialer.swift        127 行   只有 SDP
ne/Proxy/SudokuMieruDialers.swift  2650 行   Sudoku + Mieru（待继续拆）
```

文件名暗示的内容与实际内容严重不符，是模块边界失控的直接后果。

### 共用组件不属于任何协议

这些应该放 `ne/Proxy/Core/`（待建立），不能塞进某个协议目录：

`Blake3.swift`、`AESECB.swift`、`HTTP2Client.swift`、`GRPCTransport.swift`、`ProxyTransport.swift`、`ProxyStream.swift`、`Dialer.swift`、`SOCKS5Address.swift`

### 整理顺序

改目录会牵动 `SDP.xcodeproj/project.pbxproj`（显式文件列表，不是自动同步），每批必须能构建通过再提交。建议一次整理一个协议，不要批量移动。
