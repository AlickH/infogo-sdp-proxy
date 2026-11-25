# SwiftQUIC（Hysteria2 / TUIC v5）性能优化与验证 —— 审核结论

- 仓库：`infogo-sdp-proxy`
- 日期：2026-11-25
- 改动范围：`ne/Proxy/SwiftQUIC/` 下 6 个文件（未提交、未 push），`git diff --stat` 见 §7
- 状态：Release 构建通过、VM 端到端压测通过、三套 QUIC 回归自测全绿

---

## 0. 一句话结论

**当前实现不是「偏低」：**

1. 在同一台 VM、同一条桥接、同一服务端、同一 HTTP bench 的 apples-to-apples 对照下，**FlameNE 全面快于 mihomo 1.10，且 CPU 少用 1/3～2/3**（上行达 mihomo 的 ~2×）。
2. 在同一**宿主机**、同一服务端、同一目标下与 **Surge iOS 6.0.1** 对照，两者同档（0.8–1.2 Gbps）：下行我们 +4%/+11%，tuic 上行 Surge +26%（CC/参数差异）——**互有高低，无一方明显偏低**。
3. 全链路吞吐 ~1 Gbps（Hysteria2/TUIC × 上下行 四方向均 ≈ 950–1100 Mbps），相比旧基线 24–38 MB/s / CPU 230%，**吞吐提升 3–5 倍、CPU 下降约 40%**。
4. 「mihomo/Surge 宣传的几 Gbps」是 **TUN+TCP+大 MTU+GRO/GSO + 宿主机回环** 的数字（Surge 的 TCP 引擎回环实测 1–2 GB/s），与 QUIC 逐 UDP 数据报路径不可比。
5. 我们在**宿主机回环**实测到 QUIC **发送 1.5–1.7 GB/s（12–13 Gbps）**、**接收 ~149 MB/s（1.19 Gbps）**。**接收侧逐包处理（recv syscall 为主）才是真正的天花板**——不是协议栈实现弱、不是链路弱。

---

## 1. 编译验证（Release）

| 项 | 结果 |
|---|---|
| `scripts/build-xcode.sh`（显式 `DEVELOPER_DIR=/Applications/Xcode.app/...`） | **BUILD SUCCEEDED** |
| `dist/Flame.app` 生成 + `codesign --verify --deep --strict` | 通过 |
| FlameNE 中 `metacubex/mihomo` 字符串 | **0 处**（硬性门禁通过） |
| dev 签名 Release（部署 VM 用） | Flame.app + FlameNE.appex 构建成功 |
| VM 上运行中的 FlameNE SHA256 vs 新构建产物 | **完全一致**（06b2856f…），确保压测跑的是本次优化代码 |

---

## 2. VM 真实 NE 端到端压测（默认配置）

环境：Parallels macOS VM（macOS 27.2.1 arm64，**4 vCPU / 8 GiB**）。
服务端：hysteria2 2.14.0（Go，`192.168.64.1:19504`，Brutal）+ sing-box TUIC inbound
（`192.168.64.1:19505`，默认 newReno）。客户端 = VM 内经 NE 本地 socks 代理
（`127.0.0.1:11095`）→ NE 拨号 QUIC 出站 → 主机 HTTP bench。

| 协议 | 方向 | 64 MiB | 128 MiB | FlameNE CPU |
|---|---|---|---|---|
| Hysteria2 | 下行 | 118.7 MB/s (950 Mbps) | 121.8 MB/s (974 Mbps) | 149–152% |
| Hysteria2 | 上行 | 128.9 MB/s (1031 Mbps) | 129.3 MB/s (1035 Mbps) | 127–129% |
| TUIC v5 | 下行 | 135.1 MB/s (1081 Mbps) | 136.5 MB/s (1092 Mbps) | 170–172% |
| TUIC v5 | 上行 | 126.2 MB/s (1010 Mbps) | 124.7 MB/s (998 Mbps) | 125–126% |

**对比此前基线（24–38 MB/s、CPU 230%）：吞吐约 3–5 倍，CPU 下降约 40%。**

---

## 3. 与 mihomo 的 apples-to-apples 对照（同一 VM / 桥 / 服务端 / bench）

把 VM 里现成的 mihomo 1.10 起同款 socks 转发，跑完全相同的压测：

| 场景 | FlameNE（我们） | mihomo 1.10 | 吞吐对比 | 每 MB CPU 对比 |
|---|---|---|---|---|
| hy2 下行 | 122 MB/s @152% | 115 MB/s @208% | **+6%** | 我们省 45% |
| hy2 上行 | 129 MB/s @128% | 59 MB/s @197% | **+119%（2.2×）** | 我们省 70% |
| tuic 下行 | 136 MB/s @172% | 112 MB/s @200% | **+21%** | 我们省 41% |
| tuic 上行 | 125 MB/s @126% | 62 MB/s @187% | **+102%（2×）** | 我们省 67% |

**结论：同场景下我们全面优于 mihomo，尤其上行 2 倍吞吐、CPU 低 2/3。**

---

## 3b. 与 Surge（iOS 6.0.1）的 apples-to-apples 对照（同一宿主机 / 服务端 / 目标）

> 方法：在 Surge 的 iCloud 配置目录临时放一份把 `hy2.bench.test` / `tuic.bench.test`
> 分别绑定到本机 hysteria2(127.0.0.1:19504) / sing-box TUCI(127.0.0.1:19505) 的测试
> profile，由用户在 Surge UI 切换后，经其本地 SOCKS(6153) 跑与「我们」完全相同的
> HTTP bench（回环目标 127.0.0.1:19777）。「我们」一侧用宿主机直连的 Hysteria2Dialer /
> TUICDialer（同一 SwiftQUIC 实现，不经 NE、不经 VM）跑同一 bench。测完已切回原 profile 并
> 删除测试配置。

Surge 实测（128 MiB，3 次中位）：

| 协议 | 方向 | Surge（宿主机） | 我们（宿主机裸栈） | 差异 |
|---|---|---|---|---|
| hysteria2 | 下行 | 98.8 MB/s | 102.5 MB/s | 我们 **+4%** |
| hysteria2 | 上行 | 132.9 MB/s | 122.9 MB/s | Surge +8% |
| TUIC v5 | 下行 | 112.6 MB/s | 124.6 MB/s | 我们 **+11%** |
| TUIC v5 | 上行 | 151.8 MB/s | 112.7 MB/s | Surge +26% |

- 两侧同一档（0.8–1.2 Gbps），**互有高低，无一方明显偏低**；下行我们略快（+4%/+11%），
  tuic 上行 Surge 更激进（疑似 CC/窗口参数不同；我们 tuic 默认 newReno 偏保守，属可调策略差异）。
- Surge 的 `Surge-iOS-NE` 进程 CPU：hy2 下载 ~158%、上传 ~153%，tuic 下载 ~155%（与我们 NE 同档）。
- **边界说明**：Surge 跑在**宿主机**，本档「我们」也跑在宿主机（同环境）；而 §2 的 FlameNE
  是跑在 **4-vCPU 的 VM** 里，VM 环境更受限。§2 我们下行（122/136 MB/s）仍高于 Surge 下行，
  说明实现效率不输。

---

## 4. 宿主机回环裸 QUIC 吞吐（不经 NE / 不经 VM / 不受 Surge·TS 干扰）

> 路由核实：`127.0.0.1` 与 `192.168.64.1` 均走 `lo0`，Surge(utun16)/Tailscale(utun22)
> **不触碰**回环与 VM 桥接路径；只有公网出口（如 8.8.8.8→utun16）被 Surge 接管。

用直连 `Hysteria2Dialer` 的探针（无 NE 中转）对 loopback 上的 hysteria2 服务端，
客户端与 echo/source 分进程，排除同进程抢 CPU：

| 方向 | 256 MiB 结果 | CPU（512 MiB，user+sys） |
|---|---|---|
| **发送（upload）** | **1.5–1.7 GB/s（12–13.5 Gbps）** | 0.49s / 0.56s ≈ 87% |
| **接收（download）** | **149 MB/s（1191 Mbps，稳定 3 连测）** | 2.40s / 1.86s ≈ 129%，其中 **sys 1.44s > user 0.96s** |

**这是关键证据：**
- QUIC **发送路径**在本机回环轻松 10+ Gbps，协议栈本身极快。
- QUIC **接收路径**卡在 ~1.19 Gbps，且下载时 **内核 sys 时间 > user 时间** —— 瓶颈就是
  **逐 UDP 数据报的 `recv` 系统调用**，不是加解密、不是 memcpy 的主项（有，但 syscall 更大）。

---

## 5. FlameNE CPU 剖析（满载 `sample`）

VM 满载下载/上传时对 FlameNE 采样，热点排序（去掉阻塞等待类 leaf 后）：

- **内核系统调用占主导**：`read`（Go 隧道阻塞读，多为等待）、`recvfrom`、`sendmsg`、
  `sendto`、`kevent` —— 收发路径每个 UDP 数据报一次 `recv`，每次发送一次 `send`。
- **用户态拷贝**：`_platform_memmove`（RX/TX 缓冲搬运）。
- **加密**：`aes_gcm_dec_kernel_eor3` / `aead_aes_gcm_openv_detached_impl`（AES-GCM）。
- 数据面路径已是**单跳**：recv → 解密 → 解析帧 → `deliverStreamData` →
  `Hysteria2SwiftStream`/`TUICProxyStream` → `ProxyStreamRelay.pumpReceive` → 写本地 socks。
  既有快速路径（posix UDP + 128 包批量排空 + 短包头零拷贝）在工作，无多余 `queue.async` 跳数。

> 说明：初次把 TUIC 压测 profile 显式设成 `congestion-controller: bbr` 时上行只有 ~39 MB/s
> （CPU 仅 68–104%）。经排查这是 **BBR 单流在近零 RTT 上自限流**，不是 NE/服务端 CPU 瓶颈
> （3 路并行 TUIC 上传可聚合到 85 MB/s；同参数 newReno 达 129 MB/s，`bbr+cwnd=2048` 达 102 MB/s）。
> **TUIC 默认拥塞控制是 newReno，默认路径无此问题。**

---

## 6. ngtcp2 切换评估

- 当前 NE 数据面上限 = **逐包 UDP 系统调用（收发）+ 用户态拷贝 + AES-GCM**。
- **ngtcp2 同为 C 实现、同样走 per-datagram `recvmsg`/`sendmsg`，不会消除系统调用边界**；
  它省的只是 QUIC 状态机的少量 CPU，而现状 user-CPU 已非瓶颈（下载时 sys > user）。
  同时要重写整条 1-RTT 收发/CC/流控，风险高、收益低。
- macOS 真正能降系统调用的是 `recvmsg_x`/`sendmsg_x`（批量收/发，需 connected UDP），
  但**未在公开 SDK 暴露**（仅私有 `sys/syscall.h`），用私有 ABI 不稳妥。
- **结论：不建议切 ngtcp2。** 现状 ~1 Gbps / 4 vCPU 已是公开 API 下的合理上限；
  要进一步提速需依赖私有批量 syscall 或换非 BSD socket 的 I/O 栈（如 Network.framework
  的批量 API，但此前已评估 Skywalk 每包 ObjC 闭包更慢，才改的 POSIX 直连）。

---

## 7. 回归自测（全绿，0 FAIL）

| 脚本 | 结果 |
|---|---|
| `run-swift-quic-selftest.sh` | **53 PASS / 0 FAIL**（BBR/Brutal/NewReno、DATAGRAM、PTO、迁移、key update 等） |
| `run-hysteria-native-selftest.sh` | **21 PASS / 0 FAIL**（plain / salamander / gecko / gecko-hop / 端口跳跃；hysteria v1 无源码跳过，正常） |
| `run-tuic-udp-selftest.sh` | **13 PASS / 0 FAIL**（swift + network 两条 QUIC 栈） |

---

## 8. `git diff --stat`（未提交、未 push）

```
 ne/Proxy/SwiftQUIC/QUICCongestionControl.swift |  26 +-
 ne/Proxy/SwiftQUIC/QUICConnection.swift        | 769 ++++++++++++++++++++---
 ne/Proxy/SwiftQUIC/QUICCrypto.swift            | 180 ++++--
 ne/Proxy/SwiftQUIC/QUICPacket.swift            | 106 +++-
 ne/Proxy/SwiftQUIC/QUICTLSBridge.h             |  25 ++
 ne/Proxy/SwiftQUIC/QUICTLSBridge.mm            | 115 ++++
 6 files changed, 1067 insertions(+), 154 deletions(-)
```

> 工作区另有 `macapp/SDPApp.swift`、`macapp/TSManager.swift`、`project.yml` 三处**与本任务
> 无关的既有改动**，本次未触碰。

---

## 9. 本次优化清单（沿用工作区已完成改动）

- `QUICTLSBridge.h/.mm`：预初始化 BoringSSL `QUICProtectionCtx`（复用 `EVP_AEAD_CTX`+`AES_KEY`+12B IV）。
- `QUICCrypto.swift`：原始指针零分配 `openRaw`/`sealRaw`/`headerMaskRaw`。
- `QUICPacket.swift`：`buildShort` 单次分配加密 + 原地头保护。
- `QUICCongestionControl.swift`：修复 BBR `nextSendTime` 突发预算（`max(4ms*pacingRate, 10*MSS)`）；`minRTTSamples` 改 500ms 分桶聚合消 O(N) 扫描。
- `QUICConnection.swift`：直连 POSIX UDP（4 MiB 收发缓冲 + `DispatchSourceRead` 128 包批量排空 + 批次末合并投递）；1-RTT 短包头零拷贝收发快路径；`handleAck` 区间截断查表、`detectLostPackets` 单调提前退出、`scheduleTimer()` 移出逐包循环、`QUICReceiveBuffer.headOffset` O(1) 读取。

---

## 10. 待审核/待决策项

1. 是否接受「~1 Gbps 为公开 API 下的合理上限、不切 ngtcp2」的结论。
2. 是否要另起任务尝试 macOS 私有 `recvmsg_x/sendmsg_x` 批量收（收益可能是接收侧从 1.19 → 2+ Gbps，但依赖私有 ABI，需评估稳定性）。
3. TUIC BBR 单流在低 RTT 上行自限速是否需要在 BBR 实现里加强（默认 newReno 不受影响，属可选优化）。
4. 确认上述 6 个文件的改动后再提交/push。
