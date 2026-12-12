# NE 数据面性能实施状态（2026-12-12）

对照 [`NE-PATH-PERF-CHECKLIST-2026-12.md`](NE-PATH-PERF-CHECKLIST-2026-12.md)
的离线实施记录。清单仍是唯一验收口径，本文只做交接摘要。

## 代码范围

基线 `bfa7032`（只含清单文档）之后的实现提交覆盖 P0–P3 的绝大部分子项：

- P0：PROCESS 查询异步化（pumpQueue/processBatch/挂起回放）、协议嗅探跳过、
  RequestLog 事件懒物化、Smart/load-balance 组解析缓存、healthEpoch 显式失效、
  RuleHitStore/ProtocolSniffer 数值键、hint 数值键。
- P1：pinned 16 项直接映射缓存、IPv6 分类/NAT 数值化、UDP 键数值化、
  EI 缓存/单调时钟/peer 去重、Hysteria2 UDP 批量发送、lwip-direct 批量输入、
  hev/NativeRelay 块大小 A/B 开关、SOCKS 握手计时源精简。
- P2：DirectTCP 读缓冲复用、QUIC 有序流 id/sendable 集合、QUIC 复用缓冲懒分配、
  lwip-direct 批量输入、回调同队列快速路径。
- P3：L3 原子计数、pcap 原子 active、TS 状态单次生成、release 日志默认 info、
  ruleset vnode 监听、state.json 15 秒、liveSnapshot revision 缓存、
  relay 流量 O(1) 累计、TransactionStore 懒分配、FakeIP 字符串索引移除。
- 指标：state.json `perf` 暴露 PROCESS/组缓存/pinned 命中、pump 批耗时、
  PROCESS 查询耗时；`metrics` 暴露写回合并比、UDP 包计数，以及
  `writeLockAcquisitions`/`requestLogLockAcquisitions`/`requestLogFlows`
  （P2-4.5 锁竞争测量）。

## 未完成或部分完成

| 项 | 原因 |
|---|---|
| 第 0 章四组基线 | 需要真机 Release 包并重启隧道 |
| P0-1.4 pump 挂起/回放用例、1.5 验收 | 需要可注入的 NEPacketTunnelFlow 或真机 |
| P0-2.4/2.5 50/100 成员基准 | 需要运行中的组解析路径与压测 |
| P0-3.5、P1-4/P2-1 各 A/B | 需要同一节点、同一负载的三档/阶段对比 |
| P2-4.2/4.3 完整批内提交 | 当前只做了首包锁外化/1 秒活跃刷新；完整批量需运行时验证 |
| P2-4.5/4.6、P3-1.4、P3-2.6、P3-3.4 | 验收/锁统计，需要真机 |
| P3-3.1 FakeIP 分级上限 | 活跃域名计数不可得，提前淘汰会改 DNS 分配语义，需产品决策 |
| 5.4 E2E、5.5 最终基线 | 需要真机安装与测量 |

## 额外修复

- 2026-12-12：IPv4 出站优先级回退已修复。`8d31a0d` 约定「用户规则 → 引擎自带
  路由 → FINAL → 直连」，IPv6 分支正确，IPv4 分支在后续重构中回退成 FINAL
  优先；FINAL→DIRECT 时会抢走 WG/TS 的对端地址并形成包回环。修复后形式化
  MODEL-14b 与 IPv6 一样 PROVED。
- 2026-12-12：DNS 后台刷新与前台 singleflight 共用 inflight 表，前台会加入
  空 waiter 后空等 2 秒超时；后台刷新改用独立集合后形式化 MODEL-07 PROVED。
- 2026-12-12：Token 检查的 500/428 临时错误会清除之前 21120055 判定的失效
  标记；改为只有 errCode=0 才清除，MODEL-08 PROVED。
- 2026-12-12：CaptureSession 请求数限额先检查后写盘，并发调用可超限；
  改为写盘前锁内预留、失败回滚，MODEL-11 PROVED。
- 2026-12-12：saveToPreferences 的串行队列只串行化调用、未串行化异步完成；
  加 pending 队列，上一次 save+reload 完成后再启动下一次，MODEL-12 PROVED。
- 2026-12-12：deploy.sh 先启动新 App 再按名字杀 NE，可能误杀新扩展；改为
  先停旧扩展再启动，MODEL-15 PROVED（helper 表满淘汰模型一并校正）。
- 2026-12-12：QUIC ACK-only 包误入拥塞控制造成 BBR inflight 泄漏；取消流丢弃
  的已接收字节未计入 consumed，MAX_DATA 窗口会卡死。修复后 MODEL-10 PROVED。
- 2026-12-12：WG 新握手覆盖旧握手时未摘除旧 localIndex，indexTable 会泄漏；
  改为 beginHandshake 返回旧索引并在设备侧摘除，MODEL-09 PROVED。
- 2026-12-12：H2 chunked 终止块先发 END_STREAM 后 finishResponse 又补一次；
  加 endStreamSent 守卫并标记 responseEnded，MODEL-04 PROVED。
- 2026-12-12：IP-RANGE 在 255.255.255.255 处 UInt32 回绕，额外产出
  0.0.0.0/0；循环推进加回绕判断，PROOF-07 PROVED。
- 2026-12-12：QUIC varint v>=2^62 静默回绕为 0；入口加 precondition，
  PROOF-04 PROVED。
- 2026-12-12：tsbridge markUp 检查 closed 后、发送 events 前 Close 可能关闭
  channel 导致 panic；markUp 与 Close 共用 eventMu，MODEL-13 PROVED。
  形式化验证至此 24 项全部 PROVED。

## 已验证

- `xcodebuild -scheme FlameNE`：Swift 编译 **0 error**；最终停在
  `Embed FlameHelper` 的 codesign（本机无签名身份，环境限制）。
- `scripts/run-ne-perf-selftests.sh`：十项自检全 PASS（smart 50、PROCESS 8、
  ProtocolSniffer 4、DNS 42、HY2 UDP 35、pending 7、握手/驱逐/lwip/QUIC 全过）。
- BugProperty Suite03/04 通过；Suite05 的 WireGuard replay-window 用例失败属
  未改动代码的既有问题。

## 用户醒来后的步骤

1. 构建 Release 并安装到真机；必要时先确认官方 Tailscale 远程通路可用。
2. 跑 `scripts/run-ne-perf-selftests.sh` 复核。
3. 按清单附录 A 采集基线，填写 `docs/NE-PATH-PERF-BASELINE.md`。
4. 用环境变量做 A/B：`SDP_PROCESS_LOOKUP=sync`、`SDP_HEV_TCP_BUFFER`、
   `SDP_LWIP_INPUT_BATCH=0`、`SDP_RELAY_CHUNK`；每档至少 3 轮。
5. 回填清单 0.1/4.2/5.3–5.5，按附录 B 判定；未达标项记录后续工作包。

## 2026-12-12 睡前最终状态

- 性能清单可离线实施项已全部落地；`scripts/run-ne-perf-selftests.sh` 十项全 PASS
  （在 P2-4.3 的 100 ms 刷新与锁计数改动之后重跑）。
- 形式化审计额外修复 11 个正确性缺陷，`python3 Verification/formal_verifier.py`
  24/24 PROVED、0 REFUTED。
- FlameNE 全量 Swift 编译 0 error；本机无签名身份，停在 `Embed FlameHelper`
  codesign，属环境限制。
- P2-4.5 锁次数已导出到 state.json `metrics.writeLockAcquisitions` /
  `requestLogLockAcquisitions` / `requestLogFlows`。
- 醒来后可执行：真机 Release 安装 → 第 0 章四组负载基线 → A/B 与验收；
  具体命令见 `docs/NE-PATH-PERF-BASELINE.md` 与清单第 0 章。

## 无法继续自动执行的边界

剩余验收项全部需要真机安装 Release、重启隧道或在隧道内跑吞吐/内存/A/B/E2E；
用户睡眠期间明确要求不重启/安装隧道，避免切断远程访问。离线实现与自检已
全部完成，后续步骤需要用户在场。

## 2026-12-12 复核发现与修复

逐文件复核 `bfa7032..HEAD` 的性能改造 diff，修复：

- `/mapping?port=` 只加在旧 `helper/main.c`，实际 Swift FlameHelper 没实现；
  NE 会拿到整表导致 PROCESS 规则失效。已补 Swift helper 单端口分支、NE
  旧 helper 回退，Suite07 10/10。
- 组解析缓存把 smart/load-balance 的 round-robin 冻结 1 秒；已对轮询策略绕过。
- `CallbackDispatcher` 每连接新建 DispatchSpecificKey 挂共享队列，会持续
  增长；改为全实例共用一个 key。
- `swapEngines` 后 pinned 直接映射缓存仍按 300 秒命中，绕过 30 秒失效；已清缓存。
- `DirectTCPStream` 空闲连接常驻 64 KiB 读缓冲；改为首次读时分配。
- LwIP 入站批队列满时静默丢包；已加计数、warning 与 metrics 字段。
- H2 chunked 终止帧先置 responseEnded 再发送，并发 finishResponse 可能跳过
  终止帧；改为先发再标记。
- HY2 连接失败/关闭时 pendingUDPDatagrams 没有收尾，排队的 UDP completion
  永不回调；已在 fail/shutdown 路径清空并回调错误。

复核后验证：`python3 Verification/formal_verifier.py` 24/24 PROVED；HY2 UDP 35/35；MITM 199/199；
`scripts/run-ne-perf-selftests.sh` 十项全 PASS；MITM 199/199、Suite07 10/10；
FlameNE Swift 编译 0 error。

**注意：** 当前安装的 App 是 `61c0c44`（含 perf 日志），HEAD 已到 `cba7080`；
`/Library/Application Support/Flame/FlameHelper` 仍是旧二进制。下次安装
Release 后需要重装后台服务，单端口快路径才会生效（旧 helper 有回退，不会断功能）。

### 外部复核 P1/P2 处理（2026-12-12）

- P1 NativeRelay 发送侧重入保护：加 pumpingSend/pumpSendAgain 循环，避免
  同步 send completion 递归。
- P1 HelperProcessLookup 冷端口重试：usleep(18ms) 改为 lookupQueue.asyncAfter，
  不再占用串行队列线程。
- P1 Smart 5% 探索结果：exploration 标记后不写组解析缓存。
- P2 LwIP 丢包日志移出 inputLock；pinned 缓存改 Atomic 代际失效；
  RuleSetCacheWatcher 文件 FD 上限 64；超时 work item 先校验 batch 存在。

最新代码提交 `14b426e`；以上改动尚未安装到真机。

## 2026-12-12 13:36 安装记录

- 已用 Release 构建安装 `/Applications/Flame.app`（HEAD `3490da0`），NE 重启后
  Connected；10 MB 实网探针完成，NE CPU 增量约 0.79 s，未出现发送停滞/空转。
- 后台 `/Library/Application Support/Flame/FlameHelper` 已用
  `dist/FlameHelper.pkg` 重装（root:wheel，launchd running）。验证
  `/mapping?port=12345` 返回 `{}`，`/mapping?port=59897` 返回单条
  `lastSeen/name/path/pid/port/updatedAt`；单端口快路径已生效，NE 的
  整表回退保留作为旧 helper 兼容路径。安装 helper 不影响正在运行的隧道。

## 2026-12-12 14:39 内存 A/B

同一配置、同样空闲 30 秒、同一台机器：

| 构建 | phys_footprint | RSS | 备注 |
|---|---|---|---|
| 基线 `bfa7032` | 27 MB（peak 31 MB） | 66 MB | 刚重启空闲 |
| 最新 `3490da0` | 22–27 MB（peak 27 MB） | 69–80 MB | 刚重启空闲；运行一段时间后 32 MB / peak 67 MB |

footprint 没有高于基线；RSS 高约 3–14 MB，但 RSS 含共享库/映射，不能直接当作 NE 私有内存。
`heap` 里新缓存都很小：RequestLog JSON 缓存约 20 KB、hint 字典 16 KB、
pinned 字典 16 KB；主要占用仍是 Network/CFNetwork、FakeIP 表和请求记录。
之前 100 MB 墙钟 A/B 被节点/线路波动淹没，不能据此宣称吞吐优化。

## 2026-12-12 15:06 请求归属与 GeoIP 修复安装

- 请求页大量 Flame：helper 按端口映射，短连接端口复用会把历史请求标成后来
  占用端口的进程；同时请求页自身抓 favicon 的请求也走隧道。新 UI 用 helper
  `lastSeen` 校验请求起止时间，并排除 Flame 自身进程的请求行。
- 国家/地区只有中国大陆：GeoIP Country 库只有 132,992B（完整约 3.4MB）。
  新逻辑把 <1MB 的库视为残缺，自动改用默认来源；本次刷新已下载
  country=3,406,436B、asn=9,082,782B，并重新载入。
- 安装后 helper 映射表出现 1,368 项，其中 Flame 703 项，主要是请求页 favicon
  抓取；UI 已过滤，不再显示为业务请求。
