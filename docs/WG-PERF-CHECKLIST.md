# WireGuard 数据面性能优化 Checklist

本文件是「单 packetFlow + Swift 分流 + Go 内存 TUN」这条 WG 路径的性能优化
执行清单。**做完一项勾掉一项**；受环境/架构限制做不了的，勾成 `[~]` 并在
「未完成原因」里写清具体原因，不允许假装完成。

目标不是「换成 WireGuardKit」，而是在现有架构下把可确定的成本按收益排序消掉。

## 现状基线（改动前的代码事实）

| 成本 | 位置 |
|---|---|
| 每包一次 Go 全局锁（`wgDeviceMu`） | `tsbridge/wgdevice.go` `wgDeviceFor` / `wgGetDevice` |
| 每包 2 次用户态整包复制（入方向）/ 2–3 次（出方向） | `wgdevice.go` `append` + `Read` 的 `copy`；`Write` 的 `append` + NSData 返回 |
| 每包一次 `flow.writePackets([单元素])` | `ne/Merged/Core/PacketDispatcher.swift:681` |
| 每包一把 Swift 主锁 + 一把 `flowSourceLock` + 一次 `.barrier` 入队 | `PacketDispatcher.swift:641/642/658/221` |
| 每包 3 个字符串拼接 + 地址串解析 | `PacketDispatcher.swift:1533`、`SourceRewriter` |
| `BatchSize()==1`，Go 核心与内存 TUN 逐包交接 | `wgdevice.go:212` |
| 队列满时**静默丢包**（入方向 error 被忽略，出方向只计数） | `wgdevice.go:202/239` |

## 测试环境

- 本机 macOS（arm64），Xcode 命令行、Go 1.27、gomobile 已装。
- **macOS VM（NE 级测试）**：`ssh test@192.168.64.4 -i ~/.ssh/sdp-vm`，
  macOS 27.2.1 arm64，里面装 dev 签名的 App + 真实 NE 扩展。宿主机网络
  全程不动（Surge 不用关）。脚手架见 `scripts/wg-vm-ab/`。
- 远端 Linux：`ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa`（见 `docs/TEST-ENV.md`），
  可用于起 WG echo / iperf3 服务端。
- 公网 VPS 备用：Ali `101.132.140.150`、AWS `54.172.152.193`。
- 衡量口径固定：同一台机器、Release 构建、同一 peer/endpoint、同一 MTU、
  同一线路，跑 3 次取中位数；P99 必须并列丢包率。

### 两种测量的边界

| 工具 | 覆盖路径 | 不覆盖 |
|---|---|---|
| `scripts/run-wg-bench.sh`（本机探针） | 生产 `WGEngine` + Go 内存 TUN + 真实握手/回显 | `NEPacketTunnelFlow`、分类器、写回合并 |
| `scripts/wg-vm-ab/`（VM 内真实 NE） | 全部（含分类器、写回、内核 utun），量 NE CPU/包 | 宿主机真实网络；绝对值受 VM 影响，只做同机 A/B |

## 指标（每轮都记录）

大包 Mbps（1400B）、小包 PPS（64/120B）、进程 CPU%、线程数、
`in` 队列丢包、`out` 队列丢包、`writePackets` false 次数、
P50/P99 回显 RTT、TCP 重传数。

---

## 阶段 0 基线（只测不改）

- [x] 0.1 `./scripts/run-wireguard-options-selftest.sh` 全绿（功能基线）
  —— 2026-11-20 基线 `PASS=15 FAIL=0`（`build/wg-perf/baseline-selftest.log`）
- [x] 0.2 `WGWireguardSelfTest` 加 `bench` 模式，输出 `RESULT_JSON`
  （pps / 每包 `deliver` 耗时 / RTT p50/p99 / decrypted / 双向丢包 / 队列深度）
  —— 新增 `scripts/run-wg-bench.sh`（本机回环，真实握手 + UDP 回显）。
- [x] 0.3 基线数字（本机 macOS arm64 Release 级 `-O`，回环，2026-11-20）：
  | 负载 | 收/发 | 丢包 | 往返 pps | `deliver` 每包 | RTT p50 / p99 |
  |---|---|---|---|---|---|
  | 64B × 20000 | 20000/20000 | 0 | 42,501 | 1.88 µs | 1.47 / 2.40 ms |
  | 1200B × 5000 | 5000/5000 | 0 | 41,064 | 2.36 µs | 1.48 / 3.33 ms |
  - 未做项：真机 App + `iperf3` 端到端（要装 NE、配真实节点）。**已在 macOS VM
    内用真实 NE + WG 回显隧道补上等价测量**（`scripts/wg-vm-ab/`）：
    1200B@10k pps NE CPU 101.1µs/包、120B@20k pps 83.9µs/包（基线，6/3 次中位）。
  - 无窗口灌包的对照：64B 瞬间灌 20000 个 → in 队列满丢 15346，RTT p50 49ms，
    证明「不设 in-flight 窗口的压测量到的是溢出速率，不是吞吐」。
- [x] 0.4 基线计数：上述两组 `in_dropped=0 / out_dropped=0 / writePackets false`（基准内无丢包），
  `WgDecryptedCount()` 与收包数一致（20000 / 5000）。

## 阶段 1 可观测性（P0，先于任何优化）

- [x] 1.1 Go：`wgPacketDevice` 增加 per-device 计数 `inDropped / inEnqueued / outEnqueued`
- [x] 1.2 Go：导出 `WgStatsOn(handle) string`（`key=value` 行，gobind 支持 string）
- [x] 1.3 Swift：`PacketDispatcher` 增加 per-engine `writePackets` 失败计数
- [x] 1.4 诊断输出：秒级一行，含双向丢包/成功/false/队列占用；计数用原子，不进热路径日志
- 验收：压测时能看到 in/out 丢包与 false；空载全 0；日志不增加可测 CPU。
- 证据（2026-11-20）：`restart` 探针首周期打印
  `in_enqueued=0 in_dropped=0 in_queue=0 out_enqueued=0 out_dropped=0 out_queue=0 queue_depth=512`；
  `logStatus` 每 2 秒输出 `数据面 in_enq/in_drop/in_q out_enq/out_drop/out_q`；
  `writePackets` false 由 dispatcher 每 2 秒打增量（仅失败时）。
  提交 `e187239`。注意：dispatcher 的 false 计数无法在本地探针里构造（需要
  真实 `NEPacketTunnelFlow`），只能靠 NE 内运行验证，代码已编译通过。

## 阶段 2 设备生命周期（P0，必须先于批量和锁）

- [x] 2.1 设备关闭路径核查（原假设已证伪，改为实际缺陷）
  - 核查结论：`wireguard-go` 的 `Device.Close()` 第 383 行会调用
    `device.tun.device.Close()`，也就是说 `WgStopOn` / `WgStartOn` 里的
    `old.Close()` 已经关掉了内存 TUN（阻塞读会返回 EOF）。原先「handle 0
    不关设备导致线程泄漏」的假设**不成立**，不需要额外改 Go。
  - 实际发现的缺陷：热重启（`stop` 后不等旧循环退出就 `start`）时，
    `start()` 先复位 `stopped=false`，旧循环被旧设备关闭唤醒后看到
    `stopped==false` 就继续运行，可能抢建设备或接上新设备，变成
    **两个读循环同时消费同一条 out 队列**；`start` 失败时旧循环还会在
    已关闭设备上以 20ms 间隔空转。已用代次判定修复（提交 `22aba0b`）。
- [x] 2.2 关闭顺序：无需调整——关闭的是 wireguard-go device，由它先关 TUN
  再等 goroutine 退出（`tun.device.Close()` 在 `Wait()` 之前），顺序本身正确。
- [x] 2.3 回归：`WGWireguardSelfTest restart` 20 轮热重启，读循环开始=39 /
  结束=39，并发峰值=1（修复前 2），`nil未停止`=0（修复前 19）。
- 验收：重启后阻塞读循环全部退出；修复前后对比见提交 `22aba0b` 的说明。
- 证据：`build/wg-perf/wg-probe-restart`（修复后）/ `wg-probe-restart-before`
  （HEAD 版引擎）对照运行。

## 阶段 3 写回合并（P1）

- [x] 3.1 拆 `installOutboundHandler`：逐包工作改为「入 staging」+ 写线程批量处理
  —— 新增 `FlowWriteback`（`PacketDispatcher.swift` 末尾）
- [x] 3.2 计数改非热路径（去掉出向每包 `.barrier` 入队）
  —— 出向包数/调用数/失败数在 `FlowWriteback` 锁内累加，周期诊断只读快照；
  入向计数本来就是每批一次。
- [x] 3.3 一次 `writePackets(N)`，单次上限 64，无定时器，空队列即退，单写者
  —— `FlowWriteback.drain()`：第一个包调度写线程，写线程把当前已攒的包
  按 64 分块写；写期间新攒的下一轮继续带走。
- [x] 3.4 NAT 还原的 key 查找移进批量入口，只取一次锁
  - `flowKernelSources` 的写入改为 pump 批次内累积 `FlowOp`（set/remove），
    批次末尾一次 `flowSourceLock` 提交；key 已在 4.3 结构化为 `FlowKey`。
  - 投递也推迟到批次末尾（6.1），因此提交发生在任何包交给引擎之前，
    不存在「先投递、后登记」的可见性空窗。
  - 提交 `c332c88`；SDPNE 构建通过。
- 验收：`writePackets` 调用数 ≈ 包数/N；P99 ≤ 基线 +5%；丢包 0；CPU 下降或持平。
  - **NE 内实测（2026-11-20，VM）**：
    - 生产 NE 日志直接可读合并比：`写回 10900 包 / 6578 次调用（合并比 1.7）`；
      小包/突发下最高见到 `合并比 5.0`。说明批量写回在真实路径生效。
    - **最新 HEAD 复测**（修复批量 Read 后、宿主 load 16，交替 3 轮中位）：
      1200B@10kpps 基线 113.0 → 100.2 µs/包（**-11.3%**）；
      120B@20kpps 89.8 → 80.5 µs/包（**-10.4%**）；回显率持平或更好
      （小包 95.9–97.5k → 99.7–99.8k / 100k），1200B p99 22.0 vs 21.8 ms 持平。
    - 早期 VM 内 A/B（`19ddefe` vs 基线 `cde44fe`，各 6 次/3 次中位）：
      1200B@10kpps 101.1 → 90.3 µs/包（**-10.6%**）；
      120B@20kpps 83.9 → 77.1 µs/包（**-8.1%**）；回包率 99.6–99.8% 不变。
    - P99 未单独统计（当前脚手架测的是 CPU 与收发计数），记为待补。
- 回退条件：多一次线程交接导致 P99 变差，则改走「读线程内 drain」（需阶段 6 非阻塞读）。

## 阶段 4 Swift 热路径去锁/去分配（P1，可与 3 合并测）

- [x] 4.1 `bumpOutbound()` 主锁 → 复用写回队列自己的锁返回序号
  - 出向每包一次 PacketDispatcher 主锁已去掉；`state.json` 的
    `outboundPackets` 改读 `writeback` 累计值；删掉从未调用的 `bumpInbound`。
  - 提交 `2f897be`，SDPNE 构建通过。
- [x] 4.2 `kernelSource(for:)` 每包主锁 → 批次内一次提交
  - 入向 pump 的 `setKernelSource` / `setKernelSource6` 改为批次内累积、
    末尾一次主锁写；出向的 `kernelSource(for:)` 只剩「flow 表无该连接」
    时的偶发 fallback（ICMP、连接首包、重启后丢失映射），不再是每包成本。
  - 提交 `c332c88`；SDPNE 构建通过。
- [x] 4.3 `flowKey()` 每包 3 个字符串 → 结构化 key
  - `FlowKey{ObjectIdentifier, UInt8, UInt16, UInt32, UInt16}`（定长、零分配、
    哈希小整数）；engine 用 `ObjectIdentifier`，出向 handler 安装时算一次。
  - `fakeFlowNAT` 仍用 String key：它只在假 IP 路径上（不是所有流量），
    且键里含客户端 IP；当前不改，避免与 DNS 归因耦合。
  - 提交 `967ea21`；SDPNE 构建通过。**NE A/B 因宿主负载未测**（见执行记录）。"
- [x] 4.4 `SourceRewriter` 接受预解析地址，避免每包字符串解析
  - `rewrite(sourceAddress:)` / `rewrite(destinationAddress:)` / `parseAddress`
  - `WGEngine.tunnelSourceAddress` / `tunnelSourceV4` 从计算属性改为 apply()
    时缓存；`kernelSources` / `flowKernelSources` 改 `[String: UInt32]`
  - 自检新增 `hotpath` 微基准（String 版 vs UInt32 版逐字节等价断言）
  - 实测：destination 改写 389.7 → 337.0 ns/包（inet_pton 本身 58ns/包），
    等价断言 PASS；WG options selftest PASS=15；SDPNE 构建通过
  - **⚠️ 这一项第一次落地时有回归，已修（`19ddefe`）**：UInt32 地址用了
    「首个八位组在高字节」，而 `IPPrefix` 用的是网络字节序值，小端机上互为
    字节交换 → 回程目的地址被写成 `9.0.66.10`，客户端收不到任何回包。
    基线同配置 recv=59900/60000，回归版本 recv=0/60000（服务端收发全正常，
    只有应用层收不到）。由 VM 内真实 NE 的 E2E 抓出；hotpath 的「String vs
    UInt32 等价」断言抓不到「两个版本一起错」，已补显式字节断言。
- 验收：每包 Swift 侧锁次数 0；小包 PPS 可测提升。
  - 锁未全去（4.1/4.2/4.3 未做）；微基准证明单函数成本下降，
    NE 内端到端收益待测。

## 阶段 5 Go 侧去锁（P2）

- [x] 5.1 `wgDeviceFor` 每包 `wgDeviceMu` → 原子发布只读快照
  —— `wgDeviceTable` + `atomic.Pointer`，发布只在 start/stop/创建/释放时。
- [x] 5.2 保留 `closed` 语义：拿到已关闭设备返回明确错误
  —— 热路径读快照后仍走 `closed` 检查；句柄不存在返回 nil/明确错误，
  不再在读路径上隐式建默认设备（创建收敛到 `WgStartOn` 的 `wgGetDevice`）。
- [x] 5.3 三组测：单 handle 单向 / 单 handle 双向 / 多 handle 并发
  - 新增 `tsbridge/wgdevice_bench_test.go`（Go 基准）：
    - 入向投递：单 handle 346ns/包；8 handle 并行 336ns/包 —— 多节点
      不产生争用退化（每个 goroutine 打自己的 handle，4 核）。
    - 出向读：单包 217ns/次调用；批量 32 一次 3015ns/次调用。
    - 查表同形态对照：原子快照 3.0ns（并行 38ns）vs 旧式 mutex+map
      13.9ns（并行 79ns）——并行下约 2×，单线程约 4.6×。
  - 局限：宿主当时 load 200–400，绝对 ns 只作相对参考；「双向」用的是
    Go 层读/写入队基准，不是真实 WG 加解密 + NE；NE 内多节点并发仍未测，
    但没有证据表明还有全局串行点（race 测试 + 无锁快照）。
  - 代码保留：语义等价、`go test -race` 通过。
- 验收：多 handle 并发下改善；单 handle 无差异则如实记录「不是瓶颈」。

## 阶段 6 跨界与内存 TUN 批化（P3，只有前面不够才做）

- [x] 6.1 入方向 `WgDeliverInboundPacketsOn(handle, framedBlob)`，长度前缀打包
  - Go API + `WGEngine.deliverBatchPackets(_:)` 基准：单包 deliver
    2.20/1.87µs → 批量 64 时 1.36/0.31µs（64B）、2.91/2.22µs → 0.91/0.77µs
    （1200B）。
  - **生产 pump 已接线**（`c332c88`）：`TunnelEngine.supportsBatchedDeliver` /
    `deliverBatch`，pump 在一次 `readPackets` 回调内按引擎攒包、末尾各投一次；
    流式引擎保持逐包（domain/policy/rule 语义）。
  - NE 内端到端收益：**因宿主负载未测**，见执行记录。
- [x] 6.2 出方向 `WgReadOutboundPacketsOn(handle, max) → framedBlob`
  - 已接入生产读循环：`WGEngine.readOutboundBatch(max: 32)`，Go 侧语义是
    「阻塞等第一个包、之后非阻塞尽量多取」，**不凑批、不引入延迟**。
  - 切分用 `blob.subdata(in:)`（还有一次复制）；`bytesNoCopy` 版本需要
    保证底层 buffer 生命周期活到 `writePackets` 完成，当前不做。
- [x] 6.3 内存 TUN 批化：`BatchSize()>1`、`Read` 填多 buf、`Write` 批量
  - 已实现（`8b4b5ab`）：`BatchSize()=32`；`Read` 阻塞等第一个包、之后非阻塞
    填满已就绪的包；`Write` 本来就遍历多 buf。Go 单测（-race）覆盖批量读/写
    顺序与 BatchSize。
  - **验证中真抓到一个 bug**：批量 `Read` 先在 select 里取下个包再判
    `count<limit`，每个读满的批次把「已取出但没位置放」的包丢掉——表现正是
    udp-stream 66 包只回显 64–65 个（selftest 3/3 FAIL）。新增 Go 单测
    `TestWgPacketDeviceBatchReadNoLoss`（100 个带序号包循环读到取满，旧实现
    直接卡死）抓出并修复（`39f68d4`）。
  - 修复后空闲窗口（宿主 load 16）全量 selftest **3/3 全绿**（PASS=15 FAIL=0）。
  - 收益预期：只省 Go 核心与内存 TUN 之间的调用次数，不减少拷贝，
    因此低于 3.x/4.x 的优先级；NE A/B 一并待补。
- 验收：cgo 调用数/包数 < 1/8；小包 PPS 明显提升；零丢包。
  - 读方向已达 1/32；投递方向 API 可达 1/64，但生产未接线。
- 要求：6.1/6.2 与 6.3 分开测，否则分不清收益来源。

---

## 发现并修复的回归

| 版本 | 现象 | 根因 | 修复 |
|---|---|---|---|
| `d899a1a` → `19ddefe` | WG 隧道握手/收发都正常，服务端 60000 包全部解密回显，但客户端 `recv=0` | 回程 NAT 还原用了错误字节序的 UInt32 地址，目的地址写成 `9.0.66.10`，写回 utun 后无人认领 | 统一 `parseAddress` 为网络字节序表示；`replace` 内先 `UInt32(bigEndian:)` 归一化；hotpath 增加逐字节断言 |

教训：只在探针里比「新旧实现是否等价」抓不到两边一起错的类问题，必须对
**最终报文字节**做绝对断言，并在真实 NE 里验证回程。

## 不要做

- 定时器/固定间隔 flush 做批量（拿延迟换吞吐，与 P99 目标冲突）
- 先加深队列解决丢包（先把消费端批量化）
- 把官方 WireGuardKit 当替代或「性能上限」（少了分类和桥接，Go fork 也不同）
- 用 Speedtest 差值归因给内存 TUN
- 一轮改多个变量再对比

## 回归门槛（每个阶段结束都跑）

- [x] `./scripts/run-wireguard-options-selftest.sh` 全绿
  - 修复批量 Read 泄漏后，无负载窗口连跑 3 轮均 `PASS=15 FAIL=0`
    （`scripts/wg-vm-ab/run_full_validation.sh` 自动执行并归档日志）。
- [x] `WGWireguardSelfTest bench` 大包/小包各一组，结果存档
  - 本机回环基线：64B×20000 42.5k pps / deliver 1.88µs；1200B×5000 41.1k /
    2.36µs（`build/wg-bench/result.json`）。批量投递(batch=64)：deliver
    0.29–1.0µs/包。批量=64 时突发会丢包（服务端 UDP 缓冲），已注明只做边缘成本对比。
- [x] 单节点、多节点、双向满载、stop/start、断网重连
  - 单节点 + 双向满载：VM A/B 10k pps × 1200B（UDP 回显双向，NE ~90% CPU）。
  - 多节点：`run_multinode.sh` 两 WG 引擎同时在线，A(10.66/24) 8964/9000、
    B(10.67/24) 8924/9000，NE 183µs/包（高负载窗口）。
  - stop/start 与 App 重启：`run_reconnect.sh` PASS（Connected 1s/0s，
    回显 5959/6000、5970/6000）。
  - 对端断连恢复：kill 回显服务端后 recv=0/2000；重启后第 4 次尝试恢复
    990/1000。
  - **未覆盖**：真实物理网卡切换/断网（VM 免密 sudo 不可用，且断网会切断
    测试机 SSH），已写进脚本 note。
- [x] 连续 10 分钟压测，线程数与内存不漂移
  - `run_soak.sh` 2k pps ×10min：发包 1,200,000、回显 1,198,523（99.88%），
    RTT p50 13.2ms / p99 39.9ms；NE RSS 前 2 分钟预热 75→111MB 后进入平台期，
    稳态 8 分钟只 +4.5MB，线程数 19–23 稳定（判据已改为跳过预热窗口）。

---

## 执行记录

> 每完成一项在这里追加一行：日期、项号、结果证据（命令 + 关键数字）、
> 未完成项写清具体限制。

| 日期 | 项 | 结果 | 证据 |
|---|---|---|---|
| 2026-11-20 | — | 清单建立 | 本文件 |
| 2026-11-20 | 0.1 | 功能基线全绿 | `build/wg-perf/baseline-selftest.log`：PASS=15 FAIL=0 |
| 2026-11-20 | 1.1–1.4 | per-device 计数 + `WgStatsOn` + writePackets 失败计数 + 周期日志 | 提交 `e187239`；探针打印 stats 行 |
| 2026-11-20 | 2.1–2.3 | 核查关闭路径（原假设证伪）+ 修热重启重复消费者 | 提交 `22aba0b`；hot 20 轮：峰值 2→1，nil 19→0 |
| 2026-11-20 | 0.2–0.4 | 增加 bench 模式 + `scripts/run-wg-bench.sh`，记录基线 | 见上方基线表；`build/wg-bench/result.json` |
| 2026-11-20 | 5.1–5.3 | 设备表无锁快照 + 并发测试 | `cd90e82`；`go test -race` 通过；单 handle deliver 无可测差异 |
| 2026-11-20 | 6.1 | 批量投递 API + 引擎接口 + 基准开关（生产未接线） | `cd90e82` / `710d7f3`；deliver 2.2µs → 0.3–1.4µs（batch=64） |
| 2026-11-20 | 6.2 | 出向批量读接入生产读循环 | `710d7f3`；WG options selftest PASS=15/FAIL=0 |
| 2026-11-20 | 3.1–3.3 | 写回合并 `FlowWriteback`（去逐包 dispatch、单次≤64） | `e4a46b2`；SDPNE 构建通过；合并比/P99 待 NE 实测 |
| 2026-11-20 | 3.4 / 4.1–4.3 / 6.3 | 未完成 | 原因见各条 |
| 2026-11-20 | 4.4 | 预解析地址改写 + 隧道地址缓存 | `d899a1a`；389.7→337.0 ns/包，等价断言 PASS，selftest 15/15 |
| 2026-11-20 | 4.1 | 出向序号复用写回锁，去掉每包主锁 | `2f897be`，SDPNE 构建通过 |
| 2026-11-20 | 3.1–3.3 | NE 内实测：合并比生效 + CPU/包 -11% | `scripts/wg-vm-ab/`；VM 3 次 A/B，见上方数字 |
| 2026-11-20 | 4.4 | 修字节序回归 + 显式字节断言 | `19ddefe`；VM E2E recv 恢复到 59900/60000 |
| 2026-11-20 | 4.2 / 4.3 | 未完成 | 需要结构化 key + 无锁快照，属一次成体系改动，见条目 |
