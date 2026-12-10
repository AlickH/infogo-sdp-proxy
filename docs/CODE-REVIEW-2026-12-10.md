# 代码审查报告（2026-12-10）

范围：`macapp/`（主 App，52 文件）、`ne/`（Network Extension，206 Swift 文件，含 20+ 协议实现）、
根目录 Go CLI、`tsbridge/`（Go module）、`helper/`、`Packages/FlameShared`、`project.yml`、`scripts/`（176 个脚本）、
`Tools/`（211 个自测文件）。基线：`HEAD 689e027`（`fix/proxy-lifecycle-crash` 分支）。

方法：静态审查 + 关键路径精读 + `go vet` 基线（两处模块在 `GOFLAGS=-mod=mod` 下均干净通过；
不带该参数时的失败见 P1-1）。未跑 Xcode 全量构建，未改任何功能/外观。本报告只列有代码证据的条目，
并标注置信度；文中行号以基线 HEAD 为准。

已确认做得好的（不要重复优化）：`FlowWriteback` 批量写回（64 包/次、双缓冲复用）、
`RuleList` 域名块哈希索引段、DNS 响应缓存 + singleflight + serve-stale、Fake-IP O(1) LRU、
`NEStateStore` 指纹 + 目录事件观察、`diagTimer` 单定时器合并（状态 5s 写一次）、
`ProxyStreamRelay` 64KiB 分片 + 有界背压、UI 轮询按观察者引用计数启停、
`ExternalController` 非回环强制 secret、`SharedStore` 对 config/secrets/state 做 0600。
全仓 TODO/FIXME 基本为零，强解包密度低。

---

## P0 — 必须处理（安全）

### P0-1. git 跟踪了一个 UserDefaults 转储文件，内含真实凭据

- 证据：`sdp.merged.localProxies`（12KB，仓库根目录）是 `plutil` 可解析的 UserDefaults plist，
  含窗口布局、`profile.localRules`、SDP 网关与企业路由，以及 **`token`（32 位十六进制，已脱敏）**
  和 **`privateKey`（44 字符 base64）各出现两处**。同类杂文件还有被跟踪的 `.gitignore.tmp`
  （内容仅一行 `build/profiles/`）。
- 影响：token 与 WireGuard 私钥已进入版本历史，任何拿到仓库的人都可读。即使将来删文件，
  历史记录里仍在。
- 建议（不改变任何功能）：
  1. **先轮换凭据**：作废该 token（重新扫码登录）、更换对应 WG 节点密钥对——删文件不能替代轮换；
  2. 用 `git filter-repo` 从全部历史清除该文件（及 `.gitignore.tmp`），远程仓库强推后通知协作者重新 clone；
  3. `.gitignore` 增加 `/*.localProxies`、`*.plist` 转储类模式（注意不要误伤 `exportOptions.plist`，
     用根目录锚定）；今后导出默认域请落到仓库外。
- 置信度：高（已实际解析文件内容核实；凭据值不在本报告中复述）。

---

## P1 — 高价值（构建/复现性 + 性能）

### P1-1. `Vendor/` 目录名与 Go 的 `vendor/` 在大小写不敏感文件系统上冲突，裸 `go build` 必失败

- 证据：在仓库根目录执行 `go build ./...` / `go vet ./...`（macOS 默认 APFS 大小写不敏感）直接报
  `inconsistent vendoring ... not marked as explicit in vendor/modules.txt`。
  Go 把根目录下大小写折叠后的 `Vendor/` 当作 vender 目录，却找不到 `modules.txt`（它不存在，
  因为 `Vendor/` 里装的是静态库而非 Go 依赖）。20+ 个脚本靠 `GOFLAGS=-mod=mod` 绕过，
  README 的裸构建命令在主开发机上不可复现（Linux 大小写敏感 FS 不受影响）。
- 影响：README 命令失效；每个新脚本都要记得加 `-mod=mod`，漏加即构建失败；排查成本高。
- 建议：根治是改名并消除大小写歧义，如 `Vendor/` → `deps/`（`third_party/` 已存在且装 hev 库，
  可评估合并）。成本：`project.yml` 71 处引用 + 73 个脚本文件引用 `Vendor/`，需全量替换并跑通
  `scripts/build-xcode.sh` 与 `scripts/build-tsbridge.sh` 回归；属机械改动，可在独立分支完成。
  过渡期至少在 README 的 Go 构建命令处注明 `GOFLAGS=-mod=mod`。
- 置信度：高（已复现报错；且 `GOFLAGS=-mod=mod go vet ./...` 对根目录与 `tsbridge/` 均通过）。

### P1-2. Release 构建对 NE 使用 `-Osize -disable-cmo`，主动关闭了整模块优化

- 证据：`project.yml:612-613`（FlameNE target）与 `project.yml:165-166`（主 App）：
  `SWIFT_OPTIMIZATION_LEVEL: "-Osize"` + `OTHER_SWIFT_FLAGS: -disable-cmo`。
- 影响：NE 是吞吐热路径（206 文件单模块）。`-Osize` 为体积让路速度，`-disable-cmo`
  （关闭 whole-module optimization）使跨文件内联失效：`PacketDispatcher+Pump`、
  `IPv6Prefix`/`IPPrefix` 解析、`RuleEngine.Match.matches` 这类小函数跨文件调用无法被内联到热循环。
  这类惩罚通常在个位数到两位数百分比，且恰好落在每包路径上。
- 建议：仅对 FlameNE 的 Release 改为 `-O` 且去掉 `-disable-cmo`，先 A/B 后合并：
  用现成基准 `scripts/run-wg-bench.sh`、`Tools/RelayBench` 及日常流量对比优化前后吞吐/延迟，
  同时核对 appex 体积增量与 NE 内存占用（56MB 级 RSS 增长可接受，MB 级体积增长无碍）。主 App 可保持 `-Osize`。
- 置信度：高（设置与影响机制确凿）；收益量级需实测（中）。

### P1-3. 24MB 无引用二进制 `tsbridge/snellts` 入库

- 证据：`tsbridge/snellts` 24,152KB（`ar archive` 静态库），`git grep snellts` 全仓零引用，
  `scripts/` 无对应构建脚本，现有 snell 自测脚本也未使用该路径。
- 影响：每次 clone 都携带 24MB 死字节；且它掩盖了「snell 静态库的权威来源到底是什么」的问题——
  若某天构建真的开始链接它，来源不明更危险。
- 建议：确认 `scripts/build-snell-*.sh` 与 `scripts/build-tsbridge.sh` 的产物路径后 `git rm` 该文件；
  若它本应由构建生成，加进 `.gitignore`；若它被某条未跟踪脚本依赖，先把生成流程写成脚本再删。
- 置信度：高（全仓零引用已核实）。

---

## P2 — 性能与正确性（不改变功能/外观即可改）

### P2-1. IPv6 流固定（pinned flow）每包构造两个格式化字符串做字典键

- 证据：`ne/Merged/Core/PacketDispatcher.swift:1275-1284` 的 `flowKey6` 对源/目的 IPv6 各调用
  `IPv6Prefix.string(...)` 格式化成字符串，再以字符串键查 `pinnedFlows` 字典；
  而 IPv4 路径早已用零分配的 `PinnedKey4`（同文件 `:29`，UInt32 元组结构体）+ `pinnedOutbound4`。
  IPv6 路径在每个包上白付两次字符串格式化与字符串哈希。
- 建议：镜像 IPv4 做法，定义 `PinnedKey6 { srcHi, srcLo, dstHi, dstLo: UInt64, srcPort, dstPort: UInt16, proto: UInt8 }`，
  `flowKey6` 直接从 16 字节地址组装整数键。IPv6 与 IPv4 流量占比接近时收益最明显
  （Happy Eyeballs 下双栈站点的 v6 包不少）。
- 置信度：高（成本确凿）；量级中。

### P2-2. 插件流缓冲普遍用 `Data` 切片复制，WebSocket 路径最坏为 O(n²)

- 证据：`ne/Proxy/` 内 `Data(buf[a..<b])` 式切片复制共 50 处（SS/Snell/AnyTLS/VMess/Sudoku 等）；
  `ne/Proxy/Core/WebSocket.swift:648,669` 每推进一步就把剩余缓冲整段拷成新 `Data`
  （`Data(raw[(raw.startIndex + rawOffset)...])`），长消息分片越多拷贝越大；
  Shadowsocks 同类模式见 `ShadowsocksDialer.swift:1072`。仓库内的正确范式已存在：
  `SingMux` 用 `[UInt8]` + 读偏移（`rxOffset`）管理缓冲，不复制余量。
- 建议：把 WebSocket 入站、SS 入站等逐帧流改成「字节数组 + head offset + 低水位压缩」，
  对外仍产出 `Data` 切片（切片本身在出队时拷一次即可）。纯缓冲管理变更，不动线协议与时序。
- 置信度：高（模式确凿）；量级随消息长度/分片数变化，中。

### P2-3. 数据面多处 `fatalError`：单连接故障会杀死整个 NE 进程

- 证据：`ne/Proxy/SwiftQUIC/QUICPacket.swift:322,362,390,395,413`（AEAD seal 失败/头保护包太短）、
  `QUICConnection.swift:3705,3710`、`ne/Proxy/Mieru/MieruDialer.swift:121`（XChaCha seal）、
  `ne/Proxy/Snell/SnellDialer.swift:142`（`SecRandomCopyBytes` 失败）。
- 影响：这些多在发送路径上，由内部不变量触发（概率低），但一旦触发是整个扩展进程崩溃——
  全部连接断开、隧道重启，与「丢弃一个包/断开一条连接」不可同日而语。对端可达的解密失败路径
  恰恰是走 `throw` 的，发送路径的 `fatalError` 是不一致的防御等级。
- 建议：发送路径改为返回 `nil` 并由调用方丢弃该包/关闭该连接（与解密路径语义对齐）；
  QUIC 封包函数改为 `throws QUICError` 或返回可空。行为变化仅限于「原本会崩溃」的情况，
  正常路径输出逐字节不变。
- 置信度：高（影响面确凿）；触发概率低。

### P2-4. 并发债务：405 处 `@unchecked Sendable` + 106 处 `nonisolated(unsafe)`，且严格并发检查被关到 minimal

- 证据：`project.yml:30` `SWIFT_STRICT_CONCURRENCY: minimal`；全仓 `@unchecked Sendable` 405 处、
  `nonisolated(unsafe)` 106 处（`grep` 计数，含 `macapp/ne/helper`）。
- 影响：这不是性能问题而是正确性风险——Swift 6 的数据竞争检查被整体绕过，
  跨队列共享状态（如 `Diag` 的全局、连接池、belts）只能靠人工审查。NE 进程内的数据竞争表现为
  偶发崩溃或连接状态错乱，极难复现。
- 建议：按 target 分阶段开启：在独立分支将 FlameNE 切到 `complete`，逐文件收敛（先 `Merged/` 核心，
  再逐协议）；收敛不了的个案保留标注并写清锁/队列约束。成本不低，但这是该代码量下
  剩余风险的最大来源，值得排期。
- 置信度：高（计数确凿）；实际发生率未知。

### P2-5. 自测脚本各自全量重编 Swift 子集，开发回路慢

- 证据：`scripts/` 共 176 个脚本、`Tools/` 211 个文件；典型脚本（如 `run-wg-bench.sh`）
  每次运行都以 `swiftc -O` 重新编译数十个 `ne/` 生产文件，只有少数脚本提供 `*_SKIP_BUILD` 开关。
- 影响：改一行协议代码跑一遍自测要付全量编译成本；176 个入口之间没有共享编译缓存。
- 建议：抽一个公共编译缓存层——按源文件内容哈希缓存 `.o`/模块产物到 `build/selftest-cache/`，
  各脚本按哈希命中复用；或把高频自测改成「一个测试宿主二进制 + 参数分发」。
  只影响开发速度，不动被测行为。
- 置信度：高（脚本结构确凿）。

---

## P3 — 值得顺手处理

### P3-1. `Diag.log` 每次调用先把整条消息小写化再扫 14 个关键词（466 个调用点）

- 证据：`ne/Merged/Core/Diag.swift` 的 `inferredLevel(tag:message:)` 对每条日志执行
  `message.lowercased()` + 十余次 `contains`；默认最低级别是 `.verbose`，
  所以后续的级别门控几乎从不拦截——连接级日志（规则/rematch/拨号路径）每次都付这笔分配。
- 建议：热路径调用点改用显式级别的 `log(_ level:, _ tag:, _ message:)`；
  保留推断仅给无法标注的调用点。等价于把「猜级别」换成「写明级别」。
- 置信度：高；量级小。

### P3-2. 巨型文件：QUICConnection 5029 行、RequestsPane 4374 行、GatewayPane 3185 行、DnsProxy 2843 行

- 影响：评审与回归定位成本高；`Diag`、策略解析等横切逻辑容易在多个巨型文件间重复演化。
  不主张一次性大拆（风险大于收益），建议下次改动哪个文件就把其中一个独立职责
  （如 DnsProxy 的 FakeIPPool、RequestsPane 的行模型）拆出去。
- 置信度：高（行数确凿）；属可维护性而非性能。

### P3-3. 源码清单手工维护在 `project.yml`，新增文件静默漏编

- 证据：主 App 以显式文件清单纳入源文件（注释说明了刻意不用目录的原因）；
  本次核对 `macapp/**/*.swift` 与清单一致、NE 清单 226 条引用覆盖 206 文件——目前无漂移。
  但机制上新增源文件若忘记加行，构建不会报错，只是功能缺失。
- 建议：在 `scripts/build-xcode.sh` 前置一步完整性检查（磁盘文件集合 vs yml 清单 diff），
  漂移即失败。几行脚本的事。
- 置信度：高。

### P3-4. 本地状态清理（不入库，仅本机）

- `build/` 已 741MB（已被 `.gitignore` 覆盖）；`.agents/worktrees/` 73MB 且含两个已可剪枝的
  worktree（`/private/tmp/sdp-test`、`/private/tmp/squic-prof` 等 `git worktree list` 显示 prunable）。
  定期 `git worktree prune` 并在阶段结束后删除旧 DerivedData 副本即可。
- 置信度：高。

---

## 建议的落地顺序

1. **P0-1 凭据轮换 + 历史清除**（不可拖延，删文件之前先轮换）；
2. **P1-2 A/B 实测**（`run-wg-bench.sh` 对比 `-Osize -disable-cmo` 与 `-O`）——半天内能定论，
   若收益显著则单独成一个小提交；
3. **P1-3 删 `snellts`**（先确认构建来源，十分钟级）；
4. **P1-1 `Vendor/` 改名**（机械改动，单独分支，跑通 `build-xcode.sh` + `build-tsbridge.sh`）；
5. P2 按协议逐个推进（P2-1、P2-2 各自独立、可用现有自测脚本回归）；
6. P2-4（严格并发 complete 化）排为专项，按模块滚动。

以上条目都不改变产品功能与界面外观；P1-2 的体积变化与 P1-1 的路径变化是仅有的可见差异，
均需在提交说明中写明。
