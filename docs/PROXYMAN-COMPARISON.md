# Proxyman 功能对比与实现清单

> 对照基线：Proxyman 官网与文档（proxyman.com，访问于 2026-12-12）；本项目代码基线 `80b3a86`。
> 两者定位不同：Proxyman 为专职抓包调试工具，本项目为代理客户端附带 MITM 与抓包子系统（设计见 [MITM.md](MITM.md)）。差距清单按调试工作流价值排序，与产品定位无关的平台功能单列。

## 1. 对照结论

- 核心抓包链路已经对齐：MITM 解密、本项目下游 HTTP/2 终结与上游 h2 连接池、按域名签发证书、SSL Proxying 范围控制、Map Local、QuickJS 脚本、HAR 导出、复制 cURL、从流量复刻发送、会话全文搜索。
- HTTP/3 处理方式一致：两边均阻断 QUIC 使客户端回退 TCP（Proxyman Network Extension 拒绝 QUIC 连接后回落 HTTP/2 或 HTTP/1.1）；原生 QUIC 解码两边均未实现。
- 忽略系统代理的应用抓取范围一致：Proxyman 的 Network Extension 透明代理与本项目 TUN 全局接管覆盖相同流量类别。
- 差距集中在调试工具链：交互式断点、WebSocket 帧检查、多维过滤、HAR 导入、Map Remote、GraphQL 匹配、弱网模拟、反向代理、Diff 对比，以及 MCP/CLI 与移动端配套。
- 本项目超出 Proxyman 的范围：TUN 原始包 pcapng 旁路抓取（双向接口、文件上限与目录清扫）、抓包数据面与 20+ 代理协议出站共用同一规则引擎、L3 隧道引擎进程内实现、抓包会话限额与脱敏落盘及保留期清理、WebSocket 升级透传完整性、正文改写后重编码。

## 2. 功能对照表

状态取值：`已实现`、`部分实现`、`未实现`。

| 功能 | Proxyman | 本项目 | 状态 |
|---|---|---|---|
| MITM 解密（HTTP/1.1） | 有 | 有（`ne/MITM/`） | 已实现 |
| MITM 解密（HTTP/2） | v26.0.0 起，含并发流视图与 trailers 检查 | 有下游终结与上游连接池；trailers 仅记入事务 notes，未独立展示 | 部分实现 |
| HTTP/3 | QUIC 阻断回退 TCP，无原生解码 | 解密名单阻断 QUIC 回退 TCP，无原生解码 | 已实现（同等限制） |
| SSL Proxying 范围 | 按域名启停，可从流量直接设置 | Host List 顺序匹配，可从请求页右键加入解密范围 | 已实现 |
| CA 生成、安装与信任引导 | 有 | NE 生成、主 App 引导安装、信任状态下发门控 | 已实现 |
| Map Local | 本地文件、状态码、头与正文编辑 | 本地文件、内联文本、Base64、TinyGIF，状态码与响应头可配 | 已实现 |
| Map Remote | 以远程内容响应 | 无 | 未实现 |
| 改写规则 | URL/头/正文重写，结构化规则编辑器 | 结构化编辑器加 JSON 双向映射：URL、请求头、响应头、请求体、响应体 | 已实现 |
| JavaScript 脚本 | 请求/响应脚本，片段库、Addons、共享状态 | QuickJS 请求/响应脚本（URL、方法、头、状态码、文本正文）；片段库与共享状态 API 未提供 | 部分实现 |
| 交互式断点 | 暂停请求/响应，编辑 URL、头、正文、状态码、原始报文，放行或中止 | 无（规则为预置式，运行中无交互暂停点） | 未实现 |
| 弱网模拟 | 预设配置加自定义带宽/延迟/丢包，按主机或全局 | 无 | 未实现 |
| 反向代理 | 本地端口转发远程主机，保留 Host 头 | 无（本地入口为正向代理） | 未实现 |
| WebSocket 检查 | 实时帧、发送/接收过滤、JSON/Tree/Hex/二进制/Protobuf 解码；Composer 内含 WS 客户端 | 仅记录升级握手，升级后透传，帧不解析；Composer 无 WS 客户端 | 未实现 |
| GraphQL 工具 | 按 operation name 匹配，作用于断点/Map/脚本 | 无 operation 维度处理 | 未实现 |
| Diff 对比 | 任意两请求/响应并排或统一 diff | 无（检视器为单流量详情） | 未实现 |
| 请求编排（Compose） | 新建、cURL 导入、历史复用、批量编辑、响应预览 | 新建发送、从流量复刻生成草稿、复制 cURL 导出；cURL 导入解析与历史列表未实现 | 部分实现 |
| 过滤器 | 最多 10 个过滤器 AND/OR 组合，维度含 URL/Host/Query/请求头/响应头/请求正文/响应正文/状态码/方法/协议/客户端/IP/GraphQL/颜色/注释/时长/正文大小；保存过滤器 | 落盘过滤为关键词、通配模式、方法、状态码、噪声域名隐藏；会话浏览另有全文搜索；保存过滤器与按头/协议/时长/大小维度未实现 | 部分实现 |
| 双面板视图 | Split View 双窗格独立过滤与检视 | 无 | 未实现 |
| 按应用归因 | 按 App/域名查看流量 | TUN 规则层已有进程名/路径反查（`HelperProcessLookup` 经 FlameHelper 按源端口取进程，仅 PROCESS 规则触发），MITM 事务未透传 | 部分实现 |
| HAR 导入 | 导入 HAR、Proxyman Log、Charles 文件 | 无（仅导出） | 未实现 |
| 导出格式 | Proxyman Log、HAR、CSV、Postman Collection | HAR | 部分实现 |
| MCP/AI 集成 | 内置 MCP 服务，供 AI 助手读取流量、创建规则、重发请求 | 独立 stdio MCP 桥接（`Tools/FlameMCP/` → `flame-mcp`）对接 `ExternalController` `/mitm/*` 与 `/pcap/*` 端点（Bearer 鉴权、敏感头脱敏、正文截断、12 个核心工具、tshark/纯 Swift pcap 摘要分析） | 已实现 |
| CLI 工具 | `proxyman-cli` 导入导出规则、开关工具与系统代理、导出日志、管理证书 | 无抓包 CLI | 未实现 |
| 移动端配套 | iOS/Android 真机与模拟器引导接入、模拟器零配置、自动脚本 | 无 companion 应用；局域网设备可手动指向本地代理并安装 CA，有设备发现列表 | 部分实现 |
| 命令面板 | ⌘⇧P 命令面板，可固定常用动作 | 无 | 未实现 |
| 团队共享 | Workspace 团队空间、日志共享、设置同步 | 无（仅 iCloud 配置文件同步） | 未实现（暂缓，见 3.5） |
| 检视器解码 | JSON/Tree/Hex/二进制/Protobuf 解码、语法高亮 | JSON/Form/文本/图片/Hex 模式，无 Protobuf/JWT/Tree 视图 | 部分实现 |
| pcap 原始包捕获 | 无 | TUN 双向 pcapng，8 MiB 写队列、256 MiB 文件上限、目录清扫 | 已实现（本项目独有） |
| 出站协议与分流 | 抓包目标为远程服务器 | 抓包数据面与 20+ 代理协议共用规则引擎，含进程内 L3 隧道引擎 | 已实现（本项目独有） |

## 3. 实现清单

工作量标注：`S` 单文件小改，`M` 跨 2–3 个模块，`L` 新增子系统或新目标。每项给出落点文件与验收标准，状态默认为未开始。

### 3.1 快速见效项（纯主 App 或局部改动，建议先行）

- [ ] **Diff 对比**
  - 目标：任选两条流量（可跨会话）对比请求与响应：并排模式按行 diff 头与正文，统一模式按文本 diff。
  - 落点：纯主 App 侧 `macapp/MITMInspectorView.swift` 新增对比模式，数据来自既有详情接口。
  - 验收：头增删改、正文差异在两模式下均正确标注；二进制显示摘要信息。
  - 工作量：`S`。

- [ ] **HTTP/2 trailers 独立展示**
  - 目标：请求与响应 trailers 在检视器独立分段展示，事务记录字段化（当前仅记 notes）。
  - 落点：`ne/MITM/HTTP2MITM.swift` trailers 回调写入事务字段；`macapp/MITMInspectorView.swift` 展示。
  - 验收：带 grpc-status trailers 的响应在检视器可见。
  - 工作量：`S`。

- [ ] **检视器解码增强（Protobuf/JWT/Tree）**
  - 目标：正文查看增加 JSON Tree 视图、JWT 三段解码（头/载荷 JSON、签名摘要）、Protobuf 通用 wire-format 树解码；判定只影响展示。
  - 落点：`macapp/MITMInspectorView.swift` 展示模式扩展；解码逻辑放 `ne/HTTP/HTTPBodyDecoder.swift` 与既有解压/格式化共用。
  - 验收：标准 JWT 可解出头与载荷；protobuf 样例可展开字段树；无法解码时回落 Hex 模式并提示。
  - 工作量：`M`。

- [ ] **Composer 增强（cURL 导入与发送历史）**
  - 目标：粘贴 cURL 命令解析为草稿；发送历史列表可复用并一键重发。WebSocket 客户端并入「WebSocket 帧检查」项验收。
  - 落点：`macapp/RequestComposerSheet.swift` 新增 cURL 解析（命令分词与参数映射）与历史存储。
  - 验收：常见 curl 示例导入后方法、URL、头、正文齐全；历史条目一键重发。
  - 工作量：`M`。

- [ ] **GraphQL operation 匹配**
  - 目标：从请求正文提取 GraphQL operation name（`application/json`、纯 `application/graphql`、批次数组），事务记录与过滤器、改写规则匹配可按 operation name 进行。
  - 落点：`ne/Capture/TransactionStore.swift` 事务补 `graphqlOperation` 字段（解析时机为请求正文就绪时）；`ne/Capture/CaptureFilter.swift` 增加维度；改写匹配在 `ne/Pipeline/RewriteConfig.swift`。
  - 验收：含 `operationName` 的请求在列表可按 operation 筛选；无 operation 的正文不误标。
  - 工作量：`S`。

### 3.2 调试核心

- [ ] **交互式断点**
  - 目标：命中规则的请求/响应在转发前挂起，界面编辑 URL、头、正文、状态码后放行发送；支持中止；单条断点超时自动放行并记 notes。
  - 落点：`ne/HTTP/HTTP1Engine.swift` 转发前挂点（请求脚本之后、拨号之前；响应头到达后、回写客户端之前）；等待通道为 App 请求、NE 响应模型（`sendProviderMessage`），NE 无主动推送通道，实现采用 App 轮询 pending 队列回传决策（复用 `mitm-transactions` sinceRevision 增量模式），或评估 NE→App 流式连接后二选一，默认轮询；NE 侧挂起队列带超时与心跳检测；编辑器在 `macapp/MITMInspectorView.swift` 新增断点详情面，规则配置在设置页 MITM 段。
  - 验收：断点命中后客户端与源站均处于等待状态；界面改写方法、URL、请求头与正文后源站收到改写值；中止时客户端连接关闭；主 App 退出或崩溃后 NE 在心跳超时内释放全部挂起连接，请求按原样转发；HTTP/2 下单条流挂起不阻塞同连接其他流；隧道停止时全部释放；超时自动放行并在事务 notes 标注。
  - 工作量：`L`。

- [ ] **WebSocket 帧检查**
  - 目标：升级握手后按帧记录方向、时间、payload 类型与内容；检视器支持帧列表、发送/接收过滤、文本/JSON/Hex 查看；记录受抓包开关与正文限额约束；Composer 增加 WebSocket 模式（建连、收发文本帧），发出流量进入同一记录。
  - 落点：`ne/HTTP/HTTP1Engine.swift` 升级后透传路径（101 分支）增加帧解析旁路；帧存储进 `ne/Capture/TransactionStore.swift` 预览结构；展示在 `macapp/MITMInspectorView.swift`；Composer 的 WS 发送在 `macapp/RequestComposerSheet.swift`。
  - 验收：文本帧与二进制帧在检视器逐帧可见且与客户端发送内容一致；抓包关闭时无帧保留；大帧截断标记生效；Composer WS 回显帧可见。
  - 工作量：`M`。

- [ ] **多维过滤组合与保存过滤器**
  - 目标：会话浏览与最近请求共用过滤表达式：维度含 URL、Host、Query、正文、请求头、响应头、状态码、方法、协议、时长、正文大小；支持通配与包含匹配；AND/OR 组合；过滤器可保存、命名、复用。
  - 落点：`ne/Capture/CaptureFilter.swift` 扩展维度并与 UI 共用判定；过滤表达式存储在 `macapp/Core/MITMSettings.swift` 同类 UserDefaults 模式；界面在 `macapp/CapturePane.swift` 与 `macapp/RequestsPane.swift`。
  - 验收：按响应头包含 token、按时长大于阈值、按正文大小区间可分别筛选；保存的过滤器重启后保留；磁盘会话落盘过滤与界面过滤口径一致。
  - 工作量：`M`。

- [ ] **HAR 导入**
  - 目标：打开外部 HAR 1.2 文件（Chrome、Charles、Proxyman 等来源），以只读会话形式浏览请求/响应、搜索与复制 cURL。
  - 落点：`ne/Capture/HARExport.swift` 同文件新增解析或新建 `HARImport.swift`；会话列表接入 `ne/Capture/CaptureReader.swift` 的会话模型；入口在 `macapp/CapturePane.swift`。
  - 验收：Chrome 导出的 HAR 可完整列出条目，请求头、响应头、正文、状态码展示无损；损坏文件跳过并提示，不拖垮列表。
  - 工作量：`M`。

- [ ] **Map Remote**
  - 目标：命中规则时以远程 URL 内容（或远程响应原样）充当响应，支持状态码与头覆盖；获取失败时记 notes 并回 502。
  - 落点：`ne/Pipeline/RewriteConfig.swift` 增加 `map-remote` 类型；`ne/HTTP/HTTP1Engine.swift` Map Local 分支旁新增远程获取路径（获取走当前进程出站拨号）。
  - 验收：远程内容变化后 mock 响应同步变化；远程不可达时回 502 且不透传真实请求。
  - 工作量：`M`。

### 3.3 数据面与工具链

- [ ] **弱网模拟**
  - 目标：按主机或全局生效的限速、延迟、丢包（TCP 先行，UDP 后行）；预设档位加自定义参数；实时可调、立即生效。作用范围为传输层全部流量（未解密 HTTPS、裸 TCP、UDP 均覆盖）；MITM 解密流经同一传输层同样受限。
  - 落点：传输层流装饰器（`ProxyStream` 包装，令牌桶加延迟队列）接入 `ne/Proxy/Core/NativeRelay.swift` 与 `ne/Proxy/Core/ProxyStreamRelay.swift` 的流建立点，UDP 走 `UDPFlow` 同一配置；`HTTP1Engine` 不在落点内（仅覆盖已解密 MITM 流量）；配置经 `ne-config.json` 下发，界面在设置页。
  - 验收：限速 100 KB/s 时未解密 HTTPS 大响应与 MITM 大响应的速率均受限且内容完整；延迟档位下 TTFB 增加量与设定一致；关闭后即时恢复。
  - 工作量：`M`。

- [ ] **反向代理**
  - 目标：本地端口监听明文 HTTP 入站并转发至指定远程主机，保留 Host 头，流量进入同一抓包/改写/脚本管线；多条目可独立启停。客户端以 `http://localhost:<port>` 直连，远程为 HTTPS 时由引擎以上游 TLS 连接；`https://localhost:<port>` 入站形态需 MITM 证书代签，列为后续。
  - 落点：新建明文入站监听器（`ne/Merged/Net/LocalProxyServer.swift` 同级），流直接喂 `HTTP1Engine`（scheme=http，上游工厂对远程目标跑 TLS 客户端并校验主机名）；入站无 TLS ClientHello，`MITMRuntime.decideInterception` 与 `MITMTLSServer` 不参与本路径；配置经 `ne-config.json` 下发。
  - 验收：客户端不做任何代理设置即可完成对远程 HTTPS 站点的请求并被抓包记录；源站收到的 Host 与请求一致；目标变更即时生效。
  - 工作量：`M`。

- [ ] **脚本片段库与共享状态**
  - 目标：脚本编辑器提供常用片段（改 UA、加签、剥头、状态码改写等）一键插入；提供跨请求共享的对象存储（同运行时内有效，带容量上限声明）。
  - 落点：`macapp/` 脚本编辑面新增片段列表（静态数据）；`ne/MITM/MITMScriptEngine.swift` 暴露共享存储对象读写并记 notes。
  - 验收：插入片段后脚本可直接运行；共享存储在连续两请求间可读到前值；容量超限时脚本报错并记日志。
  - 工作量：`S`。

### 3.4 平台与生态

- [x] **MCP 服务**
  - 目标：主 App 以 stdio 方式提供 MCP 服务，工具面含列出流量、读详情、按条件搜索、创建/开关改写与脚本规则；数据源为会话与事务快照接口。
  - 落点：主 App 新增 MCP 入口（独立 executable 或 App 内子命令模式），经既有 provider message 通道读 `MergedProvider` 事务接口。
  - 验收：MCP 客户端可列出最近流量、读取指定详情、新增一条头改写规则并生效。
  - 工作量：`L`。

- [ ] **命令行工具**
  - 目标：导出/导入 MITM 与改写规则、开关 MITM 与系统代理、导出 HAR、查询 CA 状态，退出码可被脚本判定。
  - 落点：新增 CLI target。约束：`Flame.app` 开启 App Sandbox，独立 CLI 进程无法读取主 App 沙盒内的 `UserDefaults`（`MITMSettings`）与 App Keychain 条目；数据面经 `ExternalController` HTTP API 或 App Group 共享文件（`SharedStore` 的 `ne-config.json`、`state.json`）读写；CA 导出等密钥操作经 App 进程完成，CLI 只做触发与状态查询。
  - 验收：CLI 开关 MITM 后界面状态与运行行为同步变化；规则经 App 进程导入后生效；未授权来源调用控制 API 时被拒绝。
  - 工作量：`M`。

- [ ] **按应用归因**
  - 目标：流量列表按发起应用分组展示，MITM 事务显示来源进程。进程反查通道已经存在：`HelperProcessLookup`（`ne/Merged/Net/RequestLog.swift`）经 FlameHelper 按源端口取进程名与路径，`PacketDispatcher+Pump` 与本地代理路由已在 PROCESS 规则开启时使用。
  - 落点：复用既有反查，把 `ProcessInfo` 从规则上下文透传至连接 hint 与 `MITMInterceptor.Context`，落入 `HTTPTransaction` 并在最近请求与检视器展示；触发条件由「仅 PROCESS 规则」扩展为「MITM 开启或归因展示开启」；反查保持连接级一次并异步化，避免阻塞数据面泵（既有同步反查调用一并处理）。
  - 验收：浏览器、终端工具发起的 MITM 事务显示正确进程名与路径；PROCESS 规则命中结果不变；反查失败时字段为空且不阻塞连接。
  - 工作量：`S`–`M`。

- [ ] **移动设备接入引导**
  - 目标：设置页生成局域网接入二维码（代理地址加 CA 安装地址），真机扫码完成代理与证书配置；模拟器场景提供一键脚本。
  - 落点：`macapp/SettingsPane.swift` MITM 段新增接入引导面；局域网监听现状见 `LocalProxyServer` 的 `mitmExternal` 开关。
  - 验收：同局域网真机扫码后 HTTPS 请求进入抓包列表；证书信任状态在引导页实时刷新。
  - 工作量：`M`。

- [ ] **双面板视图与命令面板**
  - 目标：Split View 两窗格独立过滤、独立选中、共用底层捕获；⌘⇧P 命令面板可检索全部动作与流量并直达。
  - 落点：纯主 App 侧 `macapp/MainWindow.swift` 布局与动作注册表改造。
  - 验收：两窗格过滤互不影响；命令面板键盘路径可达开关 MITM、跳会话、导出 HAR。
  - 工作量：`M`。

## 3.5 暂缓项

- **团队共享**：会话加密分享与团队空间同步暂缓（2026-12-12 决定）。本地文件交换以 HAR 导出/导入（3.2）覆盖，口令加密待实际共享需求出现后单独立项。

## 4. 已对齐项复核清单

以下条目在 `80b3a86` 基线已实现，后续改动需保持：

- [x] MITM 按 Host List 解密，非法条目 fail-closed，CA 未信任时不激活。
- [x] HTTP/2 下游终结与上游连接池，上游协议协商失败回落 HTTP/1.1。
- [x] QUIC 按名单阻断回落 TCP，ECH 经 DNS 剥离。
- [x] Map Local（文件/内联/Base64/TinyGIF）不建上游连接。
- [x] URL/UA 规则请求级出口覆盖与 REJECT，改写不可达时配置期提示。
- [x] QuickJS 请求/响应脚本，失败整表丢弃并记日志。
- [x] 抓包会话限额（时间/条数/字节含正文）、头脱敏、保留期清理、崩溃 meta 收尾。
- [x] HAR 1.2 导出（含脱敏痕迹、截断标记、二进制正文编码）。
- [x] pcapng 双向抓取与文件治理。
- [x] TUN、lwip-direct、HTTP CONNECT、SOCKS5 四入口共用同一 MITM 运行时。
