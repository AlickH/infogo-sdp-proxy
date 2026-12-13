# Flame MCP 服务实现设计文档

> 对应清单项：[PROXYMAN-COMPARISON.md](PROXYMAN-COMPARISON.md) §3.4「MCP 服务」
> 适用分支：`fix/proxy-lifecycle-crash`
> 定位：为 AI 助手（Gemini / GemBridge MCP Hub / Claude Desktop / Cursor / Codex 等）提供标准 **MCP (Model Context Protocol)** 接口，直接读取并分析 Flame 的 **L7 流量抓包（MITM / HTTP Capture）**、**L3 原始数据包（`.pcap`）** 及代理运行状态，并支持安全受控地管理改写与脚本规则。

---

## 1. 背景与设计目标

Flame 已经具备完整的数据面与抓取能力：

- **L7 应用层（MITM / HTTP Capture）**：`ne/MITM/MITMRuntime.swift`、`ne/Capture/TransactionStore.swift`（内存最近 1000 条事务与 200 条预览缓存）、`ne/Capture/CaptureSession.swift` / `CaptureReader.swift`（落盘会话、头与正文存储、敏感头脱敏）。
- **L3 网络层（原始数据包）**：`ne/Capture/PcapRecorder.swift`（标准 libpcap 2.4 / `LINKTYPE_RAW` 双向旁路录制，带 8 MiB 写队列、文件体积/时长上限与目录清扫）。
- **外部控制面基础**：`ne/Merged/Net/ExternalController.swift`（Clash/mihomo 兼容 HTTP/1.1 + WebSocket 本地回环服务，已具备 `ExternalControllerBackend` 协议抽象、Bearer 鉴权、`ExternalControllerSettings` 非回环无 secret 强制回退策略，以及纯逻辑单测 `Tools/ExternalControllerSelfTest.swift`）。

本设计的目标是**复用现有 `ExternalController` 控制面**，以最小侵入方式补齐 `/mitm/*` 与 `/pcap/*` 端点，并在其上构建独立的轻量 **stdio MCP 桥接可执行文件（`flame-mcp`）**，做到：

1. **只读诊断优先**：AI 可一键查询代理状态、最近 HTTP 事务、落盘会话、单条请求/响应头与正文，以及按域名/状态码/方法/关键词搜索。
2. **闭环抓包控制**：AI 可按需启动/停止 L7 流量捕获或 L3 `.pcap` 录制（强制带自动停止上限），并自动分析 `.pcap` 中的 DNS 超时、TCP 重传、RST 与 TLS 握手异常。
3. **规则热编排**：AI 可查看、新增、启停、删除改写规则（Rewrite）与 QuickJS 脚本规则并即时热生效。
4. **严格遵守沙盒与安全边界**：不破坏 `Flame.app` / `FlameNE.appex` 的 App Sandbox，不暴露无鉴权远程控制面，默认保护敏感凭证不泄露进模型上下文。

---

## 2. 整体架构与系统约束

```text
┌───────────────────────────┐
│  AI / MCP Client          │  (GemBridge MCP Hub / Claude / Cursor / Codex)
└─────────────┬─────────────┘
              │ JSON-RPC 2.0 over stdio
┌─────────────▼─────────────┐
│  flame-mcp (独立 CLI 二进制)│  Tools/FlameMCP/
│  - MCP 协议路由             │  - 调本地 HTTP API (/mitm/*, /pcap/*, /configs, /connections)
│  - pcap 摘要分析 (tshark)   │  - 只读读取 .pcap 文件做统计摘要
└─────────────┬─────────────┘
              │ HTTP/1.1 (127.0.0.1 + Authorization: Bearer <secret>)
┌─────────────▼─────────────┐
│  FlameNE.appex            │
│  ExternalControllerRouter │  ne/Merged/Net/ExternalController.swift
│  └── MergedProvider       │  ne/Merged/Core/MergedProvider.swift
│      ├── MITMRuntime      │  ne/MITM/MITMRuntime.swift (TransactionStore / CaptureRecorder / Rewrite)
│      ├── CaptureReader    │  ne/Capture/CaptureReader.swift (App Group/mitm-capture)
│      └── PcapRecorder     │  ne/Capture/PcapRecorder.swift (App Group/pcap-capture)
└───────────────────────────┘
```

### 为什么采用「独立 stdio 桥接 + `ExternalController`」

1. **macOS Entitlement 限制**：`NETunnelProviderSession.sendProviderMessage` 依赖宿主 App Bundle 身份与 Network Extension entitlement，独立命令行可执行文件无法直连 NE IPC。
2. **GUI App 生命周期与沙盒限制**：直接给 `Flame.app` 加 `--mcp` 子命令跑 stdio，容易受 App Sandbox、LSUIElement/单实例激活逻辑和主窗口退出影响。
3. **与 CLI 共享控制面**：把 `/mitm/*` 和 `/pcap/*` 建在 `ExternalController` 上，后续 `flame-cli`、脚本自动化与 `flame-mcp` 共用同一套 HTTP API 与 Bearer 鉴权，避免维护两套协议。

---

## 3. 安全与防护边界（强约束）

1. **鉴权与监听地址**：
   - 复用 `ExternalControllerRouter.isAuthorized(_:)`：配置了 `secret` 时，所有 `/mitm/*` 与 `/pcap/*` 请求必须携带 `Authorization: Bearer <secret>`，否则返回 `401 Unauthorized`。
   - **额外加固**：对于写操作（`POST` / `PATCH` / `DELETE` 到 `/mitm/*` 或 `/pcap/*`），即使 `ExternalController` 处于非回环监听，也必须确保 `secret` 非空（已在 `ExternalControllerSettings.parse` 强制保证）；建议对 `/mitm/*` 与 `/pcap/*` 写接口默认仅允许回环来源（或显式配置开启远程控制）。
2. **敏感 Header 默认脱敏**：
   - 事务与会话详情接口默认返回脱敏后的请求/响应头（沿用 `TransactionStore` / `HeaderStore` 的 `redactedNames` 机制，覆盖 `Authorization`、`Cookie`、`Set-Cookie`、`Proxy-Authorization`、`X-API-Key` 等）。
   - 不在默认响应中暴露明文凭证；仅在服务端配置允许且请求显式传 `include_sensitive=true` 时才可放开（Phase 1 默认禁止）。
3. **正文大小与上下文保护**：
   - HTTP API 单条详情默认截断正文至 `64 KiB`（query `max_body_bytes` 上限 `256 KiB`），并附带 `originalSize`、`truncated`、`isText`、`contentType`、`contentEncoding`。
   - 文本类内容（JSON / XML / HTML / Form / Plain Text）优先复用 `HTTPBodyDecoder` 解压（gzip/deflate/br，4 MiB 炸弹保护）后返回 UTF-8 字符串；二进制内容默认只返回元信息 + 前 256 字节 Hex 预览，避免撑爆 AI 上下文。
4. **抓包强制自动停止上限**：
   - 通过 `/mitm/capture/start` 或 `/pcap/start` 启动录制时，强制夹紧上限：
     - HTTP 抓包：默认 `max_duration = 180s`、`max_bytes = 50 MiB`、`max_requests = 500`；硬上限 `600s` / `256 MiB` / `2000` 条。
     - PCAP 抓包：默认 `max_duration = 60s`、`max_bytes = 64 MiB`；硬上限沿用 `PcapRecorder`（最长 `300s` / `256 MiB`）。
5. **只读与写操作分级**：
   - MCP 工具声明准确的 `tool_annotations`（`readOnlyHint` / `destructiveHint` / `idempotentHint`），方便客户端对写规则/启停抓包做确认门控。

---

## 4. `ExternalController` HTTP API 扩展设计

在 `ne/Merged/Net/ExternalController.swift` 中扩展 `ExternalControllerBackend`（为新增方法提供默认返回 `nil` / 未启用实现，确保既有 Mock 与单测向后兼容），并在 `ExternalControllerRouter.handle(_:completion:)` 中挂载以下路由。

### 4.1 状态与 L7 内存事务

| Method | Path | 说明 | 关键参数 / 返回字段 |
|---|---|---|---|
| `GET` | `/mitm/status` | 获取 MITM、HTTP 抓包、PCAP 抓包总览状态 | 返回 `mitmEnabled`, `mitmActive`, `caTrusted`, `hostListCount`, `captureActive`, `captureSession`, `pcapActive`, `pcapFile`, `rewriteCount`, `scriptEnabled`, `issues` |
| `GET` | `/mitm/transactions` | 列出最近内存事务（来自 `TransactionStore`） | Query: `limit`（默认 50，最大 200）, `host`, `method`, `status`（如 `4xx`/`500`）, `search`（匹配 URL/host/notes）, `since_revision`；返回 `revision`, `total`, `items: [...]` |
| `GET` | `/mitm/transactions/:id` | 获取单条内存事务完整详情（头、trailers、正文） | Query: `max_body_bytes`（默认 65536）, `decode`（默认 `true`）；返回事务元数据 + `requestHeaders`, `responseHeaders`, `requestTrailers`, `responseTrailers`, `redactedNames`, `requestBody`, `responseBody` |

### 4.2 L7 落盘抓包会话（Capture Sessions）

| Method | Path | 说明 | 关键参数 / 返回字段 |
|---|---|---|---|
| `POST` | `/mitm/capture/start` | 启动一次新的 L7 磁盘抓包会话 | Body JSON（可选）: `max_duration`, `max_bytes`, `max_requests`；返回 `active`, `session`, `limits` |
| `POST` | `/mitm/capture/stop` | 停止当前 L7 磁盘抓包会话 | 返回 `active: false`, `session`, `requestCount`, `bytes` |
| `GET` | `/mitm/sessions` | 列出 App Group `mitm-capture/` 下的历史与活动会话 | 复用 `CaptureReader.listSessions`；返回 `sessions: [CaptureSessionSummary]` |
| `GET` | `/mitm/sessions/:name/records` | 列出/搜索指定会话内的请求记录 | Query: `limit`（默认 50，最大 200）, `offset`, `host`, `method`, `status`, `search`；返回 `total`, `items: [CaptureRecord]` |
| `GET` | `/mitm/sessions/:name/records/:seq` | 读取指定会话单条记录详情（头 + 正文） | Query: `max_body_bytes`, `decode`；返回 `record`, `headers`, `requestBody`, `responseBody` |

### 4.3 改写规则与脚本控制（热生效）

| Method | Path | 说明 | 关键参数 / 返回字段 |
|---|---|---|---|
| `GET` | `/mitm/rewrites` | 列出当前生效的改写规则 | 返回 `rules: [...]`（含 `id`, `name`, `enabled`, `match`, `action`, `reachable`） |
| `POST` | `/mitm/rewrites` | 新增一条改写规则并热重载 `MITMRuntime` | Body JSON：结构化改写规则（URL / 请求头 / 响应头 / 请求体 / 响应体）；校验合法性后写入配置并热重载，返回 `201` + 规则对象 |
| `PATCH` | `/mitm/rewrites/:id` | 开关或更新指定改写规则并热重载 | Body JSON：`enabled` 或更新字段；返回 `200` + 更新后规则 |
| `DELETE` | `/mitm/rewrites/:id` | 删除指定改写规则并热重载 | 返回 `204` |
| `GET` | `/mitm/scripts` | 读取当前 QuickJS 请求/响应脚本配置与状态 | 返回 `enabled`, `requestScript`, `responseScript`, `issues` |
| `PATCH` | `/mitm/scripts` | 更新/开关 QuickJS 请求或响应脚本并热重载 | Body JSON：`enabled`, `requestScript`, `responseScript`；返回 `200` + 校验结果与 `issues` |

> **配置同步说明**：`MergedProvider` 在修改 `rewrite` / `script` 后通过 `SharedStore.writeConfig(cfg)` + 重建 `MITMRuntime` 实现零断流热更新；同时写入版本号/标记供 `Flame.app` 在下次同步或聚焦时感知，避免主 App 旧缓存静默覆盖通过 MCP 写入的规则。

### 4.4 L3 原始数据包抓取（PCAP）

| Method | Path | 说明 | 关键参数 / 返回字段 |
|---|---|---|---|
| `GET` | `/pcap/status` | 查询当前 `PcapRecorder` 状态 | 返回 `PcapRecorder.Snapshot`（`active`, `file`, `packets`, `bytes`, `dropped`, `elapsed`, `maxBytes`, `maxDuration`, `stopReason`） |
| `POST` | `/pcap/start` | 启动 L3 原始包录制 | Body JSON（可选）: `max_duration`（默认 60s）, `max_bytes`（默认 64 MiB）；返回 `200` + 当前快照 |
| `POST` | `/pcap/stop` | 停止并刷盘当前 L3 录制 | 返回 `200` + `FinishResult`（`file`, `packets`, `bytes`, `dropped`, `duration`, `stopReason`） |
| `GET` | `/pcap/files` | 列出 `pcap-capture/` 目录下的 `.pcap` 文件 | 返回 `files: [{ name, path, bytes, modifiedAt }]` |

---

## 5. `flame-mcp` stdio 服务设计

### 5.1 协议与运行方式

- **落点**：`Tools/FlameMCP/`（独立 Swift 可执行文件目标，产物名 `flame-mcp`，仅依赖 `Foundation`，不链接 AppKit / SwiftUI / NetworkExtension）。
- **传输协议**：标准 MCP JSON-RPC 2.0 over **stdio**（按行分隔 JSON，日志只写 `stderr`，绝不污染 `stdout`）。
- **支持方法**：
  - `initialize`（协商协议版本 `2025-03-26` / `2024-11-05`，声明 `capabilities.tools`）
  - `notifications/initialized`
  - `ping`
  - `tools/list`
  - `tools/call`
- **连接发现优先级**：
  1. 命令行参数：`--api-url http://127.0.0.1:9090 --secret <token>`
  2. 环境变量：`FLAME_API_URL`、`FLAME_API_SECRET`
  3. 默认回退：`http://127.0.0.1:9090`（若连接失败，返回清晰的中文错误提示引导用户在 Flame 设置中开启外部控制 API）。

### 5.2 MCP Tool 清单（12 个核心工具）

| 工具名 | 只读/写 | 说明 | 底层实现 |
|---|---|---|---|
| `flame_status` | 只读 | 获取代理模式、连接数、MITM/HTTP 抓包/PCAP 抓包状态与诊断警告 | `GET /configs` + `GET /mitm/status` + `GET /pcap/status` |
| `flame_connections` | 只读 | 查看当前活跃连接与最近流量统计（排查实时连接/路由命中） | `GET /connections` |
| `flame_list_transactions` | 只读 | 列出或按 `host`/`method`/`status`/`search` 过滤内存最近 HTTP 事务 | `GET /mitm/transactions` |
| `flame_get_transaction` | 只读 | 读取单条 HTTP 事务的完整头、trailers 与解码后正文 | `GET /mitm/transactions/:id` |
| `flame_capture_control` | 写 | 启动或停止 L7 HTTP 磁盘抓包会话（支持 `action: start|stop` 与上限参数） | `POST /mitm/capture/start\|stop` |
| `flame_list_sessions` | 只读 | 列出落盘的 L7 抓包会话列表 | `GET /mitm/sessions` |
| `flame_search_session` | 只读 | 在指定落盘会话内搜索记录，或读取单条记录详情 | `GET /mitm/sessions/:name/records` / `:seq` |
| `flame_list_rewrites` | 只读 | 查看当前改写规则及可达性（是否在 MITM 名单内） | `GET /mitm/rewrites` |
| `flame_manage_rewrite` | 写 | 新增、开关或删除改写规则（`action: create|toggle|delete`） | `POST/PATCH/DELETE /mitm/rewrites` |
| `flame_manage_script` | 写 | 查看或更新/开关 QuickJS 请求与响应脚本 | `GET/PATCH /mitm/scripts` |
| `flame_pcap_control` | 写 | 启动、停止 L3 原始 `.pcap` 抓包或列出已录制的 `.pcap` 文件 | `POST /pcap/start\|stop`, `GET /pcap/files` |
| `flame_pcap_analyze` | 只读 | 对指定 `.pcap` 文件输出结构化网络排障摘要（总包数、协议分布、DNS 超时/失败、TCP 重传/RST、TLS SNI 与异常流 Top N） | 本机检测到 `tshark` 时调用只读 `tshark` 过滤统计；无 `tshark` 时使用纯 Swift `LINKTYPE_RAW` 解析器输出 IPv4/IPv6 + TCP/UDP/ICMP/DNS 基础统计 |

> **为什么把 `flame_pcap_analyze` 放在 `flame-mcp` 侧？**
> `FlameNE.appex` 运行在严格沙盒且有内存红线，不能在 NE 内拉起外部进程或解析大 `.pcap`；放在 `flame-mcp` 侧既能直接调用本机 `tshark`，也能在无 `tshark` 时零依赖回退纯 Swift 解析，只把紧凑的结构化 JSON 摘要返回给 AI。

---

## 6. 客户端接入示例

### Claude Desktop / Cursor / Codex / GemBridge MCP Hub

```json
{
  "mcpServers": {
    "flame": {
      "command": "/Applications/Flame.app/Contents/MacOS/flame-mcp",
      "args": [
        "--api-url", "http://127.0.0.1:9090",
        "--secret", "<你的 external-controller secret>"
      ]
    }
  }
}
```

开发阶段也可直接指向编译产物路径，并通过 `FLAME_API_URL` / `FLAME_API_SECRET` 注入，避免密钥出现在命令行参数中。

---

## 7. 分阶段实施计划与文件落点

### Phase 1：NE 外部控制面 `/mitm/*` 与 `/pcap/*` 端点（约 1 天）
- **修改**：
  - `ne/Merged/Net/ExternalController.swift`：扩展 `ExternalControllerBackend` 协议（带默认实现）与 `ExternalControllerRouter` 路由分发。
  - `ne/Merged/Core/MergedProvider.swift`：实现新增的 backend 方法，桥接 `mitmRuntime`、`CaptureReader`、`PcapRecorder` 与配置热重载。
- **测试**：
  - 扩展 `Tools/ExternalControllerSelfTest.swift`：覆盖鉴权拒绝（401）、`/mitm/status`、`/mitm/transactions` 过滤与详情脱敏、`/mitm/rewrites` 增删改热生效、`/pcap/start|stop|status`。

### Phase 2：`flame-mcp` 独立 stdio MCP 服务（约 1 天）
- **新增**：
  - `Tools/FlameMCP/main.swift`：stdio JSON-RPC 2.0 入口与循环。
  - `Tools/FlameMCP/MCPProtocol.swift`：MCP 请求/响应类型与工具注册表。
  - `Tools/FlameMCP/FlameAPIClient.swift`：本地回环 HTTP 客户端（带 Bearer 鉴权与超时）。
  - `Tools/FlameMCP/PcapAnalyzer.swift`：`tshark` 封装 + 纯 Swift `LINKTYPE_RAW` 回退统计。
  - `Tools/FlameMCPSelfTest.swift`：通过管道直接驱动 `flame-mcp` 验证 `initialize` → `tools/list` → `tools/call` 端到端闭环（对接 Mock HTTP Server，不依赖真实 VPN）。
- **构建**：
  - 在 `scripts/` 增加独立构建脚本（如 `scripts/build-flame-mcp.sh`），并在确认需要随 App 分发时再接入 `project.yml`（避免影响当前主 App 签名与公证流程）。

### Phase 3：文档与状态回写
- 更新 `docs/PROXYMAN-COMPARISON.md` §2 与 §3.4「MCP 服务」状态为已实现。
- 补充用户使用说明（如何在 Flame 设置中开启 `external-controller` 及接入 MCP 客户端）。

---

## 8. 验收标准

1. **鉴权安全**：配置 `secret` 后，未携带或携带错误 Bearer Token 访问任意 `/mitm/*`、`/pcap/*` 接口一律返回 `401`。
2. **L7 流量读取与脱敏**：通过 MCP `flame_list_transactions` 与 `flame_get_transaction` 可检索并读取最近请求/响应详情；`Authorization` / `Cookie` 默认处于脱敏状态，大正文按上限截断并带 `truncated: true`。
3. **规则热生效**：通过 MCP `flame_manage_rewrite` 新增一条响应头改写规则后，无需重启隧道即对后续命中请求生效，且 `flame_manage_rewrite(action: "delete")` 可干净撤销。
4. **L3 PCAP 闭环**：通过 MCP `flame_pcap_control` 启动录制并在几秒后停止，生成合法 `.pcap` 文件；`flame_pcap_analyze` 可输出包数、协议分布及 DNS/TCP 异常摘要（`tshark` 路径与纯 Swift 回退路径均通过自测）。
5. **自动化测试**：`ExternalControllerSelfTest` 与 `FlameMCPSelfTest` 全部通过；主 App `SDP` Release 编译无新增告警或沙盒破坏。
