import Foundation

/// MCP (Model Context Protocol) JSON-RPC 2.0 协议定义与 22 个核心工具注册表。
enum MCPProtocol {
    static let serverName = "flame-mcp"
    static let serverVersion = "1.1.0"
    static let supportedProtocolVersions = ["2025-03-26", "2024-11-05"]

    static func toolDefinitions() -> [[String: Any]] {
        [
            tool(
                name: "flame_status",
                description: "获取 Flame 代理模式、运行配置、MITM 状态、HTTP 抓包会话与 L3 PCAP 录制总览及诊断警告。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [:],
                required: []
            ),
            tool(
                name: "flame_connections",
                description: "查看当前活跃连接与实时上下行流量统计，用于排查路由命中与连接状态。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [:],
                required: []
            ),
            tool(
                name: "flame_list_transactions",
                description: "列出或按域名、方法、状态码、关键词过滤 Flame 内存中最近的 L7 HTTP/HTTPS 事务。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "limit": ["type": "integer", "description": "返回条数上限（默认 50，最大 200）。"],
                    "host": ["type": "string", "description": "按主机名子串过滤（不区分大小写）。"],
                    "method": ["type": "string", "description": "按 HTTP 方法精确过滤，如 GET、POST。"],
                    "status": ["type": "string", "description": "按状态码过滤，如 200、404、4xx、5xx 或 error。"],
                    "search": ["type": "string", "description": "按 URL、host、备注或 GraphQL operation 关键词过滤。"],
                    "since_revision": ["type": "integer", "description": "增量版本号；未变化时快速返回。"],
                ],
                required: []
            ),
            tool(
                name: "flame_get_transaction",
                description: "读取单条内存 HTTP 事务的完整脱敏请求/响应头、trailers 与解压/截断保护后的正文。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "id": ["type": "string", "description": "事务 UUID（来自 flame_list_transactions）。"],
                    "max_body_bytes": ["type": "integer", "description": "正文最大返回字节数（默认 65536，上限 262144）。"],
                    "decode": ["type": "boolean", "description": "是否自动反分块并解压 gzip/deflate/br（默认 true）。"],
                ],
                required: ["id"]
            ),
            tool(
                name: "flame_capture_control",
                description: "启动或停止 L7 HTTP 磁盘抓包会话（带强制时长/体积/条数上限保护）。",
                readOnly: false,
                destructive: false,
                idempotent: false,
                properties: [
                    "action": ["type": "string", "enum": ["start", "stop"], "description": "操作类型：start 或 stop。"],
                    "max_duration": ["type": "integer", "description": "最大录制时长（秒，默认 180，硬上限 600）。"],
                    "max_bytes": ["type": "integer", "description": "最大落盘字节数（默认 50 MiB，硬上限 256 MiB）。"],
                    "max_requests": ["type": "integer", "description": "最大记录条数（默认 500，硬上限 2000）。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_list_sessions",
                description: "列出 App Group mitm-capture 目录下的历史与活动 L7 磁盘抓包会话。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [:],
                required: []
            ),
            tool(
                name: "flame_search_session",
                description: "在指定 L7 落盘抓包会话内搜索请求记录，或传 seq 读取单条记录的脱敏头与正文详情。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "session": ["type": "string", "description": "会话名称（来自 flame_list_sessions）。"],
                    "seq": ["type": "integer", "description": "可选：指定记录序号，传入时返回该条完整详情。"],
                    "limit": ["type": "integer", "description": "列表分页上限（默认 50，最大 200）。"],
                    "offset": ["type": "integer", "description": "列表分页偏移量（默认 0）。"],
                    "host": ["type": "string", "description": "按 host 过滤。"],
                    "method": ["type": "string", "description": "按 HTTP 方法过滤。"],
                    "status": ["type": "string", "description": "按状态码过滤（如 4xx / 500 / error）。"],
                    "search": ["type": "string", "description": "按 URL/host/notes 关键词过滤。"],
                    "max_body_bytes": ["type": "integer", "description": "详情模式正文截断上限（默认 65536，上限 262144）。"],
                    "decode": ["type": "boolean", "description": "详情模式是否解码正文（默认 true）。"],
                ],
                required: ["session"]
            ),
            tool(
                name: "flame_list_rewrites",
                description: "查看当前配置的 MITM 改写规则及其可达性（对应 host 是否在 MITM 解密名单内）。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [:],
                required: []
            ),
            tool(
                name: "flame_manage_rewrite",
                description: "新增、开关/更新或删除 MITM 改写规则并即时热生效（无需重启隧道）。",
                readOnly: false,
                destructive: true,
                idempotent: false,
                properties: [
                    "action": ["type": "string", "enum": ["create", "toggle", "update", "delete"], "description": "操作类型：create、toggle、update 或 delete。"],
                    "id": ["type": "string", "description": "规则 ID（toggle/update/delete 必填；create 可选，缺省自动生成）。"],
                    "kind": ["type": "string", "enum": ["url", "header-request", "header-response", "body-request", "body-response", "map-local"], "description": "改写类型（create 必填）。"],
                    "match": ["type": "string", "description": "匹配完整 URL 的正则表达式（create 必填）。"],
                    "replace": ["type": "string", "description": "替换模板/头值（Name: Value，空值删除头）/inline: 内容（create 必填）。"],
                    "hosts": ["type": "array", "items": ["type": "string"], "description": "可选：限定生效的 host 列表。"],
                    "enabled": ["type": "boolean", "description": "是否启用（默认 true）。"],
                    "status_code": ["type": "integer", "description": "可选：map-local 自定义 HTTP 状态码。"],
                    "response_headers": ["type": "array", "items": ["type": "string"], "description": "可选：map-local 自定义响应头列表。"],
                    "comment": ["type": "string", "description": "可选：规则备注/名称。"],
                    "graphql_operations": ["type": "array", "items": ["type": "string"], "description": "可选：限定 GraphQL operation 名称列表。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_manage_script",
                description: "查看、更新或禁用 MITM QuickJS 请求/响应脚本并即时热重载。",
                readOnly: false,
                destructive: false,
                idempotent: true,
                properties: [
                    "action": ["type": "string", "enum": ["get", "update", "disable"], "description": "操作类型：get（读取）、update（更新并热生效）或 disable（清空禁用）。"],
                    "enabled": ["type": "boolean", "description": "是否启用脚本（传 false 时等价于 disable）。"],
                    "request_script": ["type": "string", "description": "QuickJS 请求阶段脚本源码。"],
                    "response_script": ["type": "string", "description": "QuickJS 响应阶段脚本源码。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_pcap_control",
                description: "启动/停止 L3 原始 .pcap 数据包录制、查询录制状态或列出已录制的 .pcap 文件。",
                readOnly: false,
                destructive: false,
                idempotent: false,
                properties: [
                    "action": ["type": "string", "enum": ["start", "stop", "status", "list"], "description": "操作类型：start、stop、status 或 list。"],
                    "max_duration": ["type": "integer", "description": "最大录制时长（秒，默认 60，硬上限 300）。"],
                    "max_bytes": ["type": "integer", "description": "最大文件体积（字节，默认 64 MiB，硬上限 256 MiB）。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_pcap_analyze",
                description: "只读分析指定 .pcap 文件，输出总包数、协议分布、DNS 失败/未响应、TCP 重传/RST、TLS SNI 与异常流 Top N 摘要（优先 tshark，无 tshark 时自动回退纯 Swift LINKTYPE_RAW 解析）。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "path": ["type": "string", "description": ".pcap 文件绝对路径（与 file 二选一）。"],
                    "file": ["type": "string", "description": ".pcap 文件名（自动通过 Flame /pcap/files 解析完整路径）。"],
                    "top_n": ["type": "integer", "description": "Top N 统计条目数（默认 10，最大 50）。"],
                    "force_swift": ["type": "boolean", "description": "可选：强制使用纯 Swift LINKTYPE_RAW 解析器（默认 false）。"],
                ],
                required: []
            ),
            tool(
                name: "flame_set_mode",
                description: "切换 Flame 代理运行模式（rule / global / direct），或修改 NE 运行时参数（log_level、takeover、fake_ip6）。",
                readOnly: false,
                destructive: false,
                idempotent: true,
                properties: [
                    "mode": ["type": "string", "enum": ["rule", "global", "direct"], "description": "代理模式：rule（规则）、global（全局）或 direct（直连）。"],
                    "log_level": ["type": "string", "enum": ["verbose", "info", "notify", "warning", "error"], "description": "可选：运行日志级别。"],
                    "takeover": ["type": "string", "enum": ["standard", "proxy-first", "full"], "description": "可选：流量接管模式。"],
                    "fake_ip6": ["type": "boolean", "description": "可选：是否启用 Fake-IPv6。"],
                ],
                required: []
            ),
            tool(
                name: "flame_proxies",
                description: "查看 Flame 所有策略组与代理节点状态（含当前选中节点与延迟历史），或按 name 查询单个策略组/节点。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "name": ["type": "string", "description": "可选：策略组或节点名称；留空返回全部。"],
                ],
                required: []
            ),
            tool(
                name: "flame_select_proxy",
                description: "切换指定策略组当前选中的出站节点或子策略组。",
                readOnly: false,
                destructive: false,
                idempotent: true,
                properties: [
                    "group": ["type": "string", "description": "策略组名称（如 Proxy、GLOBAL）。"],
                    "member": ["type": "string", "description": "要切换到的目标节点或子策略组名称。"],
                ],
                required: ["group", "member"]
            ),
            tool(
                name: "flame_test_delay",
                description: "对指定代理节点或策略组发起 HTTP 或 UDP 延迟测速，返回往返延迟（ms）。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "name": ["type": "string", "description": "节点或策略组名称。"],
                    "url": ["type": "string", "description": "可选：测速地址（默认 http://www.gstatic.com/generate_204）。"],
                    "timeout_ms": ["type": "integer", "description": "可选：超时毫秒数（500..30000，默认 5000）。"],
                    "udp": ["type": "boolean", "description": "可选：是否执行 UDP 连通性与延迟测速（默认 false）。"],
                ],
                required: ["name"]
            ),
            tool(
                name: "flame_list_rules",
                description: "查看 Flame NE 当前实际加载生效的分流规则列表（支持关键词过滤与条数限制）。",
                readOnly: true,
                destructive: false,
                idempotent: true,
                properties: [
                    "search": ["type": "string", "description": "可选：按规则类型、匹配内容或策略名子串过滤。"],
                    "limit": ["type": "integer", "description": "可选：最大返回条数（默认 100）。"],
                ],
                required: []
            ),
            tool(
                name: "flame_close_connections",
                description: "主动断开指定连接 ID 或全部活跃连接（用于切换策略/规则后立即断开长连接）。",
                readOnly: false,
                destructive: true,
                idempotent: true,
                properties: [
                    "id": ["type": "string", "description": "要断开的单条连接 ID（来自 flame_connections）。"],
                    "all": ["type": "boolean", "description": "设为 true 时断开全部活跃连接（未传 id 时必须显式传 true）。"],
                ],
                required: []
            ),
            tool(
                name: "flame_tunnel_control",
                description: "查询 VPN 隧道运行状态，或启动、停止、重启 Flame VPN 隧道（经由主 App 常驻控制面，即使隧道已停止也可启动）。",
                readOnly: false,
                destructive: false,
                idempotent: false,
                properties: [
                    "action": ["type": "string", "enum": ["status", "start", "stop", "restart"], "description": "操作类型：status（查询）、start（启动）、stop（停止）或 restart（重启）。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_profiles",
                description: "列出所有 Flame 配置档案（Profile）、切换当前激活 Profile，或触发订阅与 proxy-providers 更新。",
                readOnly: false,
                destructive: false,
                idempotent: false,
                properties: [
                    "action": ["type": "string", "enum": ["list", "switch", "update_subscription"], "description": "操作类型：list、switch 或 update_subscription。"],
                    "id": ["type": "string", "description": "可选：目标 Profile ID（switch / update_subscription 使用）。"],
                    "name": ["type": "string", "description": "可选：目标 Profile 名称（switch 可按名称匹配）。"],
                    "refresh_providers": ["type": "boolean", "description": "可选：update_subscription 时是否同时刷新外部 proxy-providers（默认 true）。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_manage_rule",
                description: "列出、新增、修改、开关或删除当前激活 Profile 的持久化分流规则（如 PROCESS-NAME,WeChat,DIRECT）并立即热生效。",
                readOnly: false,
                destructive: true,
                idempotent: false,
                properties: [
                    "action": ["type": "string", "enum": ["list", "add", "update", "toggle", "delete"], "description": "操作类型：list、add、update、toggle 或 delete。"],
                    "rule": ["type": "string", "description": "规则文本，如 PROCESS-NAME,WeChat,DIRECT 或 DOMAIN-SUFFIX,openai.com,Proxy（add/update 必填，delete 可按文本匹配）。"],
                    "index": ["type": "integer", "description": "规则下标（update/toggle 必填，add/delete 可选）。"],
                    "position": ["type": "string", "enum": ["top", "bottom"], "description": "add 未指定 index 时的插入位置：top（顶部，默认）或 bottom（MATCH 兜底规则之前）。"],
                    "enabled": ["type": "boolean", "description": "规则启用状态（默认 true；false 时写入 #!disabled 前缀）。"],
                ],
                required: ["action"]
            ),
            tool(
                name: "flame_general_settings",
                description: "查看或修改当前激活 Profile 的 App 通用设置（如 log_level、ipv6、dns_server、skip_proxy、block_quic_mode、takeover_mode 等）并热生效。",
                readOnly: false,
                destructive: false,
                idempotent: true,
                properties: [
                    "action": ["type": "string", "enum": ["get", "update"], "description": "操作类型：get（读取当前通用设置）或 update（局部更新）。"],
                    "settings": ["type": "object", "description": "update 必填：待更新的键值对象，支持 log_level、ipv6、ipv6_vif、allow_wifi_access、http_api_web_dashboard、http_api_tls、block_quic_mode、proxy_test_url、internet_test_url、test_timeout、takeover_mode、find_process_mode、tcp_concurrent、icmp_forwarding、interface_name、dns_server、encrypted_dns_server、skip_proxy、tun_excluded_routes、tun_included_routes。"],
                ],
                required: ["action"]
            ),
        ]
    }

    private static func tool(
        name: String,
        description: String,
        readOnly: Bool,
        destructive: Bool,
        idempotent: Bool,
        properties: [String: Any],
        required: [String]
    ) -> [String: Any] {
        [
            "name": name,
            "description": description,
            "inputSchema": [
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false,
            ],
            "annotations": [
                "readOnlyHint": readOnly,
                "destructiveHint": destructive,
                "idempotentHint": idempotent,
                "openWorldHint": false,
            ],
        ]
    }

    static func jsonRPCSuccess(id: Any, result: Any) -> [String: Any] {
        [
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        ]
    }

    static func jsonRPCError(id: Any?, code: Int, message: String) -> [String: Any] {
        var out: [String: Any] = [
            "jsonrpc": "2.0",
            "error": [
                "code": code,
                "message": message,
            ],
        ]
        out["id"] = id ?? NSNull()
        return out
    }

    static func toolResult(object: Any, isError: Bool = false) -> [String: Any] {
        let text: String
        if let str = object as? String {
            text = str
        } else if let data = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]),
                  let s = String(data: data, encoding: .utf8) {
            text = s
        } else {
            text = "\(object)"
        }
        return [
            "content": [
                [
                    "type": "text",
                    "text": text,
                ]
            ],
            "isError": isError,
        ]
    }
}
