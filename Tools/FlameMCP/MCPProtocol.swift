import Foundation

/// MCP (Model Context Protocol) JSON-RPC 2.0 协议定义与 12 个核心工具注册表。
enum MCPProtocol {
    static let serverName = "flame-mcp"
    static let serverVersion = "1.0.0"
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
