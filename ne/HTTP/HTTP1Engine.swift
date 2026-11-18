import Foundation

/// 一条 MITM 连接上的 HTTP/1.1 事务循环。
///
/// ## 首期语义：一条连接一个事务
///
/// HTTP/1.1 允许 keep-alive，但真正做对需要处理请求/响应边界、body 分帧、
/// `Connection` 头、`101 Upgrade`。首期只做「首个请求决定整条连接」：读到
/// 一个请求头、按它选出口、把这条连接剩下的字节双向转发。这足以支撑
/// 「最近请求列表 + URL/UA 规则 + 抓包」的核心价值，也不会给后续 h2 留下
/// 错误的抽象——事务模型在 `HTTP1Engine` 之上，不在这里。
///
/// ## 为什么用闭包而不是绑定 ByteStream
///
/// 上游可能是 DIRECT 的 NWConnection，也可能是代理协议的帧封装流。引擎只
/// 需要「收、发、半关闭、取消」四件事，用 `Stream` 结构体装四个闭包表达即可：
/// 生产的 `ByteStream` 和自检里的裸 socket / TLS 流都能直接适配，不必为了
/// 让引擎可测去引入一层协议 conformance。
///
/// ## 错误处理
///
/// 解析失败回 400 并关闭；上游连接失败回 502；规则拒绝回 403。都不重试——
/// HTTP 的重试语义由请求方法决定（POST 不能自动重试），首期不做。
enum HTTP1Engine {
    /// 引擎需要的最小流能力。四个闭包对应 ByteStream 的四个方法。
    struct Stream {
        let receive: @Sendable (_ max: Int) async throws -> Data?
        let send: @Sendable (_ data: Data) async throws -> Void
        let closeWrite: @Sendable () async -> Void
        let cancel: @Sendable () -> Void
    }

    /// 上游拨号。测试里可以指向本地源站，生产里接 DirectEgress / DialerRegistry。
    typealias UpstreamFactory = @Sendable (_ host: String, _ port: UInt16) async throws -> Stream

    struct Options {
        /// 规则为 nil 表示没有 HTTP 规则，全部按连接默认出口。
        var rules: HTTPRuleEngine.Compiled?
        /// 客户端连进来时用的 scheme（MITM 之后是 https，明文入口是 http）。
        var scheme: String
        /// 客户端没带 Host 时用连接的目标兜底。
        var defaultHost: String
        var defaultPort: UInt16
        var log: @Sendable (String) -> Void
    }

    /// 处理一条连接，直到任一侧结束。
    ///
    /// - Parameters:
    ///   - client: 已完成 TLS（或明文）的客户端字节流。
    ///   - options: 规则与默认值。
    ///   - upstream: 上游拨号工厂。
    static func run(client: Stream,
                    options: Options,
                    upstream: UpstreamFactory) async {
        var buffer = Data()
        var request: HTTP1Request?

        // 1. 读满请求头。分段到达是常态，不能假设一次 receive 就够。
        while request == nil {
            let chunk: Data?
            do {
                chunk = try await client.receive(16 * 1024)
            } catch {
                options.log("读请求失败：\(error)")
                client.cancel()
                return
            }
            guard let chunk else {
                client.cancel()
                return
            }
            buffer.append(chunk)
            switch HTTP1HeadParser.parseRequest(buffer) {
            case .needMore:
                continue
            case .malformed(let reason):
                options.log("请求头非法：\(reason)")
                _ = try? await client.send(Data("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                client.cancel()
                return
            case .request(let parsed):
                request = parsed
            }
        }
        guard let head = request else { return }

        let host = head.host ?? options.defaultHost
        let port = HostPort.port(of: head) ?? options.defaultPort
        let url = head.fullURL(scheme: options.scheme)

        // 2. HTTP 规则：命中 REJECT 就不建上游连接。
        if let hit = options.rules?.match(url: url, userAgent: head.userAgent) {
            options.log("命中规则 \(hit.source)")
            if hit.policy.uppercased() == "REJECT" {
                _ = try? await client.send(Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
                client.cancel()
                return
            }
            // 首期只把规则当「阻断/放行」用。按请求换出口需要 EgressResolver
            // 接进 DialerRegistry，等接入阶段再做，先明确不假装支持。
            if hit.policy.uppercased() != "DIRECT" {
                options.log("规则策略 \(hit.policy) 暂不支持请求级换出口，按连接默认出口继续")
            }
        }

        // 3. 建上游连接。
        let server: Stream
        do {
            server = try await upstream(host, port)
        } catch {
            options.log("上游连接失败 \(host):\(port)：\(error)")
            _ = try? await client.send(Data("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8))
            client.cancel()
            return
        }

        // 4. 转发请求头；紧跟头部的 body 字节（同一次 receive 里到的）不能丢。
        var earlyBody = Data()
        if buffer.count > head.headLength {
            earlyBody = buffer.subdata(in: head.headLength..<buffer.count)
        }
        // 首期强制单事务：告诉上游请求完就关，避免 keep-alive 下第二个请求
        // 被我们当成「同一条连接的剩余字节」无脑转发。
        do {
            try await server.send(head.serializedWithConnectionClose())
            if !earlyBody.isEmpty {
                try await server.send(earlyBody)
            }
        } catch {
            options.log("转发请求失败：\(error)")
            server.cancel(); client.cancel()
            return
        }

        // 5. 先读响应头：最近请求列表要状态码/Content-Type，body 策略也要
        // 知道长度。转发仍然是原始字节——首期不做 body 改写，不需要重新分帧。
        await readAndForwardResponseHead(client: client, server: server,
                                         log: options.log)

        // 6. 双向搬运剩余字节（客户端可能还在发 POST body）。
        await relayBoth(client: client, server: server, log: options.log)
    }

    /// 读响应头、记日志、原样转给客户端。
    ///
    /// 在双向搬运之前做，是为了让「响应状态」先于 body 出现在日志和后续的
    /// 事务记录里；同时避免把头部和 body 切开时丢字节。
    private static func readAndForwardResponseHead(client: Stream, server: Stream,
                                                   log: @escaping @Sendable (String) -> Void) async {
        var buffer = Data()
        while true {
            let chunk: Data?
            do {
                chunk = try await server.receive(16 * 1024)
            } catch {
                log("读响应头失败：\(error)")
                return
            }
            guard let chunk else {
                // 上游没发任何响应就关了：把已有字节（通常是空）转出去即可。
                if !buffer.isEmpty { try? await client.send(buffer) }
                return
            }
            buffer.append(chunk)
            switch HTTP1HeadParser.parseResponseHead(buffer) {
            case .needMore:
                continue
            case .malformed(let reason):
                log("响应头非法：\(reason)")
                try? await client.send(buffer)
                return
            case .response(let head):
                let type = head.contentType ?? "-"
                let length = head.declaredLength.map(String.init)
                    ?? (head.isChunked ? "chunked" : "-")
                log("响应 \(head.status) type=\(type) len=\(length)")
                do {
                    try await client.send(buffer)
                } catch {
                    log("转发响应头失败：\(error)")
                }
                return
            }
        }
    }

    /// 双向转发，直到两侧都结束。任一侧结束时通知另一侧半关闭，而不是
    /// 立刻 cancel——响应可能还在路上。
    private static func relayBoth(client: Stream, server: Stream,
                                  log: @escaping @Sendable (String) -> Void) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                do {
                    while let data = try await client.receive(64 * 1024) {
                        try await server.send(data)
                    }
                } catch {
                    log("客户端→上游中断：\(error)")
                }
                await server.closeWrite()
            }
            group.addTask {
                do {
                    while let data = try await server.receive(64 * 1024) {
                        try await client.send(data)
                    }
                } catch {
                    log("上游→客户端中断：\(error)")
                }
                await client.closeWrite()
            }
            // 两个方向都结束后再统一收尾
            await group.waitForAll()
        }
        server.cancel()
        client.cancel()
    }
}

/// Host 头解析的小工具。放在这里而不是 HTTP1Request 里，是因为「Host 里
/// 带端口」这一个细节同时被 URL 还原和上游拨号需要。
enum HostPort {
    /// 从 Host 头取端口；没有端口时返回 nil（由调用方按 scheme 兜底）。
    static func port(of request: HTTP1Request) -> UInt16? {
        guard let raw = request.value("Host") else { return nil }
        let (_, port) = MITMHostList.splitPort(raw)
        return port
    }
}

extension HTTP1Request {
    /// 序列化时把 `Connection` 强制改成 close。
    func serializedWithConnectionClose() -> Data {
        var out = "\(method) \(target) \(version)\r\n"
        for field in headers {
            if field.name.lowercased() == "connection" { continue }
            if field.name.lowercased() == "keep-alive" { continue }
            out += "\(field.name): \(field.value)\r\n"
        }
        out += "Connection: close\r\n\r\n"
        return Data(out.utf8)
    }
}
