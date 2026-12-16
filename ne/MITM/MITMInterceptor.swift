import Foundation

/// 一条**已确定要 MITM** 的连接的数据路径。
///
/// ```text
/// 客户端 TLS
///   → MITMTLSServer（per-SNI 现场签证书）
///     → HTTP1Engine（解析请求、跑 HTTP 规则、抓包）
///       → 上游 TLS（BoringTLS，SNI=目标域名）
///         → 上游字节流（DIRECT 或代理拨号器给的 ProxyStream）
/// ```
///
/// ## 为什么把上游 TLS 也放在这里
///
/// MITM 是「两段 TLS」：客户端到我们是第一段（我们当服务端），我们到源站是
/// 第二段（我们当客户端）。只做第一段会把明文 HTTP 发给一个期待 TLS 的源站，
/// 表现是源站直接断开。`BoringTLSStream` 正好是「在任意 ProxyStream 上跑
/// TLS 客户端」，所以上游用同一条代理路径也能解密（DIRECT 或任何原生协议）。
///
/// ## 线程模型
///
/// `run` 是 async，但 TLS 服务端握手用的是阻塞 + poll 的包装：调用方必须
/// 在**每条连接独立**的并发队列上调用（`StreamProxyEngine` 的每条 SOCKS
/// 连接本来就是独立队列）。不要在一个串行队列上并发跑多条连接，否则慢
/// 客户端会把后面的连接一起卡住。
enum MITMInterceptor {
    struct Context {
        /// 连接目标（fake-IP 反查出的域名，或 SOCKS 请求里的域名）。
        let host: String
        let port: UInt16
        /// `MITMTLSCreateServer` 创建的服务端句柄；由 `tlsServerOwner` 强引用保活，
        /// 避免热更新替换 MITMRuntime 时在途握手/连接发生野指针崩溃。
        let tlsServer: UnsafeMutableRawPointer
        var tlsServerOwner: AnyObject? = nil
        /// 事务记录；nil 表示不记录。
        let store: TransactionStore?
        /// body/头抓取；nil 表示不抓。
        let bodyStore: BodyStore?
        let headerStore: HeaderStore?
        /// 内存预览的头脱敏策略（默认开启脱敏）。
        var previewHeaderPolicy: HeaderPolicy = HeaderPolicy(enabled: true, maskSensitive: true)
        /// 磁盘抓包会话；nil 表示只留内存最近事务。
        let capture: CaptureRecorder?
        /// 改写规则；nil 表示不改写。
        let rewrites: RewriteRuleSet?
        /// 交互式断点规则；nil 表示不挂起。
        var breakpoints: BreakpointRuleSet? = nil
        /// MITM 脚本；nil 表示不跑。
        let script: MITMScriptEngine?
        /// 上游信任根（DER）。nil 表示用系统信任库。
        let upstreamRootCA: Data?
        /// HTTP 规则（USER-AGENT / URL-REGEX）。
        let rules: HTTPRuleEngine.Compiled?
        /// 上游拨号：返回一条到目标 host:port 的**明文**字节流。
        /// DIRECT 走 DirectEgress，代理策略走 DialerRegistry，由调用方决定。
        /// 上游拨号。第三个参数是请求级出口覆盖（规则命中的策略），nil = 连接默认。
        let dialUpstream: @Sendable (_ host: String, _ port: UInt16,
                                     _ egressOverride: String?) async throws -> ProxyStream
        /// 上游 TLS 是否跳过证书校验（默认 false，可在设置中显式开启）。
        let skipUpstreamVerify: Bool
        /// 是否允许使用 HTTP/2 进行 MITM（默认 true；关闭时强制 HTTP/1.1）。
        var enableH2: Bool = true
        /// 连接级来源/远端/归属地/默认策略元数据。
        var localAddress: String? = nil
        var remoteAddress: String? = nil
        var country: String? = nil
        var connectionRule: String? = nil
        var connectionGroup: String? = nil
        var connectionPolicy: String? = nil
        /// 发起进程快照；由 MITMRuntime 在拦截前按源端口异步反查后填入。
        var processName: String? = nil
        var processPath: String? = nil
        var processPID: Int32? = nil
        /// 调用方解析出的连接级出口策略名；nil 表示未知，与请求级覆盖皆 nil 时跳过连接池。
        var poolEgressID: String? = nil
        /// 客户端侧 TLS 握手信号：成功时回调一次（供运行时清零同目标的
        /// 握手中断计数），失败时回调并带上底层错误（供按目标熔断透传）。
        var onClientHandshakeSuccess: (@Sendable () -> Void)? = nil
        var onClientHandshakeFailure: (@Sendable (NSError?) -> Void)? = nil
        let log: @Sendable (String) -> Void
    }

    /// 在已 accept 的客户端 fd 上跑完整 MITM。返回时 fd 仍由调用方关闭。
    ///
    /// - Returns: 是否至少完成了一次 TLS 握手并进了 HTTP 引擎。false 表示
    ///   这条连接应该在调用方那边回退为透传——但注意：TLS 握手已经开始时
    ///   客户端字节已被消费，无法再透传，此时只能关闭连接。
    @discardableResult
    static func run(clientFD: Int32, context: Context) async -> Bool {
        // 1. 客户端侧 TLS 服务端握手（按 SNI 签证书；只接受 http/1.1）。
        //
        // 阻塞 + poll 的包装要放在后台队列上跑：调用方本身可能是事件循环的
        // 队列，不能在它上面等。
        let handshake = HandshakeOutcome()
        let connection = await withCheckedContinuation {
            (continuation: CheckedContinuation<UnsafeMutableRawPointer?, Never>) in
            DispatchQueue.global(qos: .userInitiated).async {
                var error: NSError?
                let result = MITMTLSAccept(context.tlsServer, clientFD, 10, &error)
                handshake.set(result, error: error)
                continuation.resume(returning: result)
            }
        }
        guard let connection else {
            context.onClientHandshakeFailure?(handshake.error)
            context.log("TLS 握手失败（目标 \(context.host):\(context.port)）："
                        + (handshake.error?.localizedDescription ?? "unknown"))
            return false
        }
        context.onClientHandshakeSuccess?()
        // 所有权交给 MITMTLSStream：它的 deinit 负责 MITMTLSCloseConnection。
        // 这里不能再 defer 关一次——那会 double free，ASAN 直接报
        // heap-use-after-free（表现为很久之后的 malloc heap corruption）。

        let sni = MITMTLSConnectionSNI(connection) ?? context.host
        let alpn = MITMTLSConnectionALPN(connection) ?? "-"
        context.log("MITM \(sni):\(context.port) alpn=\(alpn)")

        // 2. 客户端流：TLS 明文 → 引擎的闭包流。同时保活 connection 与 tlsServerOwner。
        let clientStream = MITMTLSStream(connection: connection, fd: clientFD,
                                         serverOwner: context.tlsServerOwner)
        let engineClient = clientStream.asEngineStream()

        // 3. 上游：拨号 → 在其上跑 TLS 客户端 → 转成引擎的闭包流。
        // 必须用工厂传进来的 host/port，而不是 context 里的：URL 改写可能已经把
        // 请求指向另一个域名（`https://a.com/x` → `https://b.com/y`）。
        let port = context.port
        let dial = context.dialUpstream
        let skipVerify = context.skipUpstreamVerify
        let enableH2 = context.enableH2
        let upstreamRootCA = context.upstreamRootCA
        let poolEgressID = context.poolEgressID
        let log = context.log
        let upstream: HTTP1Engine.UpstreamFactory = { upstreamHost, upstreamPort,
                                                      egressOverride in
            // 出口策略皆未知时共池会把请求送到错误出口的连接，此类请求不经池。
            let poolKey = (egressOverride ?? poolEgressID).map { policy in
                H2UpstreamPool.Key(
                    host: upstreamHost, port: upstreamPort,
                    policy: policy,
                    skipVerify: skipVerify,
                    rootCAHash: upstreamRootCA?.base64EncodedString() ?? "")
            }

            /// 把复用/新建的 h2 连接包成引擎的 Stream。
            func makeShim(_ client: HTTP2Client,
                          _ release: @escaping @Sendable () -> Void)
                -> HTTP1Engine.Stream {
                let shim = H2UpstreamStream(
                    client: client,
                    authority: upstreamPort == 443
                        ? upstreamHost : "\(upstreamHost):\(upstreamPort)",
                    scheme: "https",
                    log: { message in log("h2 上游 \(message)") },
                    onRelease: release)
                return HTTP1Engine.Stream(
                    receive: { try await shim.receive(max: $0) },
                    send: { try await shim.send($0) },
                    closeWrite: { await shim.closeWrite() },
                    cancel: { shim.cancel() })
            }

            // 池命中就完全跳过 TCP+TLS：这是连续请求不再重握手的关键。
            if enableH2, let poolKey,
               let hit = await H2UpstreamPool.shared.checkoutIfPresent(poolKey) {
                log("上游 \(upstreamHost):\(upstreamPort) 复用 h2 连接")
                return makeShim(hit.client, hit.release)
            }

            if enableH2, let poolKey {
                // 建连放进 make：acquire 只在池中无可用连接时调用，并发竞态下
                // 由 commit 决定留舍，落选连接在 acquire 内关闭，不会成为孤儿。
                do {
                    let (client, release) = try await H2UpstreamPool.shared.acquire(poolKey) {
                        let tls = try await Self.dialUpstreamTLS(
                            host: upstreamHost, port: upstreamPort,
                            egressOverride: egressOverride,
                            rootCA: upstreamRootCA, skipVerify: skipVerify,
                            enableH2: enableH2, dial: dial)
                        guard tls.negotiatedALPN == "h2" else {
                            throw H2NegotiationFallback(tls: tls)
                        }
                        return try await Self.startH2UpstreamClient(
                            tls: tls, host: upstreamHost, port: upstreamPort,
                            skipVerify: skipVerify, pooled: true)
                    }
                    log("上游 \(upstreamHost):\(upstreamPort) 协商 h2")
                    return makeShim(client, release)
                } catch {
                    if let fallback = error as? H2NegotiationFallback {
                        return fallback.tls.asEngineStream()
                    }
                    throw error
                }
            }

            // 策略未知（不入池）或关闭 h2：独立 TLS 流服务本请求，不复用也不登记。
            let tls = try await Self.dialUpstreamTLS(
                host: upstreamHost, port: upstreamPort,
                egressOverride: egressOverride,
                rootCA: upstreamRootCA, skipVerify: skipVerify,
                enableH2: enableH2, dial: dial)
            guard tls.negotiatedALPN == "h2" else {
                return tls.asEngineStream()
            }
            let client = try await Self.startH2UpstreamClient(
                tls: tls, host: upstreamHost, port: upstreamPort,
                skipVerify: skipVerify, pooled: false)
            log("上游 \(upstreamHost):\(upstreamPort) 协商 h2（独立连接）")
            return makeShim(client) { client.close() }
        }

        // Map Remote 拉 http:// 远程目标时走同一拨号出口的明文流（不跑 TLS、不过 MITM）。
        let plainUpstream: HTTP1Engine.UpstreamFactory = { upstreamHost, upstreamPort, egressOverride in
            try await dial(upstreamHost, upstreamPort, egressOverride).asEngineStream()
        }

        // 4. 两条路径共用同一份引擎配置（规则/改写/抓包/上游）。
        let pipeline = MITMHTTPPipeline(
            makeOptions: { defaultHost, connectionID, sequence in
                HTTP1Engine.Options(
                    rules: context.rules,
                    scheme: "https",
                    defaultHost: defaultHost,
                    defaultPort: port,
                    connectionID: connectionID,
                    sequence: sequence,
                    localAddress: context.localAddress,
                    remoteAddress: context.remoteAddress,
                    country: context.country,
                    connectionRule: context.connectionRule,
                    connectionGroup: context.connectionGroup,
                    connectionPolicy: context.connectionPolicy,
                    processName: context.processName,
                    processPath: context.processPath,
                    processPID: context.processPID,
                    store: context.store,
                    bodyStore: context.bodyStore,
                    headerStore: context.headerStore,
                    previewHeaderPolicy: context.previewHeaderPolicy,
                    capture: context.capture,
                    rewrites: context.rewrites,
                    script: context.script,
                    breakpoints: context.breakpoints,
                    plainUpstream: plainUpstream,
                    log: { message in log("\(sni) \(message)") })
            },
            upstream: upstream)

        // 5. 按协商出的 ALPN 选客户端侧引擎：h2 走 HTTP2MITM（上游仍是 h1）。
        if alpn == "h2" {
            let ok = await HTTP2MITM.run(client: engineClient, pipeline: pipeline,
                                         defaultHost: sni, defaultPort: port,
                                         log: { message in log("\(sni) h2 \(message)") })
            return ok
        }
        await HTTP1Engine.run(client: engineClient,
                              options: pipeline.makeOptions(sni, UUID(), 0),
                              upstream: upstream)
        return true
    }

    /// 在已拨号的明文字节流上跑 TLS 客户端握手，返回协商完成的 TLS 流。
    private static func dialUpstreamTLS(
        host: String, port: UInt16, egressOverride: String?,
        rootCA: Data?, skipVerify: Bool, enableH2: Bool,
        dial: @Sendable (_ host: String, _ port: UInt16,
                         _ egressOverride: String?) async throws -> ProxyStream
    ) async throws -> BoringTLSStream {
        let base = try await dial(host, port, egressOverride)
        let options = BoringTLSOptions()
        options.serverName = host
        options.skipVerify = skipVerify
        options.rootCADER = rootCA
        // 开启 h2 时先问服务端要 h2；关闭 h2 时强制 http/1.1。
        options.alpn = enableH2 ? ["h2", "http/1.1"] : ["http/1.1"]
        return try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<BoringTLSStream, Error>) in
            BoringTLSStream.connect(base: base, options: options,
                                    queue: .global()) { result in
                continuation.resume(with: result)
            }
        }
    }

    /// 在同一份 TLS 字节流之上跑 HTTP2Client 并等待帧层就绪。
    private static func startH2UpstreamClient(
        tls: BoringTLSStream, host: String, port: UInt16,
        skipVerify: Bool, pooled: Bool
    ) async throws -> HTTP2Client {
        // 桥与 HTTP2Client 共用工厂传入的客户端串行队列：bridge 的
        // handshake/data/failure 回调与 HTTP2Client 状态机因此天然同队列。
        let client = HTTP2Client(
            host: host, port: port, sni: host,
            privateKeyDER: nil, certificateDER: nil,
            pinnedServerKeyDER: nil, skipVerify: skipVerify,
            bridgeFactory: { queue in
                H2ProxyStreamTLSBridge(queue: queue) { done in
                    done(.success(tls))
                }
            })
        if pooled {
            // onFailure 存回 client 自身，强捕获会成环使连接永不释放，须弱捕获。
            client.onFailure = { [weak client] _ in
                guard let client else { return }
                Task { await H2UpstreamPool.shared.invalidate(client) }
            }
        }
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                client.start { error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume()
                    }
                }
            }
        } catch {
            client.close()
            throw error
        }
        return client
    }
}

/// acquire 的 make 只能产出 h2 连接；协商非 h2 时以此把同一条已握手的
/// TLS 流交回工厂改走 h1 上游，重拨会让同一请求重复一次完整握手。
private struct H2NegotiationFallback: Error, Sendable {
    let tls: BoringTLSStream
}

/// 跨线程传握手结果（异步队列里写、调用方读）。
private final class HandshakeOutcome: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var error: NSError?
    private var connection: UnsafeMutableRawPointer?

    func set(_ connection: UnsafeMutableRawPointer?, error: NSError?) {
        lock.lock()
        self.connection = connection
        self.error = error
        lock.unlock()
    }
}

extension MITMInterceptor.Context: @unchecked Sendable {
    // `tlsServer` 是 C 指针，生命周期由调用方保证；store 都是内部加锁的类型。
    // 这里显式声明而不是加锁，是因为 Context 只读。
}

extension ProxyStream {
    /// 把回调式 `ProxyStream` 适配成引擎需要的闭包流。
    ///
    /// 约定与 `ProxyStream` 一致：同一时刻只有一个在途 receive、send 串行；
    /// 引擎正好按这个方式使用（读循环、写循环各一条）。
    func asEngineStream() -> HTTP1Engine.Stream {
        HTTP1Engine.Stream(
            receive: { max in
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Data?, Error>) in
                    self.receive(maximumLength: max) { data, isDone, error in
                        if let error {
                            continuation.resume(throwing: error)
                        } else if let data, !data.isEmpty {
                            continuation.resume(returning: data)
                        } else if isDone {
                            continuation.resume(returning: nil)
                        } else {
                            continuation.resume(returning: Data())
                        }
                    }
                }
            },
            send: { data in
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Void, Error>) in
                    self.send(data) { error in
                        if let error {
                            continuation.resume(throwing: error)
                        } else {
                            continuation.resume()
                        }
                    }
                }
            },
            // HTTP/1.1 TLS 上游（BoringTLSStream）不能在请求体发完时发 close_notify，
            // 否则 nginx/Envoy/Cloudflare 等服务端会直接中止连接丢弃响应。
            closeWrite: {
                if !(self is BoringTLSStream) {
                    self.finishSend()
                }
            },
            cancel: { self.cancel() })
    }
}
