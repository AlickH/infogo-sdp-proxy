import Foundation

/// ShadowQuic 原生拨号器（QUIC + JLS）。
///
/// 一条 QUIC 连接可以并发开多条双向流；这里按节点缓存连接（`ShadowQUICConnection`
/// 握手完成前会把请求排队），每条 TCP 流对应一条 QUIC 流。连接失效
/// （usable == false）时下一次拨号自动重建。
///
/// 协议：TCP 是流首字节 0x01 + SOCKS5 地址；UDP 关联按 mihomo 语义有两种：
///   - 默认（`udp-over-stream` 未设/false）：CommandAssociateDatagram 0x03，
///     数据走 QUIC DATAGRAM（载荷前 u16 id）；
///   - `udp-over-stream: true`：CommandAssociateStream 0x04，控制流「地址 + id」
///     映射，数据走单向流（u16 id 头 + 每包 u16 len + payload）。
/// QUIC 由 SwiftQUIC 承载，JLS 认证由 QUICJLSHandshakeProvider 在握手层完成。
final class ShadowQUICDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["shadowquic"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let alpn: String
    private let username: String
    private let password: String
    /// JLS ClientHello 的 cipher suite 优先列表（缺省仅 AES-128-GCM）。
    private let jlsCipherSuites: [UInt16]
    /// JLS ClientHello 的 key_share 组优先列表（缺省仅 X25519）。
    private let jlsKeyShareGroups: [UInt16]
    /// 空闲 keep-alive（PING）间隔，毫秒；0 关闭。
    private let keepAliveMillis: UInt64
    /// Brutal 速率（字节/秒）。up 为 0 表示不启用 Brutal。
    private let upBps: UInt64
    private let downBps: UInt64
    private let congestionControl: QUICCongestionControlKind
    private let zeroRTT: Bool
    private let net: NetOptions
    private let configError: String?
    /// true = UDP over stream（CommandAssociateStream 0x04）；
    /// false = QUIC DATAGRAM（CommandAssociateDatagram 0x03，mihomo 默认）。
    private let udpOverStream: Bool
    /// 本端接收 DATAGRAM 帧上限（transport parameter，mihomo 同名选项默认 1400）。
    private let maxDatagramFrameSize: UInt64
    /// 最近一次 UDP transport 创建失败的原因（自检/诊断用）。
    private var udpFailure: String?

    /// TLS session ticket 缓存：App Group 容器内落盘，进程重启后仍可 0-RTT。
    /// 自检通过 `FLAME_SHADOWQUIC_SESSION_DIR` 指定目录；容器不可用时退内存池。
    private static let sessionCache: QUICSessionCache = {
        let environment = ProcessInfo.processInfo.environment
        if let raw = environment["FLAME_SHADOWQUIC_SESSION_DIR"], !raw.isEmpty {
            return QUICSessionCache(directory: URL(fileURLWithPath: raw,
                                                   isDirectory: true))
        }
        if let base = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "KLU8GF65GP.com.alick.flame") {
            let directory = base.appendingPathComponent(
                "shadowquic-sessions", isDirectory: true)
            // ticket/PSK 是密钥材料，目录按 0700 建。
            try? FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            return QUICSessionCache(directory: directory)
        }
        return QUICSessionCache.shared
    }()

    private let lock = NSLock()
    private var connection: ShadowQUICConnection?

    /// UDP 关联的 id 与传输对象。id 在一条 QUIC 连接内全局唯一。
    private var nextUDPID: UInt16 = 0
    private var udpRegistry: [UInt16: (conn: ShadowQUICConnection,
                                       transport: UDPFlowTransport)] = [:]
    /// udp-over-stream 下行单向流的首 2 字节 id 是服务端分配的 id（不是
    /// 客户端的关联 id），按控制流通告的映射路由到对应关联。
    private var streamRoutes: [UInt16: (conn: ShadowQUICConnection,
                                        clientID: UInt16,
                                        transport: ShadowQUICUDPTransport)] = [:]
    /// 下行单向流可能比控制流映射先到（两条流独立排序）：按服务端 id 暂存，
    /// 等控制流通告后交付（与 mihomo 客户端 waitRecvTarget 的语义一致）。
    private var pendingUniStreams: [UInt16: [(conn: ShadowQUICConnection,
                                              stream: SwiftQUICStream)]] = [:]
    private var uniHandlerConnection: ShadowQUICConnection?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)) ?? 0
        let username = config["username"] ?? ""
        let password = config["password"] ?? ""
        let sni = (config["sni"] ?? config["servername"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let alpn = (config["alpn"] ?? "").trimmingCharacters(in: .whitespaces)
        let keepAlive = UInt64((config["keep-alive-interval"] ?? "")
            .trimmingCharacters(in: .whitespaces)) ?? 0
        let zeroRTT = config.bool("zero-rtt")
        let udpOptions = Self.parseUDPOptions(config)
        let upRaw = (config["up"] ?? "").trimmingCharacters(in: .whitespaces)
        let downRaw = (config["down"] ?? "").trimmingCharacters(in: .whitespaces)
        let up = Self.bandwidth(upRaw)
        let down = Self.bandwidth(downRaw)
        let ccRaw = (config["congestion-controller"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let cc = Self.parseCongestionControl(ccRaw)
        let jlsSuitesRaw = (config["jls-cipher-suites"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let jlsSuites = Self.parseJLSCipherSuites(jlsSuitesRaw)
        let jlsGroupsRaw = (config["jls-key-share-groups"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let jlsGroups = Self.parseJLSKeyShareGroups(jlsGroupsRaw)

        var error: String?
        if server.isEmpty {
            error = "shadowquic 需要 server"
        } else if port == 0 {
            error = "shadowquic 需要 port"
        } else if username.isEmpty || password.isEmpty {
            error = "shadowquic 需要 username 与 password"
        } else if !ccRaw.isEmpty && cc == nil {
            error = "shadowquic 不支持 congestion-controller=\(ccRaw)"
                + "（可选 new_reno / newreno / cubic / bbr / bbr_meta_v1 / bbr_meta_v2 / brutal）"
        } else if !upRaw.isEmpty && up == 0 {
            error = "shadowquic up 速率无效: \(upRaw)"
        } else if !downRaw.isEmpty && down == 0 {
            error = "shadowquic down 速率无效: \(downRaw)"
        } else if cc == .brutal && up == 0 && down == 0 {
            error = "shadowquic 启用 brutal 需要至少配置 up 或 down（例如 \"20 Mbps\" / \"100 Mbps\"）"
        } else if (up > 0 || down > 0) && (ccRaw == "newreno" || ccRaw == "new_reno") {
            error = "shadowquic congestion-controller=\(ccRaw) 与 up/down 冲突"
        } else if !jlsSuitesRaw.isEmpty && jlsSuites == nil {
            error = "shadowquic jls-cipher-suites 无效: \(jlsSuitesRaw)"
                + "（可选 TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 /"
                + " TLS_CHACHA20_POLY1305_SHA256 或 0x1301 形式，逗号分隔）"
        } else if !jlsGroupsRaw.isEmpty && jlsGroups == nil {
            error = "shadowquic jls-key-share-groups 无效: \(jlsGroupsRaw)"
                + "（可选 x25519 / x25519mlkem768 或 0x001d / 0x11ec，逗号分隔）"
        }
        if let udpError = udpOptions.error {
            error = udpError
        }

        var congestionControl = cc ?? .bbr
        if up > 0 || down > 0 || cc == .brutal {
            congestionControl = .brutal
        }
        let netParsed = NetOptions.parse(config: config)
        if error == nil, let netError = netParsed.error {
            error = "shadowquic 网络选项无效：\(netError)"
        }
        if error == nil, let modifier = Self.unsupportedTLSModifier(config, type: "shadowquic") {
            error = modifier
        }
        self.server = server
        self.port = port
        self.sni = sni.isEmpty ? server : sni
        self.alpn = alpn
        self.username = username
        self.password = password
        self.jlsCipherSuites = jlsSuites ?? [0x1301]
        self.jlsKeyShareGroups = jlsGroups ?? [0x001d]
        self.keepAliveMillis = keepAlive
        self.upBps = up
        self.downBps = down
        self.congestionControl = congestionControl
        self.zeroRTT = zeroRTT
        self.net = netParsed.options
        self.udpOverStream = udpOptions.overStream
        self.maxDatagramFrameSize = udpOptions.maxDatagramFrameSize
        self.configError = error
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = (config["server"] ?? "").trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty,
              let port = UInt16((config["port"] ?? "").trimmingCharacters(in: .whitespaces)),
              port > 0,
              !(config["username"] ?? "").isEmpty,
              !(config["password"] ?? "").isEmpty else { return false }
        let upRaw = (config["up"] ?? "").trimmingCharacters(in: .whitespaces)
        let downRaw = (config["down"] ?? "").trimmingCharacters(in: .whitespaces)
        let ccRaw = (config["congestion-controller"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        if !ccRaw.isEmpty && parseCongestionControl(ccRaw) == nil {
            return false
        }
        if !upRaw.isEmpty || !downRaw.isEmpty {
            let up = upRaw.isEmpty ? 0 : bandwidth(upRaw)
            let down = downRaw.isEmpty ? 0 : bandwidth(downRaw)
            if (!upRaw.isEmpty && up == 0) || (!downRaw.isEmpty && down == 0) { return false }
            guard up > 0 || down > 0 else { return false }
            if ccRaw == "newreno" || ccRaw == "new_reno" { return false }
        } else if ccRaw == "brutal" {
            return false
        }
        if Self.parseUDPOptions(config).error != nil { return false }
        if NetOptions.parse(config: config).error != nil { return false }
        return true
    }

    /// 解析与 mihomo `adapter/outbound/shadowquic.go` 对齐的 UDP 选项：
    ///   - `udp-over-stream`（bool，默认 false）：false = QUIC DATAGRAM（0x03），
    ///     true = UDP over stream（0x04）；
    ///   - `max-datagram-frame-size`（int，默认 1400，与 mihomo 一致）：本端
    ///     接收 DATAGRAM 帧上限，写进 transport parameter。
    /// 非法值/不存在的 `datagram` 开关都返回明确错误，不静默忽略。
    private static func parseUDPOptions(_ config: [String: String])
        -> (overStream: Bool, maxDatagramFrameSize: UInt64, error: String?) {
        if config["datagram"] != nil {
            return (false, 1400, "shadowquic 没有 datagram 开关：DATAGRAM 是默认模式，"
                + "要改回 UDP over stream 请设 udp-over-stream: true")
        }
        let overStreamRaw = (config["udp-over-stream"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let overStream: Bool
        switch overStreamRaw {
        case "", "false", "0", "no":
            overStream = false
        case "true", "1", "yes":
            overStream = true
        default:
            return (false, 1400, "shadowquic udp-over-stream 取值无效: \(overStreamRaw)"
                + "（可选 true / false）")
        }
        let frameRaw = (config["max-datagram-frame-size"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        var maxDatagramFrameSize: UInt64 = 1400
        if !frameRaw.isEmpty {
            guard let value = Int(frameRaw), value >= 0, value <= 65535 else {
                return (overStream, 1400, "shadowquic max-datagram-frame-size 取值无效: "
                    + "\(frameRaw)（1...65535 的整数，0/空表示默认 1400）")
            }
            if value > 0 {
                maxDatagramFrameSize = UInt64(value)
            }
        }
        return (overStream, maxDatagramFrameSize, nil)
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard configError == nil else {
            completion(.failure(DialerError.badConfig(configError ?? "shadowquic 配置无效")))
            return
        }
        let conn = preparedConnection()
        conn.openStream(toHost: host, port: targetPort) { [weak self] cStream, error in
            guard let cStream else {
                if let self, !conn.usable { self.discard(conn) }
                let message = error?.localizedDescription ?? "打开流失败"
                queue.async {
                    completion(.failure(DialerError.transport("shadowquic: \(message)")))
                }
                return
            }
            let stream = ShadowQUICProxyStream(cStream: cStream, queue: queue)
            SDPDialerLog.log("shadowquic ok \(host):\(targetPort) server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            queue.async { completion(.success(stream)) }
        }
    }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        let conn = preparedConnection()
        if udpOverStream {
            // udp-over-stream 的下行是服务端新开的单向流（首 2 字节 id），
            // 必须装 uni stream handler 才能分发；DATAGRAM 模式走连接级
            // 数据报路由器，不需要单向流。
            installUniHandler(for: conn)
        }
        let allocateID: @Sendable () -> UInt16 = { [weak self] in
            guard let self else { return 1 }
            self.lock.lock()
            self.nextUDPID &+= 1
            if self.nextUDPID == 0 { self.nextUDPID = 1 }
            let allocated = self.nextUDPID
            self.lock.unlock()
            return allocated
        }
        let id = allocateID()
        let onClose: () -> Void = { [weak self] in self?.removeUDP(id: id) }
        if udpOverStream {
            guard let streamTransport = ShadowQUICUDPTransport.make(
                conn: conn, id: id, host: host, port: port,
                allocateID: allocateID,
                onServerID: { [weak self] serverID in
                    self?.registerStreamServerID(serverID, clientID: id)
                },
                onClose: onClose) else {
                let message = "shadowquic UDP transport 创建失败（udp-over-stream 模式）"
                lock.lock(); udpFailure = message; lock.unlock()
                SDPDialerLog.log(message)
                return nil
            }
            lock.lock()
            udpFailure = nil
            udpRegistry[id] = (conn, streamTransport)
            lock.unlock()
            // 先注册 udpRegistry 再启动控制流读取，消除启动竞态。
            streamTransport.startControlRead()
            SDPDialerLog.log("shadowquic udp associate id=\(id) \(host):\(port) mode=udp-over-stream")
            _ = queue
            return streamTransport
        } else {
            guard let dgramTransport = ShadowQUICDatagramTransport.make(
                conn: conn, id: id, host: host, port: port,
                allocateID: allocateID, onClose: onClose) else {
                let message = "shadowquic UDP transport 创建失败（DATAGRAM 模式）"
                lock.lock(); udpFailure = message; lock.unlock()
                SDPDialerLog.log(message)
                return nil
            }
            lock.lock()
            udpFailure = nil
            udpRegistry[id] = (conn, dgramTransport)
            lock.unlock()
            dgramTransport.startControlRead()
            SDPDialerLog.log("shadowquic udp associate id=\(id) \(host):\(port) mode=datagram")
            _ = queue
            return dgramTransport
        }
    }

    /// 自检/诊断：最近一次 UDP transport 创建失败的原因。
    func lastUDPFailure() -> String? {
        lock.lock(); defer { lock.unlock() }
        return udpFailure
    }

    /// 自检/诊断：当前连接协商出的 DATAGRAM 载荷上限（含 2B id 头）。
    /// 0 表示对端没有启用 DATAGRAM。
    func datagramFramePayloadLimit() -> Int {
        lock.lock()
        let conn = connection
        lock.unlock()
        return conn?.datagramPayloadLimit ?? 0
    }

    /// 自检/诊断：收到但无匹配关联的数据报数量。
    func unknownDatagramCount() -> Int {
        lock.lock()
        let conn = connection
        lock.unlock()
        return conn?.unknownDatagramCount ?? 0
    }

    /// 服务端在控制流上通告「回包 id」后，把该 id 路由到对应关联。
    private func registerStreamServerID(_ serverID: UInt16, clientID: UInt16) {
        lock.lock()
        guard let entry = udpRegistry[clientID],
              let streamTransport = entry.transport as? ShadowQUICUDPTransport else {
            // 关联刚建立就收到映射时 registry 可能还没写入；正常流程下
            // 映射只会在客户端发出首个报文后出现，registry 已就绪。
            lock.unlock()
            SDPDialerLog.log("shadowquic udp 下行映射 id=\(serverID)"
                + " 找不到关联 \(clientID)")
            return
        }
        streamRoutes[serverID] = (entry.conn, clientID, streamTransport)
        let pending = pendingUniStreams.removeValue(forKey: serverID) ?? []
        lock.unlock()
        for item in pending where item.conn === entry.conn {
            SDPDialerLog.log("shadowquic udp 下行流 id=\(serverID) 等映射后交付")
            streamTransport.attachIncoming(item.stream, serverID: serverID)
        }
    }

    private func removeUDP(id: UInt16) {
        lock.lock()
        udpRegistry.removeValue(forKey: id)
        for (serverID, route) in streamRoutes where route.clientID == id {
            streamRoutes.removeValue(forKey: serverID)
        }
        lock.unlock()
    }

    /// 放弃一条连接时，把它名下「等控制流映射」的下行流一并取消。
    /// 调用方必须持有 lock；返回需要在解锁后 cancel 的流。
    private func takePendingStreamsLocked(
        for conn: ShadowQUICConnection
    ) -> [SwiftQUICStream] {
        var orphaned: [SwiftQUICStream] = []
        for serverID in Array(pendingUniStreams.keys) {
            let items = pendingUniStreams[serverID] ?? []
            var kept: [(conn: ShadowQUICConnection, stream: SwiftQUICStream)] = []
            for item in items {
                if item.conn === conn {
                    orphaned.append(item.stream)
                } else {
                    kept.append(item)
                }
            }
            if kept.isEmpty {
                pendingUniStreams.removeValue(forKey: serverID)
            } else {
                pendingUniStreams[serverID] = kept
            }
        }
        return orphaned
    }

    /// 服务端为 UDP 目标新开的单向流：首 2 字节是 id，按 id 交给对应传输。
    private func installUniHandler(for conn: ShadowQUICConnection) {
        lock.lock()
        if uniHandlerConnection === conn {
            lock.unlock()
            return
        }
        uniHandlerConnection = conn
        lock.unlock()
        conn.setUniStreamHandler { [weak self] stream in
            guard let self else {
                stream.cancel()
                return
            }
            self.routeUniStream(conn: conn, stream: stream)
        }
    }

    private func routeUniStream(conn: ShadowQUICConnection, stream: SwiftQUICStream) {
        let buffer = NSMutableData()
        func readMore() {
            stream.receive(maximumLength: 2 - buffer.length) { [weak self] data, eof, error in
                guard let self else {
                    stream.cancel()
                    return
                }
                if let data, !data.isEmpty { buffer.append(data) }
                if buffer.length < 2 {
                    if eof || error != nil {
                        stream.cancel()
                        return
                    }
                    readMore()
                    return
                }
                let bytes = [UInt8](buffer as Data)
                let id = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
                self.lock.lock()
                let entry = self.streamRoutes[id]
                if let entry, entry.conn === conn {
                    self.lock.unlock()
                    entry.transport.attachIncoming(stream, serverID: id)
                } else {
                    // 映射还没读到：暂存有限条，等控制流映射到达后交付。
                    var waiting = self.pendingUniStreams[id] ?? []
                    if waiting.count < 16 {
                        waiting.append((conn, stream))
                        self.pendingUniStreams[id] = waiting
                        self.lock.unlock()
                        SDPDialerLog.log("shadowquic udp 下行流 id=\(id) 先到，等待控制流映射")
                    } else {
                        self.lock.unlock()
                        stream.cancel()
                    }
                }
            }
        }
        readMore()
    }

    private func preparedConnection() -> ShadowQUICConnection {
        lock.lock()
        defer { lock.unlock() }
        if let connection, connection.reusable { return connection }
        let fresh = ShadowQUICConnection(host: server, port: port,
                                         sni: sni, alpn: alpn,
                                         username: username, password: password,
                                         upBps: upBps, downBps: downBps,
                                         congestionControl: congestionControl,
                                         sessionCache: Self.sessionCache,
                                         enableEarlyData: zeroRTT,
                                         maxDatagramFrameSize: maxDatagramFrameSize,
                                         interfaceName: net.interfaceName,
                                         ipVersion: net.ipVersion.rawValue,
                                         jlsCipherSuites: jlsCipherSuites,
                                         jlsKeyShareGroups: jlsKeyShareGroups)
        if keepAliveMillis > 0 {
            fresh.setKeepAliveInterval(keepAliveMillis)
        }
        fresh.onInvalidated = { [weak self, weak fresh] in
            guard let self, let fresh else { return }
            self.discard(fresh)
        }
        connection = fresh
        return fresh
    }

    private func discard(_ conn: ShadowQUICConnection) {
        lock.lock()
        if connection === conn { connection = nil }
        let orphaned = takePendingStreamsLocked(for: conn)
        lock.unlock()
        for stream in orphaned { stream.cancel() }
    }

    /// 自检/诊断用：当前连接的 QUIC 统计；未建连时为 nil。
    func statisticsSnapshot() -> QUICStats? {
        lock.lock()
        let conn = connection
        lock.unlock()
        return conn?.statisticsSnapshot()
    }

    /// 关闭缓存的连接（自检里用来模拟「换一条新连接」）。
    func cancel() {
        lock.lock()
        let conn = connection
        connection = nil
        udpRegistry.removeAll()
        streamRoutes.removeAll()
        let orphaned = conn.map { takePendingStreamsLocked(for: $0) } ?? []
        lock.unlock()
        for stream in orphaned { stream.cancel() }
        conn?.cancel()
    }

    func resetPooledConnections() {
        cancel()
    }

    /// 解析 `jls-cipher-suites`（逗号分隔的 suite 名或 0x 十六进制）。空 → 默认 AES-128-GCM；非法/重复 → nil。
    static func parseJLSCipherSuites(_ raw: String) -> [UInt16]? {
        if raw.isEmpty { return [0x1301] }
        var suites: [UInt16] = []
        for item in raw.split(separator: ",") {
            switch item.trimmingCharacters(in: .whitespaces).lowercased() {
            case "tls_aes_128_gcm_sha256", "0x1301": suites.append(0x1301)
            case "tls_aes_256_gcm_sha384", "0x1302": suites.append(0x1302)
            case "tls_chacha20_poly1305_sha256", "0x1303": suites.append(0x1303)
            default: return nil
            }
        }
        guard !suites.isEmpty, Set(suites).count == suites.count else { return nil }
        return suites
    }

    /// 解析 `jls-key-share-groups`（逗号分隔的组名或 0x 十六进制）。空 → 默认仅 X25519；非法/重复 → nil。
    static func parseJLSKeyShareGroups(_ raw: String) -> [UInt16]? {
        if raw.isEmpty { return [0x001d] }
        var groups: [UInt16] = []
        for item in raw.split(separator: ",") {
            switch item.trimmingCharacters(in: .whitespaces).lowercased() {
            case "x25519", "0x001d": groups.append(0x001d)
            case "x25519mlkem768", "0x11ec": groups.append(0x11ec)
            default: return nil
            }
        }
        guard !groups.isEmpty, Set(groups).count == groups.count else { return nil }
        return groups
    }

    static func parseCongestionControl(_ raw: String) -> QUICCongestionControlKind? {
        switch raw.trimmingCharacters(in: .whitespaces).lowercased() {
        case "", "bbr", "bbr_meta_v1", "bbr_meta_v2":
            return .bbr
        case "newreno", "new_reno":
            return .newReno
        case "cubic":
            return .cubic
        case "brutal":
            return .brutal
        default:
            return nil
        }
    }
    /// 纯数字按 Mbps，支持可选空白、严格区分 B/b 与 K/M/G/T 前缀；非法字符串返回 0。
    static func bandwidth(_ raw: String) -> UInt64 {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return 0 }
        var idx = text.startIndex
        var seenDot = false
        while idx < text.endIndex {
            let ch = text[idx]
            if ch >= "0" && ch <= "9" {
                idx = text.index(after: idx)
            } else if ch == "." && !seenDot {
                seenDot = true
                idx = text.index(after: idx)
            } else {
                break
            }
        }
        let numPart = String(text[..<idx])
        guard !numPart.isEmpty, numPart != ".",
              let value = Double(numPart), value.isFinite, value > 0 else {
            return 0
        }
        let unit = String(text[idx...]).trimmingCharacters(in: .whitespaces)
        if unit.isEmpty {
            return UInt64(value * 125_000.0)
        }
        if unit.contains(where: { $0.isWhitespace }) { return 0 }

        var prefixScale: Double = 1.0
        var base = unit
        if let first = unit.first {
            switch first {
            case "k", "K": prefixScale = 1_000.0; base = String(unit.dropFirst())
            case "m", "M": prefixScale = 1_000_000.0; base = String(unit.dropFirst())
            case "g", "G": prefixScale = 1_000_000_000.0; base = String(unit.dropFirst())
            case "t", "T": prefixScale = 1_000_000_000_000.0; base = String(unit.dropFirst())
            default: break
            }
        }
        let multiplier: Double
        switch base {
        case "Bps", "B/s":
            multiplier = prefixScale
        case "bps", "b/s":
            multiplier = prefixScale / 8.0
        default:
            let lowerBase = base.lowercased()
            if lowerBase == "bit" || lowerBase == "bits" || lowerBase == "bit/s" || lowerBase == "bits/s" {
                multiplier = prefixScale / 8.0
            } else {
                return 0
            }
        }
        let result = value * multiplier
        guard result.isFinite, result > 0, result < Double(UInt64.max) else { return 0 }
        return UInt64(result)
    }
}

final class ShadowQUICProxyStream: ProxyStream, @unchecked Sendable {
    private let cStream: SwiftQUICStream
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            cStream.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(cStream: SwiftQUICStream, queue: DispatchQueue) {
        self.cStream = cStream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        cStream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        cStream.receive(maximumLength: maximumLength) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() {
        cStream.finishSend()
    }

    func cancel() {
        cStream.cancel()
    }
}
