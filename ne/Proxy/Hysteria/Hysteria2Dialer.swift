import Foundation

/// 本文件的日志统一走 Diag（与其它原生拨号器一致）。
private enum HysteriaLog {
    static func log(_ s: String) { Diag.log("hysteria", s) }
}

/// Hysteria2 原生拨号器（QUIC + HTTP/3 认证，见 `Hysteria2SwiftClient.swift`）。
///
/// 一条 QUIC 连接可并发开多条双向流；连接在第一次拨号/建 UDP 会话时懒建立，
/// 认证失败或连接失效后下一次操作会换一条新连接。QUIC 传输、HTTP/3 认证、
/// TCP/UDP、端口跳跃都在 SwiftQUIC 上；salamander/gecko 只在包连接层由
/// `HysteriaQUICC.mm` 的 HQObfsCodec 处理。这里只做配置解析和
/// ProxyStream/UDPFlow 适配。
///
/// 配置字段沿用 mihomo 的 hysteria2 写法：
///   server / port / password(auth) / sni / skip-cert-verify
///   obfs=salamander|gecko + obfs-password + obfs-min/max-packet-size
///   up / down（Mbps 数值或 "100 Mbps" / "12.5 MB/s"）
///   ports="20000-20010,30000" + hop-interval（秒，最小 5）
final class Hysteria2Dialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["hysteria2", "hy2"] }

    private let server: String
    private let port: UInt16
    private let sni: String
    private let insecure: Bool
    private let auth: String
    private let downBps: UInt64
    private let upBps: UInt64
    private let obfsType: String
    private let obfsPassword: String
    private let geckoMin: Int
    private let geckoMax: Int
    private let portRanges: [ClosedRange<UInt16>]
    private let hopMinSeconds: Double
    private let hopMaxSeconds: Double
    private let maxDatagramSize: Int
    private let configError: String?
    /// realm 打洞参数；nil 表示直连服务端。
    private let realmOptions: Hysteria2RealmOptions?
    /// ECH：已解码的 ECHConfigList（mihomo ech-opts）；nil 表示不开 ECH。
    private let echConfigList: Data?
    /// mTLS 客户端证书（mihomo certificate/private-key）；空表示不做客户端认证。
    private let clientCertificate: QUICClientCertificate
    /// 证书 SHA-256 指纹 pinning（64 位十六进制）。
    private let fingerprint: String
    /// 节点级网络选项（interface-name / ip-version）。
    private let net: NetOptions

    private let lock = NSLock()
    private var client: (any Hysteria2ClientBackend)?
    private var clientEndpoint = ""

    /// realm 打洞是「一次性、可共享」的重操作：所有拨号/UDP 会话排队等同一个
    /// 结果，避免并发打洞互相踩 NAT 映射。
    private let realmLock = NSLock()
    private let realmQueue = DispatchQueue(label: "com.alick.flame.hysteria2.realm")
    private var realmTunnel: Hysteria2RealmTunnel?
    private var realmStarting = false
    private var realmWaiters: [@Sendable (Result<Hysteria2RealmTunnel, Error>) -> Void] = []

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let server = Hysteria2Dialer.trimmed(config["server"])
        let port = UInt16(Hysteria2Dialer.trimmed(config["port"])) ?? 0
        let auth = Hysteria2Dialer.first(config, ["password", "auth"])
        let sni = Hysteria2Dialer.trimmed(config["sni"])
        let insecure = config.bool("skip-cert-verify") || config.bool("insecure")
        let obfs = Hysteria2Dialer.trimmed(config["obfs"]).lowercased()
        let obfsPassword = Hysteria2Dialer.trimmed(config["obfs-password"])
        let rawGeckoMinStr = Hysteria2Dialer.trimmed(config["obfs-min-packet-size"])
        let rawGeckoMaxStr = Hysteria2Dialer.trimmed(config["obfs-max-packet-size"])
        let parsedGeckoMin = rawGeckoMinStr.isEmpty ? nil : Int(rawGeckoMinStr)
        let parsedGeckoMax = rawGeckoMaxStr.isEmpty ? nil : Int(rawGeckoMaxStr)
        let geckoMin: Int
        let geckoMax: Int
        if obfs == "gecko" {
            geckoMin = (parsedGeckoMin ?? 0) > 0 ? (parsedGeckoMin ?? 512) : 512
            geckoMax = (parsedGeckoMax ?? 0) > 0 ? (parsedGeckoMax ?? 1200) : 1200
        } else {
            geckoMin = parsedGeckoMin ?? 0
            geckoMax = parsedGeckoMax ?? 0
        }
        let downBps = Hysteria2Dialer.bandwidth(config["down"])
        let upBps = Hysteria2Dialer.bandwidth(config["up"])
        let rawHopInterval = Hysteria2Dialer.trimmed(config["hop-interval"])
        let parsedHop = Hysteria2Dialer.parseHopInterval(rawHopInterval)
        let rawMTU = Hysteria2Dialer.first(config, ["mtu", "max-datagram-size"])
        let parsedMTU = rawMTU.isEmpty ? nil : Int(rawMTU)
        let maxDatagramSize = parsedMTU ?? 1200

        var error: String?
        let realmParsed = Hysteria2RealmOptions.parse(config: config, maps: maps)
        // realm 配置解析提前做：配置了 realm 就必须走 realm，参数不完整时
        // 明确报错，不能因为缺项而悄悄直连服务端。
        if let realmError = realmParsed.error { error = realmError }
        let realmOptions = realmParsed.error == nil ? realmParsed.options : nil

        var parsedRanges: [ClosedRange<UInt16>] = []
        if let raw = config["ports"], !Hysteria2Dialer.trimmed(raw).isEmpty {
            if let ranges = Hysteria2Dialer.parsePortRanges(raw) {
                parsedRanges = ranges
            } else if error == nil {
                error = "hysteria2 ports 无效: \(raw)"
            }
        }

        if error == nil {
            if server.isEmpty { error = "hysteria2 需要 server" }
            else if port == 0 && parsedRanges.isEmpty { error = "hysteria2 需要 port 或 ports" }
            else if auth.isEmpty { error = "hysteria2 需要 password/auth" }
            else if !["", "salamander", "gecko"].contains(obfs) {
                error = "hysteria2 不支持 obfs=\(obfs)"
            } else if !obfs.isEmpty && obfsPassword.isEmpty {
                error = "hysteria2 obfs=\(obfs) 需要 obfs-password"
            } else if (!rawGeckoMinStr.isEmpty && (parsedGeckoMin == nil || parsedGeckoMin! < 0))
                        || (!rawGeckoMaxStr.isEmpty && (parsedGeckoMax == nil || parsedGeckoMax! < 0))
                        || (obfs == "gecko" && (geckoMin <= 0 || geckoMin > geckoMax || geckoMax > 2048))
                        || (obfs != "gecko" && (geckoMin < 0 || geckoMax < 0 || geckoMin > geckoMax || geckoMax > 2048)) {
                error = "hysteria2 gecko 包长无效 min=\(geckoMin) max=\(geckoMax)"
            } else if !rawHopInterval.isEmpty && parsedHop == nil {
                error = "hysteria2 hop-interval 无效: \(rawHopInterval)"
            } else if !rawMTU.isEmpty && (parsedMTU == nil || parsedMTU! < 1200 || parsedMTU! > 1452) {
                error = "hysteria2 mtu 无效: \(rawMTU)（范围 1200-1452）"
            }
        }
        if error == nil, realmOptions != nil, !parsedRanges.isEmpty {
            // 上游 hysteria2 client 同样禁止 realm 与端口跳跃同时配置：
            // realm 打洞得到的是固定对端地址，换端口就打到别处了。
            error = "hysteria2 realm 与 ports/端口跳跃互斥"
        }
        // ECH（mihomo ech-opts）：Hysteria2 的 QUIC TLS 走 QUICTLSBridge，
        // 可以直接 SSL_set1_ech_config_list。配置错误必须明确失败，不能
        // 静默当成普通 TLS 连接。
        let ech = QUICEchOptions.parse(maps: maps)
        if error == nil, let echError = ech.configError {
            error = "hysteria2 \(echError)"
        }
        // mTLS 客户端证书（mihomo certificate/private-key）：与 ECH 可以叠加，
        // 两者都在同一个 QUICTLSBridge SSL 对象上生效。
        let clientCert = QUICClientCertificate.parse(config: config)
        if error == nil, let certError = clientCert.error {
            error = "hysteria2 \(certError)"
        }
        var parsedFingerprint = ""
        let rawFingerprint = Hysteria2Dialer.trimmed(config["fingerprint"])
        if error == nil, !rawFingerprint.isEmpty {
            let normalized = rawFingerprint.replacingOccurrences(of: ":", with: "").lowercased()
            if normalized.count == 64 && normalized.allSatisfy({ $0.isHexDigit }) {
                parsedFingerprint = normalized
            } else {
                error = "hysteria2 fingerprint 必须是 32 字节（sha256）十六进制"
            }
        }
        let netParsed = NetOptions.parse(config: config)
        if error == nil, let netError = netParsed.error {
            error = "hysteria2 网络选项无效：\(netError)"
        }
        if error == nil, !Hysteria2Dialer.trimmed(config["client-fingerprint"]).isEmpty {
            error = "hysteria2 尚未实现 client-fingerprint（不能静默忽略）"
        }

        self.server = server
        self.port = port > 0 ? port : (parsedRanges.first?.lowerBound ?? 0)
        self.sni = sni.isEmpty ? server : sni
        self.insecure = insecure
        self.auth = auth
        self.downBps = downBps
        self.upBps = upBps
        self.obfsType = obfs
        self.obfsPassword = obfsPassword
        self.geckoMin = geckoMin
        self.geckoMax = geckoMax
        self.portRanges = parsedRanges
        self.hopMinSeconds = parsedHop?.min ?? 30
        self.hopMaxSeconds = parsedHop?.max ?? 30
        self.maxDatagramSize = maxDatagramSize
        self.realmOptions = realmOptions
        self.echConfigList = error == nil ? ech.configList : nil
        self.clientCertificate = error == nil ? clientCert : .none
        self.fingerprint = error == nil ? parsedFingerprint : ""
        self.net = netParsed.options
        self.configError = error
    }

    deinit {
        client?.cancel()
        realmTunnel?.close()
    }

    func resetPooledConnections() {
        lock.lock()
        let oldClient = client
        client = nil
        clientEndpoint = ""
        lock.unlock()
        oldClient?.cancel()

        realmLock.lock()
        let oldRealm = realmTunnel
        realmTunnel = nil
        realmLock.unlock()
        oldRealm?.close()
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = trimmed(config["server"])
        let port = UInt16(trimmed(config["port"])) ?? 0
        let hasPorts = !trimmed(config["ports"]).isEmpty
        guard !server.isEmpty,
              (port > 0 || hasPorts),
              !first(config, ["password", "auth"]).isEmpty else { return false }
        // 结构性错误只影响这一个节点：返回 true 让 DialerRegistry 接管，
        // 拨号时给出明确错误，而不是静默交给已删除的 Go 实现。
        return true
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard configError == nil else {
            completion(.failure(DialerError.badConfig(configError ?? "hysteria2 配置无效")))
            return
        }
        guard realmOptions != nil else {
            let client = preparedClient(host: server, port: port)
            openStream(client: client, host: host, port: targetPort,
                       queue: queue, completion: completion)
            return
        }
        obtainRealmTunnel { [weak self] result in
            guard let self else {
                queue.async {
                    completion(.failure(DialerError.transport("hysteria2 realm: 拨号器已释放")))
                }
                return
            }
            switch result {
            case .failure(let error):
                let message = error.localizedDescription
                HysteriaLog.log("hysteria2 realm fail \(host):\(targetPort) \(message)")
                // 明确失败：不退回直连服务端。
                queue.async {
                    completion(.failure(DialerError.transport("hysteria2 realm: \(message)")))
                }
            case .success(let tunnel):
                HysteriaLog.log("hysteria2 realm ok relay=\(tunnel.relayHost):\(tunnel.relayPort)")
                let client = self.preparedClient(host: tunnel.relayHost,
                                                 port: tunnel.relayPort)
                self.openStream(client: client, host: host, port: targetPort,
                                queue: queue, completion: completion)
            }
        }
    }

    private func openStream(client: any Hysteria2ClientBackend,
                            host: String, port targetPort: UInt16,
                            queue: DispatchQueue,
                            completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        client.openStream(toHost: host, port: targetPort) { [weak self] stream, error in
            guard let stream else {
                if let self, !client.usable { self.discard(client) }
                let message = error?.localizedDescription ?? "打开流失败"
                HysteriaLog.log("hysteria2 fail \(host):\(targetPort) \(message)")
                queue.async {
                    completion(.failure(DialerError.transport("hysteria2: \(message)")))
                }
                return
            }
            HysteriaLog.log("hysteria2 ok \(host):\(targetPort) "
                             + "server=\(self?.server ?? "?"):\(self?.port ?? 0)")
            let wrapped = Hysteria2ProxyStream(stream: stream, queue: queue)
            queue.async { completion(.success(wrapped)) }
        }
    }

    var supportsEndpointIndependentUDP: Bool { configError == nil }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard configError == nil else { return nil }
        let endpoint: (host: String, port: UInt16)
        if realmOptions != nil {
            // UDP 会话只能建在已有 QUIC 连接上；realm 未打通时这里阻塞等
            // 同一个打洞结果（最多 30s），不会退回直连。
            guard let tunnel = waitForRealmTunnel(timeout: 30) else {
                HysteriaLog.log("hysteria2 realm UDP 打洞失败或超时 \(host):\(port)")
                return nil
            }
            endpoint = (tunnel.relayHost, tunnel.relayPort)
        } else {
            endpoint = (self.server, self.port)
        }
        let client = preparedClient(host: endpoint.host, port: endpoint.port)
        var session: (any Hysteria2UDPHandle)?
        let semaphore = DispatchSemaphore(value: 0)
        let box = RealmResultBox<(any Hysteria2UDPHandle?, Error?)>()
        client.createUDPSession { created, error in
            box.set((created, error))
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 10) == .timedOut {
            HysteriaLog.log("hysteria2 UDP 会话超时 \(host):\(port)")
            return nil
        }
        guard let value = box.get() else { return nil }
        session = value.0
        if let error = value.1 {
            HysteriaLog.log("hysteria2 UDP 会话失败 \(host):\(port) "
                             + error.localizedDescription)
        }
        guard let session else {
            if !client.usable { discard(client) }
            return nil
        }
        return Hysteria2UDPTransport(session: session)
    }

    // MARK: - realm 打洞

    private enum ClientEndpointKey {
        static func make(_ host: String, _ port: UInt16) -> String {
            (host.contains(":") ? "[\(host)]" : host) + ":\(port)"
        }
    }

    /// 取得（或等待）本节点的 realm 打洞结果；回调固定在 realmQueue 上。
    private func obtainRealmTunnel(
        completion: @escaping @Sendable (Result<Hysteria2RealmTunnel, Error>) -> Void) {
        guard let options = realmOptions else {
            completion(.failure(DialerError.badConfig("hysteria2 未配置 realm")))
            return
        }
        realmLock.lock()
        if let tunnel = realmTunnel {
            realmLock.unlock()
            completion(.success(tunnel))
            return
        }
        realmWaiters.append(completion)
        if realmStarting {
            realmLock.unlock()
            return
        }
        realmStarting = true
        realmLock.unlock()
        Hysteria2Realm.open(options: options, queue: realmQueue) { [weak self] result in
            guard let self else { return }
            self.realmLock.lock()
            self.realmStarting = false
            let waiters = self.realmWaiters
            self.realmWaiters.removeAll()
            if case .success(let tunnel) = result {
                self.realmTunnel = tunnel
            }
            self.realmLock.unlock()
            for waiter in waiters { waiter(result) }
        }
    }

    /// UDP 路径用：同步等 realm 打洞结果。
    private func waitForRealmTunnel(timeout: Double) -> Hysteria2RealmTunnel? {
        let box = RealmResultBox<Result<Hysteria2RealmTunnel, Error>>()
        let semaphore = DispatchSemaphore(value: 0)
        obtainRealmTunnel { result in
            box.set(result)
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + timeout) == .timedOut { return nil }
        guard case .success(let tunnel)? = box.get() else { return nil }
        return tunnel
    }

    private func preparedClient(host: String,
                                port: UInt16) -> any Hysteria2ClientBackend {
        lock.lock()
        defer { lock.unlock() }
        let endpoint = ClientEndpointKey.make(host, port)
        if let client, client.usable, self.clientEndpoint == endpoint { return client }
        // 目标端点变了（realm 中继端口不会变，极端情况下也不复用旧连接）。
        client?.cancel()
        let fresh = Hysteria2SwiftClient(
            server: host, port: port, sni: sni, insecure: insecure,
            auth: auth, downBps: downBps, upBps: upBps,
            obfsType: obfsType, obfsPassword: obfsPassword,
            geckoMin: geckoMin, geckoMax: geckoMax,
            portRanges: portRanges, hopMinSeconds: hopMinSeconds, hopMaxSeconds: hopMaxSeconds,
            maxDatagramSize: maxDatagramSize,
            echConfigList: echConfigList, clientCertificate: clientCertificate,
            fingerprint: fingerprint,
            interfaceName: net.interfaceName, ipVersion: net.ipVersion.rawValue)
        fresh.onInvalidated = { [weak self, weak fresh] in
            guard let self, let fresh else { return }
            self.discard(fresh)
        }
        client = fresh
        clientEndpoint = endpoint
        return fresh
    }

    private func discard(_ old: any Hysteria2ClientBackend) {
        lock.lock()
        let matched = client === old
        if matched { client = nil }
        lock.unlock()
        if matched && realmOptions != nil {
            realmLock.lock()
            let staleTunnel = realmTunnel
            realmTunnel = nil
            realmLock.unlock()
            staleTunnel?.close()
        }
    }

    // MARK: - 配置解析

    static func trimmed(_ value: String?) -> String {
        (value ?? "").trimmingCharacters(in: .whitespaces)
    }

    static func first(_ config: [String: String], _ keys: [String]) -> String {
        for key in keys {
            let value = trimmed(config[key])
            if !value.isEmpty { return value }
        }
        return ""
    }

    /// mihomo 的 up/down（返回 bytes/sec）：纯数字按 Mbps 解释，带单位时严格区分 B（字节）与 b（比特），
    /// 支持可选空白与 K/M/G/T 前缀；非法字符串返回 0。
    static func bandwidth(_ raw: String?) -> UInt64 {
        let text = trimmed(raw)
        guard !text.isEmpty else { return 0 }
        // 拆出前导数字（整数或小数）与尾部单位（允许无空格或任意水平空白）。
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
        // 不允许单位里还有多余空白段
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

    /// 解析 ports（支持 `,` 与 `/` 分隔，如 "20000-50000/10000,30000"），以闭区间数组存储不占内存。
    static func parsePortRanges(_ raw: String) -> [ClosedRange<UInt16>]? {
        var ranges: [ClosedRange<UInt16>] = []
        for part in raw.split(whereSeparator: { $0 == "," || $0 == "/" }) {
            let item = part.trimmingCharacters(in: .whitespaces)
            if item.isEmpty { continue }
            if item.contains("-") {
                let bounds = item.split(separator: "-", omittingEmptySubsequences: false)
                guard bounds.count == 2,
                      let lower = UInt16(bounds[0].trimmingCharacters(in: .whitespaces)),
                      let upper = UInt16(bounds[1].trimmingCharacters(in: .whitespaces)),
                      lower > 0, upper >= lower else { return nil }
                ranges.append(lower...upper)
            } else {
                guard let value = UInt16(item), value > 0 else { return nil }
                ranges.append(value...value)
            }
        }
        return ranges.isEmpty ? nil : ranges
    }

    /// 解析 hop-interval（支持单值如 "10" 或区间如 "30-60"；小于 5 秒夹紧到 5 秒）。
    static func parseHopInterval(_ raw: String) -> (min: Double, max: Double)? {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return nil }
        if trimmed.contains("-") {
            let parts = trimmed.split(separator: "-", omittingEmptySubsequences: false)
            guard parts.count == 2,
                  let lo = Double(parts[0].trimmingCharacters(in: .whitespaces)),
                  let hi = Double(parts[1].trimmingCharacters(in: .whitespaces)),
                  lo > 0, hi >= lo else { return nil }
            let clampedLo = max(5.0, lo)
            let clampedHi = max(clampedLo, hi)
            return (clampedLo, clampedHi)
        }
        guard let v = Double(trimmed), v > 0 else { return nil }
        let clamped = max(5.0, v)
        return (clamped, clamped)
    }

    /// 按区间均匀随机选取端口（支持任意大范围）。
    static func randomPort(in ranges: [ClosedRange<UInt16>], excluding: UInt16? = nil) -> UInt16? {
        let total = ranges.reduce(0) { $0 + Int($1.upperBound) - Int($1.lowerBound) + 1 }
        guard total > 0 else { return nil }
        for _ in 0..<8 {
            var offset = Int.random(in: 0..<total)
            for range in ranges {
                let span = Int(range.upperBound) - Int(range.lowerBound) + 1
                if offset < span {
                    let chosen = UInt16(Int(range.lowerBound) + offset)
                    if chosen != excluding || total == 1 { return chosen }
                    break
                }
                offset -= span
            }
        }
        for range in ranges {
            if range.lowerBound != excluding { return range.lowerBound }
            if range.upperBound != excluding { return range.upperBound }
        }
        return ranges.first?.lowerBound
    }
}

// MARK: - SwiftQUIC 后端接口
protocol Hysteria2ClientBackend: AnyObject, Sendable {
    var udpEnabled: Bool { get }
    var usable: Bool { get }
    func openStream(toHost host: String, port: UInt16,
                    completion: @escaping (any Hysteria2StreamHandle?, Error?) -> Void)
    func createUDPSession(completion: @escaping (any Hysteria2UDPHandle?, Error?) -> Void)
    func cancel()
}

/// 一条已完成 TCPRequest/TCPResponse 的 Hysteria2 双向流。
protocol Hysteria2StreamHandle: AnyObject, Sendable {
    var failureHandler: ((Error) -> Void)? { get set }
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    func finishSend()
    func cancel()
}

/// 一个 Hysteria2 UDP 会话（DATAGRAM 的 sessionID）。
protocol Hysteria2UDPHandle: AnyObject, Sendable {
    /// completion 恰好调用一次：数据报交给 QUIC 层后，或该数据报失败时。
    /// 实现可以把数据报合并到突发批次后统一发送。
    func send(_ payload: Data, host: String, port: UInt16,
              completion: @escaping (Error?) -> Void)
    func receive() -> (payload: Data, address: String)?
    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool
    func close()
}

extension Hysteria2UDPHandle {
    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool { false }
}

/// 把 Hysteria2 流适配成 ProxyStream。
final class Hysteria2ProxyStream: ProxyStream, @unchecked Sendable {
    private let stream: any Hysteria2StreamHandle
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard onFailure != nil else { return }
            stream.failureHandler = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.onFailure?(error) }
            }
        }
    }

    init(stream: any Hysteria2StreamHandle, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        stream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        stream.receive(maximumLength: maximumLength) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() { stream.finishSend() }
    func cancel() { stream.cancel() }
}

/// Hysteria2 UDP 会话 → 引擎的 UDPFlowTransport。
final class Hysteria2UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let session: any Hysteria2UDPHandle
    private let lock = NSLock()
    private var closed = false

    /// 数据报异步发送失败（待发队列满、会话已关闭、QUIC 层拒绝）的计数。
    /// 每包都会走完成回调，回调闭包不捕获实例，避免每包一次上下文分配。
    private static let sendFailureLock = NSLock()
    nonisolated(unsafe) private static var sendFailureCount: UInt64 = 0

    var isEndpointIndependent: Bool { true }

    init(session: any Hysteria2UDPHandle) {
        self.session = session
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return DialerError.transport("hysteria2 UDP 会话已关闭") }
        guard payload.count <= 4096 else {
            return DialerError.badConfig("hysteria2 UDP 载荷 \(payload.count)B 超过协议上限 4096B")
        }
        session.send(payload, host: host, port: port) { error in
            if let error { Hysteria2UDPTransport.recordSendFailure(error) }
        }
        return nil
    }

    /// 失败日志按累计次数取 2 的幂次记录：正常路径不写日志，过载丢弃时
    /// 日志指数级稀疏，不会让日志本身放大过载。
    private static func recordSendFailure(_ error: Error) {
        sendFailureLock.lock()
        sendFailureCount &+= 1
        let total = sendFailureCount
        sendFailureLock.unlock()
        guard total == 1 || total & (total &- 1) == 0 else { return }
        HysteriaLog.log("hysteria2 UDP 数据报发送失败（累计 \(total)）：\(error.localizedDescription)")
    }

    func receive() -> (payload: Data, address: String)? {
        session.receive()
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        session.startReceiving(on: queue, handler: handler)
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        session.close()
    }
}
