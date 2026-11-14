import Dispatch
import Foundation
import Network
import Security

/// TUIC v5（QUIC）。
///
/// 线上格式（SPEC.md，实现是本仓库自己写的）：
///
///     一条 QUIC 连接（ALPN 默认 h3），认证一次：
///       单向流：[0x05][0x00][uuid 16][token 32]
///       token = TLS Keying Material Exporter(label=uuid 原始 16 字节,
///               context=原始口令, 32 字节)
///     每条 TCP：[0x05][0x01][地址] 之后就是裸 TCP 数据（双向流）
///     地址：0x00 域名（长度前缀）/ 0x01 IPv4 / 0x02 IPv6 + 端口 u16 BE
///
/// 只做 TCP：本仓库的原生转发层没有 UDP，TUIC 的 Packet / datagram 路径由
/// mihomo 继续承担。一个 QUIC 连接被同一节点的所有连接复用。
final class TUICDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["tuic"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let password: String
    private let config: [String: String]
    private let core: TUICCore?
    private let configError: String?

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        let server = config["server"] ?? ""
        let port = UInt16(config["port"] ?? "") ?? 0
        let password = config["password"] ?? ""
        self.server = server
        self.port = port
        self.password = password

        if server.isEmpty || port == 0 {
            configError = "tuic 需要 server 与 port"
            core = nil
        } else if password.isEmpty {
            configError = "tuic 需要 password"
            core = nil
        } else if let uuid = TUICAddress.parseUUID(config["uuid"] ?? "") {
            let alpn = (config["alpn"] ?? "h3")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            core = TUICCore(host: server, port: port, uuid: uuid,
                            password: password,
                            alpn: alpn.isEmpty ? ["h3"] : alpn,
                            skipVerify: config.bool("skip-cert-verify"))
            configError = nil
        } else {
            configError = "tuic 需要合法的 uuid"
            core = nil
        }
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard let core else {
            completion(.failure(DialerError.badConfig(configError ?? "tuic 配置无效")))
            return
        }
        guard let address = TUICAddress.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        Task {
            do {
                let stream = try await core.openTCP(address: address)
                let wrapped = TUICStream(stream: stream, queue: queue)
                queue.async { completion(.success(wrapped)) }
            } catch {
                queue.async {
                    completion(.failure(DialerError.transport("tuic: \(error)")))
                }
            }
        }
    }

    /// UDP：TUIC v5 的 Packet 走 QUIC datagram（native 模式）。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? {
        guard let core else { return nil }
        return TUICUDPTransport(core: core)
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = config["server"] ?? ""
        guard !server.isEmpty,
              let port = UInt16(config["port"] ?? ""), port > 0,
              !(config["password"] ?? "").isEmpty,
              TUICAddress.parseUUID(config["uuid"] ?? "") != nil else {
            return false
        }
        // 新 API 的 SNI 固定取 endpoint host，不能单独指定 SNI；IP + SNI 这类
        // 节点（CDN 靠 SNI 选证书）继续走 Go，避免握手失败
        let sni = (config["sni"] ?? "").trimmingCharacters(in: .whitespaces)
        if !sni.isEmpty, sni != server { return false }
        return true
    }
}

/// 一个节点上的 QUIC 连接：认证一次，之后所有 TCP 连接共用。
actor TUICCore {
    private let host: String
    private let port: UInt16
    private let uuid: Data
    private let password: Data
    private let alpn: [String]
    private let skipVerify: Bool
    private var connection: NetworkConnection<QUIC>?
    private var authenticated = false
    /// 并发 connect 只允许一个在建立连接，其他人等它的结果
    private var creating: Task<NetworkConnection<QUIC>, Error>?
    private var heartbeat: Task<Void, Never>?
    private var datagrams: QUIC.Datagrams<QUICDatagram>?
    private var datagramTask: Task<Void, Never>?
    private var usableDatagram = 1200
    private var udpFlows: [UInt16: TUICUDPFlow] = [:]
    private var defrag: [UInt32: (total: UInt8, parts: [UInt8: Data])] = [:]
    private var nextAssoc: UInt16 = 1

    init(host: String, port: UInt16, uuid: Data, password: String,
         alpn: [String], skipVerify: Bool) {
        self.host = host
        self.port = port
        self.uuid = uuid
        self.password = Data(password.utf8)
        self.alpn = alpn
        self.skipVerify = skipVerify
    }

    func openTCP(address: Data) async throws -> QUIC.Stream<QUICStream> {
        do {
            return try await openTCPOnce(address: address)
        } catch {
            // 连接可能已经断了（服务端空闲超时等）：丢掉重来一次
            connection = nil
            authenticated = false
            return try await openTCPOnce(address: address)
        }
    }

    private func openTCPOnce(address: Data) async throws -> QUIC.Stream<QUICStream> {
        let conn = try await ensure()
        let stream = try await conn.openStream(directionality: .bidirectional)
        var header = Data([0x05, 0x01])
        header.append(address)
        try await stream.send(header)
        return stream
    }

    // MARK: - UDP（Packet over QUIC datagram）

    func openUDPFlow() async throws -> TUICUDPFlow {
        _ = try await ensure()
        var assoc = nextAssoc
        while udpFlows[assoc] != nil {
            assoc = assoc &+ 1
            if assoc == 0 { assoc = 1 }
        }
        nextAssoc = assoc &+ 1
        if nextAssoc == 0 { nextAssoc = 1 }
        let flow = TUICUDPFlow(core: self, assocID: assoc)
        udpFlows[assoc] = flow
        return flow
    }

    func sendUDP(_ payload: Data, host: String, port: UInt16,
                 assocID: UInt16) async throws {
        guard let datagrams else {
            throw DialerError.transport("tuic datagram 未就绪")
        }
        guard let address = TUICAddress.encode(host: host, port: port) else {
            throw DialerError.badConfig("tuic UDP 目标地址无效")
        }
        let headerSize = 10 + address.count
        guard usableDatagram > headerSize + 1 else {
            throw DialerError.transport("tuic datagram 太小")
        }
        let maxPayload = usableDatagram - headerSize
        let total = max(1, (payload.count + maxPayload - 1) / maxPayload)
        guard total <= 255 else {
            throw DialerError.transport("tuic UDP 载荷过大")
        }
        let pktID = UInt16.random(in: .min ... .max)
        for i in 0..<total {
            let start = i * maxPayload
            let end = min(payload.count, start + maxPayload)
            let chunk = payload.subdata(in: start..<end)
            var packet = Data([0x05, 0x02])
            packet.append(contentsOf: [UInt8(assocID >> 8), UInt8(assocID & 0xff)])
            packet.append(contentsOf: [UInt8(pktID >> 8), UInt8(pktID & 0xff)])
            packet.append(UInt8(total))
            packet.append(UInt8(i))
            packet.append(contentsOf: [UInt8(chunk.count >> 8), UInt8(chunk.count & 0xff)])
            packet.append(address)
            packet.append(chunk)
            guard packet.count <= usableDatagram else {
                throw DialerError.transport("tuic UDP 分片过大")
            }
            try await datagrams.send(packet)
        }
    }

    func closeUDPFlow(assocID: UInt16) async {
        udpFlows.removeValue(forKey: assocID)
        defrag = defrag.filter { ($0.key >> 16) != UInt32(assocID) }
        do {
            let conn = try await ensure()
            let stream = try await conn.openStream(directionality: .unidirectional)
            try await stream.send(
                Data([0x05, 0x03, UInt8(assocID >> 8), UInt8(assocID & 0xff)]),
                endOfStream: true)
        } catch {}
    }

    private func handleDatagram(_ data: Data) {
        if data == Data([0x05, 0x04]) { return }
        guard data.count >= 2, data[0] == 0x05, data[1] == 0x02 else { return }
        var offset = 2
        guard let assoc = readU16(data, &offset),
              let pkt = readU16(data, &offset),
              let total = readU8(data, &offset),
              let frag = readU8(data, &offset),
              let size = readU16(data, &offset),
              let (host, port) = TUICAddress.decode(data, offset: &offset),
              offset + Int(size) <= data.count else { return }
        let payload = data.subdata(in: offset..<offset + Int(size))
        let address = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
        if total <= 1 {
            deliverUDP(assoc, payload, address)
            return
        }
        let key = UInt32(assoc) << 16 | UInt32(pkt)
        var entry = defrag[key] ?? (total, [:])
        entry.parts[frag] = payload
        if entry.parts.count >= Int(total) {
            var joined = Data()
            for i in 0..<total {
                guard let part = entry.parts[i] else { return }
                joined.append(part)
            }
            defrag.removeValue(forKey: key)
            deliverUDP(assoc, joined, address)
        } else {
            defrag[key] = entry
        }
    }

    private func deliverUDP(_ assoc: UInt16, _ payload: Data, _ address: String) {
        udpFlows[assoc]?.deliver(payload, address: address)
    }

    private func readU8(_ data: Data, _ offset: inout Int) -> UInt8? {
        guard offset < data.count else { return nil }
        defer { offset += 1 }
        return data[offset]
    }

    private func readU16(_ data: Data, _ offset: inout Int) -> UInt16? {
        guard offset + 2 <= data.count else { return nil }
        defer { offset += 2 }
        return UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
    }

    private func ensure() async throws -> NetworkConnection<QUIC> {
        if let connection, authenticated { return connection }
        if let creating { return try await creating.value }
        let task = Task { try await self.createConnection() }
        creating = task
        do {
            let conn = try await task.value
            connection = conn
            authenticated = true
            creating = nil
            return conn
        } catch {
            creating = nil
            throw error
        }
    }

    private func createConnection() async throws -> NetworkConnection<QUIC> {
        // 必须开 datagram：TUIC 的心跳走 QUIC datagram，服务端发心跳失败会直接
        // 关掉整条连接（实测 200MB 下载在 80MB 左右断在 "datagram support disabled"）
        var options = QUIC(alpn: alpn)
            .maxDatagramFrameSize(1200)
            .initialMaxData(64 * 1024 * 1024)
            .initialMaxStreamDataBidirectionalLocal(16 * 1024 * 1024)
            .initialMaxBidirectionalStreams(128)
        if skipVerify {
            options = options.tls.certificateValidator { _, _ in true }
        }
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            throw DialerError.badConfig("tuic 端口无效")
        }
        let conn = NetworkConnection(to: .hostPort(host: .init(host), port: endpointPort)) {
            options
        }
        try await waitReady(conn)
        guard let token = exportToken(meta: conn.securityProtocolMetadata) else {
            throw DialerError.transport("tuic TLS exporter 失败")
        }
        let auth = try await conn.openStream(directionality: .unidirectional)
        var command = Data([0x05, 0x00])
        command.append(uuid)
        command.append(token)
        try await auth.send(command, endOfStream: true)
        let datagrams = try await conn.datagrams
        self.datagrams = datagrams
        usableDatagram = max(512, min(conn.usableDatagramFrameSize,
                                      datagrams.maximumDatagramSize))
        datagramTask?.cancel()
        datagramTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    let message = try await datagrams.receive()
                    guard let self else { return }
                    await self.handleDatagram(message.content)
                } catch {
                    return
                }
            }
        }
        heartbeat?.cancel()
        heartbeat = Task {
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: 10_000_000_000)
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                do {
                    try await datagrams.send(Data([0x05, 0x04]))
                } catch {
                    return
                }
            }
        }
        return conn
    }

    private func waitReady(_ conn: NetworkConnection<QUIC>) async throws {
        try await withCheckedThrowingContinuation { continuation in
            let box = ReadyBox(continuation)
            conn.onStateUpdate { _, state in box.update(state) }
            _ = conn.start()
        }
    }

    private func exportToken(meta: sec_protocol_metadata_t) -> Data? {
        var result: Data?
        uuid.withUnsafeBytes { label in
            password.withUnsafeBytes { context in
                guard let secret = sec_protocol_metadata_create_secret_with_context(
                    meta, label.count, label.baseAddress!.assumingMemoryBound(to: CChar.self),
                    context.count, context.baseAddress!.assumingMemoryBound(to: UInt8.self),
                    32) else { return }
                result = Data(secret as DispatchData)
            }
        }
        return result
    }
}

/// 一条 UDP 会话（assoc ID）的客户端状态：发送走 core，接收由 datagram loop 投递。
final class TUICUDPFlow: UDPFlowTransport, @unchecked Sendable {
    let assocID: UInt16
    private weak var core: TUICCore?
    private let lock = NSCondition()
    private var queue: [(payload: Data, address: String)] = []
    private var closed = false

    init(core: TUICCore, assocID: UInt16) {
        self.core = core
        self.assocID = assocID
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if isClosed { return DialerError.transport("tuic UDP 已关闭") }
        guard let core else { return DialerError.transport("tuic UDP 已释放") }
        let box = ErrorBox()
        let sem = DispatchSemaphore(value: 0)
        Task {
            do {
                try await core.sendUDP(payload, host: host, port: port, assocID: assocID)
            } catch {
                box.set(error)
            }
            sem.signal()
        }
        sem.wait()
        return box.get()
    }

    func receive() -> (payload: Data, address: String)? {
        lock.lock()
        defer { lock.unlock() }
        while queue.isEmpty && !closed { lock.wait() }
        if queue.isEmpty { return nil }
        return queue.removeFirst()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.broadcast()
        lock.unlock()
        let core = self.core
        Task { await core?.closeUDPFlow(assocID: assocID) }
    }

    func deliver(_ payload: Data, address: String) {
        lock.lock()
        queue.append((payload, address))
        lock.broadcast()
        lock.unlock()
    }

    private final class ErrorBox: @unchecked Sendable {
        private let lock = NSLock()
        private var error: Error?
        func set(_ error: Error) { lock.lock(); self.error = error; lock.unlock() }
        func get() -> Error? { lock.lock(); defer { lock.unlock() }; return error }
    }
}

/// 懒建立 TUIC UDP 会话；引擎可能在创建 transport 后立刻 send。
final class TUICUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let core: TUICCore
    private let lock = NSCondition()
    private var flow: TUICUDPFlow?
    private var failure: Error?
    private var opening = false
    private var closed = false

    init(core: TUICCore) { self.core = core }

    private func ensureFlow() -> TUICUDPFlow? {
        lock.lock()
        if let flow { lock.unlock(); return flow }
        if failure != nil || closed { lock.unlock(); return nil }
        if !opening {
            opening = true
            lock.unlock()
            Task { [weak self] in
                guard let self else { return }
                do {
                    let flow = try await self.core.openUDPFlow()
                    self.setFlow(flow)
                } catch {
                    self.setFailure(error)
                }
            }
        } else {
            lock.unlock()
        }
        lock.lock()
        while flow == nil && failure == nil && !closed { lock.wait() }
        let result = flow
        lock.unlock()
        return result
    }

    private func setFlow(_ flow: TUICUDPFlow) {
        lock.lock(); self.flow = flow; opening = false; lock.broadcast(); lock.unlock()
    }

    private func setFailure(_ error: Error) {
        lock.lock(); failure = error; opening = false; lock.broadcast(); lock.unlock()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard let flow = ensureFlow() else {
            lock.lock(); defer { lock.unlock() }
            return failure ?? DialerError.transport("tuic UDP 未建立")
        }
        return flow.send(payload, host: host, port: port)
    }

    func receive() -> (payload: Data, address: String)? {
        guard let flow = ensureFlow() else { return nil }
        return flow.receive()
    }

    func close() {
        lock.lock()
        closed = true
        let flow = self.flow
        lock.broadcast()
        lock.unlock()
        flow?.close()
    }
}

/// 等待 QUIC 连接 ready 的桥；超时/失败都抛错。
private final class ReadyBox: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?

    init(_ continuation: CheckedContinuation<Void, Error>) {
        self.continuation = continuation
        DispatchQueue.global().asyncAfter(deadline: .now() + 15) { [weak self] in
            self?.finish(.failure(DialerError.transport("tuic 连接超时")))
        }
    }

    func update(_ state: NetworkChannel<QUIC>.State) {
        switch state {
        case .ready:
            finish(.success(()))
        case .failed(let error):
            finish(.failure(DialerError.transport("tuic 连接失败：\(error)")))
        case .cancelled:
            finish(.failure(DialerError.transport("tuic 连接被取消")))
        default:
            break
        }
    }

    private func finish(_ result: Result<Void, Error>) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(with: result)
    }
}

/// 一条 TUIC 双向流，对转发层暴露 ProxyStream。
///
/// 发送走 AsyncStream 队列（保证顺序），接收用按需拉取（天然背压）：
/// 只有转发层要数据时才 await QUIC 的 receive。
final class TUICStream: ProxyStream, @unchecked Sendable {
    private enum Outgoing: @unchecked Sendable {
        case data(Data, (Error?) -> Void)
        case finish
    }

    private let stream: QUIC.Stream<QUICStream>
    private let queue: DispatchQueue
    private let sendStream: AsyncStream<Outgoing>
    private let sendContinuation: AsyncStream<Outgoing>.Continuation

    private var inbound = Data()
    private var eof = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var pulling = false
    private var closed = false

    var onFailure: ((Error) -> Void)?

    init(stream: QUIC.Stream<QUICStream>, queue: DispatchQueue) {
        self.stream = stream
        self.queue = queue
        let pair = AsyncStream.makeStream(of: Outgoing.self)
        sendStream = pair.stream
        sendContinuation = pair.continuation
        Task { [weak self] in
            for await item in pair.stream {
                guard let self else { return }
                switch item {
                case .data(let data, let completion):
                    do {
                        try await self.stream.send(data)
                        self.queue.async { completion(nil) }
                    } catch {
                        self.queue.async {
                            completion(error)
                            self.fail(error)
                        }
                        return
                    }
                case .finish:
                    do {
                        try await self.stream.send(Data(), endOfStream: true)
                    } catch {
                        self.queue.async { self.fail(error) }
                    }
                    return
                }
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard failure == nil, !closed else {
            completion(failure ?? DialerError.transport("流已关闭"))
            return
        }
        sendContinuation.yield(.data(data, completion))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if let failure { completion(nil, false, failure); return }
        if !inbound.isEmpty {
            let n = min(inbound.count, maximumLength)
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            completion(chunk, false, nil)
            return
        }
        if eof {
            completion(nil, true, nil)
            return
        }
        pendingReceive = completion
        pendingMaximum = maximumLength
        pull()
    }

    func finishSend() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    func cancel() {
        guard !closed else { return }
        closed = true
        sendContinuation.yield(.finish)
    }

    private func pull() {
        guard !pulling, !closed, failure == nil, !eof else { return }
        pulling = true
        Task { [weak self] in
            guard let self else { return }
            do {
                let message = try await self.stream.receive(atLeast: 1, atMost: 64 * 1024)
                let data = message.content
                let ended = message.metadata.endOfStream
                self.queue.async {
                    self.pulling = false
                    self.inbound.append(data)
                    if ended { self.eof = true }
                    self.deliver()
                }
            } catch {
                self.queue.async {
                    self.pulling = false
                    self.fail(error)
                }
            }
        }
    }

    private func deliver() {
        guard let completion = pendingReceive else { return }
        if !inbound.isEmpty {
            let n = min(inbound.count, max(1, pendingMaximum))
            let chunk = Data(inbound.prefix(n))
            inbound.removeFirst(n)
            pendingReceive = nil
            completion(chunk, false, nil)
        } else if eof {
            pendingReceive = nil
            completion(nil, true, nil)
        } else {
            pull()
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        sendContinuation.finish()
        let pending = pendingReceive
        pendingReceive = nil
        pending?(nil, false, error)
        onFailure?(error)
    }
}

/// TUIC 的地址编码与 UUID 解析。
enum TUICAddress {
    static func parseUUID(_ text: String) -> Data? {
        let hex = text.replacingOccurrences(of: "-", with: "").lowercased()
        guard hex.count == 32 else { return nil }
        var out = Data(capacity: 16)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }

    /// 解析 Packet 里的地址：0x00 域名 / 0x01 IPv4 / 0x02 IPv6 + 端口 u16。
    static func decode(_ data: Data, offset: inout Int) -> (String, UInt16)? {
        guard offset < data.count else { return nil }
        let type = data[offset]; offset += 1
        var host: String
        switch type {
        case 0x00:
            guard offset < data.count else { return nil }
            let length = Int(data[offset]); offset += 1
            guard offset + length <= data.count,
                  let name = String(data: data[offset..<offset + length], encoding: .utf8) else {
                return nil
            }
            host = name; offset += length
        case 0x01:
            guard offset + 4 <= data.count else { return nil }
            var addr = in_addr()
            let bytes = [UInt8](data[offset..<offset + 4])
            withUnsafeMutableBytes(of: &addr) { raw in
                bytes.withUnsafeBytes { raw.copyMemory(from: $0) }
            }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return nil
            }
            host = String(cString: buf); offset += 4
        case 0x02:
            guard offset + 16 <= data.count else { return nil }
            var addr = in6_addr()
            let bytes = [UInt8](data[offset..<offset + 16])
            withUnsafeMutableBytes(of: &addr) { raw in
                bytes.withUnsafeBytes { raw.copyMemory(from: $0) }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            host = String(cString: buf); offset += 16
        default:
            return nil
        }
        guard offset + 2 <= data.count else { return nil }
        let port = UInt16(data[offset]) << 8 | UInt16(data[offset + 1]); offset += 2
        return (host, port)
    }

    /// 0x00 域名 / 0x01 IPv4 / 0x02 IPv6，然后端口 u16。
    static func encode(host: String, port: UInt16) -> Data? {
        var out = Data()
        var v4 = in_addr()
        var v6 = in6_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            out.append(0x01)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
        } else if inet_pton(AF_INET6, host, &v6) == 1 {
            out.append(0x02)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
        } else {
            let bytes = Array(host.utf8)
            guard !bytes.isEmpty, bytes.count <= 255 else { return nil }
            out.append(0x00)
            out.append(UInt8(bytes.count))
            out.append(contentsOf: bytes)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xff))
        return out
    }
}
