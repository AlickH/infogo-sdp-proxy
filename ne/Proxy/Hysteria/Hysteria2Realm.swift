import Foundation
import CryptoKit
import Network

/// Hysteria2 realm 客户端。
///
/// 数据通道不是直接连 hysteria2 服务端，而是：
///
///   1. 在 STUN 服务器上发现本机 UDP 映射地址；
///   2. 把映射地址与随机 nonce/obfs 密钥发给 realm 控制服务器
///      （`POST /v1/<realm-id>/connect`），拿回 hysteria2 服务端此刻的映射地址；
///   3. 双方同时向对方地址发 punch hello，收到有效包即认为 NAT 洞已打开；
///   4. 把这条已经打通的 UDP socket 包一层本地中继交给 QUIC：
///      SwiftQUIC 的 UDP 连接指向 `127.0.0.1:<relayPort>`，中继把 QUIC 包原样
///      从打洞 socket 发给对端、把对端来的包转发回 SwiftQUIC。
///
/// 这样 QUIC 的 5 元组始终是打洞时的那个 socket，服务端看到的源端口不变；
/// 不会出现「打洞后再开一条新 socket」而 NAT 映射对不上的问题。
///
/// 控制面的 HTTP(S) 复用 `ProxyTransport`（TLS 的 SNI / skip-cert-verify 都
/// 走它）。realm server URL 可以带路径前缀。
///
/// 未实现的形态在配置解析阶段明确拒绝，不做静默降级：HTTP/2（h2）控制面、
/// 证书指纹固定、证书名字覆盖、mTLS 客户端证书、realm-opts.proxy、
/// 以及 realm 与端口跳跃同时配置。
enum Hysteria2RealmLog {
    private static let trace = ProcessInfo.processInfo.environment["FLAME_HY2_REALM_TRACE"] == "1"

    static func log(_ message: String) {
        Diag.log("hysteria2", "realm \(message)")
        guard trace else { return }
        FileHandle.standardError.write(Data(("[hy2-realm] " + message + "\n").utf8))
    }
}

// MARK: - 配置解析

struct Hysteria2RealmOptions {
    let serverURL: String
    let token: String
    let realmID: String
    let stunServers: [String]
    let sni: String
    let skipCertVerify: Bool

    /// 从节点配置里解析 realm 选项。
    ///
    /// 返回 `(nil, nil)` 表示没有启用 realm；`(nil, error)` 表示配置了 realm
    /// 但形态不支持（必须明确报错，不能当没配）。
    ///
    /// 支持两种写法：
    ///   - `realm-opts: { enable: true, server-url: ..., ... }`（maps 里的嵌套 map）；
    ///   - 平铺字段（当前 profile 解析器把 `realm-opts:` 块里的标量平铺到节点
    ///     顶层，历史配置里能看到 `realm-id` 与 `server-url` 在同一级）。
    static func parse(config: [String: String],
                      maps: [String: [String: String]])
        -> (options: Hysteria2RealmOptions?, error: String?) {
        let realm = maps["realm-opts"] ?? [:]
        func flat(_ key: String) -> String { trimmed(config[key]) }
        func field(_ key: String, flatKeys: [String] = []) -> String {
            let nested = trimmed(realm[key])
            if !nested.isEmpty { return nested }
            for key in flatKeys {
                let value = flat(key)
                if !value.isEmpty { return value }
            }
            return ""
        }

        let flatRealmID = flat("realm-id")
        let enabled = realm.bool("enable")
            || !flatRealmID.isEmpty
            || !flat("realm-server-url").isEmpty
            || (flat("enable") == "true" && !flat("server-url").isEmpty)
        guard enabled else { return (nil, nil) }

        let serverURL = field("server-url", flatKeys: ["realm-server-url", "server-url"])
        let token = field("token", flatKeys: ["realm-token", "token"])
        let realmID = field("realm-id", flatKeys: ["realm-id"])
        let stunRaw = field("stun-servers", flatKeys: ["realm-stun-servers", "stun-servers"])
        let sni = field("sni", flatKeys: ["realm-sni"])
        let skipVerify = realm.bool("skip-cert-verify")
            || config.bool("realm-skip-cert-verify")

        // 明确拒绝未实现的 realm 形态。
        if !trimmed(realm["fingerprint"]).isEmpty || !flat("realm-fingerprint").isEmpty {
            return (nil, "realm-opts.fingerprint（控制面证书固定）未实现")
        }
        if !trimmed(realm["name-cert-verify"]).isEmpty
            || !flat("realm-name-cert-verify").isEmpty {
            return (nil, "realm-opts.name-cert-verify（证书名校验目标覆盖）未实现")
        }
        if !trimmed(realm["certificate"]).isEmpty
            || !trimmed(realm["private-key"]).isEmpty
            || !flat("realm-certificate").isEmpty
            || !flat("realm-private-key").isEmpty {
            return (nil, "realm-opts.certificate/private-key（mTLS 客户端证书）未实现")
        }
        if !trimmed(realm["proxy"]).isEmpty || !flat("realm-proxy").isEmpty {
            return (nil, "realm-opts.proxy（控制面走自定义代理）未实现")
        }
        let alpnRaw = field("alpn", flatKeys: ["realm-alpn"])
        let alpn = alpnRaw
            .split(whereSeparator: { $0 == "," || $0 == " " })
            .map { String($0).trimmingCharacters(in: .whitespaces).lowercased() }
            .filter { !$0.isEmpty }
        if !alpn.isEmpty && !alpn.allSatisfy({ $0 == "http/1.1" }) {
            return (nil, "realm-opts.alpn 只支持 http/1.1，收到 \(alpn.joined(separator: ","))"
                        + "（HTTP/2 控制面未实现）")
        }

        guard !serverURL.isEmpty else { return (nil, "realm 需要 server-url") }
        guard !realmID.isEmpty else { return (nil, "realm 需要 realm-id") }
        let stunServers = stunRaw
            .split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" })
            .map(String.init)
            .filter { !$0.isEmpty }
        guard !stunServers.isEmpty else {
            return (nil, "realm 需要至少一个 stun-servers")
        }

        guard let components = URLComponents(string: serverURL),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty else {
            return (nil, "realm server-url 无效（只支持 http/https）：\(serverURL)")
        }
        guard host.count > 0 else { return (nil, "realm server-url 缺少主机名") }

        return (Hysteria2RealmOptions(
            serverURL: serverURL, token: token, realmID: realmID,
            stunServers: stunServers, sni: sni, skipCertVerify: skipVerify), nil)
    }

    private static func trimmed(_ value: String?) -> String {
        (value ?? "").trimmingCharacters(in: .whitespaces)
    }
}

// MARK: - 地址

struct RealmAddress: Hashable, CustomStringConvertible, Sendable {
    let ip: String
    let port: UInt16

    var description: String { "\(ip):\(port)" }

    /// 解析 `ip:port`。只接受 IPv4 字面量（realm 的 STUN 发现/打洞都按 IPv4 做）。
    init?(text: String) {
        guard let colon = text.lastIndex(of: ":") else { return nil }
        let host = String(text[text.startIndex..<colon])
        let portText = String(text[text.index(after: colon)...])
        guard let port = UInt16(portText), port > 0,
              RealmAddress.isIPv4Literal(host) else { return nil }
        self.ip = host
        self.port = port
    }

    init(ip: String, port: UInt16) {
        self.ip = ip
        self.port = port
    }

    init?(_ sockaddr: sockaddr_in) {
        var address = sockaddr.sin_addr
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
            return nil
        }
        self.ip = String(cString: buffer)
        self.port = UInt16(bigEndian: sockaddr.sin_port)
    }

    var sockaddr: sockaddr_in? {
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &address.sin_addr) == 1 else { return nil }
        return address
    }

    static func isIPv4Literal(_ text: String) -> Bool {
        var address = in_addr()
        return inet_pton(AF_INET, text, &address) == 1
    }
}

// MARK: - UDP socket

/// 一个绑定了本地端口的 UDP socket，带常驻接收线程。
///
/// 接收回调在接收线程上执行，回调里只做解析/投递，不做阻塞工作。
final class RealmDatagramSocket: @unchecked Sendable {
    let localAddress: RealmAddress

    private let fd: Int32
    private let lock = NSLock()
    private var datagramHandler: ((Data, RealmAddress) -> Void)?
    private var rawDatagramHandler: ((UnsafeRawBufferPointer, sockaddr_in) -> Void)?
    private var closed = false
    private let exited = DispatchSemaphore(value: 0)

    init(bindHost: String = "0.0.0.0") throws {
        let descriptor = socket(AF_INET, SOCK_DGRAM, 0)
        guard descriptor >= 0 else {
            throw DialerError.transport("realm: UDP socket 创建失败 errno=\(errno)")
        }
        var reuse: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &reuse,
                   socklen_t(MemoryLayout<Int32>.size))
        var bufSize: Int32 = 2 * 1024 * 1024
        setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &bufSize,
                   socklen_t(MemoryLayout<Int32>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDBUF, &bufSize,
                   socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
        guard inet_pton(AF_INET, bindHost, &address.sin_addr) == 1 else {
            Darwin.close(descriptor)
            throw DialerError.transport("realm: 本地地址无效 \(bindHost)")
        }
        var bound = address
        let bindResult = withUnsafePointer(to: &bound) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let code = errno
            Darwin.close(descriptor)
            throw DialerError.transport("realm: UDP bind \(bindHost) 失败 errno=\(code)")
        }
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &bound) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(descriptor, $0, &length)
            }
        }
        guard nameResult == 0, let local = RealmAddress(bound) else {
            let code = errno
            Darwin.close(descriptor)
            throw DialerError.transport("realm: getsockname 失败 errno=\(code)")
        }
        // 接收线程用 100ms 超时轮询退出标志；这样 close() 不需要跨线程 close fd。
        var timeout = timeval(tv_sec: 0, tv_usec: 100_000)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   socklen_t(MemoryLayout<timeval>.size))

        self.fd = descriptor
        self.localAddress = local
        let thread = Thread { [weak self] in self?.receiveLoop() }
        thread.name = "hy2-realm-udp"
        thread.stackSize = 256 * 1024
        thread.start()
    }

    deinit {
        close()
    }

    /// 安装（或清除）数据报回调。STUN → punch → 中继三个阶段会各装一次。
    func setDatagramHandler(_ handler: ((Data, RealmAddress) -> Void)?) {
        lock.lock()
        datagramHandler = handler
        if handler != nil { rawDatagramHandler = nil }
        lock.unlock()
    }

    /// 零拷贝原始数据报回调：直接传递接收缓冲切片与 sockaddr_in，避免每包 Data 复制和 inet_ntop。
    func setRawDatagramHandler(_ handler: ((UnsafeRawBufferPointer, sockaddr_in) -> Void)?) {
        lock.lock()
        rawDatagramHandler = handler
        if handler != nil { datagramHandler = nil }
        lock.unlock()
    }

    @discardableResult
    func sendRaw(_ bytes: UnsafeRawBufferPointer, to target: sockaddr_in) -> Bool {
        var targetAddress = target
        let sent = withUnsafePointer(to: &targetAddress) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, bytes.baseAddress, bytes.count, 0, $0,
                       socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return sent == bytes.count
    }

    @discardableResult
    func send(_ data: Data, to address: RealmAddress) -> Bool {
        guard let target = address.sockaddr else { return false }
        return data.withUnsafeBytes { sendRaw($0, to: target) }
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        datagramHandler = nil
        rawDatagramHandler = nil
        lock.unlock()
        _ = exited.wait(timeout: .now() + 2)
        Darwin.close(fd)
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func receiveLoop() {
        var buffer = [UInt8](repeating: 0, count: 65_536)
        while !isClosed {
            var from = sockaddr_in()
            var fromLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count = buffer.withUnsafeMutableBytes { raw -> Int in
                withUnsafeMutablePointer(to: &from) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, raw.baseAddress, raw.count, 0, $0, &fromLength)
                    }
                }
            }
            if count > 0 {
                lock.lock()
                let rawHandler = rawDatagramHandler
                let handler = rawHandler == nil ? datagramHandler : nil
                lock.unlock()
                if let rawHandler {
                    buffer.withUnsafeBytes { raw in
                        rawHandler(UnsafeRawBufferPointer(rebasing: raw[0..<count]), from)
                    }
                } else if let handler, let source = RealmAddress(from) {
                    handler(Data(buffer[0..<count]), source)
                }
                continue
            }
            let code = errno
            if code == EAGAIN || code == EWOULDBLOCK || code == EINTR { continue }
            if isClosed || code == EBADF { break }
            Hysteria2RealmLog.log("UDP 接收错误 errno=\(code)")
            break
        }
        exited.signal()
    }
}

// MARK: - STUN

enum RealmSTUN {
    private static let magicCookie: UInt32 = 0x2112_A442
    private static let bindingRequestType: UInt16 = 0x0001
    private static let bindingSuccessType: UInt16 = 0x0101
    private static let attributeXorMapped: UInt16 = 0x0020
    private static let attributeMapped: UInt16 = 0x0001

    /// `host[:port]` 列表 → IPv4 地址。只保留 IPv4：realm 的发现/打洞按 IPv4 做。
    static func resolveServers(_ specs: [String]) -> [RealmAddress] {
        var result: [RealmAddress] = []
        for spec in specs {
            let text = spec.trimmingCharacters(in: .whitespaces)
            guard !text.isEmpty else { continue }
            var host = text
            var port: UInt16 = 3478
            if let colon = text.lastIndex(of: ":") {
                let hostPart = String(text[text.startIndex..<colon])
                let portPart = String(text[text.index(after: colon)...])
                if !hostPart.isEmpty, let parsed = UInt16(portPart) {
                    host = hostPart
                    port = parsed
                }
            }
            host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            guard !host.isEmpty else { continue }
            if RealmAddress.isIPv4Literal(host) {
                let address = RealmAddress(ip: host, port: port)
                if !result.contains(address) { result.append(address) }
                continue
            }
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_DGRAM
            var resolved: UnsafeMutablePointer<addrinfo>?
            let rc = getaddrinfo(host, String(port), &hints, &resolved)
            guard rc == 0, let head = resolved else {
                Hysteria2RealmLog.log("STUN 服务器解析失败 \(text) rc=\(rc)")
                continue
            }
            defer { freeaddrinfo(head) }
            var cursor: UnsafeMutablePointer<addrinfo>? = head
            while let info = cursor {
                if let raw = info.pointee.ai_addr {
                    let address = raw.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                        RealmAddress($0.pointee)
                    }
                    if let address, !result.contains(address) { result.append(address) }
                }
                cursor = info.pointee.ai_next
            }
        }
        return result
    }

    private static func makeBindingRequest() -> (packet: Data, transactionID: Data) {
        var generator = SystemRandomNumberGenerator()
        let transactionID = Data((0..<12).map { _ in UInt8.random(in: 0...255, using: &generator) })
        var packet = Data()
        packet.append(UInt8(bindingRequestType >> 8))
        packet.append(UInt8(bindingRequestType & 0xff))
        packet.append(contentsOf: [0x00, 0x00])       // 无属性
        packet.append(contentsOf: [0x21, 0x12, 0xA4, 0x42])
        packet.append(transactionID)
        return (packet, transactionID)
    }

    private static func parseBindingSuccess(_ data: Data) -> (transactionID: Data, mapped: RealmAddress)? {
        guard data.count >= 20 else { return nil }
        let type = UInt16(data[0]) << 8 | UInt16(data[1])
        guard type == bindingSuccessType else { return nil }
        let length = Int(data[2]) << 8 | Int(data[3])
        guard data.count >= 20 + length else { return nil }
        guard data[4] == 0x21, data[5] == 0x12, data[6] == 0xA4, data[7] == 0x42 else {
            return nil
        }
        let transactionID = data.subdata(in: 8..<20)
        let end = 20 + length
        var offset = 20
        while offset + 4 <= end {
            let attribute = UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
            let attributeLength = Int(data[offset + 2]) << 8 | Int(data[offset + 3])
            offset += 4
            guard offset + attributeLength <= end else { return nil }
            if (attribute == attributeXorMapped || attribute == attributeMapped),
               attributeLength >= 8, data[offset + 1] == 0x01 {
                var port = UInt16(data[offset + 2]) << 8 | UInt16(data[offset + 3])
                var ip = Array(data[(offset + 4)..<(offset + 8)])
                if attribute == attributeXorMapped {
                    port ^= UInt16(magicCookie >> 16)
                    let mask: [UInt8] = [0x21, 0x12, 0xA4, 0x42]
                    for index in 0..<4 { ip[index] ^= mask[index] }
                }
                let host = "\(ip[0]).\(ip[1]).\(ip[2]).\(ip[3])"
                if port > 0, let mapped = RealmAddress(text: "\(host):\(port)") {
                    return (transactionID, mapped)
                }
            }
            offset += attributeLength + ((4 - attributeLength % 4) % 4)
        }
        return nil
    }

    /// 向所有 STUN 服务器发 Binding Request，收集各自的映射地址。
    ///
    /// 重传两次（0.5s / 1.2s 后），总时长约等于 `timeout`。返回空表示所有
    /// STUN 服务器都没有响应/没有 IPv4 映射。
    static func discover(on socket: RealmDatagramSocket,
                         servers: [RealmAddress], timeout: Double) -> [RealmAddress] {
        let lock = NSLock()
        var pending: [Data: (server: RealmAddress, packet: Data)] = [:]
        var found: [RealmAddress] = []
        for server in servers {
            let request = makeBindingRequest()
            pending[request.transactionID] = (server, request.packet)
        }
        socket.setDatagramHandler { data, _ in
            guard let parsed = parseBindingSuccess(data) else { return }
            lock.lock()
            let wasPending = pending.removeValue(forKey: parsed.transactionID) != nil
            if wasPending, !found.contains(parsed.mapped) { found.append(parsed.mapped) }
            lock.unlock()
        }
        defer { socket.setDatagramHandler(nil) }

        lock.lock()
        for entry in pending.values { socket.send(entry.packet, to: entry.server) }
        lock.unlock()

        let deadline = Date().addingTimeInterval(timeout)
        var nextRetransmit = Date().addingTimeInterval(0.5)
        while Date() < deadline {
            lock.lock()
            let remaining = Array(pending.values)
            lock.unlock()
            if remaining.isEmpty { break }
            if Date() >= nextRetransmit {
                for entry in remaining { socket.send(entry.packet, to: entry.server) }
                nextRetransmit = Date().addingTimeInterval(0.7)
            }
            usleep(15_000)
        }
        lock.lock()
        let addresses = found
        lock.unlock()
        return addresses
    }
}

// MARK: - punch

struct RealmPunchMetadata {
    let nonce: Data
    let key: Data

    static func generate() -> RealmPunchMetadata {
        var generator = SystemRandomNumberGenerator()
        let nonce = Data((0..<16).map { _ in UInt8.random(in: 0...255, using: &generator) })
        let key = Data((0..<32).map { _ in UInt8.random(in: 0...255, using: &generator) })
        return RealmPunchMetadata(nonce: nonce, key: key)
    }
}

enum RealmPunch {
    static let hello: UInt8 = 0x01
    static let ack: UInt8 = 0x02

    private static let saltLength = 8
    private static let magic: [UInt8] = [0x48, 0x59, 0x52, 0x4C, 0x4D, 0x76, 0x31, 0x00]
    private static let nonceLength = 16
    private static let minimumLength = saltLength + magic.count + 1 + nonceLength
    private static let maximumPadding = 1024

    private static func obfuscate(_ body: inout [UInt8], key: Data, salt: Data) {
        let digest = SHA256.hash(data: key + salt)
        let stream = Array(digest)
        for index in body.indices {
            body[index] ^= stream[index % stream.count]
        }
    }

    static func encode(type: UInt8, metadata: RealmPunchMetadata) -> Data {
        var generator = SystemRandomNumberGenerator()
        let salt = Data((0..<saltLength).map { _ in UInt8.random(in: 0...255, using: &generator) })
        let paddingLength = Int.random(in: 0...maximumPadding, using: &generator)
        var body: [UInt8] = magic
        body.append(type)
        body.append(contentsOf: metadata.nonce)
        if paddingLength > 0 {
            for _ in 0..<paddingLength { body.append(UInt8.random(in: 0...255, using: &generator)) }
        }
        obfuscate(&body, key: metadata.key, salt: salt)
        var packet = Data(salt)
        packet.append(contentsOf: body)
        return packet
    }

    static func decode(_ data: Data, metadata: RealmPunchMetadata) -> UInt8? {
        guard data.count >= minimumLength,
              data.count <= minimumLength + maximumPadding else { return nil }
        let salt = data.prefix(saltLength)
        var body = Array(data.dropFirst(saltLength))
        obfuscate(&body, key: metadata.key, salt: Data(salt))
        guard body.count >= minimumLength - saltLength,
              Array(body[0..<magic.count]) == magic else { return nil }
        let type = body[magic.count]
        guard type == hello || type == ack else { return nil }
        let nonce = Data(body[(magic.count + 1)..<(magic.count + 1 + nonceLength)])
        guard nonce == metadata.nonce else { return nil }
        return type
    }

    /// 对端地址候选：去重，并对「端口可预测」的对称 NAT 按端口间隔扩张。
    static func candidates(_ peerAddresses: [RealmAddress]) -> [RealmAddress] {
        var seen = Set<RealmAddress>()
        var candidates: [RealmAddress] = []
        for address in peerAddresses where address.port > 0 {
            if seen.insert(address).inserted { candidates.append(address) }
        }
        var portsByIP: [String: [UInt16]] = [:]
        for address in candidates {
            portsByIP[address.ip, default: []].append(address.port)
        }
        for (ip, rawPorts) in portsByIP {
            let ports = Array(Set(rawPorts)).sorted()
            guard ports.count >= 2 else { continue }
            var predictable = true
            for index in 1..<ports.count where ports[index] &- ports[index - 1] > 4 {
                predictable = false
                break
            }
            guard predictable, let first = ports.first, let last = ports.last else { continue }
            var added = 0
            var port = first
            let end = min(Int(last) + 4, 65_535)
            while Int(port) <= end && added < 32 {
                let address = RealmAddress(ip: ip, port: port)
                if seen.insert(address).inserted {
                    candidates.append(address)
                    added += 1
                }
                if port == UInt16(end) { break }
                port &+= 1
            }
        }
        return candidates
    }

    /// 持续发 hello、等对方回包；收到有效 punch 包即返回对方地址。
    ///
    /// 这里跑在 realm 的专用串行队列上（阻塞 10 秒以内）；收包线程只做解析
    /// 与标记，退出条件由本函数轮询。
    static func run(on socket: RealmDatagramSocket,
                    peerAddresses: [RealmAddress],
                    metadata: RealmPunchMetadata,
                    timeout: Double) -> RealmAddress? {
        let candidates = candidates(peerAddresses)
        guard !candidates.isEmpty else { return nil }
        let lock = NSLock()
        var peer: RealmAddress?
        socket.setDatagramHandler { data, from in
            guard let type = decode(data, metadata: metadata) else { return }
            lock.lock()
            let alreadyDone = peer != nil
            if !alreadyDone { peer = from }
            lock.unlock()
            if alreadyDone { return }
            if type == hello {
                _ = socket.send(encode(type: ack, metadata: metadata), to: from)
            }
        }
        defer { socket.setDatagramHandler(nil) }

        let deadline = Date().addingTimeInterval(timeout)
        var nextSend = Date()
        while Date() < deadline {
            lock.lock()
            let found = peer
            lock.unlock()
            if let found { return found }
            if Date() >= nextSend {
                let helloPacket = encode(type: hello, metadata: metadata)
                for candidate in candidates { _ = socket.send(helloPacket, to: candidate) }
                nextSend = Date().addingTimeInterval(0.1)
            }
            usleep(10_000)
        }
        lock.lock()
        let found = peer
        lock.unlock()
        return found
    }
}

// MARK: - 控制面 HTTP/1.1

struct RealmConnectResponse {
    let addresses: [RealmAddress]
    let metadata: RealmPunchMetadata
}

private struct RealmHTTPResponse {
    let status: Int
    let headers: [String: String]
    let body: Data
}

/// 一次 realm 控制请求只能完成一次（超时与网络回调都可能触发）。
private final class RealmOnceResult: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    private let handler: (Result<RealmHTTPResponse, Error>) -> Void

    init(_ handler: @escaping (Result<RealmHTTPResponse, Error>) -> Void) {
        self.handler = handler
    }

    @discardableResult
    func fire(_ result: Result<RealmHTTPResponse, Error>) -> Bool {
        lock.lock()
        if fired {
            lock.unlock()
            return false
        }
        fired = true
        lock.unlock()
        handler(result)
        return true
    }

    var isFired: Bool {
        lock.lock(); defer { lock.unlock() }
        return fired
    }
}

/// 保存一次 realm 请求对应的连接，确保超时与迟到回调都能把它关掉。
private final class RealmConnectionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: ManagedNWConnection?

    func set(_ connection: ManagedNWConnection) {
        lock.lock(); self.connection = connection; lock.unlock()
    }

    func close() {
        lock.lock()
        let active = connection
        connection = nil
        lock.unlock()
        active?.close()
    }
}

/// HTTP 响应累积器。Network.framework 的 receive 回调是 @Sendable 的，
/// Swift 6 不允许闭包直接捕获可变 var；回调都在同一个串行 queue 上，不需要加锁。
private final class RealmResponseAccumulator: @unchecked Sendable {
    var buffer = Data()
}

/// realm server 的 HTTP(S) API 客户端。
///
/// 只实现 realm 客户端需要的 `POST /v1/<realm-id>/connect`；每个请求用一条
/// 独立连接（`Connection: close`），不为控制面维持长连接池。
final class RealmControlClient: @unchecked Sendable {
    private let host: String
    private let port: UInt16
    private let basePath: String
    private let token: String
    private let tls: ProxyTLS?
    private let queue: DispatchQueue

    init(options: Hysteria2RealmOptions, queue: DispatchQueue) throws {
        guard let components = URLComponents(string: options.serverURL),
              let scheme = components.scheme?.lowercased(),
              let host = components.host, !host.isEmpty,
              scheme == "http" || scheme == "https" else {
            throw DialerError.badConfig("realm server-url 无效：\(options.serverURL)")
        }
        let port = components.port ?? (scheme == "https" ? 443 : 80)
        guard let endpointPort = UInt16(exactly: port) else {
            throw DialerError.badConfig("realm server-url 端口无效：\(options.serverURL)")
        }
        self.host = host
        self.port = endpointPort
        var path = components.path
        while path.hasSuffix("/") { path.removeLast() }
        self.basePath = path
        self.token = options.token
        self.queue = queue
        if scheme == "https" {
            self.tls = ProxyTLS(serverName: options.sni.isEmpty ? host : options.sni,
                                skipVerify: options.skipCertVerify,
                                alpn: ["http/1.1"])
        } else {
            self.tls = nil
        }
    }

    func connect(realmID: String,
                 localAddresses: [RealmAddress],
                 metadata: RealmPunchMetadata,
                 timeout: Double,
                 completion: @escaping @Sendable (Result<RealmConnectResponse, Error>) -> Void) {
        let payload: [String: Any] = [
            "addresses": localAddresses.map(\.description),
            "nonce": hexString(metadata.nonce),
            "obfs": hexString(metadata.key),
        ]
        let body: Data
        do {
            body = try JSONSerialization.data(withJSONObject: payload)
        } catch {
            completion(.failure(DialerError.transport("realm: 编码 connect 请求失败 \(error)")))
            return
        }
        let encodedID = realmID.addingPercentEncoding(
            withAllowedCharacters: CharacterSet(charactersIn:
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")) ?? realmID
        let path = basePath + "/v1/" + encodedID + "/connect"
        send(method: "POST", path: path, bearer: token, body: body, timeout: timeout) {
            result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let response):
                let decoded = self.decodeConnectResponse(response, metadata: metadata)
                switch decoded {
                case .success(let value):
                    Hysteria2RealmLog.log("connect 响应解析成功 addresses=\(value.addresses)")
                case .failure(let error):
                    Hysteria2RealmLog.log("connect 响应解析失败 \(error.localizedDescription)")
                }
                completion(decoded)
            }
        }
    }

    private func decodeConnectResponse(_ response: RealmHTTPResponse,
                                       metadata: RealmPunchMetadata)
        -> Result<RealmConnectResponse, Error> {
        guard response.status >= 200 && response.status < 300 else {
            var code = ""
            var message = ""
            if let object = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any] {
                code = object["error"] as? String ?? ""
                message = object["message"] as? String ?? ""
            }
            let detail = message.isEmpty ? "HTTP \(response.status)"
                : "HTTP \(response.status) \(code): \(message)"
            return .failure(DialerError.transport("realm connect 被拒绝（\(detail)）"))
        }
        guard let object = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any],
              let rawAddresses = object["addresses"] as? [String],
              let nonceHex = object["nonce"] as? String,
              let obfsHex = object["obfs"] as? String,
              let nonce = dataFromHex(nonceHex), let key = dataFromHex(obfsHex),
              !nonce.isEmpty, !key.isEmpty else {
            return .failure(DialerError.transport("realm connect 响应格式无效"))
        }
        let serverMetadata = RealmPunchMetadata(nonce: nonce, key: key)
        var addresses: [RealmAddress] = []
        for text in rawAddresses {
            if let address = RealmAddress(text: text) { addresses.append(address) }
        }
        guard !addresses.isEmpty else {
            return .failure(DialerError.transport("realm connect 响应没有可用的 IPv4 地址"))
        }
        return .success(RealmConnectResponse(addresses: addresses, metadata: serverMetadata))
    }

    // MARK: - 请求发送 / 响应解析

    private func send(method: String, path: String, bearer: String, body: Data,
                      timeout: Double,
                      completion: @escaping @Sendable (Result<RealmHTTPResponse, Error>) -> Void) {
        let once = RealmOnceResult(completion)
        let connectionBox = RealmConnectionBox()
        Hysteria2RealmLog.log("HTTP \(method) \(host):\(port)\(path) tls=\(tls != nil)")
        ProxyTransport.connect(server: host, port: port, tls: tls, queue: queue) {
            result in
            switch result {
            case .failure(let error):
                once.fire(.failure(DialerError.transport(
                    "realm 控制通道连接 \(self.host):\(self.port) 失败：\(error.localizedDescription)")))
            case .success(let connection):
                connectionBox.set(connection)
                if once.isFired {
                    connectionBox.close()
                    return
                }
                let request = self.makeRequest(method: method, path: path,
                                               bearer: bearer, body: body)
                ProxyTransport.send(connection, request) { error in
                    if let error {
                        connectionBox.close()
                        once.fire(.failure(DialerError.transport(
                            "realm 控制请求发送失败：\(error.localizedDescription)")))
                        return
                    }
                    self.readResponse(connection: connection) { result in
                        connectionBox.close()
                        if case .success(let response) = result {
                            Hysteria2RealmLog.log("HTTP 响应 status=\(response.status) body=\(response.body.count)B")
                        }
                        once.fire(result)
                    }
                }
            }
        }
        queue.asyncAfter(deadline: .now() + timeout) {
            if once.fire(.failure(DialerError.transport("realm 控制请求超时（\(Int(timeout))s）"))) {
                connectionBox.close()
            }
        }
    }

    private func makeRequest(method: String, path: String, bearer: String,
                             body: Data) -> Data {
        let hostHeader = (host.contains(":") ? "[\(host)]" : host) + ":\(port)"
        var head = "\(method) \(path) HTTP/1.1\r\n"
        head += "Host: \(hostHeader)\r\n"
        head += "Authorization: Bearer \(bearer)\r\n"
        head += "Accept: application/json\r\n"
        head += "Content-Type: application/json\r\n"
        head += "Content-Length: \(body.count)\r\n"
        head += "Connection: close\r\n\r\n"
        var request = Data(head.utf8)
        request.append(body)
        return request
    }

    private func readResponse(connection: ManagedNWConnection,
                              completion: @escaping @Sendable (Result<RealmHTTPResponse, Error>) -> Void) {
        let accumulator = RealmResponseAccumulator()
        let limit = 1 << 20
        @Sendable func step() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) {
                [weak self] data, _, isDone, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    accumulator.buffer.append(data)
                    if accumulator.buffer.count > limit {
                        connection.close()
                        completion(.failure(DialerError.transport("realm 控制响应过大")))
                        return
                    }
                }
                if isDone {
                    completion(self.parseHTTPResponse(accumulator.buffer))
                    return
                }
                if let error {
                    if isPeerClosed(error) && !accumulator.buffer.isEmpty {
                        completion(self.parseHTTPResponse(accumulator.buffer))
                    } else {
                        completion(.failure(DialerError.transport(
                            "realm 控制响应读取失败：\(error.localizedDescription)")))
                    }
                    return
                }
                step()
            }
        }
        step()
    }

    private func parseHTTPResponse(_ data: Data) -> Result<RealmHTTPResponse, Error> {
        guard let headerEnd = data.range(of: Data([0x0d, 0x0a, 0x0d, 0x0a])) else {
            return .failure(DialerError.transport("realm 控制响应缺少响应头"))
        }
        let headData = data[data.startIndex..<headerEnd.lowerBound]
        var body = Data(data[headerEnd.upperBound...])
        guard let headText = String(data: headData, encoding: .utf8) else {
            return .failure(DialerError.transport("realm 控制响应头不是 UTF-8"))
        }
        let lines = headText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            return .failure(DialerError.transport("realm 控制响应为空"))
        }
        let statusFields = statusLine.split(separator: " ")
        guard statusFields.count >= 2, statusFields[0].hasPrefix("HTTP/"),
              let status = Int(statusFields[1]) else {
            return .failure(DialerError.transport("realm 控制响应状态行无效：\(statusLine)"))
        }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[line.startIndex..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces)
            headers[name.lowercased()] = value
        }
        if let transfer = headers["transfer-encoding"]?.lowercased(),
           transfer.contains("chunked") {
            guard let decoded = decodeChunked(body) else {
                return .failure(DialerError.transport("realm 控制响应 chunked 编码无效"))
            }
            body = decoded
        } else if let rawLength = headers["content-length"],
                  let length = Int(rawLength.trimmingCharacters(in: .whitespaces)),
                  length >= 0, length <= 1_048_576 {
            guard body.count >= length else {
                return .failure(DialerError.transport("realm 控制响应正文不完整"))
            }
            body = body.prefix(length)
        } else if headers["content-length"] != nil {
            return .failure(DialerError.transport("realm 控制响应 Content-Length 非法"))
        }
        return .success(RealmHTTPResponse(status: status, headers: headers, body: body))
    }

    private func decodeChunked(_ data: Data) -> Data? {
        var output = Data()
        var offset = data.startIndex
        while offset < data.endIndex {
            guard let lineEnd = data[offset...].range(of: Data([0x0d, 0x0a])) else { return nil }
            let line = String(data: data[offset..<lineEnd.lowerBound], encoding: .utf8) ?? ""
            let sizeText = line.split(separator: ";").first.map(String.init) ?? line
            guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces), radix: 16),
                  size >= 0 else {
                return nil
            }
            offset = lineEnd.upperBound
            if size == 0 { return output }
            guard size <= data.endIndex - offset else { return nil }
            output.append(data[offset..<(offset + size)])
            offset += size
            guard offset + 2 <= data.endIndex else { return nil }
            offset += 2
        }
        return output
    }
}

// MARK: - 打洞后的本地中继

/// 打洞 socket 与 SwiftQUIC 之间的本地 UDP 中继。
///
/// QUIC 的 UDP 连接指向 `127.0.0.1:<relayPort>`；Relay 收到 QUIC 包后从打洞
/// socket 原样发给对端，反向亦然。这样就保留了打洞时的源端口/NAT 映射。
private final class RealmRelayState: @unchecked Sendable {
    private let lock = NSLock()
    private var client: sockaddr_in?

    func update(client: sockaddr_in) {
        lock.lock()
        if self.client?.sin_port != client.sin_port
            || self.client?.sin_addr.s_addr != client.sin_addr.s_addr {
            self.client = client
        }
        lock.unlock()
    }

    func current() -> sockaddr_in? {
        lock.lock(); defer { lock.unlock() }
        return client
    }
}

final class Hysteria2RealmTunnel: @unchecked Sendable {
    let relayHost = "127.0.0.1"
    let relayPort: UInt16

    private let punchSocket: RealmDatagramSocket
    private let relaySocket: RealmDatagramSocket
    private let lock = NSLock()
    private var closed = false

    init(punchSocket: RealmDatagramSocket, peer: RealmAddress) throws {
        guard let peerAddr = peer.sockaddr else {
            throw DialerError.transport("realm: 对端地址无效 \(peer)")
        }
        let peerIP = peerAddr.sin_addr.s_addr
        let peerPort = peerAddr.sin_port
        let relay = try RealmDatagramSocket(bindHost: "127.0.0.1")
        self.punchSocket = punchSocket
        self.relaySocket = relay
        self.relayPort = relay.localAddress.port
        let state = RealmRelayState()
        relay.setRawDatagramHandler { bytes, from in
            state.update(client: from)
            _ = punchSocket.sendRaw(bytes, to: peerAddr)
        }
        punchSocket.setRawDatagramHandler { bytes, from in
            guard from.sin_addr.s_addr == peerIP && from.sin_port == peerPort else { return }
            guard let client = state.current() else { return }
            _ = relay.sendRaw(bytes, to: client)
        }
        Hysteria2RealmLog.log("中继就绪 127.0.0.1:\(relayPort) ↔ \(peer)")
    }

    deinit { close() }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        lock.unlock()
        punchSocket.setRawDatagramHandler(nil)
        punchSocket.setDatagramHandler(nil)
        relaySocket.setRawDatagramHandler(nil)
        relaySocket.setDatagramHandler(nil)
        punchSocket.close()
        relaySocket.close()
    }
}

// MARK: - 打开流程

private final class RealmOpenOperation: @unchecked Sendable {
    private let options: Hysteria2RealmOptions
    private let queue: DispatchQueue
    private let completion: (Result<Hysteria2RealmTunnel, Error>) -> Void

    private var punchSocket: RealmDatagramSocket?
    private var control: RealmControlClient?
    private var finished = false

    init(options: Hysteria2RealmOptions, queue: DispatchQueue,
         completion: @escaping (Result<Hysteria2RealmTunnel, Error>) -> Void) {
        self.options = options
        self.queue = queue
        self.completion = completion
    }

    func start() {
        queue.async { self.startOnQueue() }
    }

    private func startOnQueue() {
        let servers = RealmSTUN.resolveServers(options.stunServers)
        guard !servers.isEmpty else {
            finish(.failure(DialerError.transport(
                "realm: stun-servers 没有可用的 IPv4 地址（\(options.stunServers.joined(separator: ","))）")))
            return
        }
        let socket: RealmDatagramSocket
        do {
            socket = try RealmDatagramSocket()
        } catch {
            finish(.failure(error))
            return
        }
        punchSocket = socket
        let mapped = RealmSTUN.discover(on: socket, servers: servers, timeout: 2.5)
        guard !mapped.isEmpty else {
            finish(.failure(DialerError.transport(
                "realm: STUN 未发现本机 UDP 映射地址（\(servers.map(\.description).joined(separator: ","))）")))
            return
        }
        Hysteria2RealmLog.log("STUN 发现 \(mapped.map(\.description).joined(separator: ","))")

        let metadata = RealmPunchMetadata.generate()
        let controlClient: RealmControlClient
        do {
            controlClient = try RealmControlClient(options: options, queue: queue)
        } catch {
            finish(.failure(error))
            return
        }
        control = controlClient
        Hysteria2RealmLog.log("开始 connect realm=\(options.realmID) local=\(mapped)")
        // 这里必须强引用 self：open() 只是临时对象，回调期间要靠闭包把它留住。
        controlClient.connect(realmID: options.realmID, localAddresses: mapped,
                        metadata: metadata, timeout: 15) { result in
            guard !self.finished else { return }
            switch result {
            case .failure(let error):
                self.finish(.failure(error))
            case .success(let response):
                Hysteria2RealmLog.log("connect 成功 服务端候选="
                    + response.addresses.map(\.description).joined(separator: ","))
                let peer = RealmPunch.run(on: socket, peerAddresses: response.addresses,
                                          metadata: response.metadata, timeout: 10)
                guard let peer else {
                    self.finish(.failure(DialerError.transport(
                        "realm: 打洞超时（对端=" + response.addresses.map(\.description).joined(separator: ",") + "）")))
                    return
                }
                Hysteria2RealmLog.log("打洞成功 peer=\(peer)")
                do {
                    let tunnel = try Hysteria2RealmTunnel(punchSocket: socket, peer: peer)
                    self.punchSocket = nil
                    self.finish(.success(tunnel))
                } catch {
                    self.finish(.failure(error))
                }
            }
        }
    }

    private func finish(_ result: Result<Hysteria2RealmTunnel, Error>) {
        guard !finished else { return }
        finished = true
        if case .failure = result { punchSocket?.close() }
        punchSocket = nil
        completion(result)
    }
}

enum Hysteria2Realm {
    /// 执行一次完整的 realm 打洞，拿到交给 QUIC 的本地 UDP 中继。
    ///
    /// 所有内部工作都在 `queue` 上串行完成；`completion` 也在 `queue` 上回调。
    static func open(options: Hysteria2RealmOptions, queue: DispatchQueue,
                     completion: @escaping (Result<Hysteria2RealmTunnel, Error>) -> Void) {
        RealmOpenOperation(options: options, queue: queue, completion: completion).start()
    }
}

// MARK: - 小工具

/// 跨线程传值的小盒子（拨号器阻塞等待 realm 结果时用）。
final class RealmResultBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: T?

    init(_ value: T? = nil) { storage = value }

    func set(_ value: T) {
        lock.lock(); storage = value; lock.unlock()
    }

    func get() -> T? {
        lock.lock(); defer { lock.unlock() }
        return storage
    }
}

func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

func dataFromHex(_ text: String) -> Data? {
    let characters = Array(text)
    guard characters.count % 2 == 0 else { return nil }
    var output = Data(capacity: characters.count / 2)
    var index = 0
    while index < characters.count {
        guard let high = characters[index].hexValue,
              let low = characters[index + 1].hexValue else { return nil }
        output.append(high << 4 | low)
        index += 2
    }
    return output
}

private extension Character {
    var hexValue: UInt8? {
        guard let ascii = asciiValue else { return nil }
        switch ascii {
        case 0x30...0x39: return ascii - 0x30
        case 0x61...0x66: return ascii - 0x61 + 10
        case 0x41...0x46: return ascii - 0x41 + 10
        default: return nil
        }
    }
}
